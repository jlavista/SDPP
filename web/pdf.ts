// Strict PDF structure profile for the embedded SDPP PDF binding.
// Mirrors python/sdpp/pdf.py: it walks the cross-reference chain from the final
// startxref without repair heuristics, checks every in-use object offset in
// every revision, rejects overlapping structures and unreferenced data between
// them, inspects compressed object streams, and refuses encrypted, linearized,
// hybrid-reference and signed PDFs. It does not interpret page content streams.

export class ProfileError extends Error {}

const WS = new Set([0x00, 0x09, 0x0a, 0x0c, 0x0d, 0x20]);
const DELIM = new Set([...'()<>[]{}/%'].map(c => c.charCodeAt(0)));
const MAX_REVISIONS = 64, MAX_ENTRIES = 1_000_000, MAX_DEPTH = 64, MAX_INFLATE = 64 * 1024 * 1024;
const OBJ_HEADER = /(\d{1,10})[\0\t\n\f\r ]+(\d{1,5})[\0\t\n\f\r ]+obj(?=[\0\t\n\f\r ()<>[\]{}/%])/y;
const NUMBER = /[+-]?(?:\d+(?:\.\d*)?|\.\d+)/y;
const OBJSTM_UINT = /\d{1,10}(?=[\0\t\n\f\r %]|$)/y;
const REF = /[\0\t\n\f\r ]+(\d+)[\0\t\n\f\r ]+R(?=[\0\t\n\f\r ()<>[\]{}/%]|$)/y;
const SUBSECTION = /(\d{1,10}) +(\d{1,10})[ \t]*(?:\r\n|\n|\r)/y;
const ENTRY = /(\d{10}) (\d{5}) ([nf])(?: \r| \n|\r\n)/y;
const STARTXREF = /startxref[\0\t\n\f\r ]+\d{1,20}/y;

class Name { constructor(readonly value: string) {} }
class Ref { constructor(readonly num: number, readonly gen: number) {} }
type PdfValue = number | boolean | null | string | Name | Ref | PdfValue[] | PdfDict;
type PdfDict = Map<string, PdfValue>;
type Entry = [kind: number, a: number, b: number];

function at(re: RegExp, text: string, pos: number) {
  re.lastIndex = pos;
  return re.exec(text);
}
const isName = (v: PdfValue | undefined, name: string) => v instanceof Name && v.value === name;
const isInt = (v: PdfValue | undefined): v is number => typeof v === 'number' && Number.isInteger(v);
const isDict = (v: PdfValue | undefined): v is PdfDict => v instanceof Map;

class Parser {
  constructor(readonly t: string) {}

  skip(pos: number) {
    const t = this.t;
    while (pos < t.length) {
      const c = t.charCodeAt(pos);
      if (WS.has(c)) pos++;
      else if (c === 0x25) {
        const eol = t.slice(pos).search(/[\r\n]/);
        pos = eol < 0 ? t.length : pos + eol;
      } else break;
    }
    return pos;
  }

  value(pos: number, depth = 0): [PdfValue, number] {
    if (depth > MAX_DEPTH) throw new ProfileError('PDF objects nested too deeply');
    const t = this.t;
    pos = this.skip(pos);
    if (pos >= t.length) throw new ProfileError('Unexpected end of PDF object');
    if (t.startsWith('<<', pos)) {
      const out: PdfDict = new Map();
      pos += 2;
      for (;;) {
        pos = this.skip(pos);
        if (t.startsWith('>>', pos)) return [out, pos + 2];
        const [key, next] = this.value(pos, depth + 1);
        if (!(key instanceof Name)) throw new ProfileError('PDF dictionary key is not a name');
        if (out.has(key.value)) throw new ProfileError('Duplicate key in PDF dictionary');
        const [val, after] = this.value(next, depth + 1);
        out.set(key.value, val);
        pos = after;
      }
    }
    const c = t[pos];
    if (c === '[') {
      const items: PdfValue[] = [];
      pos++;
      for (;;) {
        pos = this.skip(pos);
        if (t[pos] === ']') return [items, pos + 1];
        const [item, next] = this.value(pos, depth + 1);
        items.push(item);
        pos = next;
      }
    }
    if (c === '<') {
      const close = t.indexOf('>', pos + 1);
      if (close < 0 || !/^[0-9A-Fa-f\0\t\n\f\r ]*$/.test(t.slice(pos + 1, close))) throw new ProfileError('Malformed PDF hex string');
      return ['', close + 1];
    }
    if (c === '(') {
      let level = 1;
      pos++;
      while (pos < t.length && level) {
        const ch = t[pos];
        pos += ch === '\\' ? 2 : 1;
        if (ch === '(') level++;
        else if (ch === ')') level--;
      }
      if (level) throw new ProfileError('Unterminated PDF string');
      return ['', pos];
    }
    if (c === '/') {
      let stop = pos + 1;
      while (stop < t.length && !WS.has(t.charCodeAt(stop)) && !DELIM.has(t.charCodeAt(stop))) stop++;
      const raw = t.slice(pos + 1, stop).replace(/#([0-9A-Fa-f]{2})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16)));
      return [new Name(raw), stop];
    }
    const num = at(NUMBER, t, pos);
    if (num) {
      const after = pos + num[0].length;
      if (/^\d+$/.test(num[0])) {
        const ref = at(REF, t, after);
        if (ref) return [new Ref(Number(num[0]), Number(ref[1])), after + ref[0].length];
      }
      return [Number(num[0]), after];
    }
    for (const [word, val] of [['true', true], ['false', false], ['null', null]] as const) {
      if (t.startsWith(word, pos)) return [val, pos + word.length];
    }
    throw new ProfileError('Unexpected token in PDF object');
  }
}

async function inflate(data: Uint8Array, parms: PdfValue | undefined): Promise<Uint8Array> {
  let out: Uint8Array;
  try {
    const stream = new Blob([data as BlobPart]).stream().pipeThrough(new DecompressionStream('deflate'));
    const reader = stream.getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > MAX_INFLATE) { await reader.cancel(); throw new ProfileError('Cross-reference stream too large'); }
      chunks.push(value);
    }
    out = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { out.set(chunk, offset); offset += chunk.length; }
  } catch (error) {
    if (error instanceof ProfileError) throw error;
    throw new ProfileError('Corrupt FlateDecode stream');
  }
  if (!isDict(parms)) return out;
  const predictor = parms.get('Predictor') ?? 1;
  if (predictor === 1) return out;
  if (!isInt(predictor) || predictor < 10 || predictor > 15) throw new ProfileError('Unsupported cross-reference stream predictor');
  if ((parms.get('Colors') ?? 1) !== 1 || (parms.get('BitsPerComponent') ?? 8) !== 8) {
    throw new ProfileError('Unsupported cross-reference stream predictor parameters');
  }
  const columns = parms.get('Columns') ?? 1;
  if (!isInt(columns) || columns < 1 || columns > MAX_INFLATE || out.length / (columns + 1) > MAX_ENTRIES || out.length % (columns + 1)) throw new ProfileError('Malformed predicted cross-reference stream');
  const rows = out.length / (columns + 1), result = new Uint8Array(rows * columns);
  let prev = new Uint8Array(columns);
  for (let r = 0; r < rows; r++) {
    const kind = out[r * (columns + 1)], row = out.slice(r * (columns + 1) + 1, (r + 1) * (columns + 1));
    for (let x = 0; x < columns; x++) {
      const left = x ? row[x - 1] : 0, up = prev[x], upLeft = x ? prev[x - 1] : 0;
      if (kind === 1) row[x] = (row[x] + left) & 255;
      else if (kind === 2) row[x] = (row[x] + up) & 255;
      else if (kind === 3) row[x] = (row[x] + ((left + up) >> 1)) & 255;
      else if (kind === 4) {
        const p = left + up - upLeft, pa = Math.abs(p - left), pb = Math.abs(p - up), pc = Math.abs(p - upLeft);
        row[x] = (row[x] + (pa <= pb && pa <= pc ? left : pb <= pc ? up : upLeft)) & 255;
      } else if (kind !== 0) throw new ProfileError('Malformed PNG predictor row');
    }
    result.set(row, r * columns);
    prev = row;
  }
  return result;
}

interface ParsedObject { num: number; gen: number; end: number; value: PdfValue; stream?: [number, number] }

class Walker {
  readonly t: string;
  readonly p: Parser;
  readonly objects = new Map<number, ParsedObject>();
  private totalCompressed = 0;

  constructor(readonly bytes: Uint8Array, readonly anchor: number) {
    this.t = new TextDecoder('latin1').decode(bytes.subarray(0, anchor));
    this.p = new Parser(this.t);
  }

  objectAt(off: number, num: number | undefined, gen: number | undefined, view: Map<number, Entry>, resolveLength = true): ParsedObject {
    const cached = this.objects.get(off);
    if (cached) {
      if ((num !== undefined && cached.num !== num) || (gen !== undefined && cached.gen !== gen)) {
        throw new ProfileError('Cross-reference offset points to a different object');
      }
      return cached;
    }
    const t = this.t;
    if (!(off > 0 && off < this.anchor)) {
      throw new ProfileError('Cross-reference offset outside the PDF or not at an object boundary');
    }
    let objPos = off;
    while (objPos < this.anchor && WS.has(t.charCodeAt(objPos))) objPos++;
    if (objPos >= this.anchor || !WS.has(t.charCodeAt(objPos - 1))) {
      throw new ProfileError('Cross-reference offset outside the PDF or not at an object boundary');
    }
    const m = at(OBJ_HEADER, t, objPos);
    if (!m || (num !== undefined && Number(m[1]) !== num) || (gen !== undefined && Number(m[2]) !== gen)) {
      throw new ProfileError('Cross-reference offset does not point to the expected object');
    }
    let [value, pos] = this.p.value(objPos + m[0].length);
    pos = this.p.skip(pos);
    let stream: [number, number] | undefined;
    if (t.startsWith('stream', pos)) {
      if (!isDict(value)) throw new ProfileError('PDF stream without a dictionary');
      const eol = t.startsWith('\r\n', pos + 6) ? 2 : t[pos + 6] === '\n' ? 1 : 0;
      if (!eol) throw new ProfileError('Malformed PDF stream keyword');
      let length = value.get('Length');
      if (length instanceof Ref && resolveLength) {
        const entry = view.get(length.num);
        if (!entry || entry[0] !== 1) throw new ProfileError('PDF stream /Length refers to a missing object');
        length = this.objectAt(entry[1], length.num, entry[2], view, false).value;
      }
      if (!isInt(length) || length < 0) throw new ProfileError('PDF stream /Length must be a non-negative integer');
      const start = pos + 6 + eol;
      pos = start + length;
      if (pos > this.anchor) throw new ProfileError('PDF stream extends past the end of the file');
      stream = [start, pos];
      while (pos < t.length && WS.has(t.charCodeAt(pos))) pos++;
      if (!t.startsWith('endstream', pos)) throw new ProfileError('PDF stream /Length does not end at endstream');
      pos = this.p.skip(pos + 9);
    }
    if (!t.startsWith('endobj', pos)) throw new ProfileError('PDF object does not end with endobj');
    const parsed = { num: Number(m[1]), gen: Number(m[2]), end: pos + 6, value, stream };
    this.objects.set(off, parsed);
    return parsed;
  }

  table(off: number): [Map<number, Entry>, PdfDict, number] {
    const t = this.t, entries = new Map<number, Entry>();
    let pos = off + 4;
    if (!WS.has(t.charCodeAt(pos))) throw new ProfileError('Malformed xref keyword');
    while (pos < t.length && WS.has(t.charCodeAt(pos))) pos++;
    for (;;) {
      const m = at(SUBSECTION, t, pos);
      if (!m) break;
      const first = Number(m[1]), count = Number(m[2]);
      pos += m[0].length;
      if (entries.size + count > MAX_ENTRIES || pos + 20 * count > t.length) throw new ProfileError('Cross-reference table too large');
      for (let i = 0; i < count; i++) {
        const e = at(ENTRY, t, pos);
        if (!e || e[0].length !== 20 || entries.has(first + i)) throw new ProfileError('Malformed cross-reference entry');
        entries.set(first + i, e[3] === 'n' ? [1, Number(e[1]), Number(e[2])] : [0, 0, 0]);
        pos += 20;
      }
    }
    while (pos < t.length && WS.has(t.charCodeAt(pos))) pos++;
    if (!t.startsWith('trailer', pos)) throw new ProfileError('Cross-reference table must be followed by a trailer');
    const [trailer, end] = this.p.value(pos + 7);
    if (!isDict(trailer)) throw new ProfileError('PDF trailer is not a dictionary');
    return [entries, trailer, end];
  }

  async stream(off: number): Promise<[Map<number, Entry>, PdfDict, number]> {
    let objPos = off;
    while (objPos < this.anchor && WS.has(this.t.charCodeAt(objPos))) objPos++;
    if (!at(OBJ_HEADER, this.t, objPos)) throw new ProfileError('startxref does not point to a cross-reference section');
    const { value, end, stream } = this.objectAt(off, undefined, undefined, new Map(), false);
    if (!stream || !isDict(value) || !isName(value.get('Type'), 'XRef')) {
      throw new ProfileError('startxref does not point to a cross-reference stream');
    }
    let data = this.bytes.subarray(stream[0], stream[1]);
    let filter = value.get('Filter'), parms = value.get('DecodeParms');
    if (Array.isArray(filter) && filter.length === 1) filter = filter[0];
    if (Array.isArray(parms) && parms.length === 1) parms = parms[0];
    if (isName(filter, 'FlateDecode')) data = await inflate(data, parms);
    else if (filter !== undefined) throw new ProfileError('Unsupported cross-reference stream filter');
    const widths = value.get('W'), size = value.get('Size');
    if (!Array.isArray(widths) || widths.length !== 3 || !widths.every(w => isInt(w) && w >= 0 && w <= 8) || !isInt(size)) {
      throw new ProfileError('Malformed cross-reference stream /W or /Size');
    }
    const w = widths as number[];
    const index = value.get('Index') ?? [0, size];
    if (!Array.isArray(index) || index.length % 2 || !index.every(i => isInt(i) && i >= 0)) {
      throw new ProfileError('Malformed cross-reference stream /Index');
    }
    const idx = index as number[];
    const row = w[0] + w[1] + w[2];
    let total = 0;
    for (let i = 1; i < idx.length; i += 2) total += idx[i];
    if (!row || total > MAX_ENTRIES || data.length !== row * total) {
      throw new ProfileError('Cross-reference stream length does not match /W and /Index');
    }
    const entries = new Map<number, Entry>();
    let pos = 0;
    const field = (width: number, fallback: number) => {
      if (!width) return fallback;
      let v = 0;
      for (let i = 0; i < width; i++) v = v * 256 + data[pos + i];
      pos += width;
      return v;
    };
    for (let i = 0; i < idx.length; i += 2) {
      for (let num = idx[i]; num < idx[i] + idx[i + 1]; num++) {
        const kind = field(w[0], 1), a = field(w[1], 0), b = field(w[2], 0);
        if (entries.has(num) || kind > 2) throw new ProfileError('Malformed cross-reference stream entry');
        entries.set(num, [kind, a, b]);
      }
    }
    return [entries, value, end];
  }

  async inspectObjStm(obj: ParsedObject): Promise<[number, number][]> {
    if (!obj.stream || !isDict(obj.value) || !isName(obj.value.get('Type'), 'ObjStm')) {
      throw new ProfileError('Malformed object stream');
    }
    const dict = obj.value;
    if (dict.has('Extends')) throw new ProfileError('Extended object streams are not supported');
    let data = this.bytes.subarray(obj.stream[0], obj.stream[1]);
    let filter = dict.get('Filter'), parms = dict.get('DecodeParms');
    if (Array.isArray(filter) && filter.length === 1) filter = filter[0];
    if (Array.isArray(parms) && parms.length === 1) parms = parms[0];
    if (parms !== undefined && parms !== null && !isDict(parms)) {
      throw new ProfileError('Malformed object stream /DecodeParms');
    }
    if (isName(filter, 'FlateDecode')) data = await inflate(data, parms);
    else if (filter !== undefined) throw new ProfileError('Unsupported object stream filter');
    if (data.length > MAX_INFLATE) throw new ProfileError('Object stream too large');

    const n = dict.get('N'), first = dict.get('First');
    if (!isInt(n) || n < 0 || this.totalCompressed + n > MAX_ENTRIES) {
      throw new ProfileError('Malformed object stream /N');
    }
    if (!isInt(first) || first < 0 || first > data.length) {
      throw new ProfileError('Malformed object stream /First');
    }
    this.totalCompressed += n;

    const text = new TextDecoder('latin1').decode(data);
    const headerText = text.slice(0, first);
    const headerParser = new Parser(headerText);
    const bodyLen = text.length - first;
    const pairs: [number, number][] = [];
    let hpos = 0, prevOff = 0;
    for (let i = 0; i < n; i++) {
      hpos = headerParser.skip(hpos);
      const mNum = at(OBJSTM_UINT, headerText, hpos);
      if (!mNum) throw new ProfileError('Malformed object stream index');
      const objNum = Number(mNum[0]);
      hpos = headerParser.skip(hpos + mNum[0].length);
      const mOff = at(OBJSTM_UINT, headerText, hpos);
      if (!mOff) throw new ProfileError('Malformed object stream index');
      const relOff = Number(mOff[0]);
      hpos += mOff[0].length;
      if (objNum < 1 || relOff < prevOff || relOff >= bodyLen) {
        throw new ProfileError('Malformed object stream offsets');
      }
      pairs.push([objNum, relOff]);
      prevOff = relOff;
    }
    if (headerParser.skip(hpos) !== headerText.length) {
      throw new ProfileError('Unexpected data in object stream index');
    }
    if (n === 0) {
      if (new Parser(text.slice(first)).skip(0) !== bodyLen) {
        throw new ProfileError('Unexpected data in empty object stream');
      }
      return pairs;
    }
    if (pairs[0][1] > 0 && new Parser(text.slice(first, first + pairs[0][1])).skip(0) !== pairs[0][1]) {
      throw new ProfileError('Unexpected data before first object in object stream');
    }
    for (let i = 0; i < n; i++) {
      const startAt = first + pairs[i][1];
      const endAt = i + 1 < n ? first + pairs[i + 1][1] : text.length;
      const slice = text.slice(startAt, endAt);
      const sp = new Parser(slice);
      const [val, after] = sp.value(0);
      if (sp.skip(after) !== slice.length) {
        throw new ProfileError('Unexpected trailing data in compressed object');
      }
      rejectFeatures(val, 0);
    }
    return pairs;
  }

  async run(start: number) {
    const sections: [number, number, Map<number, Entry>, PdfDict][] = [];
    const seen = new Set<number>();
    for (let off = start; ;) {
      if (seen.has(off) || sections.length >= MAX_REVISIONS || !(off > 0 && off < this.anchor)) {
        throw new ProfileError('Invalid or looping /Prev cross-reference chain');
      }
      seen.add(off);
      const [entries, trailer, end] = this.t.startsWith('xref', off) ? this.table(off) : await this.stream(off);
      if (trailer.has('XRefStm')) throw new ProfileError('Hybrid-reference PDFs are not supported');
      if (trailer.has('Encrypt')) throw new ProfileError('Encrypted PDFs are not supported');
      const size = trailer.get('Size');
      if (!isInt(size) || [...entries.keys()].some(num => num >= size)) throw new ProfileError('Cross-reference entries exceed the trailer /Size');
      sections.push([off, end, entries, trailer]);
      const prev = trailer.get('Prev');
      if (prev === undefined) break;
      if (!isInt(prev)) throw new ProfileError('Malformed /Prev');
      off = prev;
    }

    const intervals = new Map<number, number>(sections.map(s => [s[0], s[1]]));
    let view = new Map<number, Entry>();
    for (const [, , entries] of [...sections].reverse()) {
      view = new Map([...view, ...entries]);
      for (const [num, [kind, a, b]] of entries) {
        if (kind !== 1 || !num) continue;
        const { end } = this.objectAt(a, num, b, view);
        if ((intervals.get(a) ?? end) !== end) throw new ProfileError('Overlapping PDF structures');
        intervals.set(a, end);
      }
    }
    const objStmPairs = new Map<ParsedObject, [number, number][]>();
    for (const obj of this.objects.values()) {
      rejectFeatures(obj.value, 0);
      if (isDict(obj.value) && isName(obj.value.get('Type'), 'ObjStm')) {
        objStmPairs.set(obj, await this.inspectObjStm(obj));
      }
    }
    for (const [num, [kind, a, b]] of view) {
      if (kind !== 2) continue;
      const holder = view.get(a);
      const obj = holder && holder[0] === 1 ? this.objects.get(holder[1]) : undefined;
      const pairs = obj ? objStmPairs.get(obj) : undefined;
      if (!pairs || b < 0 || b >= pairs.length || pairs[b][0] !== num) {
        throw new ProfileError('Compressed object refers to a missing or invalid object stream');
      }
    }
    const root = sections[0][3].get('Root');
    if (!(root instanceof Ref) || (view.get(root.num)?.[0] ?? 0) === 0) throw new ProfileError('PDF /Root is missing or not in use');

    let pos = 0;
    for (const [startAt, end] of [...intervals].sort((x, y) => x[0] - y[0])) {
      if (startAt < pos || !gapOk(this.t, pos, startAt)) throw new ProfileError('PDF contains overlapping or unreferenced data');
      pos = end;
    }
    if (!gapOk(this.t, pos, this.anchor)) throw new ProfileError('PDF contains unreferenced data after the last revision');
  }
}

function rejectFeatures(value: PdfValue, depth: number): void {
  if (depth > MAX_DEPTH) return;
  if (isDict(value)) {
    if (value.has('Encrypt')) throw new ProfileError('Encrypted PDFs are not supported');
    if (value.has('Linearized')) throw new ProfileError('Linearized PDFs are not supported');
    if (value.has('ByteRange') || isName(value.get('Type'), 'Sig') || isName(value.get('Type'), 'DocTimeStamp')) {
      throw new ProfileError('PDFs with existing digital signatures are not supported');
    }
    for (const item of value.values()) rejectFeatures(item, depth + 1);
  } else if (Array.isArray(value)) {
    for (const item of value) rejectFeatures(item, depth + 1);
  }
}

function gapOk(t: string, pos: number, end: number) {
  while (pos < end) {
    const c = t.charCodeAt(pos);
    if (WS.has(c)) pos++;
    else if (c === 0x25) {
      const eol = t.slice(pos, end).search(/[\r\n]/);
      pos = eol < 0 ? end : pos + eol;
    } else if (t.startsWith('startxref', pos)) {
      const m = at(STARTXREF, t, pos);
      if (!m || pos + m[0].length > end) return false;
      pos += m[0].length;
    } else return false;
  }
  return true;
}

/** Rejects with ProfileError unless content satisfies the strict structure profile. */
export async function checkProfile(content: Uint8Array, anchor: number, start: number) {
  await new Walker(content, anchor).run(start);
}
