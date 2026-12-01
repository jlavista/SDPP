// Experimental embedded SDPP bindings for PNG, JPEG, PDF, MP4 and MP3.
// Mirrors python/sdpp/embed.py; the shared test vectors keep both in step.
// Each binding has one inert SDPP block whose payload uses sidecar framing.
// The protected bytes C are the file without that block, and a signed file is
// accepted only if re-inserting its payload into C at the canonical position
// reproduces it byte for byte.
import { FormatError, MAX_SIDECAR } from './core';
import { checkProfile, ProfileError } from './pdf';

export class EmbedError extends FormatError {}
export class UnsupportedContainer extends FormatError {}
/** A signed file's content is outside the binding's supported structure; report Unable to verify. */
export class UnsupportedProfile extends EmbedError {}
export interface Extracted { binding: string; content: Uint8Array; payload?: Uint8Array }

const ascii = (text: string) => Uint8Array.from(text, c => c.charCodeAt(0));
const latin1 = (bytes: Uint8Array) => new TextDecoder('latin1').decode(bytes);

function concat(...parts: Uint8Array[]) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) { out.set(part, at); at += part.length; }
  return out;
}
function startsWith(data: Uint8Array, prefix: Uint8Array, at = 0) {
  if (at + prefix.length > data.length) return false;
  for (let i = 0; i < prefix.length; i++) if (data[at + i] !== prefix[i]) return false;
  return true;
}
function contains(data: Uint8Array, needle: Uint8Array) {
  const first = needle[0];
  for (let i = data.indexOf(first); i >= 0 && i + needle.length <= data.length; i = data.indexOf(first, i + 1)) {
    if (startsWith(data, needle, i)) return true;
  }
  return false;
}
function equal(a: Uint8Array, b: Uint8Array) {
  return a.length === b.length && startsWith(a, b);
}
const u16 = (d: Uint8Array, at: number) => d[at] << 8 | d[at + 1];
const u32 = (d: Uint8Array, at: number) => (d[at] << 24 >>> 0) + (d[at + 1] << 16 | d[at + 2] << 8 | d[at + 3]);
const be32 = (n: number) => new Uint8Array([n >>> 24, n >>> 16 & 255, n >>> 8 & 255, n & 255]);
const remove = (d: Uint8Array, start: number, end: number) => concat(d.subarray(0, start), d.subarray(end));
const insertAt = (d: Uint8Array, at: number, block: Uint8Array) => concat(d.subarray(0, at), block, d.subarray(at));

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();
function crc32(bytes: Uint8Array) {
  let c = 0xFFFFFFFF;
  for (const b of bytes) c = CRC_TABLE[(c ^ b) & 255] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}

// --- PNG: private ancillary chunk "sdPP" immediately before IEND ------------

const PNG_SIGNATURE = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_CHUNK = ascii('sdPP');

function pngChunks(data: Uint8Array) {
  if (!startsWith(data, PNG_SIGNATURE)) throw new UnsupportedContainer('Not a PNG file');
  const chunks: { type: string; start: number; end: number }[] = [];
  let pos = PNG_SIGNATURE.length;
  for (;;) {
    if (pos + 12 > data.length) throw new UnsupportedContainer('Truncated PNG chunk');
    const length = u32(data, pos), end = pos + 12 + length;
    const type = latin1(data.subarray(pos + 4, pos + 8));
    if (length > 0x7FFFFFFF || end > data.length || !/^[A-Za-z]{4}$/.test(type)) throw new UnsupportedContainer('Malformed PNG chunk');
    if (crc32(data.subarray(pos + 4, end - 4)) !== u32(data, end - 4)) throw new UnsupportedContainer('PNG chunk CRC mismatch');
    chunks.push({ type, start: pos, end });
    pos = end;
    if (type === 'IEND') break;
  }
  if (chunks[0].type !== 'IHDR' || pos !== data.length) throw new UnsupportedContainer('PNG must start with IHDR and end with IEND');
  return chunks;
}
function pngSplit(data: Uint8Array): [Uint8Array, Uint8Array?] {
  const found = pngChunks(data).filter(c => c.type === 'sdPP');
  if (!found.length) return [data];
  if (found.length > 1) throw new EmbedError('Multiple SDPP chunks in PNG');
  const { start, end } = found[0];
  return [remove(data, start, end), data.slice(start + 8, end - 4)];
}
function pngInsert(content: Uint8Array, payload: Uint8Array) {
  const chunks = pngChunks(content);
  if (chunks.some(c => c.type === 'sdPP')) throw new UnsupportedContainer('PNG already contains an SDPP chunk');
  const typed = concat(PNG_CHUNK, payload);
  return insertAt(content, chunks.at(-1)!.start, concat(be32(payload.length), typed, be32(crc32(typed))));
}

// --- JPEG: APP15 segment "SDPP\0" ending the leading APPn run ----------------

const JPEG_ID = ascii('SDPP\0');
const JPEG_MAX_PAYLOAD = 0xFFFF - 2 - JPEG_ID.length;

function jpegSegments(data: Uint8Array) {
  if (data[0] !== 0xFF || data[1] !== 0xD8) throw new UnsupportedContainer('Not a JPEG file');
  const segments: { marker: number; start: number; end: number }[] = [];
  let pos = 2;
  for (;;) {
    if (pos + 4 > data.length || data[pos] !== 0xFF) throw new UnsupportedContainer('Malformed JPEG header');
    const marker = data[pos + 1];
    if (marker === 0x00 || marker === 0x01 || marker === 0xFF || (marker >= 0xD0 && marker <= 0xD9)) {
      throw new UnsupportedContainer('Unexpected JPEG marker before the first scan');
    }
    const length = u16(data, pos + 2), end = pos + 2 + length;
    if (length < 2 || end > data.length) throw new UnsupportedContainer('Truncated JPEG segment');
    segments.push({ marker, start: pos, end });
    if (marker === 0xDA) return segments;
    pos = end;
  }
}
const isJpegBlock = (d: Uint8Array, s: { marker: number; start: number }) => s.marker === 0xEF && startsWith(d, JPEG_ID, s.start + 4);
function jpegSplit(data: Uint8Array): [Uint8Array, Uint8Array?] {
  const found = jpegSegments(data).filter(s => isJpegBlock(data, s));
  if (!found.length) return [data];
  if (found.length > 1) throw new EmbedError('Multiple SDPP segments in JPEG');
  const { start, end } = found[0];
  return [remove(data, start, end), data.slice(start + 4 + JPEG_ID.length, end)];
}
function jpegInsert(content: Uint8Array, payload: Uint8Array) {
  const segments = jpegSegments(content);
  if (segments.some(s => isJpegBlock(content, s))) throw new UnsupportedContainer('JPEG already contains an SDPP segment');
  if (payload.length > JPEG_MAX_PAYLOAD) throw new UnsupportedContainer(`JPEG SDPP payload is limited to ${JPEG_MAX_PAYLOAD} bytes`);
  const at = segments.find(s => s.marker < 0xE0 || s.marker > 0xEF)!.start;
  const size = 2 + JPEG_ID.length + payload.length;
  return insertAt(content, at, concat(new Uint8Array([0xFF, 0xEF, size >> 8, size & 255]), JPEG_ID, payload));
}

// --- PDF: comment block directly before the final startxref ------------------

const PDF_BEGIN = '%SDPP-BEGIN\n', PDF_END = '%SDPP-END\n', PDF_LINE = '%SDPP ';
const PDF_TAIL = /(?:\r\n|\r|\n)(startxref(?:\r\n|\r|\n)(\d{1,20})(?:\r\n|\r|\n)%%EOF(?:\r\n|\n)?)$/;
const PDF_BLOCK_LINE = /(?:^|[\r\n])%SDPP-BEGIN\n/;

// latin1 decoding maps each byte to one UTF-16 unit, so string indexes are byte offsets.
function pdfAnchor(text: string) {
  if (!/^%PDF-[12]\.[0-9]/.test(text)) throw new UnsupportedContainer('Not a PDF file');
  const window = Math.max(0, text.length - 1024);
  const match = PDF_TAIL.exec(text.slice(window));
  if (!match) throw new UnsupportedContainer('PDF must end with startxref, an offset and %%EOF on separate lines');
  return { anchor: window + match.index + match[0].length - match[1].length, offset: Number(match[2]) };
}
function pdfProfile(content: Uint8Array) {
  const text = latin1(content);
  const { anchor, offset } = pdfAnchor(text);
  if (offset >= anchor) throw new UnsupportedContainer('startxref does not point inside the file');
  // Conservative raw checks also cover objects inside object streams, which the structure walker doesn't decode.
  if (text.includes('/Encrypt')) throw new UnsupportedContainer('Encrypted PDFs are not supported');
  if (text.includes('/ByteRange')) throw new UnsupportedContainer('PDFs with existing digital signatures are not supported');
  if (PDF_BLOCK_LINE.test(text)) throw new UnsupportedContainer('PDF already contains an SDPP block');
  return anchor;
}
async function pdfStructure(content: Uint8Array) {
  const { anchor, offset } = pdfAnchor(latin1(content));
  try { await checkProfile(content, anchor, offset); } catch (error) {
    if (error instanceof ProfileError) throw new UnsupportedContainer(error.message);
    throw error;
  }
}
function pdfSplit(data: Uint8Array): [Uint8Array, Uint8Array?] {
  const text = latin1(data);
  const { anchor } = pdfAnchor(text);
  if (!text.slice(0, anchor).endsWith(PDF_END)) {
    if (PDF_BLOCK_LINE.test(text)) {
      throw new EmbedError('SDPP block is not directly before the final startxref (was the PDF changed after signing?)');
    }
    return [data];
  }
  const begin = text.lastIndexOf(PDF_BEGIN, anchor - PDF_BEGIN.length);
  if (begin < 0 || (begin > 0 && text[begin - 1] !== '\n' && text[begin - 1] !== '\r')) {
    throw new EmbedError('Malformed SDPP block framing in PDF');
  }
  const bodyStart = begin + PDF_BEGIN.length, bodyEnd = anchor - PDF_END.length;
  const lines = bodyStart < bodyEnd ? text.slice(bodyStart, bodyEnd).split('\n') : [];
  if (!lines.length || lines.pop() !== '' || !lines.every(l => l.startsWith(PDF_LINE))) {
    throw new EmbedError('Malformed SDPP block framing in PDF');
  }
  const parts: Uint8Array[] = [];
  let at = bodyStart;
  for (const line of lines) {
    parts.push(data.subarray(at + PDF_LINE.length, at + line.length + 1));
    at += line.length + 1;
  }
  return [remove(data, begin, anchor), concat(...parts)];
}
function pdfInsert(content: Uint8Array, payload: Uint8Array) {
  const at = pdfProfile(content);
  if (payload.at(-1) !== 10) throw new UnsupportedContainer('Payload must end with LF');
  const lines: Uint8Array[] = [];
  let start = 0;
  for (let i = 0; i < payload.length; i++) {
    if (payload[i] === 10) { lines.push(concat(ascii(PDF_LINE), payload.subarray(start, i + 1))); start = i + 1; }
  }
  return insertAt(content, at, concat(ascii(PDF_BEGIN), ...lines, ascii(PDF_END)));
}

// --- MP4 (ISO BMFF): final top-level "uuid" box -------------------------------

// uuid5(NAMESPACE_URL, "https://sdpp.net/bindings/mp4")
const MP4_UUID = new Uint8Array([0x79, 0xea, 0x1f, 0x05, 0x46, 0xb7, 0x5b, 0x3d, 0xbf, 0x65, 0x6f, 0xa4, 0x2e, 0xbc, 0x3d, 0xaf]);

function mp4Boxes(data: Uint8Array) {
  const boxes: { type: string; start: number; end: number; header: number }[] = [];
  let pos = 0;
  while (pos < data.length) {
    if (pos + 8 > data.length) throw new UnsupportedContainer('Truncated MP4 box');
    let size = u32(data, pos), header = 8;
    const type = latin1(data.subarray(pos + 4, pos + 8));
    if (size === 1) {
      if (pos + 16 > data.length) throw new UnsupportedContainer('Truncated MP4 box');
      size = u32(data, pos + 8) * 2 ** 32 + u32(data, pos + 12);
      header = 16;
    } else if (size === 0) {
      throw new UnsupportedContainer('MP4 boxes that extend to the end of the file are not supported');
    }
    if (size < header || pos + size > data.length) throw new UnsupportedContainer('Malformed MP4 box size');
    boxes.push({ type, start: pos, end: pos + size, header });
    pos += size;
  }
  if (!boxes.length || boxes[0].type !== 'ftyp') throw new UnsupportedContainer('MP4 must start with an ftyp box');
  return boxes;
}
const isMp4Block = (d: Uint8Array, b: { type: string; start: number; end: number; header: number }) =>
  b.type === 'uuid' && b.end - b.start >= b.header + 16 && startsWith(d, MP4_UUID, b.start + b.header);
function mp4Split(data: Uint8Array): [Uint8Array, Uint8Array?] {
  const found = mp4Boxes(data).filter(b => isMp4Block(data, b));
  if (!found.length) return [data];
  if (found.length > 1) throw new EmbedError('Multiple SDPP boxes in MP4');
  const { start, end, header } = found[0];
  return [remove(data, start, end), data.slice(start + header + 16, end)];
}
function mp4Insert(content: Uint8Array, payload: Uint8Array) {
  if (mp4Boxes(content).some(b => isMp4Block(content, b))) throw new UnsupportedContainer('MP4 already contains an SDPP box');
  return concat(content, be32(24 + payload.length), ascii('uuid'), MP4_UUID, payload);
}

// --- MP3: ID3v2.4 tag holding one PRIV frame, after any leading ID3v2 tags ----

const MP3_OWNER = ascii('https://sdpp.net\0');
const MP3_HEADER = ascii('ID3\x04\x00\x00');
const MP3_MAX_LEADING_TAGS = 16;

function synchsafe(value: number) {
  if (value >= 2 ** 28) throw new UnsupportedContainer('ID3 tag too large');
  return new Uint8Array([value >>> 21 & 0x7F, value >>> 14 & 0x7F, value >>> 7 & 0x7F, value & 0x7F]);
}
function unsynchsafe(d: Uint8Array, at: number) {
  if ((d[at] | d[at + 1] | d[at + 2] | d[at + 3]) & 0x80) throw new EmbedError('Malformed ID3 size');
  return d[at] << 21 | d[at + 1] << 14 | d[at + 2] << 7 | d[at + 3];
}
const mp3Detect = (d: Uint8Array) => startsWith(d, ascii('ID3')) || (d.length > 1 && d[0] === 0xFF && (d[1] & 0xE0) === 0xE0);

function mp3Tags(data: Uint8Array) {
  if (!mp3Detect(data)) throw new UnsupportedContainer('Not an MP3 file');
  const tags: { start: number; end: number; payload?: Uint8Array }[] = [];
  let pos = 0;
  while (startsWith(data, ascii('ID3'), pos)) {
    if (tags.length >= MP3_MAX_LEADING_TAGS || pos + 10 > data.length) throw new UnsupportedContainer('Malformed leading ID3v2 tags');
    let size: number;
    try { size = unsynchsafe(data, pos + 6); } catch { throw new UnsupportedContainer('Malformed ID3v2 size'); }
    const end = pos + 10 + size + (data[pos + 5] & 0x10 ? 10 : 0);
    if (end > data.length) throw new UnsupportedContainer('Truncated ID3v2 tag');
    const frame = data.subarray(pos + 10, end);
    let payload: Uint8Array | undefined;
    if (startsWith(data, MP3_HEADER, pos) && startsWith(frame, ascii('PRIV')) && startsWith(frame, MP3_OWNER, 10)) {
      if (frame[8] !== 0 || frame[9] !== 0 || 10 + unsynchsafe(frame, 4) !== frame.length) throw new EmbedError('Malformed SDPP ID3 frame');
      payload = frame.slice(10 + MP3_OWNER.length);
    }
    tags.push({ start: pos, end, payload });
    pos = end;
  }
  return tags;
}
function mp3Split(data: Uint8Array): [Uint8Array, Uint8Array?] {
  const found = mp3Tags(data).filter(t => t.payload);
  if (!found.length) return [data];
  if (found.length > 1) throw new EmbedError('Multiple SDPP tags in MP3');
  return [remove(data, found[0].start, found[0].end), found[0].payload];
}
function mp3Insert(content: Uint8Array, payload: Uint8Array) {
  const tags = mp3Tags(content);
  if (tags.some(t => t.payload)) throw new UnsupportedContainer('MP3 already contains an SDPP tag');
  const body = concat(MP3_OWNER, payload);
  const frame = concat(ascii('PRIV'), synchsafe(body.length), new Uint8Array(2), body);
  return insertAt(content, tags.at(-1)?.end ?? 0, concat(MP3_HEADER, synchsafe(frame.length), frame));
}

// --- Dispatch ------------------------------------------------------------------

interface Binding {
  name: string;
  label: string;
  detect: (d: Uint8Array) => boolean;
  split: (d: Uint8Array) => [Uint8Array, Uint8Array?];
  insert: (content: Uint8Array, payload: Uint8Array) => Uint8Array;
  hint: Uint8Array;
}

export const BINDINGS: readonly Binding[] = [
  { name: 'png', label: 'PNG', detect: d => startsWith(d, PNG_SIGNATURE), split: pngSplit, insert: pngInsert, hint: PNG_CHUNK },
  { name: 'jpeg', label: 'JPEG', detect: d => d[0] === 0xFF && d[1] === 0xD8 && d[2] === 0xFF, split: jpegSplit, insert: jpegInsert, hint: JPEG_ID },
  { name: 'pdf', label: 'PDF', detect: d => startsWith(d, ascii('%PDF-')), split: pdfSplit, insert: pdfInsert, hint: ascii(PDF_BEGIN) },
  { name: 'mp4', label: 'MP4', detect: d => startsWith(d, ascii('ftyp'), 4), split: mp4Split, insert: mp4Insert, hint: MP4_UUID },
  { name: 'mp3', label: 'MP3', detect: mp3Detect, split: mp3Split, insert: mp3Insert, hint: MP3_OWNER },
];

export function detect(data: Uint8Array) {
  return BINDINGS.find(b => b.detect(data));
}

export function bindingLabel(name: string) {
  return BINDINGS.find(b => b.name === name)?.label ?? name;
}

/** Returns C and the embedded payload, or undefined if the file type is not supported. */
export async function extract(data: Uint8Array): Promise<Extracted | undefined> {
  const binding = detect(data);
  if (!binding) return undefined;
  let content: Uint8Array, payload: Uint8Array | undefined;
  try {
    [content, payload] = binding.split(data);
  } catch (error) {
    if (!(error instanceof UnsupportedContainer)) throw error;
    if (contains(data, binding.hint)) {
      throw new EmbedError(`Malformed ${binding.label} structure around an SDPP block: ${error.message}`);
    }
    return { binding: binding.name, content: data };
  }
  if (!payload) return { binding: binding.name, content: data };
  if (!payload.length || payload.length > MAX_SIDECAR) throw new EmbedError('Embedded SDPP payload size out of range');
  let canonical: Uint8Array;
  try {
    canonical = binding.insert(content, payload);
    if (binding.name === 'pdf') await pdfStructure(content);
  } catch (error) {
    if (!(error instanceof UnsupportedContainer)) throw error;
    throw new UnsupportedProfile(`Signed ${binding.label} content is outside the supported profile: ${error.message}`);
  }
  if (!equal(canonical, data)) throw new EmbedError('SDPP block is not in its canonical position');
  return { binding: binding.name, content, payload };
}

/** Like extract, but also confirms that C can be signed (for PDF, the strict structure profile). */
export async function prepareForSigning(data: Uint8Array): Promise<Extracted | undefined> {
  const found = await extract(data);
  if (found?.binding === 'pdf' && !found.payload) {
    pdfProfile(found.content);
    await pdfStructure(found.content);
  }
  return found;
}

/** Inserts a complete payload into C and confirms that it round-trips. */
export async function embedPayload(binding: string, content: Uint8Array, payload: Uint8Array) {
  const spec = BINDINGS.find(b => b.name === binding);
  if (!spec) throw new UnsupportedContainer('Unknown binding');
  const signed = spec.insert(content, payload);
  const check = await extract(signed);
  if (!check || !check.payload || !equal(check.content, content) || !equal(check.payload, payload)) {
    throw new EmbedError('Embedded signature did not round-trip');
  }
  return signed;
}
