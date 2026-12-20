// Experimental embedded SDPP bindings for 16 common file formats.
// Supported: PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3,
// DOCX, XLSX, PPTX, HTML, JavaScript, CSS and JSON.
// Mirrors python/sdpp/embed.py; the shared test vectors keep both in step.
// Each binding has one inert SDPP block whose payload uses sidecar framing.
// The protected bytes C are the file without that block, and a signed file is
// accepted only if re-inserting its payload into C at the canonical position
// reproduces it byte for byte.
import { Inflate } from 'pako';
import { SaxesParser } from 'saxes';
import { base64, FormatError, from64, MAX_SDPP, octets } from './core';
import { checkProfile, ProfileError } from './pdf';
import {
  checkCss, checkJs, parseJsonObject, parseJsonStringArray,
  TextDuplicateKeyError, TextFormatError,
} from './text-formats';

export const SUPPORTED_FORMATS =
  'PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3, DOCX, XLSX, PPTX, HTML, JavaScript, CSS and JSON';

export class EmbedError extends FormatError {}
export class UnsupportedContainer extends FormatError {}
/** A signed file's content is outside the binding's supported structure; report Unable to verify. */
export class UnsupportedProfile extends EmbedError {}
export interface Extracted { binding: string; content: Uint8Array; payload?: Uint8Array }

const ascii = (text: string) => Uint8Array.from(text, c => c.charCodeAt(0));
const latin1 = (bytes: Uint8Array) => new TextDecoder('latin1').decode(bytes);
const utf8Strict = new TextDecoder('utf-8', { fatal: true });

function concat(...parts: Uint8Array[]) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) { out.set(part, at); at += part.length; }
  return out;
}
function startsWith(data: Uint8Array, prefix: Uint8Array, at = 0) {
  if (at < 0 || at + prefix.length > data.length) return false;
  for (let i = 0; i < prefix.length; i++) if (data[at + i] !== prefix[i]) return false;
  return true;
}
function endsWith(data: Uint8Array, suffix: Uint8Array) {
  return data.length >= suffix.length && startsWith(data, suffix, data.length - suffix.length);
}
function contains(data: Uint8Array, needle: Uint8Array) {
  const first = needle[0];
  for (let i = data.indexOf(first); i >= 0 && i + needle.length <= data.length; i = data.indexOf(first, i + 1)) {
    if (startsWith(data, needle, i)) return true;
  }
  return false;
}
function lastIndexOfBytes(data: Uint8Array, needle: Uint8Array, fromEnd = data.length): number {
  const maxStart = Math.min(fromEnd, data.length) - needle.length;
  for (let i = maxStart; i >= 0; i--) {
    if (data[i] === needle[0] && startsWith(data, needle, i)) return i;
  }
  return -1;
}
function equal(a: Uint8Array, b: Uint8Array) {
  return a.length === b.length && startsWith(a, b);
}
const u16 = (d: Uint8Array, at: number) => d[at] << 8 | d[at + 1];
const u32 = (d: Uint8Array, at: number) => (d[at] << 24 >>> 0) + (d[at + 1] << 16 | d[at + 2] << 8 | d[at + 3]);
const u16le = (d: Uint8Array, at: number) => d[at] | d[at + 1] << 8;
const u32le = (d: Uint8Array, at: number) => (d[at] | d[at + 1] << 8 | d[at + 2] << 16 | d[at + 3] << 24) >>> 0;
const be32 = (n: number) => new Uint8Array([n >>> 24, n >>> 16 & 255, n >>> 8 & 255, n & 255]);
const le16 = (n: number) => new Uint8Array([n & 255, n >>> 8 & 255]);
const le32 = (n: number) => new Uint8Array([n & 255, n >>> 8 & 255, n >>> 16 & 255, n >>> 24 & 255]);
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

// --- JPEG: APP15 segments "SDPP\0" <seq> <count> <chunk> ending the leading APPn run ---------
// A payload larger than one segment is split across adjacent segments (libraries/API.md, "JPEG segmentation").

const JPEG_ID = ascii('SDPP\0');
/** Chunk bytes per APP15 segment: 65,535 − 2 (length) − 7 (`SDPP\0`, sequence, count). */
export const JPEG_CHUNK = 0xFFFF - 2 - JPEG_ID.length - 2;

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
const isJpegBlock = (d: Uint8Array, s: { marker: number; start: number; end: number }) =>
  s.marker === 0xEF && s.end - s.start - 4 >= JPEG_ID.length && startsWith(d, JPEG_ID, s.start + 4);
const isAppn = (marker: number) => marker >= 0xE0 && marker <= 0xEF;
function jpegSplit(data: Uint8Array): [Uint8Array, Uint8Array?] {
  const segments = jpegSegments(data);
  const indexes = segments.flatMap((s, i) => (isJpegBlock(data, s) ? [i] : []));
  if (!indexes.length) return [data];
  if (indexes.length > 16) throw new EmbedError('Too many JPEG SDPP segments');
  const found = indexes.map(i => segments[i]);
  if (found.some(s => s.end - s.start - 4 < JPEG_ID.length + 3)) throw new EmbedError('JPEG SDPP segment is shorter than 8 octets');
  const seqs = found.map(s => data[s.start + 4 + JPEG_ID.length]);
  const counts = found.map(s => data[s.start + 5 + JPEG_ID.length]);
  if (new Set(seqs).size !== seqs.length) throw new EmbedError('Duplicate JPEG SDPP segment sequence number');
  if (seqs.some((seq, k) => k && seq < seqs[k - 1])) throw new EmbedError('JPEG SDPP segments are out of order');
  if (seqs.some((seq, k) => seq !== k + 1)) throw new EmbedError('Missing JPEG SDPP segment (sequence gap)');
  if (counts.some(count => count !== found.length)) throw new EmbedError('JPEG SDPP segment count mismatch');
  if (indexes.some((i, k) => k && i !== indexes[k - 1] + 1)) throw new EmbedError('JPEG SDPP segments are not adjacent');
  const last = indexes.at(-1)!;
  if (isAppn(segments[last + 1].marker) || segments.slice(0, indexes[0]).some(s => !isAppn(s.marker))) {
    throw new EmbedError('JPEG SDPP segments are not at the end of the leading APPn run');
  }
  const chunks = found.map(s => data.subarray(s.start + 4 + JPEG_ID.length + 2, s.end));
  if (chunks.slice(0, -1).some(chunk => chunk.length !== JPEG_CHUNK)) {
    throw new EmbedError(`Non-final JPEG SDPP chunk is not ${JPEG_CHUNK} octets`);
  }
  return [remove(data, found[0].start, found.at(-1)!.end), concat(...chunks)];
}
function jpegInsert(content: Uint8Array, payload: Uint8Array) {
  const segments = jpegSegments(content);
  if (segments.some(s => isJpegBlock(content, s))) throw new UnsupportedContainer('JPEG already contains an SDPP segment');
  const count = Math.ceil(payload.length / JPEG_CHUNK);
  if (!count || count > 16 || payload.length + 11 * count > MAX_SDPP) throw new UnsupportedContainer('JPEG SDPP payload size out of range');
  const at = segments.find(s => !isAppn(s.marker))!.start;
  const parts: Uint8Array[] = [];
  for (let k = 0; k < count; k++) {
    const chunk = payload.subarray(k * JPEG_CHUNK, (k + 1) * JPEG_CHUNK);
    const size = 2 + JPEG_ID.length + 2 + chunk.length;
    parts.push(new Uint8Array([0xFF, 0xEF, size >> 8, size & 255]), JPEG_ID, new Uint8Array([k + 1, count]), chunk);
  }
  return insertAt(content, at, concat(...parts));
}

// --- WebP (RIFF): final "SDPP" RIFF chunk -------------------------------------

const WEBP_CHUNK = ascii('SDPP');

function webpChunks(data: Uint8Array) {
  if (data.length < 12 || !startsWith(data, ascii('RIFF')) || !startsWith(data, ascii('WEBP'), 8)) {
    throw new UnsupportedContainer('Not a WebP file');
  }
  const riffSize = u32le(data, 4);
  if (riffSize < 4 || 8 + riffSize !== data.length) throw new UnsupportedContainer('Malformed WebP RIFF size');
  const chunks: { fourcc: string; start: number; end: number; length: number }[] = [];
  let pos = 12;
  while (pos < data.length) {
    if (pos + 8 > data.length) throw new UnsupportedContainer('Truncated WebP chunk');
    for (let i = 0; i < 4; i++) {
      const b = data[pos + i];
      if (b < 0x20 || b > 0x7E) throw new UnsupportedContainer('Malformed WebP chunk FourCC');
    }
    const fourcc = latin1(data.subarray(pos, pos + 4));
    const length = u32le(data, pos + 4);
    const pad = length & 1;
    const end = pos + 8 + length + pad;
    if (end > data.length) throw new UnsupportedContainer('Truncated WebP chunk payload');
    if (pad && data[pos + 8 + length] !== 0) throw new UnsupportedContainer('Non-zero padding byte in WebP chunk');
    chunks.push({ fourcc, start: pos, end, length });
    pos = end;
  }
  if (!chunks.length || !['VP8 ', 'VP8L', 'VP8X'].includes(chunks[0].fourcc)) {
    throw new UnsupportedContainer('WebP must start with a VP8, VP8L or VP8X chunk');
  }
  return chunks;
}
function webpSplit(data: Uint8Array): [Uint8Array, Uint8Array?] {
  const found = webpChunks(data).filter(c => c.fourcc === 'SDPP');
  if (!found.length) return [data];
  if (found.length > 1) throw new EmbedError('Multiple SDPP chunks in WebP');
  const { start, end, length } = found[0];
  const newSize = u32le(data, 4) - (end - start);
  const content = concat(ascii('RIFF'), le32(newSize), data.subarray(8, start), data.subarray(end));
  return [content, data.slice(start + 8, start + 8 + length)];
}
function webpInsert(content: Uint8Array, payload: Uint8Array) {
  if (webpChunks(content).some(c => c.fourcc === 'SDPP')) throw new UnsupportedContainer('WebP already contains an SDPP chunk');
  const pad = payload.length & 1 ? new Uint8Array([0]) : new Uint8Array(0);
  const chunk = concat(WEBP_CHUNK, le32(payload.length), payload, pad);
  const newSize = u32le(content, 4) + chunk.length;
  if (newSize > 0xFFFFFFFF) throw new UnsupportedContainer('WebP file exceeds 4 GiB RIFF limit');
  return concat(ascii('RIFF'), le32(newSize), content.subarray(8), chunk);
}

// --- GIF (87a/89a): Application Extension "SDPP    1.0" before 0x3B trailer ---

const GIF_APP_ID = ascii('SDPP    1.0');

function gifSkipSubblocks(data: Uint8Array, pos: number): number {
  for (;;) {
    if (pos >= data.length) throw new UnsupportedContainer('Truncated GIF sub-block');
    const size = data[pos++];
    if (size === 0) return pos;
    if (pos + size > data.length) throw new UnsupportedContainer('Truncated GIF sub-block data');
    pos += size;
  }
}

function gifBlocks(data: Uint8Array) {
  if (data.length < 14 || (!startsWith(data, ascii('GIF87a')) && !startsWith(data, ascii('GIF89a')))) {
    throw new UnsupportedContainer('Not a GIF file');
  }
  let pos = 13;
  const packed = data[10];
  if (packed & 0x80) {
    pos += 3 * (1 << ((packed & 0x07) + 1));
    if (pos > data.length) throw new UnsupportedContainer('Truncated GIF global color table');
  }
  const blocks: { kind: 'img' | 'ext' | 'sdpp'; start: number; end: number; payload?: Uint8Array }[] = [];
  let hasImage = false;
  while (pos < data.length) {
    const intro = data[pos];
    if (intro === 0x3B) {
      if (pos + 1 !== data.length) throw new UnsupportedContainer('Trailing bytes after GIF trailer');
      if (!hasImage) throw new UnsupportedContainer('GIF contains no image descriptor');
      return { trailer: pos, blocks };
    }
    if (intro === 0x2C) {
      if (pos + 10 > data.length) throw new UnsupportedContainer('Truncated GIF image descriptor');
      let p = pos + 10;
      const lct = data[pos + 9];
      if (lct & 0x80) p += 3 * (1 << ((lct & 0x07) + 1));
      if (p + 1 > data.length) throw new UnsupportedContainer('Truncated GIF image data');
      p = gifSkipSubblocks(data, p + 1);
      hasImage = true;
      blocks.push({ kind: 'img', start: pos, end: p });
      pos = p;
    } else if (intro === 0x21) {
      if (pos + 3 > data.length) throw new UnsupportedContainer('Truncated GIF extension');
      const label = data[pos + 1];
      let p = pos + 2;
      if (label === 0xFF && data[p] === 11 && p + 12 <= data.length && startsWith(data, GIF_APP_ID, p + 1)) {
        let q = p + 12;
        const parts: Uint8Array[] = [];
        for (;;) {
          if (q >= data.length) throw new EmbedError('Truncated SDPP application extension in GIF');
          const sz = data[q++];
          if (sz === 0) break;
          if (q + sz > data.length) throw new EmbedError('Truncated SDPP application extension in GIF');
          parts.push(data.subarray(q, q + sz));
          q += sz;
        }
        blocks.push({ kind: 'sdpp', start: pos, end: q, payload: concat(...parts) });
        pos = q;
      } else {
        p = gifSkipSubblocks(data, p);
        blocks.push({ kind: 'ext', start: pos, end: p });
        pos = p;
      }
    } else {
      throw new UnsupportedContainer(`Unexpected GIF block introducer 0x${intro.toString(16).padStart(2, '0')}`);
    }
  }
  throw new UnsupportedContainer('Missing GIF trailer');
}
function gifSplit(data: Uint8Array): [Uint8Array, Uint8Array?] {
  const found = gifBlocks(data).blocks.filter(b => b.kind === 'sdpp');
  if (!found.length) return [data];
  if (found.length > 1) throw new EmbedError('Multiple SDPP extensions in GIF');
  return [remove(data, found[0].start, found[0].end), found[0].payload];
}
function gifInsert(content: Uint8Array, payload: Uint8Array) {
  const { trailer, blocks } = gifBlocks(content);
  if (blocks.some(b => b.kind === 'sdpp')) throw new UnsupportedContainer('GIF already contains an SDPP extension');
  const parts: Uint8Array[] = [new Uint8Array([0x21, 0xFF, 0x0B]), GIF_APP_ID];
  for (let i = 0; i < payload.length; i += 255) {
    const chunk = payload.subarray(i, Math.min(i + 255, payload.length));
    parts.push(new Uint8Array([chunk.length]), chunk);
  }
  parts.push(new Uint8Array([0]));
  return insertAt(content, trailer, concat(...parts));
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
  const content = remove(data, begin, anchor);
  if (PDF_BLOCK_LINE.test(latin1(content))) {
    throw new EmbedError('PDF contains multiple SDPP blocks');
  }
  return [content, concat(...parts)];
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

// --- MOV (QuickTime) and MP4 (ISO BMFF): final top-level "uuid" box ----------

// uuid5(NAMESPACE_URL, "https://sdpp.net/bindings/mov")
const MOV_UUID = new Uint8Array([0x79, 0x48, 0xf0, 0xdf, 0x1b, 0x76, 0x54, 0x49, 0x8c, 0x0e, 0xfc, 0xd2, 0xc2, 0x95, 0xa8, 0x90]);
// uuid5(NAMESPACE_URL, "https://sdpp.net/bindings/mp4")
const MP4_UUID = new Uint8Array([0x79, 0xea, 0x1f, 0x05, 0x46, 0xb7, 0x5b, 0x3d, 0xbf, 0x65, 0x6f, 0xa4, 0x2e, 0xbc, 0x3d, 0xaf]);
const MOV_LEGACY_ATOMS = new Set(['wide', 'moov', 'mdat', 'free', 'skip', 'pnot']);

function isoBoxes(data: Uint8Array, label: string) {
  const boxes: { type: string; start: number; end: number; header: number }[] = [];
  let pos = 0;
  while (pos < data.length) {
    if (pos + 8 > data.length) throw new UnsupportedContainer(`Truncated ${label} box`);
    let size = u32(data, pos), header = 8;
    const type = latin1(data.subarray(pos + 4, pos + 8));
    if (size === 1) {
      if (pos + 16 > data.length) throw new UnsupportedContainer(`Truncated ${label} box`);
      size = u32(data, pos + 8) * 2 ** 32 + u32(data, pos + 12);
      header = 16;
    } else if (size === 0) {
      throw new UnsupportedContainer(`${label} boxes that extend to the end of the file are not supported`);
    }
    if (size < header || pos + size > data.length) throw new UnsupportedContainer(`Malformed ${label} box size`);
    boxes.push({ type, start: pos, end: pos + size, header });
    pos += size;
  }
  return boxes;
}

function movBoxes(data: Uint8Array) {
  const boxes = isoBoxes(data, 'MOV');
  if (!boxes.length) throw new UnsupportedContainer('Empty MOV file');
  const first = boxes[0].type;
  if (first === 'ftyp') {
    if (data.length < 12 || !startsWith(data, ascii('qt  '), 8)) {
      throw new UnsupportedContainer("MOV ftyp box must declare major brand 'qt  '");
    }
  } else if (MOV_LEGACY_ATOMS.has(first)) {
    if (!boxes.some(b => b.type === 'moov')) throw new UnsupportedContainer('MOV without ftyp must contain a moov atom');
  } else {
    throw new UnsupportedContainer('Not a QuickTime MOV file');
  }
  return boxes;
}

function movDetect(data: Uint8Array): boolean {
  if (data.length >= 12 && startsWith(data, ascii('ftyp'), 4) && startsWith(data, ascii('qt  '), 8)) return true;
  if (data.length >= 8 && MOV_LEGACY_ATOMS.has(latin1(data.subarray(4, 8)))) {
    try { movBoxes(data); return true; } catch { return contains(data, MOV_UUID); }
  }
  return false;
}

const isUuidBlock = (d: Uint8Array, b: { type: string; start: number; end: number; header: number }, target: Uint8Array) =>
  b.type === 'uuid' && b.end - b.start >= b.header + 16 && startsWith(d, target, b.start + b.header);

function movSplit(data: Uint8Array): [Uint8Array, Uint8Array?] {
  const found = movBoxes(data).filter(b => isUuidBlock(data, b, MOV_UUID));
  if (!found.length) return [data];
  if (found.length > 1) throw new EmbedError('Multiple SDPP boxes in MOV');
  const { start, end, header } = found[0];
  return [remove(data, start, end), data.slice(start + header + 16, end)];
}
function movInsert(content: Uint8Array, payload: Uint8Array) {
  if (movBoxes(content).some(b => isUuidBlock(content, b, MOV_UUID))) throw new UnsupportedContainer('MOV already contains an SDPP box');
  return concat(content, be32(24 + payload.length), ascii('uuid'), MOV_UUID, payload);
}

const mp4Detect = (d: Uint8Array) => startsWith(d, ascii('ftyp'), 4) && !startsWith(d, ascii('qt  '), 8);

function mp4Boxes(data: Uint8Array) {
  const boxes = isoBoxes(data, 'MP4');
  if (!boxes.length || boxes[0].type !== 'ftyp') throw new UnsupportedContainer('MP4 must start with an ftyp box');
  if (data.length >= 12 && startsWith(data, ascii('qt  '), 8)) {
    throw new UnsupportedContainer('QuickTime MOV files use the mov binding, not mp4');
  }
  return boxes;
}
const isMp4Block = (d: Uint8Array, b: { type: string; start: number; end: number; header: number }) =>
  isUuidBlock(d, b, MP4_UUID);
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

// --- WebM (EBML/Matroska): final Void element (0xEC) with "SDPP\0" prefix ----

const EBML_HEADER_ID = new Uint8Array([0x1a, 0x45, 0xdf, 0xa3]);
const EBML_DOCTYPE_ID = new Uint8Array([0x42, 0x82]);
const EBML_SEGMENT_ID = new Uint8Array([0x18, 0x53, 0x80, 0x67]);
const EBML_VOID_ID = new Uint8Array([0xec]);
const WEBM_PREFIX = ascii('SDPP\0');

function ebmlReadId(data: Uint8Array, pos: number): [Uint8Array, number] {
  if (pos >= data.length || data[pos] === 0) throw new UnsupportedContainer('Malformed EBML element ID');
  const b0 = data[pos];
  let width = 1, mask = 0x80;
  while (width <= 4 && (b0 & mask) === 0) { width++; mask >>= 1; }
  if (width > 4 || pos + width > data.length) throw new UnsupportedContainer('Malformed EBML element ID');
  return [data.subarray(pos, pos + width), pos + width];
}

function ebmlReadSize(data: Uint8Array, pos: number): [number | undefined, number] {
  if (pos >= data.length || data[pos] === 0) throw new UnsupportedContainer('Malformed EBML VINT size');
  const b0 = data[pos];
  let width = 1, mask = 0x80;
  while (width <= 8 && (b0 & mask) === 0) { width++; mask >>= 1; }
  if (width > 8 || pos + width > data.length) throw new UnsupportedContainer('Truncated EBML VINT size');
  let val = BigInt(b0 & (mask - 1));
  for (let i = 1; i < width; i++) val = (val << 8n) | BigInt(data[pos + i]);
  const allOnes = (1n << BigInt(7 * width)) - 1n;
  if (val === allOnes) return [undefined, pos + width];
  if (val > BigInt(Number.MAX_SAFE_INTEGER)) throw new UnsupportedContainer('EBML element size overflow');
  return [Number(val), pos + width];
}

function ebmlEncodeSize(val: number): Uint8Array {
  const big = BigInt(val);
  for (let width = 1; width <= 8; width++) {
    if (big <= (1n << BigInt(7 * width)) - 2n) {
      const out = new Uint8Array(width);
      let v = big;
      for (let i = width - 1; i >= 0; i--) { out[i] = Number(v & 0xFFn); v >>= 8n; }
      out[0] |= 1 << (8 - width);
      return out;
    }
  }
  throw new UnsupportedContainer('EBML element size overflow');
}

function ebmlHeaderDoctype(data: Uint8Array): [string | undefined, number] {
  if (!startsWith(data, EBML_HEADER_ID)) throw new UnsupportedContainer('Not an EBML file');
  const [size, start] = ebmlReadSize(data, 4);
  if (size === undefined || size > 65536 || start + size > data.length) {
    throw new UnsupportedContainer('Malformed EBML header size');
  }
  const end = start + size;
  let pos = start;
  let doctype: string | undefined;
  while (pos < end) {
    const [eid, afterId] = ebmlReadId(data, pos);
    const [esize, estart] = ebmlReadSize(data, afterId);
    if (esize === undefined || estart + esize > end) throw new UnsupportedContainer('Malformed element in EBML header');
    if (equal(eid, EBML_DOCTYPE_ID)) {
      let len = esize;
      while (len > 0 && data[estart + len - 1] === 0) len--;
      doctype = latin1(data.subarray(estart, estart + len));
    }
    pos = estart + esize;
  }
  return [doctype, end];
}

function webmDetect(data: Uint8Array): boolean {
  if (!startsWith(data, EBML_HEADER_ID)) return false;
  try {
    return ebmlHeaderDoctype(data)[0] === 'webm';
  } catch {
    return contains(data, WEBM_PREFIX) && contains(data.subarray(0, Math.min(128, data.length)), ascii('webm'));
  }
}

function webmBlocks(data: Uint8Array) {
  const [doctype, startPos] = ebmlHeaderDoctype(data);
  if (doctype !== 'webm') throw new UnsupportedContainer("EBML DocType must be 'webm'");
  const blocks: { start: number; end: number; payload: Uint8Array }[] = [];
  let hasSegment = false;
  let pos = startPos;
  while (pos < data.length) {
    const elemStart = pos;
    const [eid, afterId] = ebmlReadId(data, pos);
    const [size, bodyStart] = ebmlReadSize(data, afterId);
    if (equal(eid, EBML_SEGMENT_ID)) {
      hasSegment = true;
      if (size === undefined) {
        let cpos = bodyStart;
        while (cpos < data.length) {
          const [cid, cafter] = ebmlReadId(data, cpos);
          const [csize, cbody] = ebmlReadSize(data, cafter);
          if (csize === undefined) {
            throw new UnsupportedContainer('WebM files with unknown-size elements inside an unknown-size Segment are not supported');
          }
          const cend = cbody + csize;
          if (cend > data.length) throw new UnsupportedContainer('Truncated WebM Segment child element');
          if (equal(cid, EBML_VOID_ID) && startsWith(data, WEBM_PREFIX, cbody)) {
            blocks.push({ start: cpos, end: cend, payload: data.slice(cbody + WEBM_PREFIX.length, cend) });
          }
          cpos = cend;
        }
        pos = cpos;
      } else {
        const end = bodyStart + size;
        if (end > data.length) throw new UnsupportedContainer('Truncated WebM Segment');
        let cpos = bodyStart;
        while (cpos < end) {
          let cid: Uint8Array, cafter: number, csize: number | undefined, cbody: number;
          try {
            [cid, cafter] = ebmlReadId(data, cpos);
            [csize, cbody] = ebmlReadSize(data, cafter);
          } catch { break; }
          if (csize === undefined || cbody + csize > end) break;
          if (equal(cid, EBML_VOID_ID) && startsWith(data, WEBM_PREFIX, cbody)) {
            throw new EmbedError('SDPP element must be a top-level trailing Void after a finite WebM Segment');
          }
          cpos = cbody + csize;
        }
        pos = end;
      }
    } else if (equal(eid, EBML_VOID_ID)) {
      if (size === undefined || bodyStart + size > data.length) throw new UnsupportedContainer('Malformed WebM Void element');
      const end = bodyStart + size;
      if (startsWith(data, WEBM_PREFIX, bodyStart)) {
        blocks.push({ start: elemStart, end, payload: data.slice(bodyStart + WEBM_PREFIX.length, end) });
      }
      pos = end;
    } else if (equal(eid, EBML_HEADER_ID)) {
      if (size === undefined || bodyStart + size > data.length) throw new UnsupportedContainer('Malformed WebM EBML header');
      pos = bodyStart + size;
    } else {
      throw new UnsupportedContainer('Unexpected top-level EBML element in WebM');
    }
  }
  if (!hasSegment) throw new UnsupportedContainer('WebM file must contain a Segment element');
  return blocks;
}

function webmSplit(data: Uint8Array): [Uint8Array, Uint8Array?] {
  const found = webmBlocks(data);
  if (!found.length) return [data];
  if (found.length > 1) throw new EmbedError('Multiple SDPP elements in WebM');
  return [remove(data, found[0].start, found[0].end), found[0].payload];
}
function webmInsert(content: Uint8Array, payload: Uint8Array) {
  if (webmBlocks(content).length) throw new UnsupportedContainer('WebM already contains an SDPP element');
  const body = concat(WEBM_PREFIX, payload);
  return concat(content, EBML_VOID_ID, ebmlEncodeSize(body.length), body);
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
function layer3(d: Uint8Array, pos: number) {
  // Two complete frames at calculated offsets. VBR and padding may vary.
  const start = pos;
  for (let i = 0; i < 2; i++) {
    if (d.length - pos < 4 || d[pos] !== 0xFF || (d[pos + 1] & 0xE6) !== 0xE2) return false;
    const version = d[pos + 1] >> 3 & 3, rate = d[pos + 2] >> 2 & 3, index = d[pos + 2] >> 4;
    if (version === 1 || rate === 3 || !index || index === 15 || (d[pos + 3] & 3) === 2
        || ((d[start + 1] ^ d[pos + 1]) & 24) || ((d[start + 2] ^ d[pos + 2]) & 12)) return false;
    const kbps = (version === 3 ? [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320]
      : [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160])[index];
    const hz = [44100, 48000, 32000][rate] >> (version === 3 ? 0 : version === 2 ? 1 : 2);
    pos += Math.floor((version === 3 ? 144000 : 72000) * kbps / hz) + (d[pos + 2] >> 1 & 1);
  }
  return pos <= d.length;
}
const mp3Detect = (d: Uint8Array) =>
  (d.length >= 6 && startsWith(d, ascii('ID3')) && (d[3] === 2 || d[3] === 3 || d[3] === 4) && d[4] === 0)
  || layer3(d, 0);

function mp3Tags(data: Uint8Array) {
  if (!mp3Detect(data)) throw new UnsupportedContainer('Not an MP3 file');
  const tags: { start: number; end: number; payload?: Uint8Array }[] = [];
  let pos = 0;
  while (startsWith(data, ascii('ID3'), pos)) {
    const version = data[pos + 3];
    if (tags.length >= MP3_MAX_LEADING_TAGS || pos + 10 > data.length || version < 2 || version > 4
        || data[pos + 4] || (data[pos + 5] & (255 >> version))) throw new UnsupportedContainer('Malformed leading ID3v2 tags');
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
  if (!layer3(data, pos)) throw new UnsupportedContainer('Expected MPEG Layer III audio after ID3 tags');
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
  if (tags.length >= MP3_MAX_LEADING_TAGS) throw new UnsupportedContainer('Too many leading ID3v2 tags to add a signature');
  if (tags.some(t => t.payload)) throw new UnsupportedContainer('MP3 already contains an SDPP tag');
  const body = concat(MP3_OWNER, payload);
  const frame = concat(ascii('PRIV'), synchsafe(body.length), new Uint8Array(2), body);
  return insertAt(content, tags.at(-1)?.end ?? 0, concat(MP3_HEADER, synchsafe(frame.length), frame));
}

// --- OOXML (DOCX, XLSX, PPTX): ZIP EOCD archive comment ----------------------

const ZIP_LFH = new Uint8Array([0x50, 0x4b, 0x03, 0x04]);
const ZIP_DD = new Uint8Array([0x50, 0x4b, 0x07, 0x08]);
const ZIP_CDH = new Uint8Array([0x50, 0x4b, 0x01, 0x02]);
const ZIP_EOCD = new Uint8Array([0x50, 0x4b, 0x05, 0x06]);
const ZIP_ZIP64_LOC = new Uint8Array([0x50, 0x4b, 0x06, 0x07]);
const ZIP_BEGIN = ascii('SDPP-BEGIN\n');
const ZIP_END = ascii('SDPP-END\n');
const OOXML_PARTS: readonly [string, string][] = [
  ['docx', 'word/document.xml'],
  ['xlsx', 'xl/workbook.xml'],
  ['pptx', 'ppt/presentation.xml'],
];

const MAIN_TYPES = new Map([
  ['word/document.xml', 'wordprocessingml.document'],
  ['xl/workbook.xml', 'spreadsheetml.sheet'],
  ['ppt/presentation.xml', 'presentationml.presentation'],
]);

function officePath(name: string) {
  return name === '[Content_Types].xml' || (/^[A-Za-z0-9._~/-]+$/.test(name)
    && name.split('/').every(part => part && !part.endsWith('.')));
}

function inflateManifest(raw: Uint8Array, size: number): Uint8Array {
  // A full buffer means overrun. Feed the final byte separately to detect trailing compressed data.
  const stream = new Inflate({ raw: true, chunkSize: size + 1 });
  let complete = false;
  let result: Uint8Array | undefined;
  stream.onData = chunk => {
    if (!(chunk instanceof Uint8Array) || chunk.length > size || result) throw new UnsupportedContainer('Oversized OOXML content types');
    result = chunk;
  };
  stream.onEnd = status => { complete = status === 0; };
  if (!stream.push(raw.subarray(0, -1)) || complete || !stream.push(raw.subarray(-1), true) || !complete || !result) {
    throw new UnsupportedContainer('Malformed OOXML content types stream');
  }
  return result;
}

function officeManifest(raw: Uint8Array, method: number, size: number, crc: number): string {
  const invalid = () => { throw new UnsupportedContainer('Malformed or unsupported OOXML content types'); };
  if (size > MAX_SDPP || raw.length > MAX_SDPP) invalid();
  let main = '', depth = 0;
  const seen = new Set<string>();
  try {
    const xml = method === 8 ? inflateManifest(raw, size) : raw;
    if (xml.length !== size || crc32(xml) !== crc || xml.includes(0)) invalid();
    const parser = new SaxesParser({ xmlns: true });
    parser.on('doctype', invalid);
    parser.on('text', s => { if (s.trim()) invalid(); });
    parser.on('cdata', s => { if (s.trim()) invalid(); });
    parser.on('opentag', tag => {
      if (tag.uri !== 'http://schemas.openxmlformats.org/package/2006/content-types') invalid();
      if (++depth === 1) {
        if (tag.local !== 'Types') invalid();
        return;
      }
      const override = tag.local === 'Override';
      const part = tag.attributes[override ? 'PartName' : 'Extension']?.value ?? '';
      const mime = tag.attributes.ContentType?.value.toLowerCase() ?? '';
      if (depth !== 2 || (!override && tag.local !== 'Default') || !part || seen.has(part.toLowerCase())
          || Object.values(tag.attributes).filter(a => a.uri !== 'http://www.w3.org/2000/xmlns/').length !== 2
          || (override ? !part.startsWith('/') || !officePath(part.slice(1)) : part.includes('/'))
          || !mime || /macro|vba|digital-signature/.test(mime)) invalid();
      seen.add(part.toLowerCase());
      const name = part.slice(1), expected = MAIN_TYPES.get(name);
      if (MAIN_TYPES.has(name.toLowerCase()) || mime.endsWith('.main+xml')) {
        if (main || !override || !expected || mime !== `application/vnd.openxmlformats-officedocument.${expected}.main+xml`) invalid();
        main = name;
      }
    });
    parser.on('closetag', () => { depth--; });
    parser.write(utf8Strict.decode(xml)).close();
  } catch { invalid(); }
  return main;
}

function unsupportedZipExtra(extra: Uint8Array): boolean {
  let pos = 0;
  while (pos + 4 <= extra.length) {
    const hid = u16le(extra, pos);
    const size = u16le(extra, pos + 2);
    if (hid === 1 || hid === 0x7075) return true; // ZIP64 or Unicode path alias
    pos += 4 + size;
  }
  return pos !== extra.length;
}

function ooxmlParse(data: Uint8Array, expected?: string): { kind: string; eocdPos: number; comment: Uint8Array } {
  const n = data.length;
  if (n < 22 || !startsWith(data, ZIP_LFH)) throw new UnsupportedContainer('Not an OOXML ZIP archive');
  const minEocd = Math.max(0, n - 22 - 0xFFFF);
  let eocdPos = -1;
  for (let idx = n - 22; idx >= minEocd; idx--) {
    if (data[idx] === 0x50 && startsWith(data, ZIP_EOCD, idx)) {
      const cdSize = u32le(data, idx + 12);
      const cdOff = u32le(data, idx + 16);
      const comLen = u16le(data, idx + 20);
      if (idx + 22 + comLen === n && (cdOff + cdSize === idx || cdOff === 0xFFFFFFFF)) {
        eocdPos = idx;
        break;
      }
    }
  }
  if (eocdPos < 0) throw new UnsupportedContainer('Malformed or trailing data around ZIP end-of-central-directory');
  if (contains(data.subarray(eocdPos + 22), ZIP_EOCD)) throw new UnsupportedContainer('Ambiguous ZIP end-of-central-directory');

  const disk = u16le(data, eocdPos + 4);
  const cdDisk = u16le(data, eocdPos + 6);
  const nDisk = u16le(data, eocdPos + 8);
  const nTot = u16le(data, eocdPos + 10);
  const cdSize = u32le(data, eocdPos + 12);
  const cdOff = u32le(data, eocdPos + 16);

  if ((eocdPos >= 20 && startsWith(data, ZIP_ZIP64_LOC, eocdPos - 20))
      || disk === 0xFFFF || cdDisk === 0xFFFF || nDisk === 0xFFFF || nTot === 0xFFFF
      || cdSize === 0xFFFFFFFF || cdOff === 0xFFFFFFFF) {
    throw new UnsupportedContainer('ZIP64 OOXML archives are not supported');
  }
  if (disk !== 0 || cdDisk !== 0 || nDisk !== nTot || nTot === 0) {
    throw new UnsupportedContainer('Multi-disk or empty OOXML archives are not supported');
  }
  if (cdOff + cdSize !== eocdPos) throw new UnsupportedContainer('Malformed OOXML central directory bounds');

  interface ZipEntry {
    lfhOff: number; flags: number; method: number; crc: number; comp: number; uncomp: number;
    nameBytes: Uint8Array; name: string;
  }
  const entries: ZipEntry[] = [];
  const names = new Set<string>();
  const folded = new Set<string>();
  let cpos = cdOff;
  for (let i = 0; i < nTot; i++) {
    if (cpos + 46 > eocdPos || !startsWith(data, ZIP_CDH, cpos)) {
      throw new UnsupportedContainer('Malformed OOXML central directory header');
    }
    const flags = u16le(data, cpos + 8);
    const method = u16le(data, cpos + 10);
    const crc = u32le(data, cpos + 16);
    const comp = u32le(data, cpos + 20);
    const uncomp = u32le(data, cpos + 24);
    const nlen = u16le(data, cpos + 28);
    const elen = u16le(data, cpos + 30);
    const clen = u16le(data, cpos + 32);
    const lfhOff = u32le(data, cpos + 42);
    const end = cpos + 46 + nlen + elen + clen;
    if (end > eocdPos) throw new UnsupportedContainer('Truncated OOXML central directory entry');
    if ((flags & ~0x080E) || (method !== 0 && method !== 8) || (!method && comp !== uncomp) || u16le(data, cpos + 34)) {
      throw new UnsupportedContainer('Unsupported OOXML ZIP flags, method or disk');
    }
    const extra = data.subarray(cpos + 46 + nlen, cpos + 46 + nlen + elen);
    if (comp === 0xFFFFFFFF || uncomp === 0xFFFFFFFF || lfhOff === 0xFFFFFFFF || unsupportedZipExtra(extra)) {
      throw new UnsupportedContainer('Unsupported OOXML ZIP entry metadata');
    }
    const nameBytes = data.subarray(cpos + 46, cpos + 46 + nlen);
    if (!nameBytes.length || nameBytes.includes(0)) throw new UnsupportedContainer('Invalid OOXML entry name');
    let name: string;
    try { name = utf8Strict.decode(nameBytes); } catch {
      throw new UnsupportedContainer('Non-UTF-8 OOXML entry name');
    }
    const low = name.toLowerCase();
    if (nameBytes.length !== name.length || !officePath(name) || folded.has(low) || (MAIN_TYPES.has(low) && low !== name)
        || /(?:^|\/)(?:vbaproject\.bin|vbadata\.xml)$/.test(low) || low.includes('/macrosheets/')) {
      throw new UnsupportedContainer('Unsafe or duplicate OOXML entry name');
    }
    folded.add(low);
    if (low === '_xmlsignatures' || low.startsWith('_xmlsignatures/')) {
      throw new UnsupportedContainer('OOXML files with existing digital signatures are not supported');
    }
    names.add(name);
    entries.push({ lfhOff, flags, method, crc, comp, uncomp, nameBytes, name });
    cpos = end;
  }
  if (cpos !== eocdPos) throw new UnsupportedContainer('Unexpected gap between OOXML central directory and EOCD');

  entries.sort((a, b) => a.lfhOff - b.lfhOff);
  let lpos = 0, main = '';
  for (const e of entries) {
    if (e.lfhOff !== lpos) throw new UnsupportedContainer('Unreferenced gap or overlap between OOXML entries');
    if (lpos + 30 > cdOff || !startsWith(data, ZIP_LFH, lpos)) {
      throw new UnsupportedContainer('Malformed OOXML local file header');
    }
    const lflags = u16le(data, lpos + 6);
    const lmethod = u16le(data, lpos + 8);
    const lcrc = u32le(data, lpos + 14);
    const lcomp = u32le(data, lpos + 18);
    const luncomp = u32le(data, lpos + 22);
    const lnlen = u16le(data, lpos + 26);
    const lelen = u16le(data, lpos + 28);
    const hdrEnd = lpos + 30 + lnlen + lelen;
    if (hdrEnd > cdOff) throw new UnsupportedContainer('Truncated OOXML local file header');
    if (lflags !== e.flags || lmethod !== e.method || !equal(data.subarray(lpos + 30, lpos + 30 + lnlen), e.nameBytes)) {
      throw new UnsupportedContainer('OOXML local header does not match central directory');
    }
    const lextra = data.subarray(lpos + 30 + lnlen, hdrEnd);
    if (lcomp === 0xFFFFFFFF || luncomp === 0xFFFFFFFF || unsupportedZipExtra(lextra)) {
      throw new UnsupportedContainer('Unsupported OOXML ZIP local metadata');
    }
    lpos = hdrEnd + e.comp;
    if (lpos > cdOff) throw new UnsupportedContainer('OOXML entry data overflows central directory');
    if (e.name === '[Content_Types].xml') main = officeManifest(data.subarray(hdrEnd, lpos), e.method, e.uncomp, e.crc);
    if (e.flags & 8) {
      if ((lcrc || lcomp || luncomp) && (lcrc !== e.crc || lcomp !== e.comp || luncomp !== e.uncomp)) {
        throw new UnsupportedContainer('Conflicting OOXML descriptor metadata');
      }
      if (lpos + 16 <= cdOff && startsWith(data, ZIP_DD, lpos)
          && u32le(data, lpos + 4) === e.crc && u32le(data, lpos + 8) === e.comp && u32le(data, lpos + 12) === e.uncomp) {
        lpos += 16;
      } else if (lpos + 12 <= cdOff
          && u32le(data, lpos) === e.crc && u32le(data, lpos + 4) === e.comp && u32le(data, lpos + 8) === e.uncomp) {
        lpos += 12;
      } else {
        throw new UnsupportedContainer('Malformed OOXML data descriptor');
      }
    } else if (lcrc !== e.crc || lcomp !== e.comp || luncomp !== e.uncomp) {
      throw new UnsupportedContainer('OOXML local header size/CRC mismatch');
    }
  }
  if (lpos !== cdOff) throw new UnsupportedContainer('Unreferenced bytes between OOXML entries and central directory');

  if (!names.has('[Content_Types].xml')) throw new UnsupportedContainer('ZIP archive is not an OOXML document');
  const matched = OOXML_PARTS.filter(([, part]) => names.has(part)).map(([k]) => k);
  if (matched.length !== 1 || !names.has(main)) throw new UnsupportedContainer('ZIP archive does not uniquely identify DOCX, XLSX or PPTX');
  const kind = matched[0];
  if (expected && kind !== expected) throw new UnsupportedContainer(`Expected ${expected.toUpperCase()} archive, found ${kind.toUpperCase()}`);
  return { kind, eocdPos, comment: data.subarray(eocdPos + 22) };
}

function ooxmlDetectKind(data: Uint8Array): string | undefined {
  if (data.length < 22 || !startsWith(data, ZIP_LFH)) return undefined;
  try {
    return ooxmlParse(data).kind;
  } catch {
    if (contains(data, ZIP_BEGIN) && contains(data, ascii('[Content_Types].xml'))) {
      const matched = OOXML_PARTS.filter(([, part]) => contains(data, ascii(part))).map(([k]) => k);
      if (matched.length === 1) return matched[0];
    }
    return undefined;
  }
}

function makeOoxmlSplit(kind: string) {
  return (data: Uint8Array): [Uint8Array, Uint8Array?] => {
    const { eocdPos, comment } = ooxmlParse(data, kind);
    if (!endsWith(comment, ZIP_END)) {
      if (contains(comment, ZIP_BEGIN)) {
        throw new EmbedError(`SDPP block is not at the end of the ${kind.toUpperCase()} ZIP comment`);
      }
      return [data];
    }
    const begin = lastIndexOfBytes(comment, ZIP_BEGIN);
    if (begin < 0) throw new EmbedError(`Malformed SDPP block framing in ${kind.toUpperCase()} ZIP comment`);
    const origComment = comment.subarray(0, begin);
    if (contains(origComment, ZIP_BEGIN) || contains(origComment, ZIP_END)) {
      throw new EmbedError(`Multiple SDPP blocks in ${kind.toUpperCase()} ZIP comment`);
    }
    const payload = comment.slice(begin + ZIP_BEGIN.length, comment.length - ZIP_END.length);
    const content = concat(data.subarray(0, eocdPos + 20), le16(origComment.length), origComment);
    return [content, payload];
  };
}

function makeOoxmlInsert(kind: string) {
  return (content: Uint8Array, payload: Uint8Array): Uint8Array => {
    const { eocdPos, comment } = ooxmlParse(content, kind);
    if (contains(comment, ZIP_BEGIN) || contains(comment, ZIP_END)) {
      throw new UnsupportedContainer(`${kind.toUpperCase()} already contains an SDPP block`);
    }
    if (payload.at(-1) !== 10 || contains(payload, ZIP_BEGIN) || contains(payload, ZIP_END)) {
      throw new UnsupportedContainer('Invalid SDPP payload for OOXML ZIP comment');
    }
    const newComment = concat(comment, ZIP_BEGIN, payload, ZIP_END);
    if (newComment.length > 0xFFFF) throw new UnsupportedContainer(`${kind.toUpperCase()} ZIP comment exceeds 65535 bytes`);
    return concat(content.subarray(0, eocdPos + 20), le16(newComment.length), newComment);
  };
}

// HTML starts with a UTF-8 BOM and one Base64-only comment, before any parser state set by C.
const HTML_BOM = Uint8Array.of(0xef, 0xbb, 0xbf);
const HTML_HINT = ascii('<!--SDPP-HTML1:');
const HTML_BEGIN = concat(HTML_BOM, HTML_HINT);
const HTML_END = ascii('-->');

function htmlSplit(data: Uint8Array): [Uint8Array, Uint8Array?] {
  if (!startsWith(data, HTML_BEGIN)) {
    if (contains(data, HTML_HINT)) throw new EmbedError('Misplaced HTML signature');
    return [data];
  }
  const at = HTML_BEGIN.length;
  const end = data.subarray(0, MAX_SDPP + HTML_BOM.length - HTML_END.length + 1).indexOf(0x2d, at + 2);
  if (end <= at + 2 || !startsWith(data, HTML_END, end) ||
      (data[at] !== 48 && data[at] !== 49) || data[at + 1] !== 58) throw new EmbedError('Malformed HTML signature header');
  let payload: Uint8Array;
  try { payload = from64(octets(data.subarray(at + 2, end))); }
  catch (error) {
    if (!(error instanceof FormatError)) throw error;
    throw new EmbedError('Invalid HTML signature Base64');
  }
  const body = data.subarray(end + HTML_END.length);
  if (contains(body, HTML_HINT) || startsWith(body, HTML_BOM)) throw new EmbedError('Duplicate HTML signature or BOM');
  return [data[at] === 49 ? concat(HTML_BOM, body) : body.slice(), payload];
}

function htmlInsert(content: Uint8Array, payload: Uint8Array): Uint8Array {
  const bom = startsWith(content, HTML_BOM);
  const body = bom ? content.subarray(HTML_BOM.length) : content;
  if (contains(body, HTML_HINT) || startsWith(body, HTML_BOM) || !htmlSniff(content)) {
    throw new UnsupportedContainer('Expected a complete UTF-8 HTML document');
  }
  if (!bom) {
    const prefix = String.fromCharCode(...body.subarray(0, 1024));
    const encodings = [...prefix.matchAll(/charset[\t\n\f\r ]*=[\t\n\f\r ]*["']?([^\t\n\f\r "';/>]*)/gi)];
    if ((!encodings.length && body.some(byte => byte > 127)) || encodings.some(m => !/^utf-?8$/i.test(m[1]))) {
      throw new UnsupportedContainer('Uncertain or conflicting HTML encoding; use a sidecar');
    }
  }
  return concat(HTML_BEGIN, ascii(bom ? '1:' : '0:'), ascii(base64(payload)), HTML_END, body);
}

// --- JavaScript: trailing line-comment block ----------------------------------

const JS_BEGIN = ascii('\n//SDPP-BEGIN\n');
const JS_HINT = ascii('//SDPP-BEGIN\n');
const JS_LINE = '//SDPP ';
const JS_END = ascii('//SDPP-END\n');
const JS_BLOCK_RE = /(?:^|[\r\n])\/\/SDPP-BEGIN\n/;

function jsSplit(data: Uint8Array): [Uint8Array, Uint8Array?] {
  if (!endsWith(data, JS_END)) {
    if (JS_BLOCK_RE.test(latin1(data))) throw new EmbedError('SDPP block is not at the end of the JavaScript file');
    return [data];
  }
  const begin = lastIndexOfBytes(data, JS_BEGIN);
  if (begin < 0) throw new EmbedError('Malformed SDPP block framing in JavaScript');
  const content = data.slice(0, begin);
  if (JS_BLOCK_RE.test(latin1(content))) throw new EmbedError('Multiple SDPP blocks in JavaScript');
  const bodyStart = begin + JS_BEGIN.length, bodyEnd = data.length - JS_END.length;
  const bodyText = bodyStart < bodyEnd ? latin1(data.subarray(bodyStart, bodyEnd)) : '';
  const lines = bodyText ? bodyText.split('\n') : [];
  if (!lines.length || lines.pop() !== '' || !lines.every(l => l.startsWith(JS_LINE))) {
    throw new EmbedError('Malformed SDPP block framing in JavaScript');
  }
  const parts: Uint8Array[] = [];
  let at = bodyStart;
  for (const line of lines) {
    parts.push(data.subarray(at + JS_LINE.length, at + line.length + 1));
    at += line.length + 1;
  }
  return [content, concat(...parts)];
}
function jsInsert(content: Uint8Array, payload: Uint8Array): Uint8Array {
  if (JS_BLOCK_RE.test(latin1(content))) throw new UnsupportedContainer('JavaScript already contains an SDPP block');
  try { checkJs(content); } catch (error) {
    if (error instanceof TextFormatError) throw new UnsupportedContainer(error.message);
    throw error;
  }
  if (payload.at(-1) !== 10) throw new UnsupportedContainer('Payload must end with LF');
  const lines: Uint8Array[] = [];
  let start = 0;
  for (let i = 0; i < payload.length; i++) {
    if (payload[i] === 10) { lines.push(concat(ascii(JS_LINE), payload.subarray(start, i + 1))); start = i + 1; }
  }
  return concat(content, JS_BEGIN, ...lines, JS_END);
}

// --- CSS: trailing block comment ----------------------------------------------

const CSS_BEGIN = ascii('\n/*SDPP-BEGIN\n');
const CSS_HINT = ascii('/*SDPP-BEGIN\n');
const CSS_END = ascii('SDPP-END*/\n');

function cssSplit(data: Uint8Array): [Uint8Array, Uint8Array?] {
  if (!endsWith(data, CSS_END)) {
    if (contains(data, CSS_HINT)) throw new EmbedError('SDPP block is not at the end of the CSS file');
    return [data];
  }
  const begin = lastIndexOfBytes(data, CSS_BEGIN);
  if (begin < 0) throw new EmbedError('Malformed SDPP block framing in CSS');
  const content = data.slice(0, begin);
  if (contains(content, CSS_HINT)) throw new EmbedError('Multiple SDPP blocks in CSS');
  return [content, data.slice(begin + CSS_BEGIN.length, data.length - CSS_END.length)];
}
function cssInsert(content: Uint8Array, payload: Uint8Array): Uint8Array {
  if (contains(content, CSS_HINT)) throw new UnsupportedContainer('CSS already contains an SDPP block');
  try { checkCss(content); } catch (error) {
    if (error instanceof TextFormatError) throw new UnsupportedContainer(error.message);
    throw error;
  }
  if (payload.at(-1) !== 10 || contains(payload, ascii('*/')) || contains(payload, ascii('/*'))) {
    throw new UnsupportedContainer('Invalid SDPP payload for CSS comment');
  }
  return concat(content, CSS_BEGIN, payload, CSS_END);
}

// --- JSON (RFC 8259): final top-level "$sdpp" array property ------------------

const JSON_KEY = '$sdpp';
const JSON_HINT = ascii('"$sdpp":[');

function jsonSplit(data: Uint8Array): [Uint8Array, Uint8Array?] {
  let layout;
  try {
    layout = parseJsonObject(data);
  } catch (error) {
    if (error instanceof TextDuplicateKeyError && error.key === JSON_KEY) {
      throw new EmbedError('Multiple "$sdpp" keys in JSON');
    }
    if (error instanceof TextFormatError) throw new UnsupportedContainer(error.message);
    throw error;
  }
  const idx = layout.members.findIndex(m => m.key === JSON_KEY);
  if (idx < 0) return [data];
  if (idx !== layout.members.length - 1) throw new EmbedError('"$sdpp" member must be the final top-level property');
  const member = layout.members[idx];
  let items: string[];
  try {
    items = parseJsonStringArray(data, member.valStart, member.valEnd);
  } catch (error) {
    if (error instanceof TextFormatError) throw new EmbedError(error.message);
    throw error;
  }
  if (!items.length) throw new EmbedError('"$sdpp" array must not be empty');
  const parts: Uint8Array[] = [];
  for (const item of items) {
    const line = new Uint8Array(item.length + 1);
    for (let i = 0; i < item.length; i++) {
      const c = item.charCodeAt(i);
      if (c > 0x7F) throw new EmbedError('"$sdpp" records must be ASCII');
      if (c < 0x20 || c > 0x7E || c === 0x22 || c === 0x5C) {
        throw new EmbedError('Malformed character in JSON "$sdpp" record');
      }
      line[i] = c;
    }
    line[item.length] = 10;
    parts.push(line);
  }
  const sliceStart = layout.members.length > 1 ? layout.members[layout.members.length - 2].valEnd : member.keyStart;
  return [remove(data, sliceStart, member.valEnd), concat(...parts)];
}

function jsonInsert(content: Uint8Array, payload: Uint8Array): Uint8Array {
  let layout;
  try {
    layout = parseJsonObject(content);
  } catch (error) {
    if (error instanceof TextFormatError) throw new UnsupportedContainer(error.message);
    throw error;
  }
  if (layout.members.some(m => m.key === JSON_KEY)) {
    throw new UnsupportedContainer('JSON already contains a "$sdpp" property');
  }
  if (payload.at(-1) !== 10) throw new UnsupportedContainer('Payload must end with LF');
  const lines: Uint8Array[] = [];
  let start = 0;
  for (let i = 0; i < payload.length; i++) {
    if (payload[i] === 10) {
      const line = payload.subarray(start, i);
      if (!line.length) throw new UnsupportedContainer('Invalid SDPP payload for JSON');
      for (const b of line) {
        if (b < 0x20 || b > 0x7E || b === 0x22 || b === 0x5C) {
          throw new UnsupportedContainer('Invalid SDPP payload for JSON');
        }
      }
      lines.push(line);
      start = i + 1;
    }
  }
  if (!lines.length) throw new UnsupportedContainer('Invalid SDPP payload for JSON');
  const arrParts: Uint8Array[] = [ascii('[')];
  for (let i = 0; i < lines.length; i++) {
    if (i > 0) arrParts.push(ascii(','));
    arrParts.push(ascii('"'), lines[i], ascii('"'));
  }
  arrParts.push(ascii(']'));
  const arr = concat(...arrParts);
  if (layout.members.length) {
    return insertAt(content, layout.members.at(-1)!.valEnd, concat(ascii(',"$sdpp":'), arr));
  }
  return insertAt(content, layout.closeBrace, concat(ascii('"$sdpp":'), arr));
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

function htmlSniff(data: Uint8Array): boolean {
  if (contains(data, HTML_HINT)) return true;
  if (!data.length || data.includes(0)) return false;
  let text: string;
  try { text = utf8Strict.decode(data); } catch { return false; }
  let start = 0, end = text.length;
  while (start < end && ' \t\r\n\f'.includes(text[start])) start++;
  while (end > start && ' \t\r\n\f'.includes(text[end - 1])) end--;
  const trimmed = text.slice(start, end).toLowerCase();
  return (trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html')) && trimmed.endsWith('</html>');
}

function trimJsonStart(data: Uint8Array): number {
  let i = 0;
  while (i < data.length && (data[i] === 0x20 || data[i] === 0x09 || data[i] === 0x0A || data[i] === 0x0D)) i++;
  return i;
}
function trimJsonEnd(data: Uint8Array): number {
  let i = data.length;
  while (i > 0 && (data[i - 1] === 0x20 || data[i - 1] === 0x09 || data[i - 1] === 0x0A || data[i - 1] === 0x0D)) i--;
  return i;
}

function jsonSniff(data: Uint8Array): boolean {
  const s = trimJsonStart(data);
  if (s >= data.length || data[s] !== 0x7B) return false;
  if (contains(data, JSON_HINT)) return true;
  const e = trimJsonEnd(data);
  if (e <= s || data[e - 1] !== 0x7D) return false;
  try { parseJsonObject(data); return true; } catch { return false; }
}

const BINARY_BINDINGS: readonly Binding[] = [
  { name: 'png', label: 'PNG', detect: d => startsWith(d, PNG_SIGNATURE), split: pngSplit, insert: pngInsert, hint: PNG_CHUNK },
  { name: 'jpeg', label: 'JPEG', detect: d => d[0] === 0xFF && d[1] === 0xD8 && d[2] === 0xFF, split: jpegSplit, insert: jpegInsert, hint: JPEG_ID },
  { name: 'webp', label: 'WebP', detect: d => d.length >= 12 && startsWith(d, ascii('RIFF')) && startsWith(d, ascii('WEBP'), 8), split: webpSplit, insert: webpInsert, hint: WEBP_CHUNK },
  { name: 'gif', label: 'GIF', detect: d => startsWith(d, ascii('GIF87a')) || startsWith(d, ascii('GIF89a')), split: gifSplit, insert: gifInsert, hint: GIF_APP_ID },
  { name: 'pdf', label: 'PDF', detect: d => startsWith(d, ascii('%PDF-')), split: pdfSplit, insert: pdfInsert, hint: ascii(PDF_BEGIN) },
  { name: 'mov', label: 'MOV', detect: movDetect, split: movSplit, insert: movInsert, hint: MOV_UUID },
  { name: 'mp4', label: 'MP4', detect: mp4Detect, split: mp4Split, insert: mp4Insert, hint: MP4_UUID },
  { name: 'webm', label: 'WebM', detect: webmDetect, split: webmSplit, insert: webmInsert, hint: WEBM_PREFIX },
  { name: 'mp3', label: 'MP3', detect: mp3Detect, split: mp3Split, insert: mp3Insert, hint: MP3_OWNER },
  { name: 'docx', label: 'DOCX', detect: d => ooxmlDetectKind(d) === 'docx', split: makeOoxmlSplit('docx'), insert: makeOoxmlInsert('docx'), hint: ZIP_BEGIN },
  { name: 'xlsx', label: 'XLSX', detect: d => ooxmlDetectKind(d) === 'xlsx', split: makeOoxmlSplit('xlsx'), insert: makeOoxmlInsert('xlsx'), hint: ZIP_BEGIN },
  { name: 'pptx', label: 'PPTX', detect: d => ooxmlDetectKind(d) === 'pptx', split: makeOoxmlSplit('pptx'), insert: makeOoxmlInsert('pptx'), hint: ZIP_BEGIN },
];

const HTML_BINDING: Binding = { name: 'html', label: 'HTML', detect: htmlSniff, split: htmlSplit, insert: htmlInsert, hint: HTML_HINT };
const JS_BINDING: Binding = { name: 'js', label: 'JavaScript', detect: d => JS_BLOCK_RE.test(latin1(d)), split: jsSplit, insert: jsInsert, hint: JS_HINT };
const CSS_BINDING: Binding = { name: 'css', label: 'CSS', detect: d => contains(d, CSS_HINT), split: cssSplit, insert: cssInsert, hint: CSS_HINT };
const JSON_BINDING: Binding = { name: 'json', label: 'JSON', detect: jsonSniff, split: jsonSplit, insert: jsonInsert, hint: JSON_HINT };

export const BINDINGS: readonly Binding[] = [...BINARY_BINDINGS, HTML_BINDING, JS_BINDING, CSS_BINDING, JSON_BINDING];

const TEXT_BY_EXT: Record<string, Binding> = {
  '.html': HTML_BINDING,
  '.htm': HTML_BINDING,
  '.js': JS_BINDING,
  '.mjs': JS_BINDING,
  '.cjs': JS_BINDING,
  '.css': CSS_BINDING,
  '.json': JSON_BINDING,
};

function extOf(filename: string): string {
  const base = filename.slice(Math.max(filename.lastIndexOf('/'), filename.lastIndexOf('\\')) + 1);
  const dot = base.lastIndexOf('.');
  return dot > 0 ? base.slice(dot).toLowerCase() : '';
}

export function detect(data: Uint8Array, filename?: string): Binding | undefined {
  // 1. Only untagged MP3 additionally requires an advisory filename.
  if (data.length >= 22 && startsWith(data, ZIP_LFH)) {
    const kind = ooxmlDetectKind(data);
    return kind ? BINARY_BINDINGS.find(b => b.name === kind) : undefined;
  }
  for (const b of BINARY_BINDINGS) {
    if (b.name === 'docx' || b.name === 'xlsx' || b.name === 'pptx') continue;
    if (b.name === 'mp3' && !startsWith(data, ascii('ID3')) && extOf(filename ?? '') !== '.mp3') continue;
    if (b.detect(data)) return b;
  }
  // 2a. Cleanly terminated signed text formats detect from bytes alone (no filename needed).
  if (startsWith(data, HTML_BEGIN)) return HTML_BINDING;
  if (endsWith(data, JS_END) && contains(data, JS_BEGIN)) return JS_BINDING;
  if (endsWith(data, CSS_END) && contains(data, CSS_BEGIN)) return CSS_BINDING;
  const s = trimJsonStart(data), e = trimJsonEnd(data);
  if (contains(data, JSON_HINT) && s < e && data[s] === 0x7B && data[e - 1] === 0x7D) return JSON_BINDING;
  // 2b. Known text filename extension routes both unsigned signing and tampered signed files.
  if (filename) {
    const byExt = TEXT_BY_EXT[extOf(filename)];
    if (byExt) return byExt;
  }
  // 2c. Tampered/misplaced signed text blocks still detect without a matching filename.
  if (contains(data, HTML_HINT)) return HTML_BINDING;
  if (JS_BLOCK_RE.test(latin1(data))) return JS_BINDING;
  if (contains(data, CSS_HINT)) return CSS_BINDING;
  if (contains(data, JSON_HINT) && s < data.length && data[s] === 0x7B) return JSON_BINDING;
  // 3. Unsigned text without a filename: unambiguous HTML or JSON object sniffing only.
  if (!filename) {
    if (htmlSniff(data)) return HTML_BINDING;
    if (jsonSniff(data)) return JSON_BINDING;
  }
  return undefined;
}

export function bindingLabel(name: string) {
  return BINDINGS.find(b => b.name === name)?.label ?? name;
}

export function preferSidecar(binding?: string) {
  return binding === 'js' || binding === 'css' || binding === 'json';
}

/** Returns C and the embedded payload, or undefined if the file type is not supported. */
export async function extract(data: Uint8Array, filename?: string): Promise<Extracted | undefined> {
  const binding = detect(data, filename);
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
  if (!payload.length) throw new EmbedError('Empty embedded SDPP payload');
  if (data.length - content.length > MAX_SDPP) {
    throw new EmbedError(`Embedded SDPP data exceeds ${MAX_SDPP} octets including binding framing`);
  }
  let canonical: Uint8Array;
  try {
    canonical = binding.insert(content, payload);
    if (binding.name === 'pdf') await pdfStructure(content);
  } catch (error) {
    if (!(error instanceof UnsupportedContainer)) throw error;
    if (binding === HTML_BINDING) throw new EmbedError(`Malformed signed HTML document: ${error.message}`);
    throw new UnsupportedProfile(`Signed ${binding.label} content is outside the supported profile: ${error.message}`);
  }
  if (!equal(canonical, data)) throw new EmbedError('SDPP block is not in its canonical position');
  return { binding: binding.name, content, payload };
}

/** Like extract, but also confirms that C can be signed (validates structure profile). */
export async function prepareForSigning(data: Uint8Array, filename?: string): Promise<Extracted | undefined> {
  const found = await extract(data, filename);
  if (!found || found.payload) return found;
  if (found.binding === 'pdf') {
    pdfProfile(found.content);
    await pdfStructure(found.content);
  } else {
    // Validate that unsigned C passes the binding's structural profile before signing.
    const spec = BINDINGS.find(b => b.name === found.binding);
    if (spec) spec.insert(found.content, ascii('v=1\n'));
  }
  return found;
}

/** Inserts a complete payload into C and confirms that it round-trips. */
export async function embedPayload(binding: string, content: Uint8Array, payload: Uint8Array) {
  const spec = BINDINGS.find(b => b.name === binding);
  if (!spec) throw new UnsupportedContainer('Unknown binding');
  const signed = spec.insert(content, payload);
  if (signed.length - content.length > MAX_SDPP) {
    throw new UnsupportedContainer(`Embedded SDPP data would exceed ${MAX_SDPP} octets including binding framing`);
  }
  const check = await extract(signed);
  if (!check || !check.payload || !equal(check.content, content) || !equal(check.payload, payload)) {
    throw new EmbedError('Embedded signature did not round-trip');
  }
  return signed;
}
