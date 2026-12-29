// SDPP version 1 core (draft-lavista-sdpp-06): record grammar, limits, ML-DSA signatures, key records and the
// verification procedure. Shared by the browser pages and the Node.js library (libraries/node).
import { sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { isIdnHostname, punycode } from 'idn-hostname';
import { boundaries } from './idna-data';
import { checkPointer, checkWitnesses, type Assessment, type WitnessOptions } from './witness';
import {
  archivalImprintInput, DEFAULT_ROOT_ANCHORS, MAX_ARCHIVE_VERIFICATIONS_PER_FILE, MAX_DNS_ARCHIVE_BYTES,
  validateDnssecArchiveChain, type ArchiveChainResult, type RootTrustAnchor, type VerificationBudget,
} from './dnssec-archive';

export {
  archivalImprintInput, DEFAULT_ROOT_ANCHORS, MAX_ARCHIVE_VERIFICATIONS_PER_FILE, MAX_DNS_ARCHIVE_BYTES, sha512,
  type RootTrustAnchor,
};

// --- Algorithms -------------------------------------------------------------------------------------------------

export type Algorithm = 'mldsa87' | 'mldsa65';
type Dsa = typeof ml_dsa87;
export interface AlgorithmSpec {
  name: Algorithm;
  /** FIPS 204 parameter set, e.g. `ML-DSA-87`. */
  label: string;
  publicKeyLength: number;
  signatureLength: number;
  /** id-ml-dsa-65 / id-ml-dsa-87 (RFC 9881). */
  oid: string;
  dsa: Dsa;
}

/** Registry names, default first. */
export const ALGORITHMS: readonly Algorithm[] = Object.freeze(['mldsa87', 'mldsa65'] as const);
export const DEFAULT_ALGORITHM: Algorithm = 'mldsa87';
export const ALGORITHM_SPECS: Readonly<Record<Algorithm, AlgorithmSpec>> = Object.freeze({
  mldsa87: { name: 'mldsa87', label: 'ML-DSA-87', publicKeyLength: 2592, signatureLength: 4627, oid: '2.16.840.1.101.3.4.3.19', dsa: ml_dsa87 },
  mldsa65: { name: 'mldsa65', label: 'ML-DSA-65', publicKeyLength: 1952, signatureLength: 3309, oid: '2.16.840.1.101.3.4.3.18', dsa: ml_dsa65 },
});

export function algorithmSpec(name: string): AlgorithmSpec | undefined {
  return Object.hasOwn(ALGORITHM_SPECS, name) ? ALGORITHM_SPECS[name as Algorithm] : undefined;
}

/** The algorithm of a raw public key, from its length. */
export function publicKeyAlgorithm(publicKey: Uint8Array): Algorithm | undefined {
  return ALGORITHMS.find(name => ALGORITHM_SPECS[name].publicKeyLength === publicKey.length);
}

/** Display name such as `ML-DSA-87 (post-quantum)`; unknown names are shown as they are. */
export function algorithmLabel(name: string | null | undefined): string {
  const spec = name ? algorithmSpec(name) : undefined;
  return spec ? `${spec.label} (post-quantum)` : name ?? 'unknown';
}

// --- Limits (draft section "Size limits") ----------------------------------------------------------------------

export const MAX_SIGNED_PART = 65536;
export const MAX_LINE = 131072;
export const MAX_EVIDENCE_FIELDS = 8;
export const MAX_TIMESTAMPS = 4;
export const MAX_DNS_EVIDENCE = 1;
export const MAX_RECORDS = 16;
/** All SDPP data of one file: record lines, line ends and binding framing. */
export const MAX_SDPP = 1048576;
export const MAX_SOURCE = 2048;
export const MAX_LOOKUPS = 16;
/** The complete publisher JSON, including its mandatory terminal LF. */
export const MAX_HTTPS_LINE = 4096;

// --- Errors and encodings --------------------------------------------------------------------------------------

/** Malformed record, framing or file structure (result `Invalid`). */
export class FormatError extends Error {}
/** Key discovery failed (result `Unable to verify`). */
export class DiscoveryError extends Error {}
export class TransportUnavailable extends DiscoveryError {}
/** The key record revokes the selector (result `Revoked`). */
export class Revoked extends DiscoveryError {}
/** Invalid or untrusted RFC 3161 evidence. */
export class EvidenceError extends Error {}
/** A token's imprint matches neither the signature nor the preceding token. */
export class ImprintMismatch extends EvidenceError {}
/** Fields of a v=1 record that names an algorithm this implementation does not support. */
export interface UnsupportedFields { algorithm: string; domain: string; selector: string; time: number }
/** A well-framed future version, or a v=1 record with an unknown algorithm (result `Unable to verify`, no lookup). */
export class Unsupported extends Error {
  constructor(message: string, readonly fields?: UnsupportedFields) { super(message); }
}

export const utf8 = new TextEncoder();

export function octets(bytes: Uint8Array): string {
  let text = '';
  for (let i = 0; i < bytes.length; i += 4096) text += String.fromCharCode(...bytes.subarray(i, i + 4096));
  return text;
}

export function ascii(text: string): Uint8Array {
  return Uint8Array.from(text, c => c.charCodeAt(0));
}

export function base64(bytes: Uint8Array): string {
  return btoa(octets(bytes));
}

/** Canonical padded Base64 (standard alphabet); anything else is a FormatError. */
export function from64(value: string): Uint8Array {
  let text: string;
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length % 4) throw new FormatError('Invalid Base64');
  try { text = atob(value); }
  catch (error) {
    if (error instanceof DOMException && error.name === 'InvalidCharacterError') throw new FormatError('Invalid Base64');
    throw error;
  }
  if (btoa(text) !== value) throw new FormatError('Noncanonical Base64');
  return ascii(text);
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** SHA-512 of the protected bytes (WebCrypto when available, which is much faster for large files). */
export async function digest(content: Uint8Array): Promise<Uint8Array> {
  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    try { return new Uint8Array(await subtle.digest('SHA-512', content.slice())); } catch { /* fall back below */ }
  }
  return sha512(content);
}

/** `Base64(SHA-512(publicKey))`, the `ph` value of a key record. */
export function fingerprint(publicKey: Uint8Array): string {
  return base64(sha512(publicKey));
}

const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function inIdnaRepertoire(cp: number) {
  let lo = 0, hi = boundaries.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (boundaries[mid] <= cp) lo = mid + 1;
    else hi = mid;
  }
  return lo % 2 === 1;
}

/** `<selector>._sdpp.<domain>` after validating the signing domain and selector. */
export function owner(domain: string, selector: string) {
  const labels = domain.split('.');
  const name = `${selector}._sdpp.${domain}`;
  if (labels.length < 2 || ![selector, ...labels].every(s => label.test(s)) || name.length > 253 ||
      /^(?:[0-9]+|0x[0-9a-f]*)$/.test(labels.at(-1)!)) {
    throw new FormatError('Invalid signing domain or selector');
  }
  if (labels.some(s => s.slice(2, 4) === '--' && !s.startsWith('xn--'))) throw new FormatError('Reserved domain label');
  if (labels.some(s => s.startsWith('xn--'))) {
    try {
      isIdnHostname(domain);
      const decoded = punycode.toUnicode(domain);
      if (punycode.toASCII(decoded) !== domain ||
          [...decoded].some(c => c !== '.' && !inIdnaRepertoire(c.codePointAt(0)!))) {
        throw new FormatError('Invalid IDNA domain');
      }
    }
    catch (error) {
      if (error instanceof SyntaxError || error instanceof RangeError) throw new FormatError('Invalid IDNA domain');
      throw error;
    }
  }
  return name;
}

/** Validates a `u` value (canonical unpadded Base64url of an HTTP(S) URI) and returns the decoded URI. */
export function checkSource(encoded: string): string {
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) throw new FormatError('Invalid HTTP(S) source URI');
  const padded = encoded.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(encoded.length / 4) * 4, '=');
  const uri = octets(from64(padded));
  if (uri.length > MAX_SOURCE) throw new FormatError(`Source URI exceeds ${MAX_SOURCE} octets`);
  const parts = /^https?:\/\/([^/?#]+)(\/[^?#]*)?(?:\?([^#]*))?(?:#(.*))?$/i.exec(uri);
  if (!parts || /[^A-Za-z0-9._~!$&'()*+,;=:@/?#%[\]-]/.test(uri) || /%(?![0-9a-f]{2})/i.test(uri) ||
      /[\[\]#]/.test(parts.slice(2).join(''))) throw new FormatError('Invalid HTTP(S) source URI');
  const host = /^(?:([A-Za-z0-9._~!$&'()*+,;=%-]+)|\[([^\]]+)\])(?::[0-9]*)?$/.exec(parts[1]);
  if (!host) throw new FormatError('Invalid source host or userinfo');
  if (host[2] && !/^v[0-9a-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+$/i.test(host[2])) {
    try { new URL(`http://[${host[2]}]/`); } catch { throw new FormatError('Invalid IPv6 source host'); }
  }
  return uri;
}

/** The `u` value for a source URI (an error if it is not a permitted HTTP(S) URI). */
export function encodeSource(uri: string): string {
  if (/[^\x00-\x7f]/.test(uri)) throw new FormatError('Invalid HTTP(S) source URI');
  const encoded = base64(ascii(uri)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  checkSource(encoded);
  return encoded;
}

// --- Signature records ------------------------------------------------------------------------------------------

const b64text = '((?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{4}|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{2}==))';
const recordPattern = new RegExp(
  '^v=1; a=([a-z][a-z0-9-]{0,31}); d=([a-z0-9.-]+); s=([a-z0-9-]+); p=' + b64text +
  '; t=(0|[1-9][0-9]{0,11})(?:; u=([A-Za-z0-9_-]+))?; bh=([A-Za-z0-9+/]{86}==); b=' + b64text + '$');
const evFieldPattern = /^([a-z][a-z0-9-]{0,15})=([!-:<-~]+)$/;
const SIGNED_FIELD_NAMES = new Set(['v', 'a', 'd', 's', 'p', 't', 'u', 'bh', 'b']);

export interface EvidenceField {
  name: string;
  value: string;
}

export interface SdppRecord {
  algorithm: Algorithm;
  domain: string;
  selector: string;
  /** The publisher's `t` (Unix seconds). */
  time: number;
  /** DNS owner name of the key record. */
  name: string;
  publicKey: Uint8Array;
  digest: Uint8Array;
  signature: Uint8Array;
  /** Decoded `u`, or null. */
  source: string | null;
  /** R: the signed part through `; b=` (empty signature value). */
  unsigned: string;
  /** Base64 `tst` values in order. */
  tokens: string[];
  /** Base64 `dns` archived DNSSEC evidence value, or null. */
  dns: string | null;
  /** All parsed unsigned trailing evidence fields in wire order. */
  evidence: readonly EvidenceField[];
}

/** Parses one record line. Throws FormatError (Invalid) or Unsupported (Unable to verify, no lookup). */
export function parse(line: string): SdppRecord {
  if (line.length > MAX_LINE) throw new FormatError(`Record line exceeds ${MAX_LINE} octets`);
  const version = /^v=([1-9][0-9]{0,3})(?:; [ -~]+)?$/.exec(line);
  if (!version || /[^ -~]/.test(line)) throw new FormatError('Malformed version envelope');
  if (version[1] !== '1') throw new Unsupported('Unsupported SDPP version');
  const bMarker = line.indexOf('; b=');
  if (bMarker < 0) {
    if (line.length > MAX_SIGNED_PART) throw new FormatError(`Signed part exceeds ${MAX_SIGNED_PART} octets`);
    throw new FormatError('Malformed SDPP record');
  }
  const tailStart = line.indexOf('; ', bMarker + 4);
  const signed = tailStart < 0 ? line : line.slice(0, tailStart);
  const tailParts = tailStart < 0 ? [] : line.slice(tailStart + 2).split('; ');
  if (signed.length > MAX_SIGNED_PART) throw new FormatError(`Signed part exceeds ${MAX_SIGNED_PART} octets`);
  if (tailParts.length > MAX_EVIDENCE_FIELDS) throw new FormatError(`More than ${MAX_EVIDENCE_FIELDS} evidence fields`);
  const m = recordPattern.exec(signed);
  if (!m) throw new FormatError('Malformed SDPP record');
  const tokens: string[] = [];
  let dns: string | null = null;
  let dnsCount = 0;
  let witnessCount = 0;
  const evidence: EvidenceField[] = [];
  for (const part of tailParts) {
    const ev = evFieldPattern.exec(part);
    if (!ev || SIGNED_FIELD_NAMES.has(ev[1])) throw new FormatError('Malformed SDPP record');
    const [, evName, evValue] = ev;
    evidence.push({ name: evName, value: evValue });
    if (evName === 'tst') {
      tokens.push(evValue);
      if (tokens.length > MAX_TIMESTAMPS) throw new FormatError(`More than ${MAX_TIMESTAMPS} tst fields`);
    } else if (evName === 'dns') {
      dnsCount++;
      if (dnsCount > MAX_DNS_EVIDENCE) throw new FormatError(`More than ${MAX_DNS_EVIDENCE} dns field`);
      dns = evValue;
    } else if (evName === 'wit') {
      if (++witnessCount > 4) throw new FormatError('More than four wit fields');
      checkPointer(evValue);
    }
  }
  const [, algorithm, domain, selector, p, t, u, bh, b] = m;
  const name = owner(domain, selector);
  const time = Number(t);
  if (time > 253402300799) throw new FormatError('Timestamp out of range');
  const source = u === undefined ? null : checkSource(u);
  const publicKey = from64(p), signature = from64(b), digest = from64(bh);
  const spec = algorithmSpec(algorithm);
  if (!spec) throw new Unsupported(`Unsupported signature algorithm ${algorithm}`, { algorithm, domain, selector, time });
  if (publicKey.length !== spec.publicKeyLength) throw new FormatError(`Wrong public key length for ${algorithm}`);
  if (signature.length !== spec.signatureLength) throw new FormatError(`Wrong signature length for ${algorithm}`);
  return {
    algorithm: spec.name, domain, selector, time, name, publicKey, digest, signature, source,
    unsigned: signed.slice(0, -b.length), tokens, dns, evidence,
  };
}

/** The lines of a detached sidecar or embedded payload (1–16 printable lines, each ending in LF). */
export function splitLines(payload: Uint8Array): string[] {
  if (!payload.length || payload.at(-1) !== 0x0a) throw new FormatError('Invalid detached framing: every record line must end in LF');
  if (payload.length > MAX_SDPP) throw new FormatError(`Invalid detached framing: SDPP data exceeds ${MAX_SDPP} octets`);
  const lines = octets(payload.subarray(0, -1)).split('\n');
  if (lines.length > MAX_RECORDS) throw new FormatError(`Invalid detached framing: more than ${MAX_RECORDS} records`);
  if (lines.some(s => s.length > MAX_LINE)) throw new FormatError(`Invalid detached framing: record line exceeds ${MAX_LINE} octets`);
  if (lines.some(s => !s.length || /[^ -~]/.test(s))) {
    throw new FormatError('Invalid detached framing: empty line or byte outside printable ASCII');
  }
  return lines;
}

/** I = "SDPP1" 0x00 F 0x00 R. */
export function signingInput(unsigned: string, binding = 'detached'): Uint8Array {
  if (!/^[a-z][a-z0-9-]{0,31}$/.test(binding)) throw new Error('Invalid binding identifier');
  return ascii(`SDPP1\0${binding}\0${unsigned}`);
}

/** Pure ML-DSA verification (empty context) of the record's signature with its enclosed key. */
export function verifySignature(record: SdppRecord, binding = 'detached'): boolean {
  try {
    return ALGORITHM_SPECS[record.algorithm].dsa.verify(record.signature, signingInput(record.unsigned, binding), record.publicKey);
  } catch {
    return false;
  }
}

// --- Key records ------------------------------------------------------------------------------------------------

const keyRecordPattern = /^v=SDPP1; a=([a-z][a-z0-9-]{0,31}); ph=(?:([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?|())$/;

export interface KeyRecord {
  /** The exact TXT value. */
  line: string;
  algorithm: string;
  /** The `ph` value ('' when revoked). */
  fingerprint: string;
  revoked: boolean;
  /** Optional key-retirement cutoff (`na=<unix>` seconds), or null when not present. */
  notAfter: number | null;
}

/** `v=SDPP1; a=<algorithm>; ph=<Base64 SHA-512 of the key>[; na=<unix>]`. */
export function keyRecordLine(algorithm: string, publicKey: Uint8Array, notAfter?: number): string {
  const base = `v=SDPP1; a=${algorithm}; ph=${fingerprint(publicKey)}`;
  if (notAfter === undefined) return base;
  if (!Number.isInteger(notAfter) || notAfter < 0 || notAfter > 253402300799) {
    throw new FormatError('Invalid key retirement cutoff (na)');
  }
  return `${base}; na=${notAfter}`;
}

/** `v=SDPP1; a=<algorithm>; ph=` (revocation). */
export function revocationLine(algorithm: string = DEFAULT_ALGORITHM): string {
  if (!/^[a-z][a-z0-9-]{0,31}$/.test(algorithm)) throw new Error('Invalid algorithm name');
  return `v=SDPP1; a=${algorithm}; ph=`;
}

/** Parses one key record line (`key-record` in the ABNF); undefined if malformed. */
export function parseKeyRecord(line: string): KeyRecord | undefined {
  const m = keyRecordPattern.exec(line);
  if (!m) return undefined;
  const ph = m[2] ?? '';
  if (ph) {
    try { from64(ph); } catch { return undefined; }
  }
  let notAfter: number | null = null;
  if (m[3] !== undefined) {
    notAfter = Number(m[3]);
    if (!Number.isSafeInteger(notAfter) || notAfter > 253402300799) return undefined;
  }
  return { line, algorithm: m[1], fingerprint: ph, revoked: !ph, notAfter };
}

export const isKeyCandidate = (value: string) => /^v=SDPP1(?:;|$)/.test(value);

/** The single SDPP key record among the TXT values of a selector. */
export function keyCandidate(txt: readonly string[]): KeyRecord {
  const candidates = txt.filter(isKeyCandidate);
  if (!candidates.length) throw new DiscoveryError('No SDPP key record');
  if (candidates.length > 1) throw new DiscoveryError('Multiple SDPP key records (ambiguous)');
  const record = parseKeyRecord(candidates[0]);
  if (!record) throw new DiscoveryError('Malformed SDPP key record');
  return record;
}

// --- Publisher HTTPS locations ----------------------------------------------------------------------------------

/** First 100 bits of the already-computed SHA-512 digest, not of its Base64 encoding. */
export function keyFileStem(ph: string): string {
  if (typeof ph !== 'string' || ph.length !== 88) throw new FormatError('Expected a full SHA-512 key fingerprint');
  const bytes = from64(ph);
  if (bytes.length !== 64) throw new FormatError('Expected a full SHA-512 key fingerprint');
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  let stem = '';
  for (let bit = 0; bit < 100; bit += 5) {
    if (bit && bit % 20 === 0) stem += '-';
    const i = bit >> 3;
    stem += alphabet[(((bytes[i] << 8) | bytes[i + 1]) >> (11 - bit % 8)) & 31];
  }
  return stem;
}

export function httpsKeyUrl(domain: string, selector: string, ph: string) {
  owner(domain, selector);
  return `https://${domain}/.well-known/sdpp/${keyFileStem(ph)}.json`;
}

export function httpsRecordLine(domain: string, selector: string, dnsLine: string, publicKey?: Uint8Array): string {
  owner(domain, selector);
  const key = parseKeyRecord(dnsLine);
  if (!key) throw new FormatError('Malformed DNS key record');
  const prefix = `{"v":"SDPP1","d":"${domain}","s":"${selector}","a":"${key.algorithm}"`;
  if (key.revoked) {
    if (publicKey !== undefined) throw new FormatError('A revocation cannot contain a public key');
    return `${prefix},"ph":""}`;
  }
  if (!(publicKey instanceof Uint8Array) || publicKeyAlgorithm(publicKey) !== key.algorithm) {
    throw new FormatError('Expected the matching ML-DSA public key');
  }
  if (fingerprint(publicKey) !== key.fingerprint) throw new FormatError('Public key hash mismatch');
  const cutoff = key.notAfter === null ? '' : `,"na":${key.notAfter}`;
  return `${prefix},"p":"${base64(publicKey)}","ph":"${key.fingerprint}"${cutoff}}`;
}

// Exact ASCII grammar: parsing as ordinary JSON would lose duplicate members, escapes and number spelling.
const publicFilePattern = /^\{"v":"SDPP1","d":"([a-z0-9.-]+)","s":"([a-z0-9-]+)","a":"([a-z][a-z0-9-]{0,31})",(?:"ph":""|"p":"([A-Za-z0-9+/]+={0,2})","ph":"([A-Za-z0-9+/]{86}==)"(?:,"na":(0|[1-9][0-9]{0,11}))?)\}$/;

export function parseHttpsRecord(line: string) {
  if (typeof line !== 'string' || line.length >= MAX_HTTPS_LINE) return;
  const fields = publicFilePattern.exec(line);
  if (!fields) return;
  const [, domain, selector, algorithm, encoded, ph = '', cutoff] = fields;
  const dns = parseKeyRecord(`v=SDPP1; a=${algorithm}; ph=${ph}${cutoff === undefined ? '' : `; na=${cutoff}`}`);
  if (!dns) return;
  let publicKey: Uint8Array | undefined;
  try {
    owner(domain, selector);
    if (!dns.revoked) {
      publicKey = from64(encoded);
      const spec = algorithmSpec(algorithm);
      // Retain well-formed unknown algorithms for conflict detection, never for authorization.
      if (!publicKey.length || (spec && spec.publicKeyLength !== publicKey.length) || fingerprint(publicKey) !== ph) return;
    }
  } catch (error) {
    if (error instanceof FormatError) return;
    throw error;
  }
  return { ...dns, domain, selector, line, dnsLine: dns.line, publicKey };
}

export function parseHttpsBody(body: string) {
  if (body.length <= MAX_HTTPS_LINE && body.endsWith('\n')) return parseHttpsRecord(body.slice(0, -1));
}

/** Active, supported records only, for preparing a publication from pasted JSON. */
export function parsePublicKeyLine(line: string) {
  const record = parseHttpsRecord(line);
  if (!record?.publicKey) throw new FormatError('Malformed public key file or revocation');
  const spec = algorithmSpec(record.algorithm);
  if (!spec) throw new FormatError('Unsupported public key algorithm');
  return { ...record, algorithm: spec.name, publicKey: record.publicKey };
}

export interface PublicFileContext {
  domain: string;
  selector: string;
  algorithm: string;
  fingerprint: string;
  /** Only supply this for a publication path, never a local download name. */
  filename?: string;
}

export type Publication = Omit<PublicFileContext, 'filename'> & { notAfter?: number | null };

/** Check both filename ownership and selector lifetime before allocating a publication. */
export class PublicationIndex {
  private readonly slots = new Map<string, string>();
  private readonly owners = new Map<string, string>();
  private readonly cutoffs = new Map<string, number | null>();

  check(file: Publication, reserve = false) {
    const { domain, selector, fingerprint: ph, algorithm, notAfter } = file;
    const name = owner(domain, selector);
    if (!ph) throw new FormatError('A revocation needs the original fingerprint to locate the publication.');
    const slot = `${domain}/${keyFileStem(ph)}`;
    const identity = `${name}:${algorithm}:${ph}`;
    if (this.slots.has(slot) && this.slots.get(slot) !== identity) {
      throw new FormatError('Conflicting record: this filename is allocated to a different selector or key. Do not overwrite it.');
    }
    if (this.owners.has(name) && this.owners.get(name) !== identity) {
      throw new FormatError('Conflicting record: this selector is allocated to a different key. Choose a fresh selector.');
    }
    if (notAfter !== undefined && this.cutoffs.has(slot) && this.cutoffs.get(slot) !== notAfter) {
      throw new FormatError('Conflicting retirement cutoffs at the same publication URL.');
    }
    if (reserve) {
      this.slots.set(slot, identity);
      this.owners.set(name, identity);
      if (notAfter !== undefined) this.cutoffs.set(slot, notAfter);
    }
  }
}

/** Compare a direct HTTPS body with an independently derived identity; never infer the owner from the response. */
export function httpsRecordProblem(body: Uint8Array, domain: string, selector: string, key: KeyRecord): string | undefined {
  if (body.length > MAX_HTTPS_LINE) return 'Malformed public record';
  const record = parseHttpsBody(octets(body));
  if (!record) return 'Malformed public record';
  if (record.domain !== domain) return 'Domain mismatch';
  if (record.selector !== selector) return 'Selector mismatch';
  if (record.algorithm !== key.algorithm || !algorithmSpec(record.algorithm)) return 'Algorithm mismatch';
  if (record.fingerprint !== key.fingerprint) return 'Key hash mismatch';
  if (record.notAfter !== key.notAfter) return 'Retirement mismatch';
}

/** Structural inspection only. A file cannot authorize its own declared identity. */
export function inspectPublicFile(bytes: Uint8Array, expected?: PublicFileContext) {
  if (bytes.length > MAX_HTTPS_LINE) throw new FormatError('Oversized public file');
  const file = parseHttpsBody(octets(bytes));
  if (!file) throw new FormatError('Malformed public record');
  const { domain, selector, algorithm, fingerprint: ph } = file;
  if (expected) {
    owner(expected.domain, expected.selector);
    keyFileStem(expected.fingerprint);
    if (domain !== expected.domain) throw new FormatError('Public file domain mismatch');
    if (selector !== expected.selector) throw new FormatError('Public file selector mismatch');
    if (algorithm !== expected.algorithm) throw new FormatError('Public file algorithm mismatch');
    if (ph !== expected.fingerprint) throw new FormatError('Public file key hash mismatch');
  }
  const filename = ph ? `${keyFileStem(ph)}.json` : null;
  if (expected?.filename !== undefined && expected.filename !== filename) throw new FormatError('Public filename mismatch');
  return { ...file, filename, url: filename ? `https://${domain}/.well-known/sdpp/${filename}` : null,
    authorized: false as const };
}

/** The one host a publisher HTTPS redirect may target: `www.<d>`, or `<d>` without a leading `www.` (≥ 2 labels left). */
export function alternateHost(domain: string): string | undefined {
  if (!domain.startsWith('www.')) return `www.${domain}`;
  const rest = domain.slice(4);
  return rest.split('.').length >= 2 ? rest : undefined;
}

/**
 * Whether a redirect from `httpsKeyUrl(domain, selector, ph)` may be followed: status 301, 302, 307 or 308 to the same
 * path on the alternate host, default port, no userinfo, query or fragment. A relative Location is resolved first.
 */
export function redirectAllowed(domain: string, selector: string, ph: string, status: number, location: string): boolean {
  return redirectAllowedTo(domain, new URL(httpsKeyUrl(domain, selector, ph)).pathname, status, location);
}

/** The redirect rule of redirectAllowed for a publisher path. */
export function redirectAllowedTo(domain: string, path: string, status: number, location: string): boolean {
  if (![301, 302, 307, 308].includes(status)) return false;
  const alternate = alternateHost(domain);
  // Printable ASCII only, and no characters that URL parsers treat differently or that introduce a query or fragment.
  if (!alternate || !/^[!-~]+$/.test(location) || /[\\?#]/.test(location)) return false;
  let url: URL;
  try { url = new URL(location, `https://${domain}${path}`); } catch { return false; }
  const authority = /^(?:https:)?\/\/([^/]*)/i.exec(location)?.[1];
  if (authority?.includes('@')) return false;
  return url.protocol === 'https:' && !url.username && !url.password && url.port === '' &&
    url.hostname === alternate && url.pathname === path;
}

// --- Verification -----------------------------------------------------------------------------------------------

export type Status = 'Verified (DNSSEC)' | 'Verified (DNS + HTTPS)' | 'Verified (DNS, 3 resolvers)' |
  'Verified (DNS + public record)' | 'Invalid' | 'Revoked' | 'Unable to verify' | 'Unsigned';
export type DnssecState = 'secure' | 'insecure' | 'indeterminate';
export type AuthorizationPath = 'dnssec' | 'dns+https' | 'dns' | 'dns+public-record';

export interface TimestampTrust {
  /** SHA-256 of the configured trust anchor's DER certificate, in lowercase hex. */
  anchorSha256: string;
  trustSource: 'built-in' | 'user-supplied';
  trustVersion: string | null;
}

export interface TimeProof extends TimestampTrust {
  /** genTime in Unix seconds (fraction discarded). */
  time: number;
  /** genTime in milliseconds, for ordering renewals. */
  exactTime: number;
  /** Exact TSTInfo.accuracy in milliseconds, or null when omitted by the TSA. */
  accuracyMs?: number | null;
  authority: string;
  /** Earliest certificate notAfter in the validated path (Unix seconds). */
  notAfter: number;
}
export interface TimestampValidateOptions {
  /**
   * Historical evaluation time (ms since epoch) supplied ONLY from the genTime of an outer
   * passing covering renewal token (RFC 4998 §5.3). Undefined means current policy.
   */
  policyTime?: number;
}
/** Validates one token whose imprint must be SHA-512(target); throws ImprintMismatch or another EvidenceError. */
export type TimestampValidator = (
  token: Uint8Array,
  target: Uint8Array,
  options?: TimestampValidateOptions,
) => Promise<TimeProof>;

export interface TimeEvidence {
  status: 'absent' | 'not checked' | 'untrusted' | 'trusted';
  tokens: number;
  /** Accepted tokens in wire order, numbered from one. */
  proofs: (TimestampTrust & { token: number; renewal: boolean; time: number; authority: string })[];
  trustedTime: number | null;
  authority: string | null;
  renewedTime: number | null;
  renewedAuthority: string | null;
  renewBefore: number | null;
  chains?: { direct: number; authority: string; renewed: number | null; renewedAuthority: string | null }[];
  /** Exact TSTInfo.accuracy in ms of the earliest passing direct token, or null when omitted. */
  accuracyMs?: number | null;
  /** Whether the reported direct token binds the bare signature ('bare') or the archival DNSSEC imprint ('joint'). */
  imprint?: 'bare' | 'joint' | null;
  warnings: string[];
}

export interface ArchiveEvidence {
  /** Joint timestamp chains selected by the archival TSA policy, not the DNS root. */
  proofs: TimeEvidence['proofs'];
  status: 'absent' | 'not checked' | 'verified' | 'revoked' | 'unverified';
  reason: string;
  attestedTime: number | null;
  /** Latest upper bound among the selected joint timestamps, in Unix milliseconds. */
  existedByMs: number | null;
  accuracyMs: number | null;
  authority: string | null;
  renewedTime: number | null;
  renewedAuthority: string | null;
  chainDepth: number | null;
  cnameHops: number | null;
  algorithmsUsed: string[];
  rootAnchorId: string | null;
  /** False in explicit offline archive-only mode or when live DNS lookup did not complete cleanly. */
  revocationChecked: boolean;
  warnings: string[];
}

export interface Result extends Partial<Assessment> {
  /** From the enclosed key after local signature validation, not an assertion of DNS ownership. */
  keyFingerprint?: string;
  resolvers?: readonly string[];
  publisherConsentRequired?: boolean;
  status: Status;
  reason: string;
  domain: string | null;
  selector: string | null;
  algorithm: string | null;
  time: number | null;
  timeEvidence: TimeEvidence | null;
  /** Optional archived DNSSEC chain + joint RFC 3161 evidence, always reported separately from live verification. */
  archiveEvidence?: ArchiveEvidence | null;
  /** The key-authorization path that produced a Verified or Revoked result. */
  path?: AuthorizationPath;
  /** Key retirement cutoff (`na=<unix>`) from the live key record when present. */
  keyNotAfter?: number | null;
}
export interface Report { binding: string; records: Result[]; keyLookups: number; httpsLookups: number }
export interface Answer { txt: readonly string[]; state: DnssecState; resolvers?: readonly string[]; problem?: string }
export type Resolver = (name: string) => Promise<Answer>;
/** Fetch the publisher's canonical JSON record using the full expected fingerprint. */
export type Confirm = (domain: string, selector: string, ph: string) => Promise<Uint8Array>;

export interface VerifyOptions {
  /** Binding identifier F (default `detached`). */
  binding?: string;
  /** Required in online mode; unused when `offlineArchiveOnly` is true. */
  resolve?: Resolver;
  /** Supplying a callback explicitly permits publisher contact for an unsigned delegation. */
  confirm?: Confirm;
  confirmDomain?: string;
  witness?: WitnessOptions | false;
  onAgreement?: (domain: string, selector: string) => void;
  /** Omit to leave timestamps unchecked. */
  validateTimestamp?: TimestampValidator;
  /** Optional separate validator/trust-anchor policy for archival DNSSEC joint timestamps. Defaults to `validateTimestamp`. */
  validateArchiveTimestamp?: TimestampValidator;
  /** Local policy: accepted algorithm names (default: all supported). */
  algorithms?: readonly string[];
  /**
   * Explicit opt-in offline archive-only mode: performs ZERO live DNS or HTTPS lookups,
   * validates signature + RFC 3161 timestamps + archived DNSSEC chain locally, and marks
   * `archiveEvidence.revocationChecked = false` with an explicit warning.
   */
  offlineArchiveOnly?: boolean;
  /** Pinned DNS Root Zone trust anchors (RFC 9718). Defaults to official IANA Root KSK anchors. */
  archiveRootAnchors?: readonly RootTrustAnchor[];
  /** Uppercase hex DS digests of distrusted root trust anchors. */
  distrustedRootDigests?: readonly string[];
  /**
   * Optional maximum uncertainty bound (in ms) for TSAs that omit `TSTInfo.accuracy`.
   * Default is null (fail closed on `na=` retirement cutoffs and archived DNSSEC RRSIG windows).
   */
  unknownAccuracyMs?: number | null;
  /** Minimum number of distinct passing TSAs required for `na=` cutoffs and archived DNSSEC validation (default 1). */
  minArchiveTsas?: number;
  /** Minimum RSA modulus bits allowed in archived DNSSEC signatures (default 1024). */
  archiveMinRsaBits?: number;
}

export function fileResult(status: Status, reason: string): Result {
  return { status, reason, domain: null, selector: null, algorithm: null, time: null, timeEvidence: null };
}

export function fileReport(binding: string, status: Status, reason: string): Report {
  return { binding, records: [fileResult(status, reason)], keyLookups: 0, httpsLookups: 0 };
}

function emptyEvidence(tokens: number, status: TimeEvidence['status']): TimeEvidence {
  return { status, tokens, proofs: [], trustedTime: null, authority: null, renewedTime: null, renewedAuthority: null, renewBefore: null, warnings: [] };
}

function emptyArchiveEvidence(status: ArchiveEvidence['status'], reason: string, revocationChecked: boolean): ArchiveEvidence {
  return {
    status, reason, attestedTime: null, existedByMs: null, accuracyMs: null, authority: null, proofs: [],
    renewedTime: null, renewedAuthority: null, chainDepth: null, cnameHops: null,
    algorithmsUsed: [], rootAnchorId: null, revocationChecked, warnings: [],
  };
}

interface PassingChain {
  proofs: TimeEvidence['proofs'];
  kind: 'bare' | 'joint';
  direct: TimeProof;
  renewed: TimeProof | null;
  latest: TimeProof;
}

interface TimeCheckInternal {
  evidence: TimeEvidence;
  chains: PassingChain[];
}

function decodeDnsArchive(record: SdppRecord): { bytes?: Uint8Array; error?: string } {
  if (record.dns === null) return {};
  try {
    const bytes = from64(record.dns);
    if (bytes.length > MAX_DNS_ARCHIVE_BYTES) {
      return { error: `Archived DNSSEC evidence exceeds ${MAX_DNS_ARCHIVE_BYTES} decoded octets` };
    }
    return { bytes };
  } catch (error) {
    return { error: `Malformed archived DNSSEC evidence: ${error instanceof Error ? error.message : String(error)}` };
  }
}

/**
 * Evaluates the record's `tst` fields in order with RFC 4998 §5.3 historical-policy chain renewal,
 * bare and joint archival imprints, and strict per-branch tracking (no cross-branch mixing).
 */
async function checkTimeInternal(
  record: SdppRecord,
  validate: TimestampValidator | undefined,
  binding: string,
  rawDns?: Uint8Array,
): Promise<TimeCheckInternal> {
  const count = record.tokens.length;
  if (!count) return { evidence: emptyEvidence(0, 'absent'), chains: [] };
  if (!validate) return { evidence: emptyEvidence(count, 'not checked'), chains: [] };
  const evidence = emptyEvidence(count, 'untrusted');

  const bareTarget = record.signature;
  const jointTarget = rawDns ? archivalImprintInput(signingInput(record.unsigned, binding), record.signature, rawDns) : null;

  type SlotKind = 'invalid' | 'bare' | 'joint' | 'renewal' | 'mismatch';
  interface Slot {
    index: number;
    raw?: Uint8Array;
    kind: SlotKind;
    target?: Uint8Array;
    proof?: TimeProof;
    error?: Error;
  }

  const slots: Slot[] = [];
  for (const [index, text] of record.tokens.entries()) {
    let raw: Uint8Array;
    try {
      raw = from64(text);
    } catch (error) {
      if (!(error instanceof FormatError)) throw error;
      slots.push({ index, kind: 'invalid', error });
      continue;
    }

    const candidates: { kind: 'bare' | 'joint' | 'renewal'; target: Uint8Array }[] = [
      { kind: 'bare', target: bareTarget },
    ];
    if (jointTarget) candidates.push({ kind: 'joint', target: jointTarget });
    const prevRaw = index > 0 ? slots[index - 1].raw : undefined;
    if (prevRaw) candidates.push({ kind: 'renewal', target: prevRaw });

    let matched: Slot | undefined;
    for (const cand of candidates) {
      try {
        const proof = await validate(raw, cand.target);
        matched = { index, raw, kind: cand.kind, target: cand.target, proof };
        break;
      } catch (error) {
        if (error instanceof ImprintMismatch) continue;
        if (!(error instanceof EvidenceError || error instanceof FormatError)) throw error;
        matched = { index, raw, kind: cand.kind, target: cand.target, error };
        break;
      }
    }
    if (!matched) {
      matched = {
        index,
        raw,
        kind: 'mismatch',
        error: new ImprintMismatch(index ? 'imprint matches neither the signature nor the preceding token' : 'imprint does not match the signature'),
      };
    }
    slots.push(matched);
  }

  const chains: PassingChain[] = [];
  let i = 0;
  while (i < slots.length) {
    const start = slots[i];
    if (start.kind !== 'bare' && start.kind !== 'joint') {
      const n = start.index + 1;
      if (start.kind === 'renewal') {
        evidence.warnings.push(`Timestamp ${n}: ${start.error ? start.error.message : 'renews a token that did not pass'}`);
      } else {
        evidence.warnings.push(`Timestamp ${n}: ${start.error?.message ?? 'invalid timestamp token'}`);
      }
      i++;
      continue;
    }

    // Collect contiguous chain [i .. end]: one direct (bare/joint) token followed by consecutive renewals.
    let end = i;
    while (end + 1 < slots.length && slots[end + 1].kind === 'renewal') end++;

    // Find the rightmost valid chain prefix [i .. top] where `top` passes under current policy
    // and every inner token `m` passes at policyTime = proof[m + 1].exactTime (RFC 4998 §5.3)
    // with non-decreasing genTime (proof[m].exactTime <= proof[m + 1].exactTime).
    let bestTop = -1;
    let bestProofs: TimeProof[] | undefined;

    for (let top = end; top >= i; top--) {
      const topSlot = slots[top];
      if (!topSlot.proof) continue;
      const candidateProofs = new Array<TimeProof>(top - i + 1);
      candidateProofs[top - i] = topSlot.proof;
      let valid = true;

      for (let m = top - 1; m >= i; m--) {
        const slot = slots[m];
        const covering = candidateProofs[m + 1 - i];
        let innerProof = slot.proof;
        if (!innerProof) {
          try {
            innerProof = await validate(slot.raw!, slot.target!, { policyTime: covering.exactTime });
          } catch (error) {
            if (!(error instanceof EvidenceError || error instanceof FormatError)) throw error;
            valid = false;
            break;
          }
        }
        if (innerProof.exactTime > covering.exactTime) {
          valid = false;
          break;
        }
        candidateProofs[m - i] = innerProof;
      }

      if (valid) {
        bestTop = top;
        bestProofs = candidateProofs;
        break;
      }
    }

    if (bestTop >= i && bestProofs) {
      const direct = bestProofs[0];
      const latest = bestProofs[bestProofs.length - 1];
      const renewed = bestProofs.length > 1 ? latest : null;
      const proofs = bestProofs.map(({ time, authority, anchorSha256, trustSource, trustVersion }, offset) => ({
        token: i + offset + 1, renewal: offset !== 0, time, authority, anchorSha256, trustSource, trustVersion,
      }));
      chains.push({ kind: start.kind, direct, renewed, latest, proofs });
      evidence.proofs.push(...proofs);

      // Emit warnings for any unaccepted trailing renewals in this chain.
      for (let k = bestTop + 1; k <= end; k++) {
        const slot = slots[k];
        const n = slot.index + 1;
        if (k === bestTop + 1 && slot.proof && slot.proof.exactTime < latest.exactTime) {
          evidence.warnings.push(`Timestamp ${n} renews timestamp ${n - 1} but has an earlier time; ignored`);
        } else if (slot.error) {
          evidence.warnings.push(`Timestamp ${n}: ${slot.error.message}`);
        } else {
          evidence.warnings.push(`Timestamp ${n}: renews a token that did not pass`);
        }
      }
    } else {
      // Whole chain failed.
      for (let k = i; k <= end; k++) {
        const slot = slots[k];
        const n = slot.index + 1;
        if (slot.error) {
          evidence.warnings.push(`Timestamp ${n}: ${slot.error.message}`);
        } else {
          evidence.warnings.push(`Timestamp ${n}: renews a token that did not pass`);
        }
      }
    }

    i = end + 1;
  }

  if (!chains.length) return { evidence, chains };

  // The earliest direct proof and the latest renewal need not be in the same chain.
  const renewed = chains.flatMap(c => c.renewed ? [c.renewed] : [])
    .sort((a, b) => b.exactTime - a.exactTime)[0];
  const latest = chains.reduce((a, b) => b.latest.exactTime >= a.latest.exactTime ? b : a);
  const primary = chains.reduce((a, b) => (b.direct.exactTime < a.direct.exactTime ? b : a));
  return {
    evidence: {
      ...evidence,
      status: 'trusted',
      trustedTime: primary.direct.time,
      authority: primary.direct.authority,
      renewedTime: renewed?.time ?? null,
      renewedAuthority: renewed?.authority ?? null,
      renewBefore: latest.latest.notAfter,
      ...(chains.length > 1 ? { chains: chains.map(c => ({ direct: c.direct.time, authority: c.direct.authority,
        renewed: c.renewed?.time ?? null, renewedAuthority: c.renewed?.authority ?? null })) } : {}),
      accuracyMs: primary.direct.accuracyMs ?? null,
      imprint: primary.kind,
    },
    chains,
  };
}

/** Evaluates the record's `tst` fields in order (direct bare/joint tokens and RFC 4998 §5.3 chained renewals). */
export async function checkTime(
  record: SdppRecord,
  validate?: TimestampValidator,
  binding = 'detached',
): Promise<TimeEvidence> {
  const { bytes } = decodeDnsArchive(record);
  const { evidence } = await checkTimeInternal(record, validate, binding, bytes);
  return evidence;
}

function isoUtc(unixSeconds: number): string {
  return new Date(unixSeconds * 1000).toISOString().replace('.000Z', 'Z');
}

/** Enforces a key record's `na=<unix>` retirement cutoff fail-closed against passing direct timestamp chains. */
function checkKeyNotAfter(
  notAfterSec: number,
  chains: readonly PassingChain[],
  unknownAccuracyMs: number | null,
  minTsas: number,
): { ok: true } | { ok: false; reason: string } {
  const cutoffIso = isoUtc(notAfterSec);
  if (!chains.length) {
    return {
      ok: false,
      reason: `Key record retired at ${cutoffIso} (na=${notAfterSec}); verification requires a trusted RFC 3161 timestamp before cutoff`,
    };
  }
  const cutoffMs = notAfterSec * 1000;
  let anyKnownAccuracy = false;
  let anyExceeded = false;
  const satisfiedAuthorities = new Set<string>();

  for (const chain of chains) {
    const acc = chain.direct.accuracyMs ?? unknownAccuracyMs;
    if (acc === null || acc === undefined) continue;
    anyKnownAccuracy = true;
    const tHigh = chain.direct.exactTime + acc;
    if (tHigh <= cutoffMs) {
      satisfiedAuthorities.add(chain.direct.authority);
    } else {
      anyExceeded = true;
    }
  }

  if (!anyKnownAccuracy) {
    return {
      ok: false,
      reason: `Key record retired at ${cutoffIso} (na=${notAfterSec}); the RFC 3161 timestamp omits accuracy (unknown uncertainty)`,
    };
  }
  if (satisfiedAuthorities.size >= minTsas) return { ok: true };
  if (anyExceeded && satisfiedAuthorities.size === 0) {
    return {
      ok: false,
      reason: `Key record retired at ${cutoffIso} (na=${notAfterSec}); trusted timestamp exceeds retirement cutoff`,
    };
  }
  return {
    ok: false,
    reason: `Key record retired at ${cutoffIso} (na=${notAfterSec}); requires at least ${minTsas} distinct TSA signers before cutoff`,
  };
}

/** Evaluates optional archived DNSSEC chain evidence (`dns=`) bound by a joint archival RFC 3161 timestamp. */
async function evaluateArchiveEvidence(
  record: SdppRecord,
  keyFingerprint: string,
  binding: string,
  rawDns: Uint8Array | undefined,
  dnsError: string | undefined,
  defaultChains: readonly PassingChain[],
  options: VerifyOptions,
  revocationChecked: boolean,
  archiveCache: Map<string, Promise<ArchiveChainResult>>,
  fileBudget: VerificationBudget,
): Promise<ArchiveEvidence> {
  if (record.dns === null) {
    return emptyArchiveEvidence('absent', 'No archived DNSSEC evidence in record', revocationChecked);
  }
  const validator = options.validateArchiveTimestamp ?? options.validateTimestamp;
  if (!validator) {
    return emptyArchiveEvidence(
      'not checked',
      'Archived DNSSEC evidence present, but no TSA trust anchors are configured to verify its joint timestamp',
      revocationChecked,
    );
  }
  if (dnsError || !rawDns) {
    return emptyArchiveEvidence('unverified', dnsError ?? 'Malformed archived DNSSEC evidence', revocationChecked);
  }

  const allChains = options.validateArchiveTimestamp
    ? (await checkTimeInternal(record, options.validateArchiveTimestamp, binding, rawDns)).chains
    : defaultChains;
  const jointChains = allChains.filter(c => c.kind === 'joint');
  if (!jointChains.length) {
    return emptyArchiveEvidence(
      'unverified',
      'Archived DNSSEC chain requires a valid joint archival RFC 3161 timestamp (bare signature timestamps do not bind dns=)',
      revocationChecked,
    );
  }

  const unknownAccuracyMs = options.unknownAccuracyMs ?? null;
  const minTsas = Math.max(1, options.minArchiveTsas ?? 1);

  interface TimedJoint {
    chain: PassingChain;
    accuracyMs: number;
    tLow: number;
    tHigh: number;
  }

  const timedJoints: TimedJoint[] = [];
  for (const chain of jointChains) {
    const acc = chain.direct.accuracyMs ?? unknownAccuracyMs;
    if (acc === null || acc === undefined) continue;
    timedJoints.push({
      chain,
      accuracyMs: acc,
      tLow: chain.direct.exactTime - acc,
      tHigh: chain.direct.exactTime + acc,
    });
  }

  if (!timedJoints.length) {
    return emptyArchiveEvidence(
      'unverified',
      'Joint RFC 3161 timestamp omits accuracy (unknown uncertainty); cannot verify archived DNSSEC RRSIG validity windows',
      revocationChecked,
    );
  }

  timedJoints.sort((a, b) => a.chain.direct.exactTime - b.chain.direct.exactTime);

  const signerCount = new Set(timedJoints.map(item => item.chain.direct.authority)).size;
  if (signerCount < minTsas) {
    return emptyArchiveEvidence(
      'unverified',
      `Archived DNSSEC evidence requires at least ${minTsas} distinct TSA signers with known accuracy (found ${signerCount})`,
      revocationChecked,
    );
  }

  // Build evaluation candidates: single-TSA tries each qualifying joint chain in earliest-time order;
  // multi-TSA tries every `minTsas`-sized combination of distinct authorities (at most C(4,2)=6 since MAX_TIMESTAMPS=4)
  // using the conservative envelope [min(tLow), max(tHigh)].
  const selected = minTsas === 1
    ? timedJoints.map(item => ({
      primary: item,
      tLow: item.tLow,
      tHigh: item.tHigh,
      authorities: [item.chain.direct.authority],
      proofs: item.chain.proofs,
    }))
    : (() => {
      const combos: { primary: TimedJoint; tLow: number; tHigh: number; authorities: string[]; proofs: TimeEvidence['proofs'] }[] = [];
      const pick = (start: number, chosen: TimedJoint[]) => {
        if (chosen.length === minTsas) {
          combos.push({
            primary: chosen[0],
            tLow: Math.min(...chosen.map(g => g.tLow)),
            tHigh: Math.max(...chosen.map(g => g.tHigh)),
            authorities: chosen.map(g => g.chain.direct.authority),
            proofs: chosen.flatMap(g => g.chain.proofs).sort((a, b) => a.token - b.token),
          });
          return;
        }
        for (let i = start; i <= timedJoints.length - (minTsas - chosen.length); i++) {
          const item = timedJoints[i];
          // An earlier token from this signer may fall outside the DNSSEC validity window.
          if (!chosen.some(other => other.chain.direct.authority === item.chain.direct.authority)) {
            pick(i + 1, [...chosen, item]);
          }
        }
      };
      pick(0, []);
      return combos;
    })();

  let lastFailureReason = 'Archived DNSSEC chain validation failed';
  for (const cand of selected) {
    const cacheKey = `${record.dns}\0${record.name}\0${cand.tLow}\0${cand.tHigh}`;
    let pending = archiveCache.get(cacheKey);
    if (!pending) {
      pending = validateDnssecArchiveChain(rawDns, record.name, cand.tLow, cand.tHigh, {
        rootAnchors: options.archiveRootAnchors ?? DEFAULT_ROOT_ANCHORS,
        distrustedRootDigests: options.distrustedRootDigests,
        minRsaBits: options.archiveMinRsaBits,
        fileBudget,
      });
      archiveCache.set(cacheKey, pending);
    }
    const chainRes = await pending;
    if (!chainRes.ok) {
      lastFailureReason = chainRes.reason;
      continue;
    }

    let key: KeyRecord;
    try {
      key = keyCandidate(chainRes.txtRecords);
    } catch (error) {
      lastFailureReason = `Archived DNSSEC TXT records invalid: ${error instanceof Error ? error.message : String(error)}`;
      continue;
    }

    const baseFields = {
      attestedTime: cand.primary.chain.direct.time,
      existedByMs: Math.ceil(cand.tHigh),
      proofs: cand.proofs,
      accuracyMs: cand.primary.accuracyMs,
      authority: cand.authorities.join(', '),
      renewedTime: cand.primary.chain.renewed?.time ?? null,
      renewedAuthority: cand.primary.chain.renewed?.authority ?? null,
      chainDepth: chainRes.chainDepth,
      cnameHops: chainRes.cnameHops,
      algorithmsUsed: chainRes.algorithmsUsed,
      rootAnchorId: chainRes.rootAnchorId,
      revocationChecked,
      warnings: [] as string[],
    };

    if (key.revoked) {
      return {
        ...baseFields,
        status: 'revoked',
        reason: 'Archived DNSSEC-authenticated key record revokes this selector (empty ph=)',
      };
    }
    if (key.algorithm !== record.algorithm) {
      lastFailureReason = `Archived key record algorithm ${key.algorithm} differs from the signature record's ${record.algorithm}`;
      continue;
    }
    if (key.fingerprint !== keyFingerprint) {
      lastFailureReason = 'Archived key record fingerprint (ph) does not match the enclosed public key';
      continue;
    }
    if (key.notAfter !== null && cand.tHigh > key.notAfter * 1000) {
      lastFailureReason = `Archived key record retired at ${isoUtc(key.notAfter)} (na=${key.notAfter}); joint timestamp exceeds retirement cutoff`;
      continue;
    }

    return {
      ...baseFields,
      status: 'verified',
      reason: 'Archived DNSSEC chain and joint RFC 3161 timestamp verified',
    };
  }

  return emptyArchiveEvidence('unverified', lastFailureReason, revocationChecked);
}

/**
 * The full verification procedure for one binding. `payload` is the sidecar or embedded record lines
 * (undefined when the file carries no signature).
 */
export async function verify(content: Uint8Array, payload: Uint8Array | undefined, options: VerifyOptions): Promise<Report> {
  const binding = options.binding ?? 'detached';
  if (payload === undefined) {
    return fileReport(binding, 'Unsigned', binding === 'detached' ? 'No detached signature supplied' : 'No embedded signature found');
  }
  let lines: string[];
  try { lines = splitLines(payload); } catch (error) {
    if (!(error instanceof FormatError)) throw error;
    return fileReport(binding, 'Invalid', error.message);
  }
  const policy = options.algorithms ?? ALGORITHMS;
  const unknownAccuracyMs = options.unknownAccuracyMs ?? null;
  const minTsas = Math.max(1, options.minArchiveTsas ?? 1);
  let hash: Uint8Array | undefined;
  const answers = new Map<string, Promise<Answer>>();
  const confirmations = new Map<string, Promise<Uint8Array>>();
  async function confirmKey(name: string, domain: string, selector: string, key: KeyRecord, confirm: Confirm) {
    const identity = `${name}:${key.fingerprint}`;
    let pending = confirmations.get(identity);
    if (!pending) {
      pending = Promise.resolve().then(() => confirm(domain, selector, key.fingerprint));
      confirmations.set(identity, pending);
    }
    let body: Uint8Array | undefined, failure = '';
    try { body = await pending; } catch (error) {
      failure = error instanceof Error ? error.message : String(error);
    }
    if (body === undefined) throw new DiscoveryError(`Publisher HTTPS confirmation failed: ${failure}`);
    const problem = httpsRecordProblem(body, domain, selector, key);
    if (problem) throw new DiscoveryError(`Publisher HTTPS record does not match DNS: ${problem.toLowerCase()}`);
  }
  const archiveCache = new Map<string, Promise<ArchiveChainResult>>();
  const archiveBudget: VerificationBudget = { used: 0, limit: MAX_ARCHIVE_VERIFICATIONS_PER_FILE };
  const records: Result[] = [];
  for (const line of lines) {
    let record: SdppRecord;
    try { record = parse(line); } catch (error) {
      if (error instanceof Unsupported) {
        const f = error.fields;
        records.push({ ...fileResult('Unable to verify', error.message),
          ...(f ? { domain: f.domain, selector: f.selector, algorithm: f.algorithm, time: f.time } : {}) });
        continue;
      }
      if (!(error instanceof FormatError)) throw error;
      records.push(fileResult('Invalid', error.message));
      continue;
    }
    const { domain, selector, name, algorithm } = record;
    let publisherConsentRequired = false;
    let keyFingerprint: string | undefined;
    let resolvers: readonly string[] | undefined;
    let assessment: Assessment | undefined;
    const result = (
      status: Status,
      reason: string,
      timeEvidence: TimeEvidence | null = null,
      path?: AuthorizationPath,
      archiveEvidence?: ArchiveEvidence | null,
      keyNotAfter?: number | null,
    ): Result => ({
      status, reason, domain, selector, algorithm, time: record.time, timeEvidence,
      ...(keyFingerprint ? { keyFingerprint } : {}),
      ...(resolvers ? { resolvers } : {}), ...assessment,
      ...(publisherConsentRequired ? { publisherConsentRequired } : {}),
      ...(archiveEvidence !== undefined ? { archiveEvidence } : {}),
      ...(path ? { path } : {}),
      ...(keyNotAfter !== undefined ? { keyNotAfter } : {}),
    });
    if (!policy.includes(algorithm)) {
      records.push(result('Unable to verify', `Algorithm ${algorithm} is refused by local policy`));
      continue;
    }
    hash ??= await digest(content);
    if (!equalBytes(hash, record.digest)) {
      records.push(result('Invalid', 'Content digest mismatch'));
      continue;
    }
    if (!verifySignature(record, binding)) {
      records.push(result('Invalid', 'Signature does not match the enclosed key'));
      continue;
    }
    keyFingerprint = fingerprint(record.publicKey);

    const decodedDns = decodeDnsArchive(record);
    const timeRes = await checkTimeInternal(record, options.validateTimestamp, binding, decodedDns.bytes);
    const time = timeRes.evidence;

    // Explicit opt-in offline archive-only mode: zero live DNS or HTTPS lookups.
    if (options.offlineArchiveOnly) {
      const archive = await evaluateArchiveEvidence(
        record, keyFingerprint, binding, decodedDns.bytes, decodedDns.error, timeRes.chains, options, false, archiveCache, archiveBudget,
      );
      archive.warnings.push('Offline archive-only mode: live DNS revocation was not checked');
      if (archive.status === 'revoked') {
        records.push(result('Revoked', archive.reason, time, undefined, archive));
      } else {
        const offlineReason = archive.status === 'verified'
          ? 'Offline archive-only mode (live DNS and revocation not checked); archived DNSSEC evidence verified'
          : archive.status === 'absent'
            ? 'Offline archive-only mode (live DNS not checked); record carries no archived DNSSEC evidence'
            : `Offline archive-only mode (live DNS not checked); ${archive.reason}`;
        records.push(result('Unable to verify', offlineReason, time, undefined, archive));
      }
      continue;
    }

    let path: AuthorizationPath | undefined;
    let liveStatus: Status;
    let liveReason: string;
    let liveRevocationChecked = false;
    let liveKeyNotAfter: number | null = null;
    try {
      if (!options.resolve) {
        throw new DiscoveryError('Live DNS resolver is required in online mode');
      }
      let pending = answers.get(name);
      if (!pending) {
        if (answers.size >= MAX_LOOKUPS) throw new DiscoveryError(`Lookup limit reached (${MAX_LOOKUPS} owner names per file)`);
        const resolveFn = options.resolve;
        pending = Promise.resolve().then(() => resolveFn(name));
        answers.set(name, pending);
      }
      let answer: Answer;
      try { answer = await pending; } catch (error) {
        if (error instanceof DiscoveryError) throw error;
        throw new DiscoveryError(`DNS lookup failed: ${error instanceof Error ? error.message : String(error)}`);
      }
      resolvers = answer.resolvers;
      if (answer.problem) throw new DiscoveryError(answer.problem);
      if (answer.state !== 'secure' && answer.state !== 'insecure') {
        throw new DiscoveryError('DNSSEC status not established (indeterminate); no publisher HTTPS lookup');
      }
      if (answer.state === 'secure' && !answer.txt.some(isKeyCandidate)) {
        // DNSSEC-authenticated NXDOMAIN/NODATA proves no live SDPP revocation tombstone is published.
        liveRevocationChecked = true;
      }
      const key = keyCandidate(answer.txt);
      liveKeyNotAfter = key.notAfter;
      if (!key.revoked) {
        if (key.algorithm !== algorithm) {
          throw new DiscoveryError(`Key record algorithm ${key.algorithm} differs from the signature record's ${algorithm}`);
        }
        if (key.fingerprint !== keyFingerprint) {
          throw new DiscoveryError('Key record fingerprint (ph) does not match the enclosed public key');
        }
      }
      if (answer.state === 'secure') {
        path = 'dnssec';
        liveRevocationChecked = true;
        if (key.revoked) throw new Revoked('DNSSEC-authenticated key record revokes this selector (empty ph=)');
        if (key.notAfter !== null) {
          const naCheck = checkKeyNotAfter(key.notAfter, timeRes.chains, unknownAccuracyMs, minTsas);
          if (!naCheck.ok) throw new DiscoveryError(naCheck.reason);
        }
        liveStatus = 'Verified (DNSSEC)';
        liveReason = 'Enclosed key matches the DNSSEC-authenticated key record';
      } else if (key.revoked) {
        path = 'dns';
        liveRevocationChecked = true;
        throw new Revoked('A resolver reports a revoked selector (empty ph=)');
      } else if (new Set(resolvers).size >= 3) {
        liveRevocationChecked = true;
        if (key.notAfter !== null) {
          const naCheck = checkKeyNotAfter(key.notAfter, timeRes.chains, unknownAccuracyMs, minTsas);
          if (!naCheck.ok) throw new DiscoveryError(naCheck.reason);
        }
        if (options.witness !== false) {
          options.onAgreement?.(domain, selector);
          assessment = await checkWitnesses(domain, selector, key.line,
            record.evidence.filter(f => f.name === 'wit').map(f => f.value), options.witness);
          if (assessment.conflict !== null) {
            throw new DiscoveryError(`Newest public key record differs from DNS at ${isoUtc(assessment.conflict)}`);
          }
        }
        if (assessment?.onRecordSince != null) {
          path = 'dns+public-record';
          liveStatus = 'Verified (DNS + public record)';
          liveReason = assessment.recent ? 'Three resolvers agree, but the captures that corroborate the key are recent'
            : 'Three resolvers agree and dated captures corroborate the key';
        } else if (options.confirm && (options.confirmDomain === undefined || options.confirmDomain === domain)) {
          path = 'dns+https';
          await confirmKey(name, domain, selector, key, options.confirm);
          liveStatus = 'Verified (DNS + HTTPS)';
          liveReason = 'Three resolvers agree and the HTTPS JSON record matches the signing identity and DNS';
        } else {
          path = 'dns';
          publisherConsentRequired = true;
          liveStatus = 'Verified (DNS, 3 resolvers)';
          liveReason = 'Three independent resolvers agree on the key record';
        }
      } else {
        throw new DiscoveryError('Fewer than three independent DNS answers; no publisher lookup');
      }
    } catch (error) {
      if (!(error instanceof DiscoveryError)) throw error;
      if (error instanceof Revoked) {
        liveStatus = 'Revoked';
        liveReason = error.message;
      } else {
        liveStatus = 'Unable to verify';
        liveReason = error.message;
        path = undefined;
      }
    }

    // Evaluate optional archived DNSSEC evidence without ever overriding live Revoked or silently
    // promoting live Unable to verify into Verified (DNSSEC) / Verified (DNS + HTTPS).
    const archive = record.dns !== null
      ? await evaluateArchiveEvidence(
        record, keyFingerprint, binding, decodedDns.bytes, decodedDns.error, timeRes.chains, options, liveRevocationChecked, archiveCache, archiveBudget,
      )
      : undefined;

    if (archive && archive.status === 'verified') {
      if (liveStatus === 'Revoked') {
        archive.warnings.push('Live DNS reports this selector as Revoked; live revocation overrides archived DNSSEC evidence');
      } else if (liveStatus === 'Unable to verify' && !liveRevocationChecked) {
        archive.warnings.push('Live key lookup did not succeed; current revocation status could not be confirmed');
      }
    }

    records.push(result(liveStatus, liveReason, time, path, archive, liveKeyNotAfter));
  }
  return { binding, records, keyLookups: answers.size, httpsLookups: confirmations.size };
}
