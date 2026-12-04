// SDPP version 1 core (draft-lavista-sdpp-00): record grammar, limits, ML-DSA signatures, key records and the
// verification procedure. Shared by the browser pages and the Node.js library (libraries/node).
import { sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { isIdnHostname } from 'idn-hostname';

export { sha512 };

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
export const MAX_TIMESTAMPS = 4;
export const MAX_RECORDS = 16;
/** All SDPP data of one file: record lines, line ends and binding framing. */
export const MAX_SDPP = 1048576;
export const MAX_SOURCE = 2048;
export const MAX_LOOKUPS = 16;
/** The publisher HTTPS key file: one key record line plus at most one LF or CRLF. */
export const MAX_HTTPS_LINE = 256;

// --- Errors and encodings --------------------------------------------------------------------------------------

/** Malformed record, framing or file structure (result `Invalid`). */
export class FormatError extends Error {}
/** Key discovery failed (result `Unable to verify`). */
export class DiscoveryError extends Error {}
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

/** `<selector>._sdpp.<domain>` after validating the signing domain and selector. */
export function owner(domain: string, selector: string) {
  const labels = domain.split('.');
  const name = `${selector}._sdpp.${domain}`;
  if (labels.length < 2 || ![selector, ...labels].every(s => label.test(s)) || name.length > 253 ||
      /^(?:[0-9]+|0x[0-9a-f]*)$/.test(labels.at(-1)!)) {
    throw new FormatError('Invalid signing domain or selector');
  }
  if (labels.some(s => s.startsWith('xn--'))) {
    try { isIdnHostname(domain); }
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
}

/** Parses one record line. Throws FormatError (Invalid) or Unsupported (Unable to verify, no lookup). */
export function parse(line: string): SdppRecord {
  if (line.length > MAX_LINE) throw new FormatError(`Record line exceeds ${MAX_LINE} octets`);
  const version = /^v=([1-9][0-9]{0,3})(?:; [ -~]+)?$/.exec(line);
  if (!version || /[^ -~]/.test(line)) throw new FormatError('Malformed version envelope');
  if (version[1] !== '1') throw new Unsupported('Unsupported SDPP version');
  const [signed, ...tokens] = line.split('; tst=');
  if (signed.length > MAX_SIGNED_PART) throw new FormatError(`Signed part exceeds ${MAX_SIGNED_PART} octets`);
  if (tokens.length > MAX_TIMESTAMPS) throw new FormatError(`More than ${MAX_TIMESTAMPS} tst fields`);
  const m = recordPattern.exec(signed);
  if (!m || tokens.some(value => !/^[!-:<-~]+$/.test(value))) throw new FormatError('Malformed SDPP record');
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
    unsigned: signed.slice(0, -b.length), tokens,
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

const keyRecordPattern = /^v=SDPP1; a=([a-z][a-z0-9-]{0,31}); ph=((?:[A-Za-z0-9+/]{86}==)?)$/;

export interface KeyRecord {
  /** The exact TXT value. */
  line: string;
  algorithm: string;
  /** The `ph` value ('' when revoked). */
  fingerprint: string;
  revoked: boolean;
}

/** `v=SDPP1; a=<algorithm>; ph=<Base64 SHA-512 of the key>`. */
export function keyRecordLine(algorithm: string, publicKey: Uint8Array): string {
  return `v=SDPP1; a=${algorithm}; ph=${fingerprint(publicKey)}`;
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
  if (m[2]) {
    try { from64(m[2]); } catch { return undefined; }
  }
  return { line, algorithm: m[1], fingerprint: m[2], revoked: !m[2] };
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

/** Whether a publisher HTTPS body is exactly `line`, optionally followed by one LF or CRLF (≤ 256 octets). */
export function httpsLineMatches(body: Uint8Array, line: string): boolean {
  if (body.length > MAX_HTTPS_LINE) return false;
  let text = octets(body);
  if (text.endsWith('\r\n')) text = text.slice(0, -2);
  else if (text.endsWith('\n')) text = text.slice(0, -1);
  return text === line;
}

// --- Publisher HTTPS locations ----------------------------------------------------------------------------------

/** Where an unsigned zone publishes the key record line again. */
export const httpsKeyUrl = (domain: string, selector: string) => `https://${domain}/.well-known/sdpp/${selector}.txt`;
/** The optional discovery file with the Base64 public key (verifiers never use it). */
export const publicKeyUrl = (domain: string, selector: string) => `https://${domain}/.well-known/sdpp/${selector}.pub`;

/** The one host a publisher HTTPS redirect may target: `www.<d>`, or `<d>` without a leading `www.` (≥ 2 labels left). */
export function alternateHost(domain: string): string | undefined {
  if (!domain.startsWith('www.')) return `www.${domain}`;
  const rest = domain.slice(4);
  return rest.split('.').length >= 2 ? rest : undefined;
}

/**
 * Whether a redirect from `httpsKeyUrl(domain, selector)` may be followed: status 301, 302, 307 or 308 to the same
 * path on the alternate host, default port, no userinfo, query or fragment. A relative Location is resolved first.
 */
export function redirectAllowed(domain: string, selector: string, status: number, location: string): boolean {
  if (![301, 302, 307, 308].includes(status)) return false;
  const alternate = alternateHost(domain);
  // Printable ASCII only, and no characters that URL parsers treat differently or that introduce a query or fragment.
  if (!alternate || !/^[!-~]+$/.test(location) || /[\\?#]/.test(location)) return false;
  let url: URL;
  try { url = new URL(location, httpsKeyUrl(domain, selector)); } catch { return false; }
  const authority = /^(?:https:)?\/\/([^/]*)/i.exec(location)?.[1];
  if (authority?.includes('@')) return false;
  return url.protocol === 'https:' && !url.username && !url.password && url.port === '' &&
    url.hostname === alternate && url.pathname === `/.well-known/sdpp/${selector}.txt`;
}

// --- Verification -----------------------------------------------------------------------------------------------

export type Status = 'Verified (DNSSEC)' | 'Verified (DNS + HTTPS)' | 'Invalid' | 'Revoked' | 'Unable to verify' | 'Unsigned';
export type DnssecState = 'secure' | 'insecure' | 'indeterminate';
export type AuthorizationPath = 'dnssec' | 'dns+https';

export interface TimeProof {
  /** genTime in Unix seconds (fraction discarded). */
  time: number;
  /** genTime in milliseconds, for ordering renewals. */
  exactTime: number;
  authority: string;
  /** Earliest certificate notAfter in the validated path (Unix seconds). */
  notAfter: number;
}
/** Validates one token whose imprint must be SHA-512(target); throws ImprintMismatch or another EvidenceError. */
export type TimestampValidator = (token: Uint8Array, target: Uint8Array) => Promise<TimeProof>;

export interface TimeEvidence {
  status: 'absent' | 'not checked' | 'untrusted' | 'trusted';
  tokens: number;
  trustedTime: number | null;
  authority: string | null;
  renewedTime: number | null;
  renewedAuthority: string | null;
  renewBefore: number | null;
  warnings: string[];
}

export interface Result {
  status: Status;
  reason: string;
  domain: string | null;
  selector: string | null;
  algorithm: string | null;
  time: number | null;
  timeEvidence: TimeEvidence | null;
  /** The key-authorization path that produced a Verified or Revoked result. */
  path?: AuthorizationPath;
}
export interface Report { binding: string; records: Result[]; keyLookups: number; httpsLookups: number }
export interface Answer { txt: readonly string[]; state: DnssecState }
export type Resolver = (name: string) => Promise<Answer>;
/** Returns the body served at https://<domain>/.well-known/sdpp/<selector>.txt (throws DiscoveryError on failure). */
export type Confirm = (domain: string, selector: string) => Promise<Uint8Array>;

export interface VerifyOptions {
  /** Binding identifier F (default `detached`). */
  binding?: string;
  resolve: Resolver;
  confirm: Confirm;
  /** Omit to leave timestamps unchecked. */
  validateTimestamp?: TimestampValidator;
  /** Local policy: accepted algorithm names (default: all supported). */
  algorithms?: readonly string[];
}

export function fileResult(status: Status, reason: string): Result {
  return { status, reason, domain: null, selector: null, algorithm: null, time: null, timeEvidence: null };
}

export function fileReport(binding: string, status: Status, reason: string): Report {
  return { binding, records: [fileResult(status, reason)], keyLookups: 0, httpsLookups: 0 };
}

function emptyEvidence(tokens: number, status: TimeEvidence['status']): TimeEvidence {
  return { status, tokens, trustedTime: null, authority: null, renewedTime: null, renewedAuthority: null, renewBefore: null, warnings: [] };
}

/** Evaluates the record's `tst` fields in order (direct tokens and chained renewals). */
export async function checkTime(record: SdppRecord, validate?: TimestampValidator): Promise<TimeEvidence> {
  const count = record.tokens.length;
  if (!count) return emptyEvidence(0, 'absent');
  if (!validate) return emptyEvidence(count, 'not checked');
  const evidence = emptyEvidence(count, 'untrusted');
  const passed: ({ kind: 'direct' | 'renewal'; index: number } & TimeProof | undefined)[] = [];
  let previous: Uint8Array | undefined;
  for (const [index, text] of record.tokens.entries()) {
    const n = index + 1;
    let token: Uint8Array | undefined;
    try {
      token = from64(text);
      let proof: TimeProof, kind: 'direct' | 'renewal' = 'direct';
      try {
        proof = await validate(token, record.signature);
      } catch (error) {
        if (!(error instanceof ImprintMismatch) || !previous) throw error;
        kind = 'renewal';
        proof = await validate(token, previous);
      }
      if (kind === 'renewal') {
        const covered = passed[index - 1];
        if (!covered) throw new EvidenceError('renews a token that did not pass');
        if (proof.exactTime < covered.exactTime) {
          evidence.warnings.push(`Timestamp ${n} renews timestamp ${n - 1} but has an earlier time; ignored`);
          passed.push(undefined);
          previous = token;
          continue;
        }
      }
      passed.push({ kind, index, ...proof });
    } catch (error) {
      if (!(error instanceof EvidenceError || error instanceof FormatError)) throw error;
      const reason = !(error instanceof ImprintMismatch) ? error.message
        : index ? 'imprint matches neither the signature nor the preceding token' : 'imprint does not match the signature';
      evidence.warnings.push(`Timestamp ${n}: ${reason}`);
      passed.push(undefined);
    }
    previous = token;
  }
  const good = passed.filter(p => p !== undefined);
  const direct = good.filter(p => p.kind === 'direct');
  if (!direct.length) return evidence;
  const original = direct.reduce((a, b) => (b.exactTime < a.exactTime ? b : a));
  const renewals = good.filter(p => p.kind === 'renewal');
  const renewed = renewals.length ? renewals.reduce((a, b) => (b.exactTime >= a.exactTime ? b : a)) : undefined;
  const latest = good.reduce((a, b) => (b.exactTime >= a.exactTime ? b : a));
  return {
    ...evidence, status: 'trusted', trustedTime: original.time, authority: original.authority,
    renewedTime: renewed?.time ?? null, renewedAuthority: renewed?.authority ?? null, renewBefore: latest.notAfter,
  };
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
  let hash: Uint8Array | undefined;
  const answers = new Map<string, Promise<Answer>>();
  const confirmations = new Map<string, Promise<Uint8Array>>();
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
    const result = (status: Status, reason: string, timeEvidence: TimeEvidence | null = null, path?: AuthorizationPath): Result =>
      ({ status, reason, domain, selector, algorithm, time: record.time, timeEvidence, ...(path ? { path } : {}) });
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
    const time = await checkTime(record, options.validateTimestamp);
    let path: AuthorizationPath | undefined;
    try {
      let pending = answers.get(name);
      if (!pending) {
        if (answers.size >= MAX_LOOKUPS) throw new DiscoveryError(`Lookup limit reached (${MAX_LOOKUPS} owner names per file)`);
        pending = Promise.resolve().then(() => options.resolve(name));
        answers.set(name, pending);
      }
      let answer: Answer;
      try { answer = await pending; } catch (error) {
        if (error instanceof DiscoveryError) throw error;
        throw new DiscoveryError(`DNS lookup failed: ${error instanceof Error ? error.message : String(error)}`);
      }
      if (answer.state !== 'secure' && answer.state !== 'insecure') {
        throw new DiscoveryError('DNSSEC status not established (indeterminate); no publisher HTTPS lookup');
      }
      const key = keyCandidate(answer.txt);
      if (!key.revoked) {
        if (key.algorithm !== algorithm) {
          throw new DiscoveryError(`Key record algorithm ${key.algorithm} differs from the signature record's ${algorithm}`);
        }
        if (key.fingerprint !== fingerprint(record.publicKey)) {
          throw new DiscoveryError('Key record fingerprint (ph) does not match the enclosed public key');
        }
      }
      if (answer.state === 'secure') {
        path = 'dnssec';
        if (key.revoked) throw new Revoked('DNSSEC-authenticated key record revokes this selector (empty ph=)');
        records.push(result('Verified (DNSSEC)', 'Enclosed key matches the DNSSEC-authenticated key record', time, 'dnssec'));
        continue;
      }
      path = 'dns+https';
      let published = confirmations.get(name);
      if (!published) {
        published = Promise.resolve().then(() => options.confirm(domain, selector));
        confirmations.set(name, published);
      }
      let body: Uint8Array | undefined, failure = '';
      try { body = await published; } catch (error) {
        failure = error instanceof Error ? error.message : String(error);
      }
      const identical = body !== undefined && httpsLineMatches(body, key.line);
      if (key.revoked) {
        if (identical) throw new Revoked('Key record revokes this selector (empty ph=) in DNS and at publisher HTTPS');
        throw new DiscoveryError('DNS revokes this selector, but revocation not confirmed by an identical publisher HTTPS line' +
          (failure ? ` (${failure})` : ''));
      }
      if (!identical) {
        throw new DiscoveryError(body === undefined ? `Publisher HTTPS confirmation failed: ${failure}`
          : 'Publisher HTTPS line is not byte-identical to the DNS key record');
      }
      records.push(result('Verified (DNS + HTTPS)', 'Enclosed key matches the DNS key record and the identical publisher HTTPS line',
        time, 'dns+https'));
    } catch (error) {
      if (!(error instanceof DiscoveryError)) throw error;
      records.push(error instanceof Revoked ? result('Revoked', error.message, time, path) : result('Unable to verify', error.message, time));
    }
  }
  return { binding, records, keyLookups: answers.size, httpsLookups: confirmations.size };
}
