import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToNumberLE, equalBytes } from '@noble/curves/utils.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { isIdnHostname } from 'idn-hostname';

export const MAX_RECORD = 32768;
export const MAX_SIDECAR = 32 * (MAX_RECORD + 1);
export const utf8 = new TextEncoder();
export const keyPrefix = 'v=SDPP1; k=ed25519; p=';
const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const recordPattern = /^v=1; a=ed25519-sha256; d=([a-z0-9.-]+); s=([a-z0-9-]+); p=([A-Za-z0-9+/=]+); t=(0|[1-9][0-9]{0,11})(?:; u=([A-Za-z0-9_-]+))?; bh=([A-Za-z0-9+/=]+); b=([A-Za-z0-9+/=]+)$/;

export class FormatError extends Error {}
export class DiscoveryError extends Error {}
export class Revoked extends DiscoveryError {}
export class EvidenceError extends Error {}
class Unsupported extends Error {}

export function octets(bytes: Uint8Array): string {
  let text = '';
  for (let i = 0; i < bytes.length; i += 4096) text += String.fromCharCode(...bytes.subarray(i, i + 4096));
  return text;
}

export function base64(bytes: Uint8Array): string {
  return btoa(octets(bytes));
}

export function from64(value: string): Uint8Array {
  let text: string;
  try { text = atob(value); }
  catch (error) {
    if (error instanceof DOMException && error.name === 'InvalidCharacterError') throw new FormatError('Invalid Base64');
    throw error;
  }
  if (btoa(text) !== value) throw new FormatError('Noncanonical Base64');
  return Uint8Array.from(text, c => c.charCodeAt(0));
}

function fixed64(value: string, size: number) {
  const raw = from64(value);
  if (raw.length !== size) throw new FormatError('Wrong Base64 field length');
  return raw;
}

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

export function checkSource(encoded: string) {
  const padded = encoded.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(encoded.length / 4) * 4, '=');
  const uri = octets(from64(padded));
  const parts = /^https?:\/\/([^/?#]+)(\/[^?#]*)?(?:\?([^#]*))?(?:#(.*))?$/i.exec(uri);
  if (!parts || /[^A-Za-z0-9._~!$&'()*+,;=:@/?#%[\]-]/.test(uri) || /%(?![0-9a-f]{2})/i.test(uri) ||
      /[\[\]#]/.test(parts.slice(2).join(''))) throw new FormatError('Invalid HTTP(S) source URI');
  const host = /^(?:([A-Za-z0-9._~!$&'()*+,;=%-]+)|\[([^\]]+)\])(?::[0-9]*)?$/.exec(parts[1]);
  if (!host) throw new FormatError('Invalid source host or userinfo');
  if (host[2] && !/^v[0-9a-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+$/i.test(host[2])) {
    try { new URL(`http://[${host[2]}]/`); } catch { throw new FormatError('Invalid IPv6 source host'); }
  }
}

export function parse(line: string) {
  if (line.length > MAX_RECORD) throw new FormatError('Record exceeds 32768 octets');
  const version = /^v=([1-9][0-9]{0,3})(?:; [ -~]+)?$/.exec(line);
  if (!version || /[^ -~]/.test(line)) throw new FormatError('Malformed version envelope');
  if (version[1] !== '1') throw new Unsupported('Unsupported SDPP version');
  const [signed, ...tokens] = line.split('; tst=');
  const m = recordPattern.exec(signed);
  if (!m || tokens.some(value => !/^[!-:<-~]+$/.test(value))) throw new FormatError('Malformed SDPP record');
  const [, domain, selector, p, t, u, bh, b] = m;
  const name = owner(domain, selector);
  if (Number(t) > 253402300799) throw new FormatError('Timestamp out of range');
  if (u !== undefined) checkSource(u);
  const publicKey = fixed64(p, 32), digest = fixed64(bh, 32), signature = fixed64(b, 64);
  return { domain, selector, timestamp: Number(t), name, publicKey, digest, signature, unsigned: signed.slice(0, -b.length), tokens };
}

const Point = ed25519.Point;
export function canonicalPoint(bytes: Uint8Array) {
  if (bytes.length !== 32) return undefined;
  try { return Point.fromBytes(bytes, false); } catch { return undefined; }
}

export function strictVerify(key: Uint8Array, sig: Uint8Array, msg: Uint8Array): boolean {
  if (sig.length !== 64) return false;
  const a = canonicalPoint(key), r = canonicalPoint(sig.subarray(0, 32));
  const s = bytesToNumberLE(sig.subarray(32));
  if (!a || a.isSmallOrder() || !r || r.isSmallOrder() || s >= Point.Fn.ORDER) return false;
  const k = bytesToNumberLE(sha512(concatBytes(sig.subarray(0, 32), key, msg))) % Point.Fn.ORDER;
  // noble's high-level verify clears the cofactor even in strict decoding mode.
  return Point.BASE.multiplyUnsafe(s).equals(r.add(a.multiplyUnsafe(k)));
}

export function keyFromTxt(txt: readonly string[]) {
  const candidates = txt.filter(v => /^v=SDPP1(?:;|$)/.test(v));
  if (candidates.length !== 1) throw new DiscoveryError('Expected exactly one SDPP key record');
  const [text] = candidates;
  if (!text.startsWith(keyPrefix)) throw new DiscoveryError('Malformed DNS key record');
  if (text === keyPrefix) throw new Revoked('DNS explicitly revokes this selector (empty p=)');
  let key;
  try { key = fixed64(text.slice(keyPrefix.length), 32); } catch (error) {
    if (error instanceof FormatError) throw new DiscoveryError('Malformed DNS public key');
    throw error;
  }
  const point = canonicalPoint(key);
  if (!point || point.isSmallOrder()) throw new DiscoveryError('Invalid DNS public key');
  return key;
}

export function keyFromHttps(body: Uint8Array) {
  try { return fixed64(octets(body).replace(/\r?\n$/, ''), 32); } catch (error) {
    if (error instanceof FormatError) throw new DiscoveryError('Invalid publisher HTTPS public key');
    throw error;
  }
}

export type Status = 'Verified (DNSSEC)' | 'Verified (DNS + HTTPS)' | 'Invalid' | 'Revoked' | 'Unable to verify' | 'Unsigned';
export interface TimeProof { trusted_time: number; authority: string }
type TimeEvidence = { tokens: number } & ({ status: 'absent' | 'not checked' | 'untrusted' } | ({ status: 'trusted' } & TimeProof));
export type TimestampValidator = (token: Uint8Array, signature: Uint8Array) => Promise<TimeProof>;
export interface Result { status: Status; reason: string; domain?: string; selector?: string; timestamp?: number; time_evidence?: TimeEvidence }
export interface Report { records: Result[]; key_lookups: number; https_lookups: number }
export interface Answer { txt: readonly string[]; state: 'secure' | 'insecure' | 'indeterminate' }
export type Resolver = (name: string) => Promise<Answer>;
export type Confirm = (domain: string, selector: string) => Promise<Uint8Array>;

export function signingMessage(unsigned: string, binding = 'detached') {
  if (!/^[a-z][a-z0-9-]{0,31}$/.test(binding)) throw new Error('Invalid binding identifier');
  return sha256(utf8.encode(`SDPP1\0${binding}\0${unsigned}`));
}

export function detachedMessage(unsigned: string) {
  return signingMessage(unsigned, 'detached');
}

async function checkTime(record: ReturnType<typeof parse>, validate?: TimestampValidator): Promise<TimeEvidence> {
  const tokens = record.tokens.length;
  if (!tokens || !validate) return { status: tokens ? 'not checked' : 'absent', tokens };
  let best: TimeProof | undefined;
  for (const token of new Set(record.tokens)) {
    try {
      const proof = await validate(from64(token), record.signature);
      if (!best || proof.trusted_time < best.trusted_time) best = proof;
    } catch (error) {
      if (!(error instanceof FormatError || error instanceof EvidenceError)) throw error;
    }
  }
  return best ? { status: 'trusted', tokens, ...best } : { status: 'untrusted', tokens };
}

export async function verify(content: Uint8Array, sidecar: Uint8Array | undefined, resolve: Resolver, confirm: Confirm,
                             validateTimestamp?: TimestampValidator, binding = 'detached'): Promise<Report> {
  const single = (status: Status, reason: string): Report => ({ records: [{ status, reason }], key_lookups: 0, https_lookups: 0 });
  if (sidecar === undefined) return single('Unsigned', binding === 'detached' ? 'No detached signature supplied' : 'No embedded signature found');
  if (!sidecar.length || sidecar.length > MAX_SIDECAR || sidecar.at(-1) !== 10) return single('Invalid', 'Invalid detached framing');
  const lines = octets(sidecar.subarray(0, -1)).split('\n');
  if (lines.length > 32 || lines.some(s => !s.length || s.length > MAX_RECORD || /[^ -~]/.test(s))) {
    return single('Invalid', 'Invalid detached framing');
  }
  const hash = sha256(content);
  const answers = new Map<string, Promise<Answer>>();
  const confirmations = new Map<string, Promise<Uint8Array>>();
  const records: Result[] = [];
  for (const line of lines) {
    let record;
    try { record = parse(line); } catch (error) {
      if (!(error instanceof FormatError || error instanceof Unsupported)) throw error;
      records.push({ status: error instanceof Unsupported ? 'Unable to verify' : 'Invalid', reason: error.message });
      continue;
    }
    const { domain, selector, timestamp, name } = record;
    const meta: Pick<Result, 'domain' | 'selector' | 'timestamp' | 'time_evidence'> = { domain, selector, timestamp };
    if (!equalBytes(hash, record.digest)) {
      records.push({ ...meta, status: 'Invalid', reason: 'Content digest mismatch' });
      continue;
    }
    if (!strictVerify(record.publicKey, record.signature, signingMessage(record.unsigned, binding))) {
      records.push({ ...meta, status: 'Invalid', reason: 'Signature does not match the enclosed key' });
      continue;
    }
    meta.time_evidence = await checkTime(record, validateTimestamp);
    try {
      let pending = answers.get(name);
      if (!pending) {
        if (answers.size >= 8) throw new DiscoveryError('Lookup limit reached');
        pending = resolve(name);
        answers.set(name, pending);
      }
      const { txt, state } = await pending;
      if (state !== 'secure' && state !== 'insecure') throw new DiscoveryError('DNSSEC state is indeterminate; no publisher lookup');
      const key = keyFromTxt(txt);
      if (!equalBytes(key, record.publicKey)) throw new DiscoveryError('DNS key disagrees with the enclosed key');
      if (state === 'secure') {
        records.push({ ...meta, status: 'Verified (DNSSEC)', reason: 'Enclosed key matches DNSSEC-authenticated TXT' });
      } else {
        let published = confirmations.get(name);
        if (!published) { published = confirm(domain, selector); confirmations.set(name, published); }
        if (!equalBytes(key, await published)) throw new DiscoveryError('Publisher HTTPS key disagrees with DNS and the enclosed key');
        records.push({ ...meta, status: 'Verified (DNS + HTTPS)', reason: 'Enclosed key matches DNS TXT and publisher HTTPS' });
      }
    } catch (error) {
      if (!(error instanceof DiscoveryError)) throw error;
      records.push({ ...meta, status: error instanceof Revoked ? 'Revoked' : 'Unable to verify', reason: error.message });
    }
  }
  return { records, key_lookups: answers.size, https_lookups: confirmations.size };
}
