// ML-DSA private keys (libraries/API.md section 1): a key is an algorithm name plus the 32-byte FIPS 204 seed ξ.
// A key file is a label (the domain and selector it signs for) and one PEM block: PKCS#8 per RFC 9881 (seed or both
// form), optionally encrypted with PBES2 / PBKDF2 / AES-CBC (WebCrypto).
import { ALGORITHM_SPECS, ALGORITHMS, base64, DEFAULT_ALGORITHM, FormatError, from64, owner, type Algorithm } from './core';

export interface PrivateKey { algorithm: Algorithm; seed: Uint8Array }

/**
 * What a private key file says about itself while it is still locked. The label is not authenticated; only the
 * published key record proves that a key belongs to a domain and selector.
 */
export interface KeyLabel { domain: string; selector: string; encrypted: boolean }

/** An unlocked private key file: the key and the domain and selector it signs for. */
export interface KeyFile { domain: string; selector: string; key: PrivateKey }

/** Maximum size of a private key file in octets. */
export const MAX_KEY_FILE = 16384;

/** A key file that is not a supported, labeled ML-DSA private key. */
export class KeyFileError extends Error {}
/** A passphrase-protected key file without a passphrase (`needed` true) or with a wrong one (`needed` false). */
export class PassphraseError extends KeyFileError {
  constructor(message: string, readonly needed: boolean) { super(message); }
}

/** PBKDF2 iteration count for exported encrypted keys. */
export const KEY_ITERATIONS = 600000;

const OID = {
  pbes2: '1.2.840.113549.1.5.13',
  pbkdf2: '1.2.840.113549.1.5.12',
  hmacSha1: '1.2.840.113549.2.7',
  hmacSha256: '1.2.840.113549.2.9',
  aes128: '2.16.840.1.101.3.4.1.2',
  aes192: '2.16.840.1.101.3.4.1.22',
  aes256: '2.16.840.1.101.3.4.1.42',
};
const AES_KEY_BYTES: Record<string, number> = { [OID.aes128]: 16, [OID.aes192]: 24, [OID.aes256]: 32 };

// --- DER ---------------------------------------------------------------------------------------------------------

interface Tlv { tag: number; body: Uint8Array }

function readTlv(data: Uint8Array, offset: number): [Tlv, number] {
  if (offset + 2 > data.length) throw new KeyFileError('Truncated key file');
  const tag = data[offset];
  let len = data[offset + 1];
  let pos = offset + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 3 || pos + n > data.length) throw new KeyFileError('Unsupported DER length in key file');
    if (data[pos] === 0) throw new KeyFileError('Non-canonical DER length in key file');
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | data[pos + i];
    if (len < 0x80) throw new KeyFileError('Non-canonical DER length in key file');
    pos += n;
  }
  if (pos + len > data.length) throw new KeyFileError('Truncated key file');
  return [{ tag, body: data.subarray(pos, pos + len) }, pos + len];
}

function single(data: Uint8Array): Tlv {
  const [tlv, end] = readTlv(data, 0);
  if (end !== data.length) throw new KeyFileError('Trailing data in key file');
  return tlv;
}

function children(seq: Tlv): Tlv[] {
  if (seq.tag !== 0x30) throw new KeyFileError('Expected a DER SEQUENCE in key file');
  const out: Tlv[] = [];
  for (let pos = 0; pos < seq.body.length;) {
    const [item, next] = readTlv(seq.body, pos);
    out.push(item);
    pos = next;
  }
  return out;
}

function oid(t: Tlv | undefined): string {
  if (t?.tag !== 0x06 || !t.body.length) throw new KeyFileError('Expected an OID in key file');
  const parts = [Math.min(2, Math.floor(t.body[0] / 40)), t.body[0] - Math.min(2, Math.floor(t.body[0] / 40)) * 40];
  let value = 0;
  for (const byte of t.body.subarray(1)) {
    value = value * 128 + (byte & 0x7f);
    if (!(byte & 0x80)) { parts.push(value); value = 0; }
  }
  return parts.join('.');
}

function integer(t: Tlv | undefined): number {
  if (t?.tag !== 0x02 || !t.body.length || t.body.length > 6 || (t.body[0] & 0x80) ||
      (t.body.length > 1 && t.body[0] === 0 && !(t.body[1] & 0x80))) {
    throw new KeyFileError('Unsupported integer in key file');
  }
  return t.body.reduce((acc, b) => acc * 256 + b, 0);
}

function der(tag: number, ...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((n, p) => n + p.length, 0);
  const head = length < 0x80 ? [tag, length] : length < 0x100 ? [tag, 0x81, length] : [tag, 0x82, length >> 8, length & 255];
  const out = new Uint8Array(head.length + length);
  out.set(head);
  let at = head.length;
  for (const part of parts) { out.set(part, at); at += part.length; }
  return out;
}

function oidBytes(dotted: string): Uint8Array {
  const [a, b, ...rest] = dotted.split('.').map(Number);
  const out = [40 * a + b];
  for (const n of rest) {
    const groups = [n & 0x7f];
    for (let v = Math.floor(n / 128); v; v = Math.floor(v / 128)) groups.unshift((v & 0x7f) | 0x80);
    out.push(...groups);
  }
  return der(0x06, new Uint8Array(out));
}

function intBytes(n: number): Uint8Array {
  const bytes: number[] = [];
  for (let v = n; v; v = Math.floor(v / 256)) bytes.unshift(v & 255);
  if (!bytes.length || bytes[0] & 0x80) bytes.unshift(0);
  return der(0x02, new Uint8Array(bytes));
}

// --- PKCS#8 (RFC 9881) ---------------------------------------------------------------------------------------------

/** Seed-only PKCS#8: 30 34 02 01 00 30 0b 06 09 <id-ml-dsa> 04 22 80 20 <seed>. */
export function seedPkcs8(key: PrivateKey): Uint8Array {
  if (key.seed.length !== 32) throw new KeyFileError('An ML-DSA seed is 32 octets');
  return der(0x30, intBytes(0), der(0x30, oidBytes(ALGORITHM_SPECS[key.algorithm].oid)), der(0x04, der(0x80, key.seed)));
}

function fromPkcs8(bytes: Uint8Array): PrivateKey {
  const parts = children(single(bytes));
  if (parts.length < 3 || parts[0].tag !== 0x02 || parts[1].tag !== 0x30 || parts[2].tag !== 0x04) {
    throw new KeyFileError('Malformed PKCS#8 PrivateKeyInfo');
  }
  const v = integer(parts[0]);
  if (v !== 0 && v !== 1) throw new KeyFileError('Unsupported PKCS#8 version');
  const params = children(parts[1]);
  const name = ALGORITHMS.find(a => ALGORITHM_SPECS[a].oid === oid(params[0]));
  if (!name || params.length !== 1) throw new KeyFileError('The key file is not an ML-DSA-65 or ML-DSA-87 private key');

  let rest = parts.slice(3);
  if (rest.length && rest[0].tag === 0xa0) {
    for (let pos = 0; pos < rest[0].body.length;) {
      const [attr, next] = readTlv(rest[0].body, pos);
      if (attr.tag !== 0x30) throw new KeyFileError('Malformed PKCS#8 attributes');
      pos = next;
    }
    rest = rest.slice(1);
  }
  let pub: Uint8Array | undefined;
  if (rest.length && (rest[0].tag === 0x81 || rest[0].tag === 0xa1)) {
    if (v !== 1) throw new KeyFileError('A PKCS#8 public key requires version 2');
    let body = rest[0].body;
    if (rest[0].tag === 0xa1) {
      const bitString = single(body);
      if (bitString.tag !== 0x03) throw new KeyFileError('Malformed PKCS#8 public key');
      body = bitString.body;
    }
    if (!body.length || body[0] !== 0) throw new KeyFileError('Malformed PKCS#8 public key');
    pub = body.subarray(1);
    rest = rest.slice(1);
  }
  if (rest.length) throw new KeyFileError('Malformed PKCS#8 PrivateKeyInfo');

  const choice = single(parts[2].body);
  const spec = ALGORITHM_SPECS[name];
  let seedBytes: Uint8Array;
  let expandedBytes: Uint8Array | undefined;
  if (choice.tag === 0x80) {
    if (choice.body.length !== 32) throw new KeyFileError('An ML-DSA seed is 32 octets');
    seedBytes = choice.body;
  } else if (choice.tag === 0x04) {
    throw new KeyFileError('Expanded-only ML-DSA private keys are refused; export the key with its seed');
  } else {
    const [seed, expanded, extra] = children(choice);
    if (seed?.tag !== 0x04 || seed.body.length !== 32 || expanded?.tag !== 0x04 || extra) {
      throw new KeyFileError('Malformed ML-DSA private key (expected the seed or both form)');
    }
    seedBytes = seed.body;
    expandedBytes = expanded.body;
  }
  if (expandedBytes || pub) {
    const { secretKey, publicKey } = spec.dsa.keygen(seedBytes);
    if (expandedBytes && (expandedBytes.length !== secretKey.length || !expandedBytes.every((b, i) => b === secretKey[i]))) {
      throw new KeyFileError('The expanded ML-DSA key does not match its seed');
    }
    if (pub && (pub.length !== publicKey.length || !pub.every((b, i) => b === publicKey[i]))) {
      throw new KeyFileError('The PKCS#8 ML-DSA public key does not match the private key');
    }
  }
  return { algorithm: name, seed: seedBytes.slice() };
}

function pem(label: string, body: Uint8Array): string {
  return `-----BEGIN ${label}-----\n${base64(body).replace(/.{64}(?=.)/g, '$&\n')}\n-----END ${label}-----\n`;
}

function pemBody(text: string, label: string): Uint8Array | undefined {
  const m = new RegExp(`-----BEGIN ${label}-----([A-Za-z0-9+/=\\s]+?)-----END ${label}-----`).exec(text);
  if (!m) return undefined;
  try { return from64(m[1].replace(/\s+/g, '')); } catch { throw new KeyFileError('Invalid Base64 in PEM key file'); }
}

// --- PBES2 ---------------------------------------------------------------------------------------------------------

function subtle(): SubtleCrypto {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new KeyFileError('Encrypted keys need WebCrypto (a secure context)');
  return s;
}

async function pbkdf2Key(passphrase: string, salt: Uint8Array, iterations: number, hash: string, bytes: number, usage: KeyUsage) {
  const base = await subtle().importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return subtle().deriveKey({ name: 'PBKDF2', salt: salt.slice(), iterations, hash }, base,
    { name: 'AES-CBC', length: bytes * 8 }, false, [usage]);
}

/** Decrypts a PKCS#8 PBES2 (PBKDF2 + AES-CBC) EncryptedPrivateKeyInfo. */
async function decryptPbes2(bytes: Uint8Array, passphrase: string): Promise<Uint8Array> {
  const [alg, data, extra] = children(single(bytes));
  if (data?.tag !== 0x04 || extra) throw new KeyFileError('Malformed encrypted key file');
  const [algOid, params] = children(alg);
  if (oid(algOid) !== OID.pbes2) throw new KeyFileError('Only PBES2-encrypted keys are supported');
  const [kdf, enc] = children(params);
  const [kdfOid, kdfParams] = children(kdf);
  if (oid(kdfOid) !== OID.pbkdf2) throw new KeyFileError('Only PBKDF2 key derivation is supported');
  const kp = children(kdfParams);
  if (kp[0]?.tag !== 0x04) throw new KeyFileError('Unsupported PBKDF2 salt');
  const salt = kp[0].body, iterations = integer(kp[1]);
  let hash = 'SHA-1', keyLength: number | undefined;
  for (const item of kp.slice(2)) {
    if (item.tag === 0x02) keyLength = integer(item);
    else if (item.tag === 0x30) {
      const prf = oid(children(item)[0]);
      if (prf === OID.hmacSha256) hash = 'SHA-256';
      else if (prf !== OID.hmacSha1) throw new KeyFileError('Unsupported PBKDF2 hash in key file');
    } else throw new KeyFileError('Malformed PBKDF2 parameters');
  }
  const [encOid, ivTlv] = children(enc);
  const keyBytes = AES_KEY_BYTES[oid(encOid)];
  if (!keyBytes || ivTlv?.tag !== 0x04 || ivTlv.body.length !== 16) throw new KeyFileError('Only AES-CBC encrypted keys are supported');
  if (keyLength !== undefined && keyLength !== keyBytes) throw new KeyFileError('PBKDF2 key length does not match the cipher');
  if (iterations < 1 || iterations > 10_000_000) throw new KeyFileError('Unreasonable PBKDF2 iteration count');
  const aes = await pbkdf2Key(passphrase, salt, iterations, hash, keyBytes, 'decrypt');
  try {
    return new Uint8Array(await subtle().decrypt({ name: 'AES-CBC', iv: ivTlv.body.slice() }, aes, data.body.slice()));
  } catch {
    throw new PassphraseError('Wrong passphrase for this key file', false);
  }
}

async function encryptPbes2(plain: Uint8Array, passphrase: string): Promise<Uint8Array> {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(16));
  const aes = await pbkdf2Key(passphrase, salt, KEY_ITERATIONS, 'SHA-256', 32, 'encrypt');
  const encrypted = new Uint8Array(await subtle().encrypt({ name: 'AES-CBC', iv }, aes, plain.slice()));
  const prf = der(0x30, oidBytes(OID.hmacSha256), new Uint8Array([0x05, 0x00]));
  const kdf = der(0x30, oidBytes(OID.pbkdf2), der(0x30, der(0x04, salt), intBytes(KEY_ITERATIONS), prf));
  const scheme = der(0x30, oidBytes(OID.aes256), der(0x04, iv));
  return der(0x30, der(0x30, oidBytes(OID.pbes2), der(0x30, kdf, scheme)), der(0x04, encrypted));
}

// --- Public API ----------------------------------------------------------------------------------------------------

export function generateKey(algorithm: string = DEFAULT_ALGORITHM): PrivateKey {
  if (!ALGORITHMS.includes(algorithm as Algorithm)) throw new KeyFileError(`Unknown algorithm ${algorithm}`);
  return { algorithm: algorithm as Algorithm, seed: crypto.getRandomValues(new Uint8Array(32)) };
}

/** The raw ML-DSA public key of a private key. */
export function publicKeyOf(key: PrivateKey): Uint8Array {
  return ALGORITHM_SPECS[key.algorithm].dsa.keygen(key.seed).publicKey;
}

/**
 * The private key file for `loadKeyFile`: the domain and selector the key signs for, then seed-only PKCS#8 PEM; with a
 * passphrase, PBES2 / PBKDF2-HMAC-SHA256 (600,000 iterations) / AES-256-CBC.
 */
export async function exportPrivateKey(key: PrivateKey, domain: string, selector: string, passphrase?: string): Promise<string> {
  owner(domain, selector);
  const label = `SDPP-Domain: ${domain}\nSDPP-Selector: ${selector}\n\n`;
  const plain = seedPkcs8(key);
  if (passphrase === undefined || passphrase === null) return label + pem('PRIVATE KEY', plain);
  if (!passphrase) throw new KeyFileError('Empty passphrase');
  return label + pem('ENCRYPTED PRIVATE KEY', await encryptPbes2(plain, passphrase));
}

const KEY_LABEL = /^SDPP-Domain: ([^\n]*)\nSDPP-Selector: ([^\n]*)\n\n/;
const KEY_BLOCK = /^-----BEGIN ((?:ENCRYPTED )?PRIVATE KEY)-----\n(?:[A-Za-z0-9+/=]+\n)+-----END \1-----\n*$/;

/**
 * The domain and selector of a private key file, and whether it is encrypted. Needs no passphrase and does not check
 * the key itself. The file must be exactly two label lines, an empty line and one PEM private key.
 */
export function keyFileLabel(bytes: Uint8Array): KeyLabel {
  if (bytes.length > MAX_KEY_FILE) throw new KeyFileError(`The key file is larger than ${MAX_KEY_FILE} octets`);
  const text = new TextDecoder('latin1').decode(bytes).replace(/\r\n/g, '\n');
  const label = KEY_LABEL.exec(text);
  if (!label) {
    throw new KeyFileError('The key file must begin with the lines "SDPP-Domain: <domain>" and "SDPP-Selector: ' +
      '<selector>", then an empty line. They say what the key signs for');
  }
  const [, domain, selector] = label;
  try { owner(domain, selector); } catch (error) {
    if (!(error instanceof FormatError)) throw error;
    throw new KeyFileError(`The key file names an invalid domain or selector: ${error.message}`);
  }
  const block = KEY_BLOCK.exec(text.slice(label[0].length));
  if (!block) {
    throw new KeyFileError('After its SDPP-Domain and SDPP-Selector lines, the key file must contain one PEM private ' +
      'key and nothing else');
  }
  return { domain, selector, encrypted: block[1] !== 'PRIVATE KEY' };
}

/** Reads a labeled private key file. Label errors are reported before a missing passphrase. */
export async function loadKeyFile(bytes: Uint8Array, passphrase?: string): Promise<KeyFile> {
  const { domain, selector } = keyFileLabel(bytes);
  return { domain, selector, key: await loadPrivateKey(bytes, passphrase) };
}

/**
 * Loads a bare ML-DSA private key from a PEM `PRIVATE KEY` or `ENCRYPTED PRIVATE KEY`. It ignores the label of an SDPP
 * key file: `loadKeyFile` says which domain and selector the key signs for.
 */
export async function loadPrivateKey(bytes: Uint8Array, passphrase?: string): Promise<PrivateKey> {
  const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  const encrypted = pemBody(text, 'ENCRYPTED PRIVATE KEY');
  if (encrypted) {
    if (!passphrase) throw new PassphraseError('This key file is protected with a passphrase', true);
    const plain = await decryptPbes2(encrypted, passphrase);
    try { return fromPkcs8(plain); } catch (error) {
      // AES-CBC padding accepts about 1 in 256 wrong passphrases; the DER check catches them.
      if (error instanceof KeyFileError && !/ML-DSA/.test(error.message)) throw new PassphraseError('Wrong passphrase for this key file', false);
      throw error;
    }
  }
  const plain = pemBody(text, 'PRIVATE KEY');
  if (!plain) throw new KeyFileError('Expected an ML-DSA PEM key file (BEGIN PRIVATE KEY or BEGIN ENCRYPTED PRIVATE KEY)');
  return fromPkcs8(plain);
}
