import { from64 } from './core';

/** Thrown when a key file is passphrase-protected and no passphrase (or a wrong one) was supplied. */
export class PassphraseError extends Error {
  constructor(message: string, readonly needed: boolean) { super(message); }
}

const OID_AND_KEY_PREFIX = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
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

interface Tlv { tag: number; body: Uint8Array }

function readTlv(data: Uint8Array, offset: number): [Tlv, number] {
  if (offset + 2 > data.length) throw new Error('Truncated key file');
  const tag = data[offset];
  let len = data[offset + 1];
  let pos = offset + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 3 || pos + n > data.length) throw new Error('Unsupported DER length in key file');
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | data[pos + i];
    pos += n;
  }
  if (pos + len > data.length) throw new Error('Truncated key file');
  return [{ tag, body: data.subarray(pos, pos + len) }, pos + len];
}

function children(seq: Tlv): Tlv[] {
  if (seq.tag !== 0x30) throw new Error('Expected a DER SEQUENCE in key file');
  const out: Tlv[] = [];
  for (let pos = 0; pos < seq.body.length;) {
    const [item, next] = readTlv(seq.body, pos);
    out.push(item);
    pos = next;
  }
  return out;
}

function oid(t: Tlv): string {
  if (t.tag !== 0x06 || !t.body.length) throw new Error('Expected an OID in key file');
  const parts = [Math.floor(t.body[0] / 40), t.body[0] % 40];
  let value = 0;
  for (const byte of t.body.subarray(1)) {
    value = value * 128 + (byte & 0x7f);
    if (!(byte & 0x80)) { parts.push(value); value = 0; }
  }
  return parts.join('.');
}

function integer(t: Tlv): number {
  if (t.tag !== 0x02 || !t.body.length || t.body.length > 6) throw new Error('Unsupported integer in key file');
  return t.body.reduce((acc, b) => acc * 256 + b, 0);
}

function seedFromPkcs8(der: Uint8Array): Uint8Array {
  for (let i = 0; i <= der.length - OID_AND_KEY_PREFIX.length - 32; i++) {
    if (OID_AND_KEY_PREFIX.every((b, idx) => der[i + idx] === b) && der[0] === 0x30) {
      const start = i + OID_AND_KEY_PREFIX.length;
      return der.slice(start, start + 32);
    }
  }
  throw new Error('The key file is not an Ed25519 private key');
}

/** Decrypts a PKCS#8 PBES2 (PBKDF2 + AES-CBC) EncryptedPrivateKeyInfo with WebCrypto. */
async function decryptPbes2(der: Uint8Array, passphrase: string): Promise<Uint8Array> {
  const [top] = readTlv(der, 0);
  const [alg, data] = children(top);
  const [algOid, params] = children(alg);
  if (oid(algOid) !== OID.pbes2) throw new Error('Only PBES2-encrypted keys are supported (the format sdpp keygen writes)');
  const [kdf, enc] = children(params);
  const [kdfOid, kdfParams] = children(kdf);
  if (oid(kdfOid) !== OID.pbkdf2) throw new Error('Only PBKDF2 key derivation is supported');
  const kp = children(kdfParams);
  const salt = kp[0].body;
  const iterations = integer(kp[1]);
  let hash = 'SHA-1';
  for (const item of kp.slice(2)) {
    if (item.tag === 0x30) {
      const prf = oid(children(item)[0]);
      if (prf === OID.hmacSha256) hash = 'SHA-256';
      else if (prf !== OID.hmacSha1) throw new Error('Unsupported PBKDF2 hash in key file');
    }
  }
  const [encOid, ivTlv] = children(enc);
  const keyBytes = AES_KEY_BYTES[oid(encOid)];
  if (!keyBytes || ivTlv.tag !== 0x04 || ivTlv.body.length !== 16) throw new Error('Only AES-CBC encrypted keys are supported');
  if (iterations < 1 || iterations > 10_000_000) throw new Error('Unreasonable PBKDF2 iteration count');

  const subtle = globalThis.crypto.subtle;
  const base = await subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  const aes = await subtle.deriveKey(
    { name: 'PBKDF2', salt: new Uint8Array(salt), iterations, hash },
    base, { name: 'AES-CBC', length: keyBytes * 8 }, false, ['decrypt']);
  try {
    return new Uint8Array(await subtle.decrypt({ name: 'AES-CBC', iv: new Uint8Array(ivTlv.body) }, aes, new Uint8Array(data.body)));
  } catch {
    throw new PassphraseError('Wrong passphrase for this key file', true);
  }
}

export function isEncryptedKey(bytes: Uint8Array): boolean {
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes).includes('-----BEGIN ENCRYPTED PRIVATE KEY-----');
}

/**
 * Loads an Ed25519 private key seed from a 32-byte .seed file, an unencrypted PKCS#8 PEM,
 * or a passphrase-encrypted PKCS#8 PEM (PBES2/PBKDF2/AES-CBC, as written by `sdpp keygen`).
 */
export async function loadPrivateKey(bytes: Uint8Array, passphrase?: string): Promise<Uint8Array> {
  if (bytes.length === 32) return bytes.slice();
  const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  const encrypted = /-----BEGIN ENCRYPTED PRIVATE KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END ENCRYPTED PRIVATE KEY-----/.exec(text);
  if (encrypted) {
    if (!passphrase) throw new PassphraseError('This key file is protected with a passphrase', true);
    const der = await decryptPbes2(from64(encrypted[1].replace(/\s+/g, '')), passphrase);
    return seedFromPkcs8(der);
  }
  const plain = /-----BEGIN PRIVATE KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END PRIVATE KEY-----/.exec(text);
  if (!plain) throw new Error('Expected an Ed25519 key: a .pem file (BEGIN PRIVATE KEY or BEGIN ENCRYPTED PRIVATE KEY) or a 32-byte .seed file');
  return seedFromPkcs8(from64(plain[1].replace(/\s+/g, '')));
}

/** Guesses the selector from a key filename such as "press1.pem", "press1-private.pem" or "press1.seed". */
export function selectorFromKeyName(name: string): string | undefined {
  const stem = name.toLowerCase().replace(/\.(pem|seed|key)$/, '').replace(/[-_.]?(private|priv|key|secret)$/, '');
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(stem) ? stem : undefined;
}
