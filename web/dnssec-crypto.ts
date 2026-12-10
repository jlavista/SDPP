import { sha256, sha384 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';

export const DNSSEC_ALGORITHMS: Readonly<Record<number, string>> = {
  8: 'RSASHA256',
  10: 'RSASHA512',
  13: 'ECDSAP256SHA256',
  14: 'ECDSAP384SHA384',
  15: 'ED25519',
};

export const SUPPORTED_DS_DIGEST_TYPES = new Set([2, 4]); // SHA-256, SHA-384 (SHA-1 rejected)

function toBase64Url(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 0x8000) out += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(out).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** RFC 4034 Appendix B key tag over raw DNSKEY RDATA (flags || protocol || algorithm || pubkey). */
export function computeKeyTag(dnskeyRdata: Uint8Array): number {
  let tag = 0;
  for (let i = 0; i < dnskeyRdata.length; i++) tag += dnskeyRdata[i] << (i % 2 ? 0 : 8);
  return (tag + (tag >>> 16)) & 0xffff;
}

/** RFC 4034 Section 5.1.4 DS digest over canonical wire owner name concatenated with DNSKEY RDATA. */
export function computeDsDigest(
  ownerCanonicalWire: Uint8Array,
  dnskeyRdata: Uint8Array,
  digestType: number,
): Uint8Array | null {
  const input = concatBytes(ownerCanonicalWire, dnskeyRdata);
  if (digestType === 2) return sha256(input);
  if (digestType === 4) return sha384(input);
  return null;
}

/** RFC 1982 Section 3.2 32-bit serial comparison (a <= b). Undefined half-space (diff == 2^31) returns false. */
export function serialLeq(a: number, b: number): boolean {
  const ua = a >>> 0, ub = b >>> 0;
  if (ua === ub) return true;
  const diff = (ub - ua) >>> 0;
  return diff > 0 && diff < 0x80000000;
}

/**
 * Verifies a DNSSEC RRSIG signature against raw DNSKEY RDATA and canonical signed bytes.
 * Enforces protocol == 3, Zone Key flag (0x0100) set, REVOKE flag (0x0080) clear, key tag match,
 * and RFC 9904 / IANA permitted algorithms (8, 10, 13, 14, 15).
 */
export async function verifyDnssecSignature(
  dnskeyRdata: Uint8Array,
  sigAlgorithm: number,
  sigKeyTag: number,
  signature: Uint8Array,
  signedData: Uint8Array,
  minRsaBits = 1024,
): Promise<boolean> {
  if (dnskeyRdata.length < 5) return false;
  const flags = (dnskeyRdata[0] << 8) | dnskeyRdata[1];
  const protocol = dnskeyRdata[2];
  const keyAlgorithm = dnskeyRdata[3];
  if (protocol !== 3 || (flags & 0x0180) !== 0x0100 || keyAlgorithm !== sigAlgorithm) return false;
  if (computeKeyTag(dnskeyRdata) !== sigKeyTag) return false;

  const pub = dnskeyRdata.subarray(4);
  let cryptoKey: CryptoKey, algorithm: Algorithm | EcdsaParams;
  try {
    if (keyAlgorithm === 13 || keyAlgorithm === 14) {
      if (pub.length !== (keyAlgorithm === 13 ? 64 : 96) || signature.length !== pub.length) return false;
      cryptoKey = await crypto.subtle.importKey(
        'raw',
        Uint8Array.of(4, ...pub),
        { name: 'ECDSA', namedCurve: keyAlgorithm === 13 ? 'P-256' : 'P-384' },
        false,
        ['verify'],
      );
      algorithm = { name: 'ECDSA', hash: keyAlgorithm === 13 ? 'SHA-256' : 'SHA-384' };
    } else if (keyAlgorithm === 15) {
      if (pub.length !== 32 || signature.length !== 64) return false;
      cryptoKey = await crypto.subtle.importKey('raw', new Uint8Array(pub), { name: 'Ed25519' }, false, ['verify']);
      algorithm = { name: 'Ed25519' };
    } else if (keyAlgorithm === 8 || keyAlgorithm === 10) {
      if (pub.length < 3) return false;
      // RFC 3110 Section 2: 1-octet exponent length if nonzero, else 0x00 followed by 2-octet big-endian length.
      const eOffset = pub[0] === 0 ? 3 : 1;
      const eLen = pub[0] === 0 ? (pub[1] << 8) | pub[2] : pub[0];
      if (!eLen || eOffset + eLen >= pub.length) return false;
      const exponent = pub.subarray(eOffset, eOffset + eLen);
      const modulus = pub.subarray(eOffset + eLen);
      if (exponent[0] === 0 || modulus[0] === 0 || modulus.length > 512 || signature.length !== modulus.length) {
        return false;
      }
      const modBits = (modulus.length - 1) * 8 + (32 - Math.clz32(modulus[0]));
      if (modBits < minRsaBits) return false;
      algorithm = { name: 'RSASSA-PKCS1-v1_5' };
      cryptoKey = await crypto.subtle.importKey(
        'jwk',
        { kty: 'RSA', n: toBase64Url(modulus), e: toBase64Url(exponent) },
        { ...algorithm, hash: keyAlgorithm === 8 ? 'SHA-256' : 'SHA-512' },
        false,
        ['verify'],
      );
    } else {
      return false;
    }
    return await crypto.subtle.verify(algorithm, cryptoKey, new Uint8Array(signature), new Uint8Array(signedData));
  } catch (error) {
    if (error instanceof DOMException) return false; // Invalid or unsupported DNSKEY is not proof.
    throw error;
  }
}
