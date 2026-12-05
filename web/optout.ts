import { answer, dnskey, name, rrsig, type DNSKeyData, type NSec3Answer, type Packet, type RRSigData } from '@leichtgewicht/dns-packet';
import { sha1 } from '@noble/hashes/legacy.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { base64 } from './core';

function base32hex(bytes: Uint8Array) {
  const alphabet = '0123456789abcdefghijklmnopqrstuv';
  let value = 0, bits = 0, out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { bits -= 5; out += alphabet[(value >>> bits) & 31]; }
  }
  return bits ? out + alphabet[(value << (5 - bits)) & 31] : out;
}

function covers(rr: NSec3Answer, zone: string, parent: string) {
  const data = rr.data, [start, ...labels] = rr.name.toLowerCase().split('.');
  if ((labels.join('.') || '.') !== parent || !/^[0-9a-v]{32}$/.test(start) || data.algorithm !== 1 ||
      data.flags !== 1 || data.iterations > 50 || data.nextDomain.length !== 20) return false;
  let hash = name.encode(zone);
  for (let i = 0; i <= data.iterations; i++) hash = sha1(concatBytes(hash, data.salt));
  const target = base32hex(hash), end = base32hex(data.nextDomain);
  return start < end ? start < target && target < end : target > start || target < end;
}

async function checkSignature(key: DNSKeyData, sig: RRSigData, data: Uint8Array) {
  if (key.algorithm !== sig.algorithm || (key.flags & 0x0180) !== 0x0100) return false;
  const rdata = dnskey.encode(key).subarray(2);
  let tag = 0;
  for (let i = 0; i < rdata.length; i++) tag += rdata[i] << (i % 2 ? 0 : 8);
  if (((tag + (tag >>> 16)) & 0xffff) !== sig.keyTag) return false;
  const pub = rdata.subarray(4);
  let cryptoKey: CryptoKey, algorithm: Algorithm | EcdsaParams;
  try {
    if (key.algorithm === 13 || key.algorithm === 14) {
      if (pub.length !== (key.algorithm === 13 ? 64 : 96) || sig.signature.length !== pub.length) return false;
      cryptoKey = await crypto.subtle.importKey('raw', Uint8Array.of(4, ...pub),
        { name: 'ECDSA', namedCurve: key.algorithm === 13 ? 'P-256' : 'P-384' }, false, ['verify']);
      algorithm = { name: 'ECDSA', hash: key.algorithm === 13 ? 'SHA-256' : 'SHA-384' };
    } else if (key.algorithm === 15) {
      if (pub.length !== 32 || sig.signature.length !== 64) return false;
      cryptoKey = await crypto.subtle.importKey('raw', new Uint8Array(pub), { name: 'Ed25519' }, false, ['verify']);
      algorithm = { name: 'Ed25519' };
    } else if (key.algorithm === 8 || key.algorithm === 10) {
      if (pub.length < 3) return false;
      // RFC 3110 section 2: 1-octet exponent length if non-zero, else 0x00 followed by a 2-octet big-endian length.
      const eOffset = pub[0] === 0 ? 3 : 1;
      const eLen = pub[0] === 0 ? (pub[1] << 8) | pub[2] : pub[0];
      if (!eLen || eOffset + eLen >= pub.length) return false;
      const exponent = pub.subarray(eOffset, eOffset + eLen);
      const modulus = pub.subarray(eOffset + eLen);
      if (exponent[0] === 0 || modulus[0] === 0 || modulus.length < 128 || modulus.length > 512 ||
          sig.signature.length !== modulus.length) return false;
      const url64 = (bytes: Uint8Array) => base64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
      algorithm = { name: 'RSASSA-PKCS1-v1_5' };
      cryptoKey = await crypto.subtle.importKey('jwk', { kty: 'RSA', n: url64(modulus), e: url64(exponent) },
        { ...algorithm, hash: key.algorithm === 8 ? 'SHA-256' : 'SHA-512' }, false, ['verify']);
    } else return false;
    return await crypto.subtle.verify(algorithm, cryptoKey, new Uint8Array(sig.signature), new Uint8Array(data));
  } catch (error) {
    if (error instanceof DOMException) return false; // Invalid or unsupported DNSKEY is not proof.
    throw error;
  }
}

// For a direct child, the authenticated parent DNSKEY establishes the enclosing
// name. A signed Opt-Out interval must cover the child (RFC 5155, sections 8–9).
export async function authenticatedOptOut(denial: Packet, zone: string, parent: string, keys: Packet) {
  if (!keys.flag_ad || (zone.split('.').slice(1).join('.') || '.') !== parent) return false;
  const rows = denial.authorities ?? [], now = Math.floor(Date.now() / 1000);
  for (const rr of rows) {
    if (rr.type !== 'NSEC3' || rr.class !== 'IN' || !covers(rr, zone, parent)) continue;
    const owner = rr.name.toLowerCase();
    // Only the singleton NSEC3 RRset profile is supported here.
    if (rows.filter(r => r.type === 'NSEC3' && r.class === 'IN' && r.name.toLowerCase() === owner).length !== 1) continue;
    for (const s of rows) {
      if (s.type !== 'RRSIG' || s.class !== 'IN' || s.name.toLowerCase() !== owner) continue;
      const sig = s.data;
      if (sig.typeCovered !== 'NSEC3' || sig.signersName.toLowerCase() !== parent ||
          sig.labels !== owner.split('.').length || sig.inception > now || sig.expiration < now) continue;
      // Canonical RRSIG prefix (without RDLENGTH or signature), then the RR
      // with canonical owner and original TTL, per RFC 4034 section 3.1.8.
      const data = concatBytes(rrsig.encode({ ...sig, signersName: parent, signature: new Uint8Array() }).subarray(2),
        answer.encode({ ...rr, name: owner, ttl: sig.originalTTL }));
      for (const k of keys.answers ?? []) {
        if (k.type === 'DNSKEY' && k.class === 'IN' && k.name.toLowerCase() === parent &&
            await checkSignature(k.data, sig, data)) return true;
      }
    }
  }
  return false;
}
