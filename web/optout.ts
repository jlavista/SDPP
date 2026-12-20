import { answer, dnskey, name, rrsig, type DNSKeyData, type NSec3Answer, type Packet, type RRSigData } from '@leichtgewicht/dns-packet';
import { sha1 } from '@noble/hashes/legacy.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { verifyDnssecSignature } from './dnssec-crypto';

function base32hex(bytes: Uint8Array) {
  const alphabet = '0123456789abcdefghijklmnopqrstuv';
  let value = 0, bits = 0, out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { bits -= 5; out += alphabet[(value >>> bits) & 31]; }
  }
  return bits ? out + alphabet[(value << (5 - bits)) & 31] : out;
}

function covers(rr: NSec3Answer, zone: string, parent: string, exact = false) {
  const data = rr.data, [start, ...labels] = rr.name.toLowerCase().split('.');
  if ((labels.join('.') || '.') !== parent || !/^[0-9a-v]{32}$/.test(start) || data.algorithm !== 1 ||
      data.flags > 1 || data.iterations > 50 || data.nextDomain.length !== 20) return false;
  let hash = name.encode(zone);
  for (let i = 0; i <= data.iterations; i++) hash = sha1(concatBytes(hash, data.salt));
  const target = base32hex(hash), end = base32hex(data.nextDomain);
  if (exact) return start === target;
  if (data.flags !== 1) return false;
  return start < end ? start < target && target < end : target > start || target < end;
}

async function checkSignature(key: DNSKeyData, sig: RRSigData, data: Uint8Array) {
  if (key.algorithm !== sig.algorithm || (key.flags & 0x0180) !== 0x0100) return false;
  const rdata = dnskey.encode(key).subarray(2);
  return verifyDnssecSignature(rdata, sig.algorithm, sig.keyTag, sig.signature, data, 1024);
}

// For a direct child, the authenticated parent DNSKEY establishes the enclosing
// name. A signed Opt-Out interval must cover the child (RFC 5155, sections 8–9).
export async function authenticatedOptOut(denial: Packet, zone: string, parent: string, keys: Packet) {
  if (!keys.flag_ad || (zone.split('.').slice(1).join('.') || '.') !== parent) return false;
  return authenticatedDenial(denial, zone, parent, keys, true);
}

/** The caller must authenticate the parent keys, not just accept keys supplied with the denial. */
export async function authenticatedDenial(denial: Packet, zone: string, parent: string, keys: Packet, optOutOnly = false, time = Date.now()) {
  const rows = denial.authorities ?? [], now = Math.floor(time / 1000);
  let budget = 32;
  for (const rr of rows) {
    if ((rr.type !== 'NSEC3' && rr.type !== 'NSEC') || rr.class !== 'IN') continue;
    const owner = rr.name.toLowerCase();
    const types = rr.data.rrtypes;
    const exact = !optOutOnly && types.includes('NS') && !types.includes('SOA') && !types.includes('DS') &&
      (rr.type === 'NSEC' ? owner === zone : covers(rr, zone, parent, true));
    if (!exact && !(rr.type === 'NSEC3' && (zone.split('.').slice(1).join('.') || '.') === parent &&
        covers(rr, zone, parent))) continue;
    if (rows.filter(r => r.type === rr.type && r.class === 'IN' && r.name.toLowerCase() === owner).length !== 1) continue;
    for (const s of rows) {
      if (s.type !== 'RRSIG' || s.class !== 'IN' || s.name.toLowerCase() !== owner) continue;
      const sig = s.data;
      if (sig.typeCovered !== rr.type || sig.signersName.toLowerCase() !== parent ||
          sig.labels !== owner.split('.').length || sig.inception > now || sig.expiration < now) continue;
      // Canonical RRSIG prefix (without RDLENGTH or signature), then the RR
      // with canonical owner and original TTL, per RFC 4034 section 3.1.8.
      const data = concatBytes(rrsig.encode({ ...sig, signersName: parent, signature: new Uint8Array() }).subarray(2),
        answer.encode({ ...rr, name: owner, ttl: sig.originalTTL }));
      for (const k of keys.answers ?? []) {
        if (k.type !== 'DNSKEY' || k.class !== 'IN' || k.name.toLowerCase() !== parent) continue;
        if (--budget < 0) return false;
        if (await checkSignature(k.data, sig, data)) return true;
      }
    }
  }
  return false;
}
