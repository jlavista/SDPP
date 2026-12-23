import { answer, type Packet, type Answer as RR } from '@leichtgewicht/dns-packet';
import { concatBytes } from '@noble/hashes/utils.js';
import { DiscoveryError, type Answer } from './core';
import {
  MAX_ARCHIVE_ZONE_CUTS, MAX_DNS_ARCHIVE_BYTES, MAX_DNS_ARCHIVE_RRS, validateDnssecArchiveChain,
  validateZoneKeys, type ArchiveChainOptions,
} from './dnssec-archive';
import { authenticatedDenial } from './optout';

export type Query = (owner: string, type: 'TXT' | 'DS' | 'SOA' | 'DNSKEY') => Promise<Packet>;

function inside(name: string, zone: string) {
  return zone === '.' || name === zone || name.endsWith('.' + zone);
}

function signer(rows: RR[], owner: string, type: 'DS' | 'TXT' | 'CNAME') {
  const zones = new Set(rows.flatMap(rr => rr.type === 'RRSIG' && rr.class === 'IN' &&
    rr.name.toLowerCase() === owner && rr.data.typeCovered === type ? [rr.data.signersName.toLowerCase()] : []));
  const [zone] = zones;
  if (zones.size !== 1 || !inside(owner, zone) || (type === 'DS' && owner === zone)) {
    throw new DiscoveryError(`No unambiguous ${type} signer at ${owner}`);
  }
  return zone;
}

function soa(msg: Packet) {
  const names = [...msg.answers ?? [], ...msg.authorities ?? []]
    .filter(rr => rr.type === 'SOA' && rr.class === 'IN').map(rr => rr.name.toLowerCase());
  if (names.length !== 1) throw new DiscoveryError('Missing or ambiguous zone cut');
  return names[0];
}

/** Collect only records on the answer path. The AD bit is never an input to local validation. */
export async function validateLive(owner: string, response: Packet, query: Query,
  options: ArchiveChainOptions & { capture?: (wire: Uint8Array) => void } = {}, now = Date.now()): Promise<Answer> {
  const records: Uint8Array[] = [];
  const keys = new Map<string, Packet>();
  let size = 0;
  function add(row: RR) {
    const wire = answer.encode(row);
    size += wire.length;
    if (size > MAX_DNS_ARCHIVE_BYTES || records.length >= MAX_DNS_ARCHIVE_RRS) {
      throw new DiscoveryError('DNSSEC proof exceeds limits');
    }
    records.push(wire);
  }
  async function collect(zone: string): Promise<Packet> {
    const cached = keys.get(zone);
    if (cached) return cached;
    if (keys.size > MAX_ARCHIVE_ZONE_CUTS) throw new DiscoveryError('DNSSEC delegation limit reached');
    const packet = await query(zone, 'DNSKEY');
    keys.set(zone, packet);
    for (const rr of packet.answers ?? []) {
      if (rr.class === 'IN' && rr.name.toLowerCase() === zone &&
          (rr.type === 'DNSKEY' || (rr.type === 'RRSIG' && rr.data.typeCovered === 'DNSKEY'))) add(rr);
    }
    if (zone !== '.') {
      const ds = (await query(zone, 'DS')).answers ?? [];
      const parent = signer(ds, zone, 'DS');
      for (const rr of ds) {
        if (rr.class === 'IN' && rr.name.toLowerCase() === zone &&
            (rr.type === 'DS' || (rr.type === 'RRSIG' && rr.data.typeCovered === 'DS'))) add(rr);
      }
      await collect(parent);
    }
    return packet;
  }

  const rows = (response.answers ?? []).filter(rr => rr.class === 'IN');
  const signed = rows.some(rr => rr.type === 'RRSIG' || rr.type === 'CNAME');
  if (!signed) {
    const txt = rows.flatMap(rr => {
      if (rr.type !== 'TXT' || rr.name.toLowerCase() !== owner) return [];
      const chunks = Array.isArray(rr.data) ? rr.data : [rr.data];
      return [chunks.map(chunk => typeof chunk === 'string' ? chunk : String.fromCharCode(...chunk)).join('')];
    });
    if (!txt.length) throw new DiscoveryError('No authenticated TXT answer');
    let zone = soa(await query(owner, 'SOA'));
    if (!inside(owner, zone)) throw new DiscoveryError('Unrelated zone in SOA response');
    for (let depth = 0; depth < MAX_ARCHIVE_ZONE_CUTS && zone !== '.'; depth++) {
      const denial = await query(zone, 'DS');
      if (denial.answers?.length) throw new DiscoveryError('Missing signatures below a signed delegation');
      const parent = soa(denial);
      if (!inside(zone, parent) || zone === parent) throw new DiscoveryError('Invalid parent for delegation');
      if (denial.authorities?.some(rr => rr.type === 'RRSIG')) {
        const parentKeys = await collect(parent);
        const result = await validateZoneKeys(concatBytes(...records), parent, now, options);
        if (!result.ok) throw new DiscoveryError(result.reason);
        if (!await authenticatedDenial(denial, zone, parent, parentKeys, false, now)) break;
        const cut = await query(zone, 'SOA');
        if (!cut.answers?.some(rr => rr.type === 'SOA' && rr.name.toLowerCase() === zone) || soa(cut) !== zone) break;
        return { txt, state: 'insecure' };
      }
      zone = parent;
    }
    throw new DiscoveryError('No authenticated proof of an unsigned delegation');
  }

  let name = owner;
  for (let hop = 0; hop <= 8; hop++) {
    const set = rows.filter(rr => rr.name.toLowerCase() === name);
    const alias = set.find(rr => rr.type === 'CNAME');
    const type = alias ? 'CNAME' : 'TXT';
    const zone = signer(set, name, type);
    for (const rr of set) {
      if (rr.type === 'TXT' || rr.type === 'CNAME' || (rr.type === 'RRSIG' && rr.data.typeCovered === type)) add(rr);
    }
    await collect(zone);
    if (alias?.type !== 'CNAME' || typeof alias.data !== 'string') break;
    name = alias.data.toLowerCase();
  }
  const wire = concatBytes(...records);
  const result = await validateDnssecArchiveChain(wire, owner, now, now, options);
  if (!result.ok) throw new DiscoveryError(result.reason);
  options.capture?.(wire);
  return { txt: result.txtRecords, state: 'secure' };
}
