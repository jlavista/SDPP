import { AUTHENTIC_DATA, decode, DNSSEC_OK, encode, RECURSION_DESIRED, type Packet } from '@leichtgewicht/dns-packet';
import { base64, DiscoveryError, TransportUnavailable, isKeyCandidate, keyCandidate, octets, type Answer, type KeyRecord, type Resolver } from './core';
import { fetchBytes } from './network';
import { authenticatedOptOut } from './optout';
import { validateLive, type Query } from './dnssec-live';

export const endpoints = {
  Cloudflare: 'https://cloudflare-dns.com/dns-query',
  Google: 'https://dns.google/dns-query',
  Quad9: 'https://dns.quad9.net/dns-query',
  DNSSB: 'https://doh.dns.sb/dns-query',
} as const;
export type Provider = keyof typeof endpoints;
const maxBytes = 65535;

// RFC 8914 code 29 (Synthesized) only reports that a validated answer came from the resolver's cache.
// Every other extended DNS error, such as stale, forged, filtered or bogus data, still fails closed.
const informationalEde = new Set([29]);
function rejectsEde(option: unknown) {
  const { code, type, data } = (option ?? {}) as { code?: unknown; type?: unknown; data?: unknown };
  if (code !== 15 && type !== 'OPTION_15') return false;
  return !(data instanceof Uint8Array && data.length >= 2 && informationalEde.has(data[0] << 8 | data[1]));
}

export function readPacket(owner: string, type: string, bytes: Uint8Array, allowNxdomain = false): Packet {
  if (bytes.length < 12 || bytes.length > maxBytes) throw new DiscoveryError('Invalid DNS message size');
  const header = new DataView(bytes.buffer, bytes.byteOffset, 12);
  if (header.getUint16(4) !== 1 || header.getUint16(6) + header.getUint16(8) + header.getUint16(10) > 256) {
    throw new DiscoveryError('Unexpected DNS section counts');
  }
  let msg;
  try { msg = decode(bytes); } catch { throw new DiscoveryError('Malformed DNS message'); }
  if (!('bytes' in decode) || decode.bytes !== bytes.length) throw new DiscoveryError('Invalid DNS message framing');
  const question = msg.questions?.[0];
  const rcodeOk = msg.rcode === 'NOERROR' || (allowNxdomain && msg.rcode === 'NXDOMAIN');
  if (msg.id !== 0 || msg.type !== 'response' || msg.opcode !== 'QUERY' || !rcodeOk ||
      !msg.flag_ra || msg.flag_tc || msg.flag_cd || question?.class !== 'IN' || question.type !== type ||
      question.name.toLowerCase() !== owner) throw new DiscoveryError(`Unusable DNS response (${msg.rcode})`);
  for (const rr of msg.additionals ?? []) {
    if (rr.type !== 'OPT') continue;
    // dns-packet decodes EDNS into options/extendedRcode, not the generic RR data field.
    if (!('extendedRcode' in rr) || rr.extendedRcode !== 0 || !('options' in rr) ||
        !Array.isArray(rr.options) || rr.options.some(rejectsEde)) {
      throw new DiscoveryError('Resolver reported an extended DNS error');
    }
  }
  return msg;
}

export function readTxt(owner: string, msg: Packet): Answer {
  let name = owner;
  const seen = new Set<string>();
  for (let i = 0; i <= 8; i++) {
    if (seen.has(name)) throw new DiscoveryError('DNS alias loop');
    seen.add(name);
    const rrset = (msg.answers ?? []).filter(rr => rr.name.toLowerCase() === name && rr.class === 'IN');
    const aliases = rrset.filter(rr => rr.type === 'CNAME').map(rr => rr.data);
    const txt = rrset.flatMap(rr => {
      if (rr.type !== 'TXT') return [];
      const chunks = Array.isArray(rr.data) ? rr.data : [rr.data];
      return [chunks.map(part => typeof part === 'string' ? part : octets(part)).join('')];
    });
    if (!aliases.length) return { txt, state: msg.flag_ad ? 'secure' : 'indeterminate' };
    if (!msg.flag_ad) throw new DiscoveryError('Cannot establish DNSSEC status of the alias chain');
    if (aliases.length !== 1 || txt.length || typeof aliases[0] !== 'string') throw new DiscoveryError('Ambiguous DNS alias');
    name = aliases[0].toLowerCase();
  }
  throw new DiscoveryError('DNS alias limit reached');
}

function soa(packet: Packet, section: 'answers' | 'authorities') {
  const rows = (packet[section] ?? []).filter(r => r.type === 'SOA' && r.class === 'IN');
  return rows.length === 1 ? rows[0].name.toLowerCase() : undefined;
}

async function unsignedDelegation(owner: string, query: Query): Promise<boolean> {
  const enclosing = await query(owner, 'SOA');
  if (enclosing.flag_ad || (enclosing.answers ?? []).some(r => r.type !== 'SOA' && r.type !== 'RRSIG')) return false;
  let zone = soa(enclosing, 'answers') ?? soa(enclosing, 'authorities');
  if (!zone || (owner !== zone && !owner.endsWith('.' + zone))) return false;
  for (let depth = 0; zone !== '.' && depth < 8; depth++) {
    const denial = await query(zone, 'DS');
    if (denial.answers?.length) return false;
    const parent = soa(denial, 'authorities');
    if (!parent || (parent !== '.' && !zone.endsWith('.' + parent))) return false;
    if (denial.flag_ad || denial.authorities?.some(rr => rr.type === 'NSEC3')) {
      const cut = await query(zone, 'SOA');
      if (cut.flag_ad || soa(cut, 'answers') !== zone) return false;
      return !!denial.flag_ad || authenticatedOptOut(denial, zone, parent, await query(parent, 'DNSKEY'));
    }
    zone = parent;
  }
  return false;
}

export interface DnsTrace {
  packet(owner: string, name: string, type: string, bytes: Uint8Array): void;
  chain(owner: string, bytes: Uint8Array): void;
}

export function makeQuery(provider: Provider, signal: AbortSignal,
  onPacket?: (name: string, type: string, bytes: Uint8Array) => void) {
  return async (name: string, type: 'TXT' | 'DS' | 'SOA' | 'DNSKEY', allowNxdomain = false): Promise<Packet> => {
    // The codec models OPT as generic RR data; the wire DO bit is in `flags`.
    const options = [{ code: 'CLIENT_SUBNET' as const, family: 1 as const, ip: '0.0.0.0', sourcePrefixLength: 0, scopePrefixLength: 0 }];
    const opt = { type: 'OPT' as const, name: '.', flags: DNSSEC_OK, udpPayloadSize: 1232, data: options, options };
    const bytes = encode({ id: 0, type: 'query', flags: RECURSION_DESIRED | AUTHENTIC_DATA,
      questions: [{ name, type, class: 'IN' }], additionals: [opt] });
    const url = new URL(endpoints[provider]);
    url.searchParams.set('dns', base64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''));
    const response = await fetchBytes(url, 'application/dns-message', maxBytes, signal);
    onPacket?.(name, type, response);
    return readPacket(name, type, response, allowNxdomain);
  };
}

export function singleResolver(provider: Provider, local = false, trace?: DnsTrace): Resolver {
  const fileBudget = { used: 0, limit: 128 };
  return async owner => {
    const fetchMsg = makeQuery(provider, AbortSignal.timeout(10000),
      (name, type, bytes) => trace?.packet(owner, name, type, bytes));
    const query: Query = (name, type) => fetchMsg(name, type, false);
    const packet = await fetchMsg(owner, 'TXT', true);
    if (local) return validateLive(owner, packet, query, { fileBudget, capture: bytes => trace?.chain(owner, bytes) });
    const answer = readTxt(owner, packet);
    if (answer.state !== 'secure' && answer.txt.some(isKeyCandidate) && await unsignedDelegation(owner, query)) {
      return { txt: answer.txt, state: 'insecure' };
    }
    return answer;
  };
}

export function liveResolver(provider: Provider, local = false,
  lookup?: (name: string, provider: Provider) => Promise<Answer | null>): Resolver {
  const pool = [...new Set<Provider>([provider, 'Google', 'Cloudflare', 'Quad9', 'DNSSB'])];
  const clients = pool.map(p => singleResolver(p, local));
  return async name => {
    const ask = async (i: number): Promise<Answer | null> => {
      try { return await (lookup ? lookup(name, pool[i]) : clients[i](name)); }
      catch (error) {
        if (error instanceof TransportUnavailable) return null;
        if (error instanceof DiscoveryError) return { txt: [], state: 'indeterminate', problem: error.message };
        throw error;
      }
    };
    const first = await ask(0);
    if (first && first.state !== 'insecure') return { ...first, resolvers: [pool[0]] };
    const answers = [first, ...await Promise.all([ask(1), ask(2)])];
    if (answers.filter(a => a === null).length === 1) answers.push(await ask(3));
    const resolvers = answers.flatMap((a, i) => a ? [pool[i]] : []);
    const lines: string[] = [];
    const states = new Set<string>();
    let problem = '';
    for (const answer of answers) {
      if (!answer) continue;
      if (answer.state !== 'insecure' && answer.state !== 'secure') {
        problem = answer.problem ?? 'DNSSEC status indeterminate';
        continue;
      }
      try {
        const key = keyCandidate(answer.txt);
        if (key.revoked) return { ...answer, resolvers };
        states.add(answer.state);
        lines.push(key.line);
      } catch (error) {
        if (!(error instanceof DiscoveryError)) throw error;
        problem = error.message;
      }
    }
    if (states.size > 1) problem ||= 'Resolvers disagree about DNSSEC status';
    if (new Set(lines).size > 1) problem ||= 'Resolvers disagree on the key record';
    if (!first && states.has('secure')) {
      problem ||= `Selected DNSSEC resolver ${provider} is unavailable; retry or explicitly select another resolver`;
    }
    if (lines.length < 3) problem ||= 'Fewer than three resolver answers';
    return problem ? { state: 'indeterminate', txt: [], problem, resolvers }
      : { state: 'insecure', txt: [lines[0]], resolvers };
  };
}

export interface DnsDiagnosis {
  owner: string;
  rcode: string;
  txt: readonly string[];
  state: 'secure' | 'insecure' | 'indeterminate';
  aliasError?: string;
  resolvers?: readonly string[];
  problem?: string;
}

export interface ClassifiedDns {
  diag: DnsDiagnosis;
  /** The selector's single well-formed key record (possibly a revocation). */
  key?: KeyRecord;
  dnsError?: string;
  /** A revocation observed on a classified (secure or insecure) DNS path. */
  revoked: boolean;
  /** A revocation seen in indeterminate DNS, which establishes nothing. */
  observedEmpty: boolean;
}

export function classifyDnsRecord(diag: DnsDiagnosis): ClassifiedDns {
  let key: KeyRecord | undefined;
  let dnsError = diag.aliasError;
  if (!dnsError && diag.rcode === 'NOERROR') {
    try {
      key = keyCandidate(diag.txt);
    } catch (error) {
      if (error instanceof DiscoveryError) dnsError = error.message;
      else throw error;
    }
  } else if (!dnsError) {
    dnsError = `DNS answered ${diag.rcode}`;
  }
  const emptyKey = !!key?.revoked;
  // Revocation counts only on a classified DNS path, exactly as in verification.
  const revoked = emptyKey && diag.state !== 'indeterminate';
  return { diag, key, dnsError, revoked, observedEmpty: emptyKey && !revoked };
}

export async function diagnoseDns(owner: string, provider: Provider): Promise<DnsDiagnosis> {
  const fetchMsg = makeQuery(provider, AbortSignal.timeout(10000));
  const strictQuery: Query = (name, type) => fetchMsg(name, type, false);
  const nxAllowedQuery: Query = (name, type) => fetchMsg(name, type, name === owner && type === 'SOA');
  const txtMsg = await fetchMsg(owner, 'TXT', true);
  if (txtMsg.rcode === 'NXDOMAIN') {
    const state = txtMsg.flag_ad ? 'secure'
      : await unsignedDelegation(owner, nxAllowedQuery).catch(() => false) ? 'insecure' : 'indeterminate';
    return { owner, rcode: 'NXDOMAIN', txt: [], state };
  }
  let txt: readonly string[] = [];
  let state: 'secure' | 'insecure' | 'indeterminate' = txtMsg.flag_ad ? 'secure' : 'indeterminate';
  let aliasError: string | undefined;
  try {
    const answer = readTxt(owner, txtMsg);
    txt = answer.txt;
    state = answer.state;
  } catch (error) {
    if (!(error instanceof DiscoveryError)) throw error;
    aliasError = error.message;
  }
  if (state !== 'secure' && !aliasError && await unsignedDelegation(owner, strictQuery).catch(() => false)) {
    state = 'insecure';
  }
  return { owner, rcode: 'NOERROR', txt, state, aliasError };
}

/** Preserve diagnostic detail for a missing record while applying the live agreement rule to active keys. */
export async function diagnoseAgreement(owner: string, provider: Provider): Promise<ClassifiedDns> {
  let first: DnsDiagnosis | undefined;
  try {
    first = await diagnoseDns(owner, provider);
    if (first.state !== 'insecure' || !first.txt.some(isKeyCandidate)) return classifyDnsRecord(first);
  } catch (error) {
    if (!(error instanceof TransportUnavailable)) throw error;
  }
  const answer = await liveResolver(provider, false, async (name, id) =>
    id === provider ? first ?? null : singleResolver(id)(name))(owner);
  return classifyDnsRecord({ ...answer, owner, rcode: 'NOERROR' });
}
