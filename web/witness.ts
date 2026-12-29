import { algorithmSpec, DiscoveryError, FormatError, httpsKeyUrl, MAX_HTTPS_LINE, octets, owner, parseHttpsBody, parseKeyRecord } from './core';

export const WITNESS_VERSION = '2026-12-28';
export const WITNESS_IDS = ['ia', 'arquivo', 'perma'] as const;
type Id = typeof WITNESS_IDS[number];
type Index = Exclude<Id, 'perma'>;
export interface Observation { at: number; match: boolean; url: string; source?: 'perma-warc' }
interface ArchiveLinks {
  links: string[];
  note: string;
  listing?: { timegate: string; dates: Record<string, string> };
}
export interface Witness extends ArchiveLinks { id: Id; observations: Observation[] }
export interface Assessment {
  witnesses: Witness[];
  relayed?: true;
  firstSeen: number | null;
  onRecordSince: number | null;
  /** The oldest matching copy is less than `threshold` seconds old. Show a new-key warning with the result. */
  recent: boolean;
  conflict: number | null;
  threshold: number;
  minWitnesses: number;
}
export interface WitnessOptions {
  witnesses?: readonly Id[];
  minWitnesses?: number;
  /** Age in seconds below which a result is `recent` (default 30 days). It never changes the status. */
  threshold?: number;
  browser?: boolean;
  /** The website can delegate archive transport, never the key comparison or verdict. */
  relay?: (domain: string, selector: string, ph: string, now: number) => Promise<RelayResults>;
  /** Explicit publisher checks need to see captures made since the last check. */
  refresh?: boolean;
  get?: (url: string, limit: number, signal: AbortSignal, at?: number) => Promise<Uint8Array>;
}

function utc(stamp: string): number | undefined {
  if (!/^[0-9]{14}$/.test(stamp) || stamp.startsWith('0000')) return;
  const iso = `${stamp.slice(0, 4)}-${stamp.slice(4, 6)}-${stamp.slice(6, 8)}T${stamp.slice(8, 10)}:${stamp.slice(10, 12)}:${stamp.slice(12)}.000Z`;
  const date = new Date(iso);
  if (Number.isFinite(date.getTime()) && date.toISOString() === iso) return date.getTime() / 1000;
}

export function checkPointer(value: string) {
  const parts = /^([a-z0-9-]{1,16}):([A-Za-z0-9._-]{1,128})$/.exec(value);
  if (!parts || typeof value !== 'string' ||
      (parts[1] === 'perma' && !/^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(parts[2])) ||
      ((parts[1] === 'ia' || parts[1] === 'arquivo') && utc(parts[2]) === undefined)) {
    throw new FormatError('Malformed key record witness pointer');
  }
  return value;
}

export function policy(options: WitnessOptions) {
  const ids = [...new Set(options.witnesses ?? WITNESS_IDS)];
  const threshold = options.threshold ?? 2592000, minWitnesses = options.minWitnesses ?? 1;
  if (ids.some(id => !WITNESS_IDS.includes(id)) || !Number.isSafeInteger(threshold) || threshold < 0 ||
      ![1, 2].includes(minWitnesses)) throw new RangeError('Invalid witness selection, age or minimum (1 or 2)');
  return { ids, threshold, minWitnesses };
}

export function assess(witnesses: Witness[], now: number, minWitnesses = 1, threshold = 2592000): Assessment {
  const all = witnesses.flatMap(w => w.observations.filter(o => o.at >= 0 && o.at <= now &&
    (w.id === 'ia' || w.id === 'arquivo' || (w.id === 'perma' && o.source === 'perma-warc')))
    .map(o => ({ id: w.id, ...o })));
  const boundary = Math.max(-1, ...all.filter(o => !o.match).map(o => o.at));
  const run = all.filter(o => o.at > boundary);
  const firstSeen = run.length ? Math.min(...run.map(o => o.at)) : null;
  const onRecordSince = new Set(run.map(o => o.id)).size >= minWitnesses ? firstSeen : null;
  return { witnesses, firstSeen, onRecordSince, recent: onRecordSince !== null && onRecordSince > now - threshold,
    threshold, minWitnesses, conflict: !run.length && boundary >= 0 ? boundary : null };
}

export const replay = { ia: 'https://web.archive.org/web/', arquivo: 'https://arquivo.pt/noFrame/replay/' };
const index = { ia: 'https://web.archive.org/cdx/search/cdx', arquivo: 'https://arquivo.pt/wayback/cdx' };
const maxCaptures = 8;
const maxIndexBytes = 65536;
const maxEncodedReplayBytes = 8192;
const backoff = new Map<string, number>();
async function getBytes(url: string, limit: number, signal: AbortSignal, at?: number) {
  const host = new URL(url).host;
  if ((backoff.get(host) ?? 0) > Date.now()) throw new DiscoveryError('Witness is rate limited');
  const res = await fetch(url, { credentials: 'omit', mode: 'cors', referrerPolicy: 'no-referrer', redirect: 'error',
    cache: 'no-store', signal, headers: typeof window === 'undefined' ? { 'Accept-Encoding': 'identity' } : {} });
  if (res.status === 429) {
    const value = res.headers.get('retry-after') ?? '';
    const delay = /^\d{1,9}$/.test(value) ? Number(value) : (Date.parse(value) - Date.now()) / 1000 || 300;
    backoff.set(host, Date.now() + Math.max(60, delay) * 1000);
  }
  const date = res.headers.get('memento-datetime');
  // Browser and Node Fetch decode gzip before exposing the stream. Content-Length, when visible, is the wire size.
  const encoding = res.headers.get('content-encoding')?.trim().toLowerCase() ?? 'identity';
  const length = res.headers.get('content-length');
  const mediaType = res.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
  if (res.status !== 200 || res.redirected || !res.body || (date && at !== undefined && Date.parse(date) !== at * 1000) ||
      (at !== undefined && (mediaType !== 'application/json' || !['identity', 'gzip'].includes(encoding) ||
        (length !== null && (!/^[0-9]+$/.test(length) || Number(length) > maxEncodedReplayBytes)))) ||
      (at === undefined && typeof window === 'undefined' && encoding !== 'identity')) {
    await res.body?.cancel();
    throw new DiscoveryError(`Unusable ${host} response (HTTP ${res.status})`);
  }
  const reader = res.body.getReader(), bytes = new Uint8Array(limit);
  let n = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return bytes.slice(0, n);
    if (n + value.length > limit) {
      await reader.cancel();
      throw new DiscoveryError('Oversized witness response');
    }
    bytes.set(value, n);
    n += value.length;
  }
}

function dates(id: Index, target: string, text: string, now: number) {
  const stamps = new Map<number, string>();
  let count = 0;
  const accept = (stamp: unknown, original: unknown, status: unknown) => {
    if (original !== target || (status !== '200' && status !== 200) || typeof stamp !== 'string') return;
    const at = utc(stamp);
    if (at !== undefined && at >= 0 && at <= now) stamps.set(at, stamp);
  };
  if (id === 'ia') {
    const rows: unknown = JSON.parse(text);
    if (!Array.isArray(rows) || (rows.length && JSON.stringify(rows[0]) !== '["timestamp","original","statuscode","digest"]')) {
      throw new DiscoveryError('Unexpected Wayback index');
    }
    count = rows.length - 1;
    for (const row of rows.slice(1)) if (Array.isArray(row) && row.length === 4) accept(row[0], row[1], row[2]);
  } else {
    for (const line of text.split('\n')) {
      if (!line.trim()) continue;
      count++;
      const row = JSON.parse(line);
      accept(row?.timestamp, row?.url, row?.status);
    }
  }
  return { newest: [...stamps].sort(([a], [b]) => b - a).slice(0, maxCaptures), truncated: count > maxCaptures };
}

export type CapturedRecord = NonNullable<ReturnType<typeof parseHttpsBody>>;
interface Captures extends ArchiveLinks {
  rows: { at: number; record: CapturedRecord; url: string }[];
}
export type RelayResults = Record<Id, Captures>;
const cache = new Map<string, { expires: number; result: Promise<Captures> }>();

async function collect(id: Index, target: string, now: number, options: WitnessOptions): Promise<Captures> {
  const get = options.get ?? getBytes, signal = AbortSignal.timeout(8000);
  const rows: Captures['rows'] = [], links: string[] = [];
  let note = '';
  try {
    if (id === 'ia' && options.browser !== false) {
      links.push(`https://web.archive.org/web/*/${target}`);
      note = 'Wayback is link only in this browser. Desktop and CLI can compare captured bytes.';
      const url = `https://archive.org/wayback/available?${new URLSearchParams({ url: target })}`;
      const info = JSON.parse(octets(await get(url, 16384, signal)))?.archived_snapshots?.closest;
      const at = typeof info?.timestamp === 'string' ? utc(info.timestamp) : undefined;
      const link = `${replay.ia}${info?.timestamp}/${target}`;
      if (info?.available === true && info.status === '200' && at !== undefined && at <= now &&
          (info.url === link || info.url === link.replace('https:', 'http:'))) {
        links.push(link);
        note += ` Listed ${new Date(at * 1000).toISOString()} (not corroboration).`;
      }
    } else {
      const params = new URLSearchParams({ url: target, output: 'json' });
      params.set(id === 'ia' ? 'fl' : 'fields', id === 'ia' ? 'timestamp,original,statuscode,digest' : 'timestamp,url,status,digest');
      params.set('filter', id === 'ia' ? 'statuscode:200' : '=status:200');
      // Wayback's negative limit selects the last N; Arquivo orders before limiting.
      params.set('limit', String(id === 'ia' ? -(maxCaptures + 1) : maxCaptures + 1));
      if (id === 'arquivo') params.set('sort', 'reverse');
      const data = await get(`${index[id]}?${params}`, maxIndexBytes, signal);
      if (data.length > maxIndexBytes) throw new DiscoveryError('Oversized witness index');
      const { newest, truncated } = dates(id, target, octets(data), now);
      if (truncated) note = 'History truncated.';
      for (const [at, stamp] of newest) {
        const url = `${replay[id]}${stamp}id_/${target}`;
        const bytes = await get(url, MAX_HTTPS_LINE, signal, at);
        const record = bytes.length <= MAX_HTTPS_LINE && parseHttpsBody(octets(bytes));
        if (record) rows.push({ at, record, url });
      }
    }
  } catch (error) {
    if (!(error instanceof DiscoveryError || error instanceof DOMException || error instanceof SyntaxError || error instanceof TypeError)) throw error;
    note = `${note} Capture unavailable: ${error.message}`.trim();
  }
  return { rows, links, note };
}

async function direct(id: Index, target: string, identity: string, matches: (record: CapturedRecord) => boolean, now: number, options: WitnessOptions) {
  const name = `${id}:${options.browser !== false}:${identity}`;
  let entry = options.get || options.refresh ? undefined : cache.get(name);
  if (!entry || entry.expires <= Date.now()) {
    const fresh = { result: collect(id, target, now, options), expires: Date.now() + 86400000 };
    if (!options.get) {
      if (cache.size >= 256) cache.delete(cache.keys().next().value!);
      cache.set(name, fresh);
    }
    entry = fresh;
  }
  const result = await entry.result;
  if (result.rows.some(row => !matches(row.record)) && cache.get(name) === entry) cache.delete(name);
  if (result.note.includes('unavailable')) entry.expires = Math.min(entry.expires, Date.now() + 300000);
  return result;
}

export async function checkWitnesses(domain: string, selector: string, key: string, pointers: string[] = [],
  options: WitnessOptions = {}, now = Math.floor(Date.now() / 1000)): Promise<Assessment> {
  const expected = parseKeyRecord(key);
  if (!expected?.fingerprint) throw new FormatError('A nonempty key fingerprint is required for witness discovery');
  if (!algorithmSpec(expected.algorithm)) throw new FormatError('Unsupported witness key algorithm');
  const ph = expected.fingerprint;
  const target = httpsKeyUrl(domain, selector, ph);
  const identity = `${owner(domain, selector)}:${ph}`;
  const matches = (record: CapturedRecord) =>
    record.domain === domain && record.selector === selector && record.dnsLine === key;
  const { ids, minWitnesses, threshold } = policy(options);
  const relayed = await options.relay?.(domain, selector, ph, now);
  const results = await Promise.all(ids.map(async (id): Promise<Witness> => {
    if (id === 'perma') {
      const links = pointers.filter(p => p.startsWith('perma:')).map(p => `https://perma.cc/${checkPointer(p).slice(6)}`);
      const observations = relayed?.perma.rows.map(({ at, record, url }): Observation =>
        ({ at, match: matches(record), url, source: 'perma-warc' })) ?? [];
      return { id, links: relayed ? [...new Set([...links, ...relayed.perma.links])] : links,
        ...(relayed?.perma.listing && { listing: relayed.perma.listing }),
        note: relayed?.perma.note ?? 'Link only; no anonymous raw replay.', observations };
    }
    const { rows, links, note } = relayed ? relayed[id] : await direct(id, target, identity, matches, now, options);
    const observations = rows.map(({ at, record, url }) => ({ at, match: matches(record), url }));
    return { id, observations, links: [...links], note: note || (rows.length ? '' : 'No usable capture.') };
  }));
  const assessment = assess(results, now, minWitnesses, threshold);
  if (relayed) assessment.relayed = true;
  return assessment;
}
