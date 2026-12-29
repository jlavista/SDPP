import { DiscoveryError, httpsKeyUrl, owner, parseHttpsBody } from './core';
import { fetchBytes } from './network';
import { checkWitnesses, replay, type CapturedRecord, type RelayResults, type WitnessOptions } from './witness';

const endpoint = 'https://sdpp-witness.ialavista.workers.dev/v2/witnesses';
const invalid = 'Invalid relay response.';
type RelayAnswer = RelayResults[keyof RelayResults] & { availability: 'checked' | 'partial' | 'unavailable' };
type BrowserResults = Record<keyof RelayResults, RelayAnswer>;

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function archiveTime(value: unknown, now: number) {
  if (typeof value !== 'string') return;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms) || ms < 0 || Math.floor(ms / 1000) > now) return;
  const iso = new Date(ms).toISOString();
  if (value === iso || value === iso.replace('.000Z', 'Z')) return ms;
}

// Reject the entire table if a broken reference could hide a newer conflict.
function recordTable(records: unknown, entries: unknown[]) {
  if (!Array.isArray(records) || records.length > 24 || new Set(records).size !== records.length) throw new DiscoveryError(invalid);
  const table = records.map(body => {
    const record = typeof body === 'string' && parseHttpsBody(body);
    if (!record) throw new DiscoveryError(invalid);
    return record;
  });
  const used = new Set<number>(), ids = new Set<string>();
  for (const entry of entries) {
    if (!object(entry) || typeof entry.id !== 'string' || !['ia', 'arquivo', 'perma'].includes(entry.id) || ids.has(entry.id) ||
        !Array.isArray(entry.links) || entry.links.length > 8 ||
        !Array.isArray(entry.captures) || entry.captures.length > 8) throw new DiscoveryError(invalid);
    ids.add(entry.id);
    for (const capture of entry.captures) {
      if (!object(capture) || 'record' in capture || typeof capture.recordIndex !== 'number' ||
          !Number.isInteger(capture.recordIndex) || capture.recordIndex < 0 || capture.recordIndex >= table.length) {
        throw new DiscoveryError(invalid);
      }
      used.add(capture.recordIndex);
    }
  }
  if (used.size !== table.length) throw new DiscoveryError(invalid);
  return table;
}

function answer(id: keyof RelayResults, entries: unknown[], table: CapturedRecord[], target: string, now: number) {
  const matches = entries.filter(object).filter(entry => entry.id === id);
  const entry = matches[0];
  const result: RelayAnswer = { rows: [], links: [], note: invalid, availability: 'unavailable' };
  if (matches.length !== 1 || !Array.isArray(entry.captures) || !Array.isArray(entry.links) ||
      entry.captures.length > 8 || entry.links.length > 8) return result;

  const notes: string[] = [];
  if (entry.cached === true) notes.push('Cached by the relay.');
  if (entry.truncated === true) notes.push('History truncated.');
  if (id === 'perma' && (entry.status === 'metadata_only' || entry.status === 'unavailable' ||
      entry.status === 'ok' || entry.status === 'partial')) {
    const dates: Record<string, string> = {};
    result.listing = { timegate: `https://perma.cc/timegate/${target}`, dates };
    if (entry.status === 'unavailable') {
      const blocked = Array.isArray(entry.errors) && entry.errors.some(e => object(e) && e.httpStatus === 403);
      result.note = blocked ? 'Perma.cc blocked the relay (HTTP 403). Capture status unknown.'
        : 'Perma.cc unavailable. Capture status unknown.';
      return result;
    }
    for (const link of entry.links) {
      if (!object(link) || typeof link.url !== 'string' || !/^https:\/\/perma\.cc\/[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(link.url)) continue;
      result.links.push(link.url);
      const at = archiveTime(link.createdAt, now);
      if (at !== undefined) dates[link.url] = new Date(at).toISOString().replace('.000Z', 'Z');
    }
    if (!result.links.length) return result;
    if (entry.status === 'metadata_only') {
      result.availability = 'partial';
      notes.push('Links only. No usable archived key record was returned.');
    } else {
      for (const capture of entry.captures) {
        if (!object(capture) || capture.source !== 'perma-warc' || capture.userUpload !== false ||
            capture.originalUrl !== target || capture.originalStatus !== 200 || typeof capture.replayUrl !== 'string' ||
            !Object.hasOwn(dates, capture.replayUrl) || typeof capture.recordIndex !== 'number') continue;
        const ms = archiveTime(capture.capturedAt, now);
        if (ms === undefined || Math.abs(ms - Date.parse(dates[capture.replayUrl])) > 600000) continue;
        // Use the HTTP capture time, not the TimeMap listing time, on the shared whole-second timeline.
        result.rows.push({ at: Math.floor(ms / 1000), record: table[capture.recordIndex], url: capture.replayUrl });
      }
      if (!result.rows.length) return result;
      if (entry.status === 'partial' || result.rows.length !== entry.captures.length) notes.push('Some captures were unusable.');
    }
  } else if (id !== 'perma' && (entry.status === 'ok' || entry.status === 'partial')) {
    for (const capture of entry.captures) {
      if (!object(capture) || capture.originalUrl !== target || capture.originalStatus !== 200 ||
          typeof capture.capturedAt !== 'string' || typeof capture.recordIndex !== 'number') continue;
      const ms = archiveTime(capture.capturedAt, now);
      if (ms === undefined || ms % 1000 !== 0) continue;
      const at = ms / 1000;
      const iso = new Date(ms).toISOString();
      const stamp = iso.slice(0, 19).replace(/\D/g, '');
      const url = `${replay[id]}${stamp}id_/${target}`;
      if (capture.replayUrl === url) result.rows.push({ at, record: table[capture.recordIndex], url });
    }
    if (!result.rows.length) return result;
    if (entry.status === 'partial' || result.rows.length !== entry.captures.length) notes.push('Some captures were unusable.');
  } else {
    switch (entry.status) {
      case 'not_found': result.availability = 'checked'; notes.push('No capture found.'); break;
      case 'rate_limited': notes.push('Rate limited.'); break;
      case 'timeout': notes.push('Timed out.'); break;
      case 'unavailable': notes.push('Archive unavailable.'); break;
      case 'invalid_response': notes.push('Invalid archive response.'); break;
      default: return result;
    }
  }
  if (result.rows.length) {
    result.availability = entry.status === 'partial' || result.rows.length !== entry.captures.length ? 'partial' : 'checked';
  }
  result.note = notes.join(' ');
  return result;
}

async function lookup(domain: string, selector: string, ph: string, now: number): Promise<BrowserResults> {
  const target = httpsKeyUrl(domain, selector, ph);
  const url = new URL(endpoint);
  url.search = new URLSearchParams({ domain, selector, ph }).toString();
  try {
    const bytes = await fetchBytes(url, 'application/json', 262144, AbortSignal.timeout(23000));
    const data: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    if (!object(data) || data.relayed !== true || data.domain !== domain || data.selector !== selector ||
        data.ph !== ph || data.url !== target || !Array.isArray(data.witnesses) || data.witnesses.length !== 3) {
      throw new DiscoveryError(invalid);
    }
    const table = recordTable(data.records, data.witnesses);
    return {
      ia: answer('ia', data.witnesses, table, target, now),
      arquivo: answer('arquivo', data.witnesses, table, target, now),
      perma: answer('perma', data.witnesses, table, target, now),
    };
  } catch (error) {
    if (!(error instanceof DiscoveryError || error instanceof SyntaxError || error instanceof TypeError)) throw error;
    const note = error instanceof DiscoveryError ? `Archive relay unavailable: ${error.message}` : invalid;
    const missing: RelayAnswer = { rows: [], links: [], note, availability: 'unavailable' };
    return { ia: missing, arquivo: missing, perma: missing };
  }
}

/** Share one response across signatures for the same key, but not across verification attempts. */
export function browserWitnesses() {
  const pending = new Map<string, Promise<BrowserResults>>();
  return { relay(domain, selector, ph, now) {
    const identity = `${owner(domain, selector)}:${ph}`;
    let result = pending.get(identity);
    if (!result) {
      result = lookup(domain, selector, ph, now);
      pending.set(identity, result);
    }
    return result;
  } } satisfies WitnessOptions;
}

export function checkRelayedRecord(domain: string, selector: string, line: string) {
  return checkWitnesses(domain, selector, line, [], browserWitnesses());
}
