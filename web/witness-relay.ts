import { DiscoveryError, httpsKeyUrl, octets, parseKeyRecord } from './core';
import { fetchBytes } from './network';
import { checkWitnesses, replay, type RelayResults, type WitnessOptions } from './witness';

const endpoint = 'https://sdpp-witness.ialavista.workers.dev/v1/witnesses';
const invalid = 'Invalid relay response.';

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function answer(id: keyof RelayResults, entries: unknown[], target: string, now: number) {
  const matches = entries.filter(object).filter(entry => entry.id === id);
  const entry = matches[0];
  const result: RelayResults[typeof id] = { rows: [], links: [], note: invalid };
  if (matches.length !== 1 || !Array.isArray(entry.captures) || !Array.isArray(entry.links) ||
      entry.captures.length > 8 || entry.links.length > 8) return result;

  const notes: string[] = [];
  if (entry.cached === true) notes.push('Cached by the relay.');
  if (entry.truncated === true) notes.push('History truncated.');
  if (id === 'perma' && (entry.status === 'metadata_only' || entry.status === 'unavailable')) {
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
      if (typeof link.createdAt !== 'string') continue;
      const at = Date.parse(link.createdAt);
      if (!Number.isFinite(at) || at < 0 || Math.floor(at / 1000) > now) continue;
      const iso = new Date(at).toISOString();
      if (link.createdAt === iso || link.createdAt === iso.replace('.000Z', 'Z')) dates[link.url] = iso.replace('.000Z', 'Z');
    }
    if (!result.links.length) return result;
    notes.push('Links only. SDPP did not compare the archived text. Perma.cc may ask you to confirm you are human.');
  } else if (id !== 'perma' && (entry.status === 'ok' || entry.status === 'partial')) {
    for (const capture of entry.captures) {
      if (!object(capture) || capture.originalUrl !== target || capture.originalStatus !== 200 ||
          typeof capture.capturedAt !== 'string' || typeof capture.record !== 'string' || !parseKeyRecord(capture.record)) continue;
      const at = Date.parse(capture.capturedAt) / 1000;
      if (!Number.isInteger(at) || at < 0 || at > now) continue;
      const iso = new Date(at * 1000).toISOString();
      if (capture.capturedAt !== iso && capture.capturedAt !== iso.replace('.000Z', 'Z')) continue;
      const stamp = iso.slice(0, 19).replace(/\D/g, '');
      const url = `${replay[id]}${stamp}id_/${target}`;
      if (capture.replayUrl === url) result.rows.push({ at, line: capture.record, url });
    }
    if (!result.rows.length) return result;
    if (entry.status === 'partial' || result.rows.length !== entry.captures.length) notes.push('Some captures were unusable.');
  } else {
    switch (entry.status) {
      case 'not_found': notes.push('No capture found.'); break;
      case 'rate_limited': notes.push('Rate limited.'); break;
      case 'timeout': notes.push('Timed out.'); break;
      case 'unavailable': notes.push('Archive unavailable.'); break;
      case 'invalid_response': notes.push('Invalid archive response.'); break;
      default: return result;
    }
  }
  result.note = notes.join(' ');
  return result;
}

async function lookup(domain: string, selector: string, now: number): Promise<RelayResults> {
  const target = httpsKeyUrl(domain, selector);
  const url = new URL(endpoint);
  url.search = new URLSearchParams({ domain, selector }).toString();
  try {
    const bytes = await fetchBytes(url, 'application/json', 32768, AbortSignal.timeout(23000));
    const data: unknown = JSON.parse(octets(bytes));
    if (!object(data) || data.relayed !== true || data.domain !== domain || data.selector !== selector ||
        data.url !== target || !Array.isArray(data.witnesses) || data.witnesses.length !== 3) {
      throw new DiscoveryError(invalid);
    }
    return {
      ia: answer('ia', data.witnesses, target, now),
      arquivo: answer('arquivo', data.witnesses, target, now),
      perma: answer('perma', data.witnesses, target, now),
    };
  } catch (error) {
    if (!(error instanceof DiscoveryError || error instanceof SyntaxError)) throw error;
    const note = error instanceof SyntaxError ? invalid : `Archive relay unavailable: ${error.message}`;
    const missing = { rows: [], links: [], note };
    return { ia: missing, arquivo: missing, perma: missing };
  }
}

/** Share one response across signatures for the same key, but not across verification attempts. */
export function browserWitnesses(): WitnessOptions {
  const pending = new Map<string, Promise<RelayResults>>();
  return { relay(domain, selector, now) {
    const target = httpsKeyUrl(domain, selector);
    let result = pending.get(target);
    if (!result) {
      result = lookup(domain, selector, now);
      pending.set(target, result);
    }
    return result;
  } };
}

export function checkRelayedRecord(domain: string, selector: string, line: string) {
  return checkWitnesses(domain, selector, line, [], browserWitnesses());
}
