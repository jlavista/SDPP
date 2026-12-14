// Key-history presentation shared by the web tools (check-domain.html, the file verifier, the signers and
// key-history.html). It follows the shared presentation rules of the tools and the texts of python/sdpp/cli.py.
import { algorithmSpec, parse, splitLines, type SdppRecord } from './core';
import {
  checkHistoryPointer, historyCount, historyKeySummary, readHistory, type HistoryEntry, type HistoryFinding,
  type HistoryKey, type HistoryReport,
} from './keyhistory';
import { fetchHistory } from './network';

/** A domain's key history, or why it is unavailable. */
export type HistoryLookup = { report: HistoryReport; unavailable?: undefined } | { unavailable: string; report?: undefined };

/** `YYYY-MM-DD HH:MM:SS UTC`, as the command-line tool prints times. */
export function historyWhen(seconds: number): string {
  return new Date(seconds * 1000).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
}

/** `` or ` at entry #<index>`. */
export const atEntry = (index: number | null) => (index === null ? '' : ` at entry #${index}`);

/** Fetches and checks the key history of `domain`; any failure is returned as the reason it is unavailable. */
export async function lookupHistory(domain: string, fetcher: (domain: string) => Promise<Uint8Array> = fetchHistory):
  Promise<HistoryLookup> {
  try {
    return { report: readHistory(await fetcher(domain), domain) };
  } catch (error) {
    return { unavailable: error instanceof Error ? error.message || error.name : String(error) };
  }
}

/** A fetch the browser refused or could not complete, typically a publisher without CORS. */
export const requestFailed = (reason: string) => /failed or timed out/.test(reason);

/** `historyKeySummary` without its `Key history: ` prefix. */
export function summaryText(report: HistoryReport, selector: string, publicKey: Uint8Array): string {
  return historyKeySummary(report, selector, publicKey).replace(/^Key history: /, '');
}

/** A finding as a row: warnings start with `WARNING: `. */
export const findingRow = (finding: HistoryFinding) => (finding.level === 'warning' ? 'WARNING: ' : '') + finding.text;

/** A finding with its code and entry, as `sdpp history-verify` lists warnings. */
export function findingWithCode(finding: HistoryFinding): string {
  return `${finding.text} (${finding.code}${finding.index === null ? '' : `, entry #${finding.index}`})`;
}

/** The record behind each verification result of a payload, or null where it cannot be read. */
export function signedRecords(payload: Uint8Array | undefined, count: number): (SdppRecord | null)[] {
  let lines: string[];
  try {
    lines = payload === undefined ? [] : splitLines(payload);
  } catch {
    return Array<null>(count).fill(null);
  }
  if (lines.length !== count) return Array<null>(count).fill(null);
  return lines.map(line => {
    try {
      return parse(line);
    } catch {
      return null;
    }
  });
}

/** Each signing domain's key history, fetched once per domain. */
export async function fetchHistories(records: readonly (SdppRecord | null)[],
  lookup: (domain: string) => Promise<HistoryLookup> = lookupHistory): Promise<Map<string, HistoryLookup>> {
  const domains = [...new Set(records.filter(r => r !== null).map(r => r.domain))];
  const found = await Promise.all(domains.map(domain => lookup(domain)));
  return new Map(domains.map((domain, i) => [domain, found[i]]));
}

/**
 * The key-history rows of one verified record: the value of the `Key history` row, then one row per pointer finding.
 * Empty when the record cannot be read.
 */
export function historyRows(record: SdppRecord | null, histories: ReadonlyMap<string, HistoryLookup>): string[] {
  const lookup = record ? histories.get(record.domain) : undefined;
  if (!record || !lookup) return [];
  if (!lookup.report) return [`unavailable (${lookup.unavailable})`];
  return [summaryText(lookup.report, record.selector, record.publicKey),
    ...checkHistoryPointer(lookup.report, record).map(findingRow)];
}

/** The result line of a checked history: `Valid: 5 entries` or `INVALID at entry #3 (bad-prev): ...`. */
export function historyResult(report: HistoryReport): string {
  const error = report.error;
  if (error) return `INVALID${atEntry(error.index)} (${error.code}): ${error.text}`;
  const unendorsed = report.findings.filter(f => f.code === 'unendorsed').length;
  return `Valid: ${historyCount(report.entries.length)}` + (unendorsed ? `, ${unendorsed} unendorsed` : '');
}

/** The change an entry records, e.g. `add (root key)`, `retire from <time>` or `revoke`. */
export function entryEvent(entry: HistoryEntry): string {
  if (entry.event === 'add') {
    return 'add' + (entry.root ? ' (root key)' : '') + (entry.notAfter === null ? '' : `, retired from ${historyWhen(entry.notAfter)}`);
  }
  if (entry.event === 'retire') return `retire from ${historyWhen(entry.notAfter ?? 0)}`;
  return entry.event;
}

/** How an entry is endorsed. */
export function entryEndorsement(index: number, entry: HistoryEntry): string {
  if (entry.endorser !== null) return `endorsed by ${entry.endorser}`;
  return index === 0 ? 'first key, trusted on first use' : 'UNENDORSED';
}

/** The display name of a history key's algorithm, e.g. `ML-DSA-87`. */
export const keyAlgorithm = (key: HistoryKey) => algorithmSpec(key.algorithm)?.label ?? key.algorithm;

/** How a history key is endorsed, with the unendorsed entry its endorsements trace back to, if any. */
export function keyEndorsement(key: HistoryKey): string {
  const how = key.endorsedBy !== null ? key.endorsedBy : key.added === 0 ? 'first key' : 'UNENDORSED';
  return key.anchor && key.anchor !== key.added ? `${how}; endorsements trace back to the unendorsed entry #${key.anchor}` : how;
}
