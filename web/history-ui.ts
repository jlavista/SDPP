// Key-history presentation shared by the web tools (check-domain.html, the file verifier, the signers and
// key-history.html), with the public log (the Sigsum proofs of history entries) and the domain age (the registration
// date from RDAP). It follows the shared presentation rules of the tools and the texts of python/sdpp/cli.py.
import { sha512 } from '@noble/hashes/sha2.js';
import { algorithmSpec, equalBytes, parse, splitLines, type SdppRecord } from './core';
import {
  checkHistoryPointer, historyCount, historyKeySummary, readHistory, type HistoryEntry, type HistoryFinding,
  type HistoryKey, type HistoryReport,
} from './keyhistory';
import { fetchHistory } from './network';
import { ageText, findings as registrationFindings, type Registration } from './rdap';
import type { LogCheck, LogEntry } from './sigsum';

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

// The public log (Sigsum proofs of history entries) and the domain age (RDAP): informational, like the key history.

/** `, <age>` for a time in the past, else ``. */
export function ago(now: number, when: number): string {
  const age = ageText(now - when);
  return age === null ? '' : `, ${age}`;
}

/** `YYYY-MM-DD` (UTC). */
export const historyDay = (seconds: number) => new Date(seconds * 1000).toISOString().slice(0, 10);

/** The history's key for the record's selector, when it is the key that signed the record. */
export function signingKey(report: HistoryReport, record: SdppRecord): HistoryKey | null {
  const key = report.keys.get(record.selector);
  return key !== undefined && equalBytes(key.keyFingerprint, sha512(record.publicKey)) ? key : null;
}

/**
 * For each signing domain with a valid key history, the entries whose Sigsum proofs are checked: the first entry and
 * the entries that added the keys that signed.
 */
export function logIndexes(records: readonly (SdppRecord | null)[],
  histories: ReadonlyMap<string, HistoryLookup>): Map<string, Set<number>> {
  const wanted = new Map<string, Set<number>>();
  for (const record of records) {
    const report = record ? histories.get(record.domain)?.report : undefined;
    if (!record || !report?.valid) continue;
    let indexes = wanted.get(record.domain);
    if (!indexes) wanted.set(record.domain, (indexes = new Set([0])));
    const key = signingKey(report, record);
    if (key) indexes.add(key.added);
  }
  return wanted;
}

/** The public log check of each signing domain with a valid key history (see logIndexes); nothing is loaded otherwise. */
export async function checkLogs(records: readonly (SdppRecord | null)[],
  histories: ReadonlyMap<string, HistoryLookup>): Promise<Map<string, LogCheck>> {
  const wanted = logIndexes(records, histories);
  if (!wanted.size) return new Map();
  const { checkHistoryLog } = await import('./public-log');
  const domains = [...wanted.keys()];
  const checks = await Promise.all(domains.map(domain => checkHistoryLog(histories.get(domain)!.report!, wanted.get(domain)!)));
  return new Map(domains.map((domain, i) => [domain, checks[i]]));
}

/** How a verified entry is on public record. */
export function logged(entry: LogEntry, policy: string | null, now: number): string {
  if (entry.time === null) return `logged without a time: the Sigsum policy ${policy} requires no witnesses`;
  return `on public record since ${historyWhen(entry.time)}${ago(now, entry.time)}`;
}

/**
 * The public log rows of a key used under `selector`: the proof of the history's first entry, then that of the entry
 * that added `key` (the history's key for the selector), unless that is the first.
 */
export function logTexts(check: LogCheck, selector: string, key: HistoryKey | null, now: number): string[] {
  if (check.status === 'unavailable') return [`not checked: submitter.pub is unavailable: ${check.reason}`];
  if (check.status === 'invalid') return [`WARNING: submitter.pub is invalid: ${check.reason}`];
  if (check.status === 'unknown-policy') return [`not checked: ${check.reason}`];
  const entries = [check.entries.get(0), key?.added ? check.entries.get(key.added) : undefined];
  return entries.filter((entry): entry is LogEntry => entry !== undefined).map(entry => {
    const i = entry.index;
    if (entry.status === 'missing') {
      return i === 0 ? `public record unknown: no Sigsum proof for entry #0: ${entry.reason}`
        : `no Sigsum proof for entry #${i}, which added ${selector}: ${entry.reason}`;
    }
    if (entry.status === 'invalid') return `WARNING: the Sigsum proof for entry #${i} does not verify: ${entry.reason}`;
    if (i === 0) {
      return `key history ${logged(entry, check.policy, now)}` + (entry.time === null ? '' : ` (Sigsum policy ${check.policy})`);
    }
    return `${selector} ${logged(entry, check.policy, now)} (entry #${i})`;
  });
}

/** The public log rows of one verified record; empty when its domain's log was not checked. */
export function logRows(record: SdppRecord | null, histories: ReadonlyMap<string, HistoryLookup>,
  logs: ReadonlyMap<string, LogCheck>, now: number): string[] {
  const check = record ? logs.get(record.domain) : undefined;
  const report = record ? histories.get(record.domain)?.report : undefined;
  if (!record || !check || !report) return [];
  return logTexts(check, record.selector, signingKey(report, record), now);
}

/** An entry's status in a full log check (the findings give the reasons). */
export function logEntryText(entry: LogEntry, policy: string | null, now: number): string {
  if (entry.status === 'verified') {
    const text = logged(entry, policy, now);
    return entry.witnesses.length ? `${text}, cosigned by ${entry.witnesses.map(([name]) => name).join(', ')}` : text;
  }
  return entry.status === 'missing' ? 'no proof' : 'the proof does not verify';
}

/** What needs attention in a log check, as warnings (`sdpp history-verify --log`). */
export function logFindings(check: LogCheck): HistoryFinding[] {
  const warning = (index: number | null, code: string, text: string): HistoryFinding =>
    ({ index, level: 'warning', code, text, selector: null });
  if (check.status === 'unavailable') {
    return [warning(null, 'log-unavailable',
      `The log submitter key file submitter.pub is unavailable, so no Sigsum proof was checked: ${check.reason}`)];
  }
  if (check.status === 'invalid') {
    return [warning(null, 'log-submitter-invalid', `The log submitter key file submitter.pub is invalid: ${check.reason}`)];
  }
  if (check.status === 'unknown-policy') return [warning(null, 'log-unknown-policy', `No Sigsum proof was checked: ${check.reason}`)];
  const found: HistoryFinding[] = [];
  for (const e of check.entries.values()) {
    if (e.status === 'missing') found.push(warning(e.index, 'log-missing', `Entry #${e.index} has no Sigsum proof: ${e.reason}`));
    else if (e.status === 'invalid') {
      found.push(warning(e.index, 'log-invalid', `The Sigsum proof of entry #${e.index} does not verify: ${e.reason}`));
    }
  }
  return found;
}

/** Since when the domain's key history has been on public record, if its first entry's proof verified. */
export function firstLogged(logs: ReadonlyMap<string, LogCheck>, domain: string): number | null {
  const entry = logs.get(domain)?.entries.get(0);
  return entry?.status === 'verified' ? entry.time : null;
}

/** The domain age rows of a registration; `logged` is when the domain's key history was first on public record. */
export function registrationTexts(registration: Registration, logged: number | null, now: number): string[] {
  if (registration.status === 'not-applicable') return [`not applicable: ${registration.reason}`];
  if (registration.status === 'unavailable' || registration.registered === null) return [`unavailable (${registration.reason})`];
  const host = registration.source === null ? '' : new URL(registration.source).hostname;
  return [`${registration.registrable} registered ${historyDay(registration.registered)}${ago(now, registration.registered)} (RDAP: ${host})`,
    ...registrationFindings(registration, now, logged).map(finding => `WARNING: ${finding}`)];
}

/** The domain age rows of one verified record; empty when its domain's registration was not checked. */
export function registrationRows(record: SdppRecord | null, registrations: ReadonlyMap<string, Registration>,
  logs: ReadonlyMap<string, LogCheck>, now: number): string[] {
  const registration = record ? registrations.get(record.domain) : undefined;
  if (!record || !registration) return [];
  return registrationTexts(registration, firstLogged(logs, record.domain), now);
}

/** A registration that was not looked up, for the reason given. */
export const unavailableRegistration = (domain: string, reason: string): Registration =>
  ({ domain, status: 'unavailable', registrable: null, registered: null, source: null, reason });

/** A labeled group of informational rows of a verification result: `Key history`, `Public log` or `Domain age`. */
export interface Signal {
  label: string;
  rows: readonly string[];
}

/** The informational rows of one verified record, as `sdpp verify --history --registration` prints them. */
export function signalRows(record: SdppRecord | null, histories: ReadonlyMap<string, HistoryLookup>,
  logs: ReadonlyMap<string, LogCheck>, registrations: ReadonlyMap<string, Registration>, now: number): Signal[] {
  return [
    { label: 'Key history', rows: historyRows(record, histories) },
    { label: 'Public log', rows: logRows(record, histories, logs, now) },
    { label: 'Domain age', rows: registrationRows(record, registrations, logs, now) },
  ].filter(signal => signal.rows.length);
}

/** The note under results with informational rows: the key history, the domain age or both never change them. */
export function signalNote(signals: readonly (readonly Signal[])[], results: string): string | null {
  const has = (label: string) => signals.some(rows => rows.some(signal => signal.label === label));
  const history = has('Key history'), age = has('Domain age');
  if (history && age) return `Key history and domain age are informational: they never change ${results}.`;
  if (history) return `Key history is informational: it never changes ${results}.`;
  if (age) return `Domain age is informational: it never changes ${results}.`;
  return null;
}
