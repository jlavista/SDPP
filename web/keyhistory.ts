// SDPP key history (draft-lavista-sdpp-00, "Optional Key History"; libraries/API.md section 6): an append-only record
// of a domain's key changes, served at https://<d>/.well-known/sdpp/history/entries.txt. Each entry is signed with
// ML-DSA (the added key proves possession, `pb`; an active key endorses the change, `ob`) and linked to the previous
// entry by SHA-512. The history is informational: nothing here changes an SDPP verification result.
// A port of python/sdpp/keyhistory.py; shared by the website and the Node.js library.
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import {
  algorithmSpec, ascii, base64, equalBytes, FormatError, from64, MAX_LINE, octets, owner, type Algorithm,
  type AlgorithmSpec, type EvidenceField,
} from './core';
import type { PrivateKey } from './keyfile';

export const ENTRY_VERSION = 'SDPPKH1';
export const MAX_ENTRIES = 2048;
export const MAX_HISTORY = 16777216;
export const HISTORY_DIRECTORY = '/.well-known/sdpp/history/';
const MAX_TIME = 253402300799;

const HASH = '[A-Za-z0-9+/]{86}==';
const B64 = '[A-Za-z0-9+/]+={0,2}';
const TIME = '0|[1-9][0-9]{0,11}';
const LDH = '[a-z0-9-]+';
const ALG_NAME = '[a-z][a-z0-9-]{0,31}';
const ENTRY = new RegExp(
  `^v=SDPPKH1; e=(add|retire|revoke); d=([a-z0-9.-]+); s=(${LDH}); a=(${ALG_NAME}); ph=(${HASH}); t=(${TIME})` +
  `(?:; na=(${TIME}))?(?:; r=(root))?(?:; prev=(${HASH}))?(?:; es=(${LDH}))?(?:; p=(${B64}))?` +
  `(?:; pb=(${B64}))?(?:; ob=(${B64}))?$`);
const DNS_KEY_RECORD = new RegExp(`^v=SDPP1; a=(${ALG_NAME}); ph=(?:(${HASH})(?:; na=(${TIME}))?)?$`);
const PRINTABLE_LINE = /^[ -~]+$/;

export type HistoryEvent = 'add' | 'retire' | 'revoke';
export type HistoryLevel = 'error' | 'warning' | 'note';
export type HistoryRole = 'pop' | 'endorse';

/**
 * A malformed entry or history, or a broken chain rule: `code` names the rule (`malformed`, `broken-chain`, ...) and
 * `index` is the 0-based entry index, or null.
 */
export class HistoryError extends FormatError {
  constructor(message: string, readonly code = 'malformed', readonly index: number | null = null) { super(message); }
}

/** One parsed entry. `keyFingerprint` is the decoded `ph`; `publicKey` (`p`) is present on `add` only. */
export interface HistoryEntry {
  line: string;
  /** U: the line up to `; pb=`, else up to `; ob=`, else the whole line. */
  unsigned: string;
  event: HistoryEvent;
  domain: string;
  selector: string;
  algorithm: Algorithm;
  keyFingerprint: Uint8Array;
  time: number;
  notAfter: number | null;
  root: boolean;
  prev: Uint8Array | null;
  endorser: string | null;
  publicKey: Uint8Array | null;
  endorsement: Uint8Array | null;
  /** SHA-512 of the exact line: what the next entry's `prev` and a record's `kh` commit to. */
  digest: Uint8Array;
}

/**
 * A selector's key as the history records it. `added` and `revoked` are entry indexes; `anchor` is the index of the
 * unendorsed entry its endorsements trace back to (0 unless continuity broke).
 */
export interface HistoryKey {
  selector: string;
  algorithm: Algorithm;
  keyFingerprint: Uint8Array;
  publicKey: Uint8Array;
  root: boolean;
  added: number;
  endorsedBy: string | null;
  anchor: number;
  notAfter: number | null;
  revoked: number | null;
}

/** A chain error, warning or note (`index` is the entry, or null), or a DNS comparison warning (`selector`). */
export interface HistoryFinding {
  index: number | null;
  level: HistoryLevel;
  code: string;
  text: string;
  selector: string | null;
}

/**
 * The result of verifyHistory: the entries accepted before any error, the keys they define (in order of addition)
 * and the findings. `valid` is false when any finding is an error.
 */
export class HistoryReport {
  readonly entries: HistoryEntry[] = [];
  readonly keys = new Map<string, HistoryKey>();
  readonly findings: HistoryFinding[] = [];
  constructor(readonly domain: string) {}
  get valid(): boolean { return firstError(this) === null; }
  get error(): HistoryFinding | null { return firstError(this); }
}

/** The structural view of a report that the functions below read (any verifyHistory or readHistory result). */
export interface HistoryReportLike {
  readonly domain: string;
  readonly entries: readonly HistoryEntry[];
  readonly keys: ReadonlyMap<string, HistoryKey>;
  readonly findings: readonly HistoryFinding[];
}

/** An active key that endorses a change: its selector and private key. */
export interface HistoryEndorser { selector: string; key: PrivateKey }

export interface HistoryAddOptions {
  /** Unix seconds (default now). */
  time?: number | null;
  endorser?: HistoryEndorser | null;
  /** Mark the key as a root key (`r=root`), which only endorses and never signs content. */
  root?: boolean;
  /** Retirement cutoff (`na`) recorded with the key. */
  notAfter?: number | null;
}

export interface HistoryChangeOptions {
  /** Unix seconds (default now). */
  time?: number | null;
  endorser?: HistoryEndorser | null;
}

/** The pointer-relevant fields of a parsed signature record. */
export interface PointerRecord {
  domain: string;
  selector: string;
  evidence: readonly EvidenceField[];
}

function firstError(report: HistoryReportLike): HistoryFinding | null {
  return report.findings.find(f => f.level === 'error') ?? null;
}

function finding(index: number | null, level: HistoryLevel, code: string, text: string,
  selector: string | null = null): HistoryFinding {
  return { index, level, code, text, selector };
}

function checkDomain(domain: string): void {
  if (typeof domain !== 'string') throw new FormatError('Invalid signing domain or selector');
  owner(domain, 'a');
}

/** Strict canonical padded Base64, non-empty, optionally of an exact decoded size. */
function decode64(value: string, size?: number): Uint8Array {
  const raw = from64(value);
  if (!raw.length || (size !== undefined && raw.length !== size)) throw new FormatError('Wrong length or noncanonical Base64');
  return raw;
}

const isAscii = (text: string) => !/[^\x00-\x7f]/.test(text);

// --- Locations ---------------------------------------------------------------------------------------------------

/** `https://<domain>/.well-known/sdpp/history/entries.txt`. */
export function historyUrl(domain: string): string {
  checkDomain(domain);
  return `https://${domain}${HISTORY_DIRECTORY}entries.txt`;
}

/** `https://<domain>/.well-known/sdpp/history/<index>.proof`: the transparency-log proof of entry `index`. */
export function historyProofUrl(domain: string, index: number): string {
  checkDomain(domain);
  if (typeof index !== 'number' || !Number.isInteger(index) || index < 0 || index >= MAX_ENTRIES) {
    throw new RangeError(`Entry index must be an integer from 0 to ${MAX_ENTRIES - 1}`);
  }
  return `https://${domain}${HISTORY_DIRECTORY}${index}.proof`;
}

/** `https://<domain>/.well-known/sdpp/history/submitter.pub`: the log submitter's public key. */
export function historySubmitterUrl(domain: string): string {
  checkDomain(domain);
  return `https://${domain}${HISTORY_DIRECTORY}submitter.pub`;
}

// --- Entries -----------------------------------------------------------------------------------------------------

/** KI(role) = "SDPP1-KH" || 0x00 || role || 0x00 || U, for role `pop` (`pb`) or `endorse` (`ob`). */
export function historySigningInput(role: HistoryRole | string, unsigned: string): Uint8Array {
  if (role !== 'pop' && role !== 'endorse') throw new RangeError('The role is pop or endorse');
  if (typeof unsigned !== 'string' || !isAscii(unsigned)) throw new TypeError('U is an ASCII string');
  return ascii(`SDPP1-KH\0${role}\0${unsigned}`);
}

function verifies(spec: AlgorithmSpec, publicKey: Uint8Array, signature: Uint8Array, message: Uint8Array): boolean {
  if (publicKey.length !== spec.publicKeyLength || signature.length !== spec.signatureLength) return false;
  try {
    return spec.dsa.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

/** One entry, checked on its own (format, presence rules and the proof of possession `pb`); HistoryError `malformed`. */
export function parseHistoryEntry(line: string): HistoryEntry {
  try {
    return parseEntry(line);
  } catch (error) {
    if (error instanceof HistoryError) throw error;
    if (error instanceof FormatError) throw new HistoryError(error.message);
    throw error;
  }
}

function parseEntry(line: string): HistoryEntry {
  if (typeof line !== 'string' || line.length > MAX_LINE) throw new HistoryError('Entry missing or longer than 131072 octets');
  const m = ENTRY.exec(line);
  if (!m) throw new HistoryError('Malformed key history entry');
  const [, event, domain, selector, algorithm, ph, t, na, root, prev, es, p, pb, ob] = m;
  for (const name of [selector, es]) {
    if (name !== undefined) owner(domain, name);
  }
  const spec = algorithmSpec(algorithm);
  if (!spec) throw new HistoryError(`Unsupported algorithm ${algorithm}`);
  const time = Number(t), notAfter = na === undefined ? null : Number(na);
  if (time > MAX_TIME || (notAfter !== null && notAfter > MAX_TIME)) throw new HistoryError('Time out of range');
  if ((es === undefined) !== (ob === undefined)) throw new HistoryError('es and ob must appear together');
  // pb and ob are the last fields, so U is the line without their suffix.
  const signatures = (pb === undefined ? '' : `; pb=${pb}`) + (ob === undefined ? '' : `; ob=${ob}`);
  const unsigned = pb !== undefined || ob !== undefined ? line.slice(0, line.length - signatures.length) : line;
  const keyFingerprint = decode64(ph, 64);
  let publicKey: Uint8Array | null = null;
  if (event === 'add') {
    if (p === undefined || pb === undefined) throw new HistoryError('An add entry needs p and pb');
    if (es === selector) throw new HistoryError('A key cannot endorse its own addition');
    publicKey = decode64(p, spec.publicKeyLength);
    if (!equalBytes(sha512(publicKey), keyFingerprint)) throw new HistoryError('ph is not the SHA-512 of p');
    if (!verifies(spec, publicKey, decode64(pb, spec.signatureLength), historySigningInput('pop', unsigned))) {
      throw new HistoryError('The proof of possession (pb) does not verify');
    }
  } else if (root !== undefined || p !== undefined || pb !== undefined) {
    throw new HistoryError(`A ${event} entry has no r, p or pb`);
  } else if ((event === 'retire') !== (notAfter !== null)) {
    throw new HistoryError('A retire entry needs na, and a revoke entry has none');
  }
  return {
    line, unsigned, event: event as HistoryEvent, domain, selector, algorithm: spec.name, keyFingerprint, time, notAfter,
    root: root !== undefined, prev: prev === undefined ? null : decode64(prev, 64), endorser: es ?? null, publicKey,
    endorsement: ob === undefined ? null : decode64(ob), digest: sha512(ascii(line)),
  };
}

/**
 * The entries of `entries.txt`: printable ASCII lines of at most 131072 octets, each ending in LF, no empty lines, at
 * most 2048 entries and 16777216 octets. Empty input has no entries. Throws HistoryError (`malformed`).
 */
export function splitHistory(data: Uint8Array | string): string[] {
  let bytes: Uint8Array;
  if (typeof data === 'string') {
    if (!isAscii(data)) throw new HistoryError('A key history is printable ASCII');
    bytes = ascii(data);
  } else if (data instanceof Uint8Array) {
    bytes = data;
  } else {
    throw new TypeError('A key history is bytes or a string');
  }
  if (!bytes.length) return [];
  if (bytes.length > MAX_HISTORY) throw new HistoryError(`The key history exceeds ${MAX_HISTORY} octets`);
  if (bytes[bytes.length - 1] !== 0x0a) throw new HistoryError('Every key history entry must end in LF');
  const lines = octets(bytes.subarray(0, -1)).split('\n');
  if (lines.length > MAX_ENTRIES) throw new HistoryError(`The key history has more than ${MAX_ENTRIES} entries`);
  if (!lines.every(line => line.length <= MAX_LINE && PRINTABLE_LINE.test(line))) {
    throw new HistoryError('Empty line, line over 131072 octets, or octet outside printable ASCII');
  }
  return lines;
}

// --- Verification ------------------------------------------------------------------------------------------------

/**
 * Check a domain's whole history in order. Checking stops at the first error, whose index and code are reported and
 * after which nothing is trusted. Unendorsed changes after the first entry are `unendorsed` warnings.
 */
export function verifyHistory(lines: Iterable<string>, domain: string): HistoryReport {
  checkDomain(domain);
  const list = [...lines];
  const report = new HistoryReport(domain);
  if (list.length > MAX_ENTRIES) {
    report.findings.push(finding(MAX_ENTRIES, 'error', 'malformed', `The key history has more than ${MAX_ENTRIES} entries`));
    return report;
  }
  if (!list.length) {
    report.findings.push(finding(null, 'error', 'empty', 'The key history has no entries'));
    return report;
  }
  let previous: HistoryEntry | null = null;
  for (const [i, line] of list.entries()) {
    let entry: HistoryEntry;
    try {
      entry = parseHistoryEntry(line);
      apply(report, i, entry, previous);
    } catch (error) {
      if (!(error instanceof HistoryError)) throw error;
      report.findings.push(finding(i, 'error', error.code, error.message));
      return report;
    }
    report.entries.push(entry);
    previous = entry;
  }
  return report;
}

/** splitHistory and verifyHistory together; a framing error becomes a `malformed` error without index. */
export function readHistory(data: Uint8Array | string, domain: string): HistoryReport {
  let lines: string[];
  try {
    lines = splitHistory(data);
  } catch (error) {
    if (!(error instanceof HistoryError)) throw error;
    checkDomain(domain);
    const report = new HistoryReport(domain);
    report.findings.push(finding(null, 'error', 'malformed', error.message));
    return report;
  }
  return verifyHistory(lines, domain);
}

function apply(report: HistoryReport, i: number, entry: HistoryEntry, previous: HistoryEntry | null): void {
  if (entry.domain !== report.domain) {
    throw new HistoryError(`The entry is for ${entry.domain}, not ${report.domain}`, 'wrong-domain');
  }
  if (previous === null) {
    if (entry.event !== 'add' || entry.prev !== null || entry.endorser !== null) {
      throw new HistoryError('The first entry must add a key, without prev or an endorsement', 'bad-genesis');
    }
    report.findings.push(finding(i, 'note', 'genesis', `${entry.selector} is the first key, trusted on first use`));
  } else if (entry.prev === null || !equalBytes(entry.prev, previous.digest)) {
    throw new HistoryError('prev is not the SHA-512 of the previous entry', 'broken-chain');
  } else if (entry.time < previous.time) {
    throw new HistoryError("t is earlier than the previous entry's t", 'time-reversal');
  }
  const active = new Map([...report.keys].filter(([, key]) => key.revoked === null));
  if (entry.endorser !== null) {
    const endorser = active.get(entry.endorser);
    if (!endorser) throw new HistoryError(`The endorser ${entry.endorser} is not an active key`, 'bad-endorser');
    const roots = [...active].filter(([, key]) => key.root).map(([selector]) => selector);
    const ownChange = entry.event !== 'add' && entry.endorser === entry.selector;
    if (roots.length && !endorser.root && !ownChange) {
      throw new HistoryError(`While a root key is active, only a root key (${roots.join(', ')}) endorses`, 'needs-root');
    }
    const spec = algorithmSpec(endorser.algorithm)!;
    if (!verifies(spec, endorser.publicKey, entry.endorsement!, historySigningInput('endorse', entry.unsigned))) {
      throw new HistoryError(`The endorsement by ${entry.endorser} does not verify`, 'bad-endorsement');
    }
  } else if (previous !== null) {
    report.findings.push(finding(i, 'warning', 'unendorsed',
      `Unendorsed ${entry.event} of ${entry.selector}: no active key approved it`));
  }
  const key = report.keys.get(entry.selector);
  if (entry.event === 'add') {
    if (key) {
      throw new HistoryError(`The selector ${entry.selector} was already added; selectors are never reused`, 'reused-selector');
    }
    report.keys.set(entry.selector, {
      selector: entry.selector, algorithm: entry.algorithm, keyFingerprint: entry.keyFingerprint,
      publicKey: entry.publicKey!, root: entry.root, added: i, endorsedBy: entry.endorser,
      anchor: entry.endorser === null ? i : active.get(entry.endorser)!.anchor, notAfter: entry.notAfter, revoked: null,
    });
    return;
  }
  if (!key || key.revoked !== null) throw new HistoryError(`${entry.selector} is not an active key`, 'not-active');
  if (key.algorithm !== entry.algorithm || !equalBytes(key.keyFingerprint, entry.keyFingerprint)) {
    throw new HistoryError(`a or ph differs from the key added for ${entry.selector}`, 'wrong-key');
  }
  if (entry.event === 'retire') {
    if (key.notAfter !== null) throw new HistoryError(`${entry.selector} already has a retirement cutoff`, 'already-retired');
    key.notAfter = entry.notAfter;
  } else {
    key.revoked = i;
  }
}

/** UTC `YYYY-MM-DD` of Unix seconds (valid through the year 9999). */
export function historyDate(when: number): string {
  return new Date(when * 1000).toISOString().slice(0, 10);
}

/** `1 entry` or `<n> entries`. */
export function historyCount(n: number): string {
  return n === 1 ? '1 entry' : `${n} entries`;
}

/**
 * The one-line summary a verifier shows beside, never instead of, the SDPP result for a record signed by `selector`
 * with `publicKey`.
 */
export function historyKeySummary(report: HistoryReportLike, selector: string, publicKey: Uint8Array): string {
  const error = firstError(report);
  if (error) return `Key history: INVALID${error.index === null ? '' : ` at entry #${error.index}`} (${error.code})`;
  const key = report.keys.get(selector);
  if (!key) return `Key history: WARNING, ${selector} is not in the key history of ${report.domain}`;
  if (!equalBytes(key.keyFingerprint, sha512(publicKey))) {
    return `Key history: WARNING, this is not the key the history records for ${selector}`;
  }
  let how: string;
  if (key.added === 0) how = 'first key, trusted on first use';
  else if (key.anchor === key.added) how = 'WARNING: unendorsed change';
  else if (key.anchor) how = `endorsed by ${key.endorsedBy}, but WARNING: that traces back to the unendorsed entry #${key.anchor}`;
  else how = `endorsed by ${key.endorsedBy}`;
  const parts = [`Key history: ${selector} added ${historyDate(report.entries[key.added].time)}, ${how}`];
  if (key.root) parts.push('WARNING: this is a root key, which must not sign content');
  if (key.notAfter !== null) parts.push(`retired from ${historyDate(key.notAfter)}`);
  if (key.revoked !== null) {
    const revoke = report.entries[key.revoked];
    parts.push(`revoked ${historyDate(revoke.time)}` + (revoke.endorser === null ? ' (WARNING: unendorsed)' : ''));
  }
  const unendorsed = report.findings.filter(f => f.code === 'unendorsed').length;
  parts.push(historyCount(report.entries.length) + (unendorsed ? `, ${unendorsed} unendorsed` : ''));
  return parts.join('; ');
}

// --- Monitoring --------------------------------------------------------------------------------------------------

/** Each selector's single SDPP key record TXT string, or null (or absent) when there is none. */
export type HistoryDnsRecords = ReadonlyMap<string, string | null | undefined> |
  Readonly<Record<string, string | null | undefined>>;

/**
 * Warnings from comparing a valid history with live key records. Pass every selector in the history and any seen in
 * signed content; active non-root history keys missing from `dns` count as absent. Sorted by selector; empty for an
 * invalid history.
 */
export function compareHistoryDns(report: HistoryReportLike, dns: HistoryDnsRecords): HistoryFinding[] {
  if (firstError(report)) return [];
  const records = dns instanceof Map ? dns as ReadonlyMap<string, unknown>
    : new Map(Object.entries(dns as Readonly<Record<string, unknown>>));
  const found: HistoryFinding[] = [];
  const warn = (selector: string, code: string, text: string) => found.push(finding(null, 'warning', code, text, selector));
  const implied = [...report.keys.values()].filter(key => key.revoked === null && !key.root).map(key => key.selector);
  for (const selector of [...new Set([...records.keys(), ...implied])].sort()) {
    const txt = records.get(selector), key = report.keys.get(selector);
    if (txt === null || txt === undefined) {
      if (key && key.revoked === null && !key.root) {
        warn(selector, 'missing-from-dns', `${selector} is active in the history but has no key record`);
      }
      continue;
    }
    let m = typeof txt === 'string' ? DNS_KEY_RECORD.exec(txt) : null;
    let ph: Uint8Array | null = null, cutoff: number | null = null;
    try {
      if (m?.[2]) ph = decode64(m[2], 64);
      if (m && m[3] !== undefined) {
        cutoff = Number(m[3]);
        if (cutoff > MAX_TIME) m = null;
      }
    } catch (error) {
      if (!(error instanceof FormatError)) throw error;
      m = null;
    }
    if (!m) {
      warn(selector, 'malformed-dns', `The key record of ${selector} is malformed`);
      continue;
    }
    if (!key) {
      if (ph !== null) warn(selector, 'not-in-history', `DNS publishes a key for ${selector}, which the history lacks`);
    } else if (ph === null) {
      if (key.revoked === null) warn(selector, 'revocation-not-logged', `${selector} is revoked in DNS but not in the history`);
    } else if (key.revoked !== null) {
      warn(selector, 'revoked-key-in-dns', `${selector} is revoked in the history but still published`);
    } else if (m[1] !== key.algorithm || !equalBytes(ph, key.keyFingerprint)) {
      warn(selector, 'dns-key-changed', `DNS publishes a different key for ${selector} than the history`);
    } else if (key.root) {
      warn(selector, 'root-key-in-dns', `The root key ${selector} is published in DNS; keep it offline`);
    } else if (cutoff !== key.notAfter) {
      warn(selector, 'na-mismatch', `DNS and the history disagree on the retirement cutoff of ${selector}`);
    }
  }
  return found;
}

/**
 * Groups of different entries, gathered from anywhere, for the same domain with the same `prev` (or rival first
 * entries). An honest publisher never produces one. Groups appear in order of first occurrence, each sorted.
 */
export function findHistoryForks(lines: Iterable<string>): string[][] {
  const groups = new Map<string, Set<string>>();
  for (const line of lines) {
    const entry = parseHistoryEntry(line);
    const key = `${entry.domain} ${entry.prev === null ? '-' : base64(entry.prev)}`;
    const group = groups.get(key) ?? new Set<string>();
    group.add(line);
    groups.set(key, group);
  }
  return [...groups.values()].filter(group => group.size > 1).map(group => [...group].sort());
}

/**
 * Null when `current` keeps every entry of a previously seen copy `pinned` (it may append); otherwise the first index
 * that was rewritten or removed.
 */
export function historyDivergence(pinned: readonly string[], current: readonly string[]): number | null {
  for (const [i, line] of pinned.entries()) {
    if (i >= current.length || current[i] !== line) return i;
  }
  return null;
}

/** The 32 octets recorded in a transparency log for an entry: SHA-256 of the line without its LF. */
export function historyLogMessage(line: string): Uint8Array {
  if (typeof line !== 'string' || line.length > MAX_LINE || !PRINTABLE_LINE.test(line)) {
    throw new RangeError('Expected a key history entry line');
  }
  return sha256(ascii(line));
}

// --- The kh evidence field ---------------------------------------------------------------------------------------

/** The `kh` value for records signed now: canonical Base64 SHA-512 of the newest entry. */
export function historyPointer(lines: readonly string[]): string {
  if (!lines.length) throw new RangeError('An empty key history has no newest entry');
  const last = lines[lines.length - 1];
  if (typeof last !== 'string' || !isAscii(last)) throw new TypeError('Expected key history entry lines');
  return base64(sha512(ascii(last)));
}

/** A `historyPointer` signing option value: canonical padded Base64 of 64 octets. */
export function checkHistoryPointerValue(value: string): string {
  let ok = typeof value === 'string';
  if (ok) {
    try { ok = from64(value).length === 64; } catch { ok = false; }
  }
  if (!ok) throw new RangeError('A key history pointer is the canonical Base64 SHA-512 of a history entry');
  return value;
}

/**
 * Where a record's `kh` pointer places its signing in a valid history of its domain: a `pointer-found` note at entry j,
 * with `pointer-before-added` or `pointer-after-revoked` warnings when the signing selector was added after j or
 * revoked at or before j; otherwise one `pointer-ambiguous`, `pointer-malformed` or `pointer-not-found` warning. Empty
 * when the record has no `kh`, the history is invalid, or the domains differ.
 */
export function checkHistoryPointer(report: HistoryReportLike, record: PointerRecord): HistoryFinding[] {
  const values = record.evidence.filter(field => field.name === 'kh').map(field => field.value);
  if (!values.length || firstError(report) || record.domain !== report.domain) return [];
  if (values.length > 1) {
    return [finding(null, 'warning', 'pointer-ambiguous', 'The record has more than one kh pointer; all are ignored')];
  }
  let digest: Uint8Array;
  try {
    digest = decode64(values[0], 64);
  } catch (error) {
    if (!(error instanceof FormatError)) throw error;
    return [finding(null, 'warning', 'pointer-malformed', 'The kh pointer is not a SHA-512 entry hash')];
  }
  const j = report.entries.findIndex(entry => equalBytes(entry.digest, digest));
  if (j < 0) {
    return [finding(null, 'warning', 'pointer-not-found',
      'The kh pointer matches no entry: the history was rewritten or the pointer altered')];
  }
  const found = [finding(j, 'note', 'pointer-found',
    `The record claims to have been signed when the history had ${historyCount(j + 1)}`)];
  const key = report.keys.get(record.selector);
  if (key && key.added > j) {
    found.push(finding(j, 'warning', 'pointer-before-added', `${record.selector} was added after entry #${j}`));
  }
  if (key && key.revoked !== null && key.revoked <= j) {
    found.push(finding(j, 'warning', 'pointer-after-revoked', `${record.selector} was revoked at or before entry #${j}`));
  }
  return found;
}

// --- Publishing --------------------------------------------------------------------------------------------------

function historyTime(value: number | null | undefined): number {
  const when = value ?? Math.floor(Date.now() / 1000);
  if (typeof when !== 'number' || !Number.isInteger(when) || when < 0 || when > MAX_TIME) {
    throw new RangeError(`Times are integers from 0 to ${MAX_TIME}`);
  }
  return when;
}

function privateSpec(key: PrivateKey): AlgorithmSpec {
  const spec = key && typeof key === 'object' && key.seed instanceof Uint8Array && key.seed.length === 32
    ? algorithmSpec(key.algorithm) : undefined;
  if (!spec) throw new TypeError('Expected an ML-DSA private key ({ algorithm, seed })');
  return spec;
}

function sign(key: PrivateKey, role: HistoryRole, unsigned: string): string {
  const spec = privateSpec(key);
  return base64(spec.dsa.sign(historySigningInput(role, unsigned), spec.dsa.keygen(key.seed).secretKey));
}

function existing(lines: readonly string[], domain: string): HistoryReport | null {
  if (!lines.length) {
    checkDomain(domain);
    return null;
  }
  const report = verifyHistory(lines, domain);
  const error = report.error;
  if (error) {
    throw new HistoryError(`The existing key history is invalid at entry #${error.index} (${error.code}): ${error.text}`,
      error.code, error.index);
  }
  return report;
}

function finish(lines: readonly string[], domain: string, unsigned: string, key: PrivateKey | null,
  endorser: HistoryEndorser | null | undefined): string {
  let line = unsigned;
  if (key) line += '; pb=' + sign(key, 'pop', unsigned);
  if (endorser) line += '; ob=' + sign(endorser.key, 'endorse', unsigned);
  const error = verifyHistory([...lines, line], domain).error;
  if (error) {
    throw new HistoryError(`The new entry would break the key history (${error.code}): ${error.text}`, error.code, error.index);
  }
  return line;
}

function fields(event: HistoryEvent, domain: string, selector: string, algorithm: string, keyFingerprint: Uint8Array,
  when: number, notAfter: number | null | undefined, root: boolean, lines: readonly string[],
  endorser: HistoryEndorser | null | undefined): string[] {
  const list = [`v=${ENTRY_VERSION}`, `e=${event}`, `d=${domain}`, `s=${selector}`, `a=${algorithm}`,
    `ph=${base64(keyFingerprint)}`, `t=${when}`];
  if (notAfter != null) list.push(`na=${historyTime(notAfter)}`);
  if (root) list.push('r=root');
  if (lines.length) list.push(`prev=${historyPointer(lines)}`);
  if (endorser) {
    privateSpec(endorser.key);
    owner(domain, endorser.selector);
    list.push(`es=${endorser.selector}`);
  }
  return list;
}

/**
 * The `add` entry (without LF) that appends `key` under `selector` to the valid history `lines` (empty to start one).
 * Without an endorser, any entry after the first is an unendorsed change, which verifiers and monitors flag. Throws
 * HistoryError rather than break a chain rule.
 */
export function historyAdd(lines: readonly string[], domain: string, selector: string, key: PrivateKey,
  options: HistoryAddOptions = {}): string {
  const list = [...lines];
  existing(list, domain);
  owner(domain, selector);
  const spec = privateSpec(key);
  const publicKey = spec.dsa.keygen(key.seed).publicKey;
  const unsigned = fields('add', domain, selector, spec.name, sha512(publicKey), historyTime(options.time),
    options.notAfter, Boolean(options.root), list, options.endorser);
  unsigned.push(`p=${base64(publicKey)}`);
  return finish(list, domain, unsigned.join('; '), key, options.endorser);
}

function change(event: 'retire' | 'revoke', lines: readonly string[], domain: string, selector: string,
  notAfter: number | null, options: HistoryChangeOptions): string {
  const list = [...lines];
  const report = existing(list, domain);
  const key = report?.keys.get(selector);
  if (!key || key.revoked !== null) {
    throw new HistoryError(`${selector} is not an active key in the history`, 'not-active', list.length);
  }
  const unsigned = fields(event, domain, selector, key.algorithm, key.keyFingerprint, historyTime(options.time), notAfter,
    false, list, options.endorser);
  return finish(list, domain, unsigned.join('; '), null, options.endorser);
}

/**
 * The `retire` entry setting the retirement cutoff `notAfter` (the key record's `na`) of an active key. The key may
 * endorse its own retirement.
 */
export function historyRetire(lines: readonly string[], domain: string, selector: string, notAfter: number,
  options: HistoryChangeOptions = {}): string {
  if (notAfter == null) throw new TypeError('A retirement needs the cutoff notAfter');
  return change('retire', lines, domain, selector, notAfter, options);
}

/** The `revoke` entry for an active key. The key may endorse its own revocation; revoke the DNS key record first. */
export function historyRevoke(lines: readonly string[], domain: string, selector: string,
  options: HistoryChangeOptions = {}): string {
  return change('revoke', lines, domain, selector, null, options);
}
