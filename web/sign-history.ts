// The key history given to the web signers (sign.html, sign-file.html): checked like `sdpp sign --history`
// (python/sdpp/cli.py `_signing_history` and `_history_pointer`), with the same refusals and warnings.
import { sha512 } from '@noble/hashes/sha2.js';
import { equalBytes, type Algorithm } from './core';
import { atEntry, historyWhen } from './history-ui';
import {
  HistoryError, historyPointer, MAX_HISTORY, splitHistory, verifyHistory, type HistoryReport,
} from './keyhistory';

export interface SigningHistory {
  name: string;
  lines: string[];
  report: HistoryReport;
}

/**
 * Reads and checks the key history file given to a signer. It must be a valid history of `domain` that does not make
 * `selector` a root key; otherwise this throws an Error with the command-line tool's message.
 */
export async function readSigningHistory(file: File, domain: string, selector: string): Promise<SigningHistory> {
  const name = file.name;
  if (file.size > MAX_HISTORY) throw new Error(`${name} exceeds ${MAX_HISTORY} bytes`);
  let lines: string[];
  try {
    lines = splitHistory(new Uint8Array(await file.arrayBuffer()));
  } catch (error) {
    if (error instanceof HistoryError) throw new Error(`${name}: ${error.message}`);
    throw error;
  }
  const report = verifyHistory(lines, domain);
  const error = report.error;
  if (error) throw new Error(`${name}: the key history is invalid${atEntry(error.index)} (${error.code}): ${error.text}`);
  if (report.keys.get(selector)?.root) {
    throw new Error(`${selector} is a root key in the key history ${name}: root keys must not sign content`);
  }
  return { name, lines, report };
}

/** The warning, if any, where the history disagrees with signing now with this key as `selector`. */
export function signingHistoryWarnings(history: SigningHistory, selector: string, algorithm: Algorithm,
  publicKey: Uint8Array, now = Math.floor(Date.now() / 1000)): string[] {
  const { name } = history;
  const entry = history.report.keys.get(selector);
  if (!entry) {
    return [`${selector} is not in the key history ${name}; add it (sdpp history-add) before publishing its key record`];
  }
  if (entry.algorithm !== algorithm || !equalBytes(entry.keyFingerprint, sha512(publicKey))) {
    return [`the key history ${name} records a different key for ${selector} than the one signing`];
  }
  if (entry.revoked !== null) {
    return [`${selector} is revoked in the key history ${name} (entry #${entry.revoked}); a revoked key must not sign`];
  }
  if (entry.notAfter !== null && now > entry.notAfter) {
    return [`the key history ${name} retires ${selector} from ${historyWhen(entry.notAfter)}; signatures made after that do not verify`];
  }
  return [];
}

/** The `kh` pointer for the records signed now: the newest entry of the history. */
export const signingHistoryPointer = (history: SigningHistory) => historyPointer(history.lines);

/** The result row: `points to entry #<n> of <file> (kh)`. */
export const signingHistoryRow = (history: SigningHistory) =>
  `points to entry #${history.lines.length - 1} of ${history.name} (kh)`;
