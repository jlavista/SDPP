// The public log check of a key history in the browser: the Sigsum proofs of its entries, fetched from the publisher
// beside entries.txt and verified offline (web/sigsum.ts). Loaded on demand: it bundles the Sigsum verifier and the
// built-in Sigsum policies, the same files as python/sdpp/sigsum_policies/. Informational: it never changes a
// verification result.
import { historyLogMessage, type HistoryReportLike } from './keyhistory';
import { fetchHistoryFile } from './network';
import { checkLog, type LogCheck } from './sigsum';

const POLICY_FILES = import.meta.glob<string>('../python/sdpp/sigsum_policies/*.builtin-policy',
  { query: '?raw', import: 'default', eager: true });

/** The built-in Sigsum policies by name, e.g. `sigsum-generic-2025-1`. */
export const BUILTIN_POLICIES: ReadonlyMap<string, string> = new Map(Object.entries(POLICY_FILES).map(([path, text]) =>
  [path.slice(path.lastIndexOf('/') + 1, -'.builtin-policy'.length), text]));

/**
 * Checks the Sigsum proofs of the entries `indexes` of a valid key history. `fetch(name)` returns `submitter.pub` or
 * `<n>.proof` from the history folder (by default the publisher's, https://<domain>/.well-known/sdpp/history/).
 */
export function checkHistoryLog(report: HistoryReportLike, indexes: Iterable<number>,
  fetch: (name: string) => Promise<Uint8Array | string> = name => fetchHistoryFile(report.domain, name)): Promise<LogCheck> {
  const sorted = [...new Set(indexes)].sort((a, b) => a - b);
  const messages = new Map(sorted.map(i => [i, historyLogMessage(report.entries[i].line)]));
  return checkLog(messages, fetch, BUILTIN_POLICIES);
}
