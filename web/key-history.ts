// key-history.html: checks a key history (a domain's published one, a local file or the example) against every chain
// rule and lists its entries, keys and findings, as `sdpp history-verify` does. On request it compares a fetched
// history with live DNS, as `sdpp history-verify --dns` does, and checks the Sigsum proofs of its entries, as
// `sdpp history-verify --log` does. A key history is informational: nothing here changes a verification result.
import './copy';
import { FormatError, isKeyCandidate, owner } from './core';
import { diagnoseDns, endpoints, type Provider } from './doh';
import { el, element } from './dom';
import {
  entryEndorsement, entryEvent, findingWithCode, historyResult, historyWhen, keyAlgorithm, keyEndorsement,
  logEntryText, logFindings, requestFailed,
} from './history-ui';
import {
  compareHistoryDns, historyCount, historyDate, historyUrl, MAX_HISTORY, readHistory, type HistoryReport,
} from './keyhistory';
import { fetchHistory } from './network';
import { action, provider } from './verifier-ui';

const EXAMPLE_URL = './examples/key-history/entries.txt';
const EXAMPLE_DOMAIN = 'example.org';
/** Concurrent DNS-over-HTTPS lookups when comparing with live DNS. */
const DNS_LOOKUPS = 4;

const reasonOf = (error: unknown) => (error instanceof Error ? error.message || error.name : String(error));

function domainOf(input: HTMLInputElement): string {
  const domain = input.value.trim().replace(/\.+$/, '').toLowerCase();
  if (!domain) throw new Error('Enter a domain name (for example, example.org)');
  try {
    historyUrl(domain);
  } catch (error) {
    if (error instanceof FormatError) throw new Error(`${domain} is not a valid domain name`);
    throw error;
  }
  input.value = domain;
  return domain;
}

let tables = 0;

function table(caption: string, columns: readonly string[], rows: readonly (readonly string[])[]): HTMLElement {
  const id = `kh-table-${++tables}`;
  const scroll = document.createElement('div');
  scroll.className = 'table-scroll';
  scroll.tabIndex = 0;
  scroll.setAttribute('role', 'region');
  scroll.setAttribute('aria-labelledby', id);
  const t = document.createElement('table');
  t.className = 'lib-table';
  const title = element('caption', caption);
  title.id = id;
  const head = document.createElement('tr');
  for (const column of columns) {
    const th = element('th', column);
    th.scope = 'col';
    head.append(th);
  }
  const thead = document.createElement('thead');
  thead.append(head);
  const tbody = document.createElement('tbody');
  for (const row of rows) {
    const tr = document.createElement('tr');
    row.forEach((cell, i) => {
      if (i) {
        tr.append(element('td', cell));
        return;
      }
      const th = element('th', cell);
      th.scope = 'row';
      tr.append(th);
    });
    tbody.append(tr);
  }
  t.append(title, thead, tbody);
  scroll.append(t);
  const section = document.createElement('section');
  section.append(scroll);
  return section;
}

function listBlock(title: string, items: readonly string[]): HTMLElement {
  const section = document.createElement('section');
  const ul = document.createElement('ul');
  ul.append(...items.map(text => element('li', text)));
  section.append(element('strong', title), ul);
  return section;
}

function scopeLine(domain: string): HTMLElement {
  const scope = element('p', `Key history of ${domain}`);
  scope.className = 'result-scope';
  return scope;
}

/** The result, then (for a valid history) its entries, keys, warnings and notes. */
function showReport(target: HTMLElement, report: HistoryReport, source: string) {
  const head = document.createElement('section');
  const result = element('strong', historyResult(report));
  result.dataset.kind = report.valid ? 'verified' : 'invalid';
  head.append(result);
  const parts: HTMLElement[] = [scopeLine(report.domain), head];
  if (!report.valid) {
    head.append(element('p', 'Nothing in an invalid key history can be trusted, so its entries and keys are not listed.'));
  } else {
    const { entries } = report;
    const when = (index: number) => `#${index}, ${historyDate(entries[index].time)}`;
    parts.push(
      table('Entries', ['#', 'Time (UTC)', 'Event', 'Selector', 'How endorsed'], entries.map((entry, i) => [
        `#${i}`, historyWhen(entry.time).replace(/ UTC$/, ''), entryEvent(entry), entry.selector, entryEndorsement(i, entry),
      ])),
      table('Keys', ['Selector', 'Algorithm', 'Root', 'Added', 'Endorsed by', 'Retired from', 'Revoked'],
        [...report.keys.values()].map(key => [
          key.selector, keyAlgorithm(key), key.root ? 'yes' : 'no', when(key.added), keyEndorsement(key),
          key.notAfter === null ? 'not retired' : historyWhen(key.notAfter), key.revoked === null ? 'no' : when(key.revoked),
        ])),
    );
    const warnings = report.findings.filter(f => f.level === 'warning').map(findingWithCode);
    const notes = report.findings.filter(f => f.level === 'note').map(findingWithCode);
    if (warnings.length) parts.push(listBlock('Warnings', warnings));
    if (notes.length) parts.push(listBlock('Notes', notes));
  }
  parts.push(element('p', 'Key history is informational: it never changes a verification result.'),
    element('p', `Source: ${source}`));
  target.replaceChildren(...parts);
}

function showUnavailable(target: HTMLElement, domain: string, reason: string) {
  const section = document.createElement('section');
  section.append(element('strong', 'Unavailable'), element('p', reason));
  if (requestFailed(reason)) {
    const note = document.createElement('p');
    note.append('Browsers can read a key history only when the publisher sends ', element('code', 'Access-Control-Allow-Origin: *'),
      '. The command-line tool has no such limit: ', element('code', `sdpp history-verify --domain ${domain}`), '.');
    section.append(note);
  }
  target.replaceChildren(scopeLine(domain), section, element('p', `Source: ${historyUrl(domain)}`));
}

type LiveRecord = { txt: string | null; reason?: undefined } | { reason: string; txt?: undefined };

/** A selector's key record as `sdpp history-verify --dns` reads it: its `v=SDPP1` strings, or null when there is none. */
async function liveRecord(domain: string, selector: string, resolver: Provider): Promise<LiveRecord> {
  try {
    const diag = await diagnoseDns(owner(domain, selector), resolver);
    if (diag.aliasError) return { reason: diag.aliasError };
    const candidates = diag.txt.filter(isKeyCandidate);
    return { txt: candidates.length ? candidates.join(' | ') : null };
  } catch (error) {
    return { reason: reasonOf(error) };
  }
}

async function eachLimited<T, R>(items: readonly T[], limit: number, work: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await work(items[i]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

/** Compares a valid history with the live key records of every selector in it, as a monitor does. */
async function compareWithDns(target: HTMLElement, report: HistoryReport, resolver: Provider) {
  const selectors = [...report.keys.keys()].sort();
  const live = await eachLimited(selectors, DNS_LOOKUPS, selector => liveRecord(report.domain, selector, resolver));
  const dns = new Map<string, string | null>();
  const rows = selectors.map((selector, i) => {
    const record = live[i];
    if (record.reason !== undefined) return `${selector}: not compared (${record.reason})`;
    dns.set(selector, record.txt);
    return `${selector}: ${record.txt ?? 'no key record'}`;
  });
  // A selector that could not be looked up is left out, rather than reported as missing from DNS.
  const warnings = compareHistoryDns(report, dns).filter(f => f.selector !== null && dns.has(f.selector));
  const outcome = warnings.length ? listBlock('Warnings', warnings.map(findingWithCode)) : document.createElement('section');
  if (!warnings.length) {
    outcome.append(element('strong', dns.size ? 'No differences found' : 'Nothing compared'));
  }
  target.replaceChildren(listBlock('Key records in DNS', rows), outcome,
    element('p', 'Key history is informational: it never changes a verification result.'),
    element('p', `Resolver: ${endpoints[resolver]}.`));
}

/**
 * Checks the Sigsum proof of every entry of a fetched valid history, fetched with submitter.pub from beside
 * entries.txt, as `sdpp history-verify --log` does.
 */
async function checkPublicLog(target: HTMLElement, report: HistoryReport) {
  const { checkHistoryLog } = await import('./public-log');
  const check = await checkHistoryLog(report, report.entries.keys());
  const now = Math.floor(Date.now() / 1000);
  const head = document.createElement('section');
  const parts: HTMLElement[] = [head];
  if (check.status !== 'checked') {
    const title = element('strong', 'Not checked');
    title.dataset.kind = 'warn';
    head.append(title);
  } else {
    const entries = [...check.entries.values()];
    const verified = entries.filter(entry => entry.status === 'verified').length;
    const title = element('strong', verified === entries.length ? `On public record: ${historyCount(verified)}`
      : `On public record: ${verified} of ${historyCount(entries.length)}`);
    title.dataset.kind = verified === entries.length ? 'verified' : 'warn';
    head.append(title);
    parts.push(table(`Sigsum proofs (policy ${check.policy})`, ['#', 'Selector', 'Public log'], entries.map(entry => [
      `#${entry.index}`, report.entries[entry.index].selector, logEntryText(entry, check.policy, now),
    ])));
  }
  const warnings = logFindings(check).map(findingWithCode);
  if (warnings.length) parts.push(listBlock('Warnings', warnings));
  parts.push(element('p', 'Key history is informational: it never changes a verification result.'),
    element('p', `Source: ${new URL('.', historyUrl(report.domain)).href}`));
  target.replaceChildren(...parts);
}

export function wireKeyHistory() {
  const fetchForm = el<HTMLFormElement>('kh-fetch-form');
  const domainInput = el<HTMLInputElement>('kh-domain');
  const fileForm = el<HTMLFormElement>('kh-file-form');
  const fileInput = el<HTMLInputElement>('kh-file');
  const fileDomainInput = el<HTMLInputElement>('kh-file-domain');
  const result = el('kh-result');
  const dnsBlock = el('kh-dns');
  const dnsForm = el<HTMLFormElement>('kh-dns-form');
  const providerSelect = el<HTMLSelectElement>('provider');
  const dnsResult = el('kh-dns-result');
  const logBlock = el('kh-log');
  const logForm = el<HTMLFormElement>('kh-log-form');
  const logResult = el('kh-log-result');

  let fetched: HistoryReport | null = null;
  // The DNS comparison and the public log check are offered for a fetched valid history.
  const offerChecks = (report: HistoryReport | null) => {
    fetched = report;
    dnsBlock.hidden = report === null;
    dnsResult.replaceChildren();
    logBlock.hidden = report === null;
    logResult.replaceChildren();
  };
  const clear = () => {
    result.replaceChildren();
    offerChecks(null);
  };
  for (const input of [domainInput, fileInput, fileDomainInput]) {
    input.addEventListener('input', clear);
    input.addEventListener('change', clear);
  }
  providerSelect.addEventListener('change', () => dnsResult.replaceChildren());

  const params = new URLSearchParams(window.location.search);
  if (params.get('domain')) domainInput.value = params.get('domain')!;

  fetchForm.addEventListener('submit', event => {
    event.preventDefault();
    offerChecks(null);
    void action(result, async () => {
      const domain = domainOf(domainInput);
      let data: Uint8Array;
      try {
        data = await fetchHistory(domain);
      } catch (error) {
        showUnavailable(result, domain, reasonOf(error));
        return;
      }
      const report = readHistory(data, domain);
      showReport(result, report, historyUrl(domain));
      if (report.valid) offerChecks(report);
    });
  });

  fileForm.addEventListener('submit', event => {
    event.preventDefault();
    offerChecks(null);
    void action(result, async () => {
      const file = fileInput.files?.[0];
      if (!file) throw new Error('Choose a key history file (entries.txt) first');
      const domain = domainOf(fileDomainInput);
      if (file.size > MAX_HISTORY) throw new Error(`${file.name} exceeds ${MAX_HISTORY} bytes`);
      showReport(result, readHistory(new Uint8Array(await file.arrayBuffer()), domain), `${file.name} (a local file)`);
    });
  });

  el('kh-example').addEventListener('click', () => {
    offerChecks(null);
    void action(result, async () => {
      const response = await fetch(new URL(EXAMPLE_URL, document.baseURI));
      if (!response.ok) throw new Error(`The example is unavailable (HTTP ${response.status})`);
      const data = new Uint8Array(await response.arrayBuffer());
      showReport(result, readHistory(data, EXAMPLE_DOMAIN), 'the example history, examples/key-history/entries.txt');
    });
  });

  dnsForm.addEventListener('submit', event => {
    event.preventDefault();
    const report = fetched;
    if (report) void action(dnsResult, () => compareWithDns(dnsResult, report, provider()));
  });

  logForm.addEventListener('submit', event => {
    event.preventDefault();
    const report = fetched;
    if (report) void action(logResult, () => checkPublicLog(logResult, report));
  });
}

if (typeof document !== 'undefined' && document.getElementById('kh-fetch-form')) wireKeyHistory();
