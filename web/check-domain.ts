import {
  algorithmLabel, algorithmSpec, FormatError, httpsKeyUrl, httpsLineMatches, isKeyCandidate, octets, owner,
  publicKeyUrl, revocationLine,
} from './core';
import { checkPublicKeyFile, checkPublicRecord, pubFinding, publicRecordFinding, verdict, type Finding } from './domain-helpers';
import { el, element } from './dom';
import { diagnoseAgreement, endpoints, type ClassifiedDns } from './doh';
import {
  findingRow, firstLogged, logTexts, lookupHistory, registrationTexts, requestFailed, summaryText,
  unavailableRegistration, type HistoryLookup,
} from './history-ui';
import { compareHistoryDns } from './keyhistory';
import { inspectPublicKeyFile, inspectPublisherHttps, type HttpsCheck } from './network';
import type { Registration } from './rdap';
import type { LogCheck } from './sigsum';
import { action, provider } from './verifier-ui';

export { checkPublicKeyFile, pubFinding, verdict };

const code = (text: string) => element('code', text);
const quoted = (bytes: Uint8Array) => JSON.stringify(octets(bytes));

function section(heading: string, finding: Finding) {
  const sec = document.createElement('section');
  const title = element('strong', heading);
  title.dataset.kind = finding.kind;
  sec.append(title, element('p', finding.summary));
  if (finding.extras) sec.append(...finding.extras);
  return sec;
}

function lineDetails(summary: string, lines: [string, string][]) {
  const details = document.createElement('details');
  details.append(element('summary', summary));
  for (const [label, value] of lines) {
    const p = document.createElement('p');
    p.className = 'domain-line';
    p.append(`${label}: `, code(value));
    details.append(p);
  }
  return details;
}

function dnsFinding(dns: ClassifiedDns, ownerName: string): Finding {
  const { diag, key, dnsError } = dns;
  const state = diag.state === 'secure'
    ? 'DNSSEC authenticated (AD=1).'
    : diag.state === 'insecure'
      ? 'Confirmed unsigned delegation (no DNSSEC).'
      : 'DNSSEC state indeterminate (a broken DNSSEC chain, or the resolver could not prove the zone unsigned).';
  const extras = diag.txt.length ? [lineDetails(`TXT values returned (${diag.txt.length})`, diag.txt.map((t, i) => [`TXT ${i + 1}`, t]))] : [];
  if (diag.rcode === 'NXDOMAIN') return { kind: 'invalid', summary: `${state} No record exists at ${ownerName} (NXDOMAIN).` };
  if (!key) return { kind: 'invalid', summary: `${state} ${dnsError ?? 'Expected exactly one v=SDPP1 TXT record.'}`, extras };
  if (diag.state === 'indeterminate') {
    return { kind: 'warn', summary: `${state} A key record is present, but verifiers cannot rely on it until the DNSSEC state is established.`, extras };
  }
  if (key.revoked) return { kind: 'other', summary: `${state} The key record revokes the selector (empty ph=).`, extras };
  if (!algorithmSpec(key.algorithm)) {
    return { kind: 'invalid', summary: `${state} The key record names a=${key.algorithm}, which is not a registered algorithm (mldsa87 or mldsa65).`, extras };
  }
  const retiredNote = key.notAfter != null
    ? ` Key retirement cutoff na=${key.notAfter} (${new Date(key.notAfter * 1000).toISOString().replace('.000Z', 'Z')}): only signatures with a trusted RFC 3161 timestamp before cutoff will verify.`
    : '';
  return { kind: 'verified', summary: `${state} One well-formed key record for ${algorithmLabel(key.algorithm)}.${retiredNote}`, extras };
}

function httpsFinding(dns: ClassifiedDns, https: HttpsCheck | undefined): Finding {
  const { diag, key } = dns;
  if (!https) {
    if (diag.state === 'secure') return { kind: 'verified', summary: 'Not required: DNSSEC already authenticates the key record. Verifiers never contact your server on this path.' };
    return { kind: 'other', summary: diag.state === 'indeterminate'
      ? 'Not checked: verifiers never contact the publisher while the DNSSEC state is indeterminate.'
      : 'Not checked: there is no usable DNS key record to confirm.' };
  }
  const extras: HTMLElement[] = https.hint ? [element('p', https.hint)] : [];
  if (!https.ok || !https.body || !key) return { kind: 'invalid', summary: https.reason, extras };
  if (httpsLineMatches(https.body, key.line)) {
    return { kind: 'verified', summary: `${https.reason} The line is byte-identical to the DNS key record${https.redirectedTo ? ` (after an allowed redirect to ${https.redirectedTo})` : ''}.` };
  }
  extras.push(lineDetails('Compare the two lines', [['DNS TXT', key.line], ['HTTPS body', quoted(https.body)]]));
  return {
    kind: 'invalid',
    summary: `${https.reason} But the body is not the DNS line byte for byte (optionally followed by one LF or CRLF, at most 256 octets).`,
    extras,
  };
}

function render(target: HTMLElement, domain: string, selector: string, ownerName: string, resolverUrl: string,
  dns: ClassifiedDns, https: HttpsCheck | undefined, pubCheck: HttpsCheck | undefined) {
  const pub = pubFinding(dns, pubCheck);
  const v = verdict(dns, https, pub, domain, selector, ownerName);
  const head = document.createElement('section');
  const badge = element('strong', v.badge);
  badge.dataset.kind = v.kind;
  const summary = element('p', v.summary);
  head.append(badge, summary);
  const where = document.createElement('p');
  where.className = 'domain-meta';
  where.append('DNS record: ', code(ownerName), document.createElement('br'),
    'HTTPS line: ', code(httpsKeyUrl(domain, selector)), document.createElement('br'),
    'Public key file: ', code(publicKeyUrl(domain, selector)));
  head.append(where);
  if (dns.key?.revoked === false && v.kind === 'verified') {
    const lifecycleLines: [string, string][] = [
      ['Retire without invalidating older timestamped files (replace <unix-time>)', `v=SDPP1; a=${dns.key.algorithm}; ph=${dns.key.fingerprint}; na=<unix-time>`],
      ['Revoke immediately (invalidates all files under this selector)', revocationLine(dns.key.algorithm)],
    ];
    head.append(lineDetails('How to retire or revoke this selector later', lifecycleLines));
  }
  const history = document.createElement('section');
  history.className = 'history-block';
  history.append(element('strong', 'Key history'), element('p', 'Checking the key history…'));
  const age = document.createElement('section');
  age.className = 'history-block';
  age.append(element('strong', 'Domain age'), element('p', 'Checking when the domain was registered…'));
  target.replaceChildren(head,
    section('1. DNS TXT record and DNSSEC', dnsFinding(dns, ownerName)),
    section('2. Publisher HTTPS line', httpsFinding(dns, https)),
    section('3. Public key file (.pub, optional)', pub),
    history,
    age,
    element('p', `Resolver: ${dns.diag.resolvers?.join(', ') || resolverUrl}.`));
  return { history, age, badge, summary };
}

/**
 * The single `v=SDPP1` TXT string of the check's DNS lookup, or null when there is none; undefined when the history
 * must not be compared with it (an alias error, an indeterminate DNSSEC state or several key records).
 */
function comparableTxt(dns: ClassifiedDns): string | null | undefined {
  const { diag } = dns;
  if (diag.aliasError || diag.state === 'indeterminate') return undefined;
  const candidates = diag.txt.filter(isKeyCandidate);
  return candidates.length > 1 ? undefined : candidates[0] ?? null;
}

/** A history lookup with the public log check of its first entry and of the entry that added the selector's key. */
interface HistoryCheck {
  lookup: HistoryLookup;
  log: LogCheck | null;
}

/** Fetches the key history and, when it is valid, checks its public log; never rejects. */
async function checkHistory(domain: string, selector: string): Promise<HistoryCheck> {
  const lookup = await lookupHistory(domain);
  const key = lookup.report?.keys.get(selector);
  if (!lookup.report?.valid) return { lookup, log: null };
  const indexes = new Set([0, ...(key ? [key.added] : [])]);
  try {
    const { checkHistoryLog } = await import('./public-log');
    return { lookup, log: await checkHistoryLog(lookup.report, indexes) };
  } catch {
    return { lookup, log: null };
  }
}

/** Fills the key history block after the result; informational, it never changes the verdict. */
function showHistory(block: HTMLElement, checked: HistoryCheck, selector: string, txt: string | null | undefined,
  now: number) {
  if (!block.isConnected) return;
  const { lookup, log } = checked;
  const rows: HTMLElement[] = [];
  if (!lookup.report) {
    rows.push(element('p', `unavailable (${lookup.unavailable})`));
    if (requestFailed(lookup.unavailable)) {
      const note = document.createElement('p');
      note.append('Browsers can read it only when the publisher sends ', code('Access-Control-Allow-Origin: *'), '.');
      rows.push(note);
    }
  } else {
    const { report } = lookup;
    rows.push(element('p', summaryText(report, selector, report.keys.get(selector)?.publicKey ?? new Uint8Array())));
    if (txt !== undefined) {
      for (const finding of compareHistoryDns(report, new Map([[selector, txt]]))) {
        if (finding.selector === selector) rows.push(element('p', findingRow(finding)));
      }
    }
    if (log) {
      logTexts(log, selector, report.keys.get(selector) ?? null, now)
        .forEach((text, i) => rows.push(element('p', i ? text : `Public log: ${text}`)));
    }
  }
  rows.push(element('p', 'Key history is informational: it never changes the verdict above.'));
  block.replaceChildren(block.firstElementChild!, ...rows);
}

/** Fills the domain age block once the history check settles (a registration after the history was logged warns). */
function showAge(block: HTMLElement, registration: Registration, checked: HistoryCheck, domain: string, selector: string,
  now: number) {
  if (!block.isConnected) return;
  const logs = new Map<string, LogCheck>(checked.log ? [[domain, checked.log]] : []);
  const rows = registrationTexts(registration, firstLogged(logs, domain), now).map(text => element('p', text));
  if (registration.status === 'unavailable' && registration.reason && requestFailed(registration.reason)) {
    const note = document.createElement('p');
    note.append('Browsers can read it only when the registry\'s RDAP server sends ', code('Access-Control-Allow-Origin'),
      '. The command-line tool has no such limit: ', code(`sdpp check-domain ${domain} ${selector}`), '.');
    rows.push(note);
  }
  rows.push(element('p', 'Domain age is informational: it never changes the verdict above.'));
  block.replaceChildren(block.firstElementChild!, ...rows);
}

export function wireDomainChecker() {
  const form = el<HTMLFormElement>('domain-form');
  const domainInput = el<HTMLInputElement>('domain');
  const selectorInput = el<HTMLInputElement>('selector');
  const providerSelect = el<HTMLSelectElement>('provider');
  const resultEl = el('domain-result');

  const params = new URLSearchParams(window.location.search);
  const initialDomain = params.get('domain');
  const initialSelector = params.get('selector');
  if (initialDomain) domainInput.value = initialDomain;
  if (initialSelector) selectorInput.value = initialSelector;

  for (const input of [domainInput, selectorInput, providerSelect]) {
    input.addEventListener('input', () => resultEl.replaceChildren());
    input.addEventListener('change', () => resultEl.replaceChildren());
  }

  const runCheck = () => void action(resultEl, async () => {
    const domain = domainInput.value.trim().replace(/\.+$/, '').toLowerCase();
    const selector = selectorInput.value.trim().toLowerCase();
    if (!domain) throw new Error('Enter a signing domain name (for example, sdpp.net)');
    if (!selector) throw new Error('Enter a key selector (for example, pq1)');
    domainInput.value = domain;
    selectorInput.value = selector;

    let ownerName: string;
    try {
      ownerName = owner(domain, selector);
    } catch (error) {
      if (error instanceof FormatError) throw error;
      throw new Error('Invalid signing domain or selector');
    }
    if (/(?:^|\.)(?:localhost|local|internal|home\.arpa)$/.test(domain)) {
      throw new Error('Domain check requires a public DNS domain name');
    }

    const activeProvider = provider();
    const now = Math.floor(Date.now() / 1000);
    // The optional key history (with its public log) and the domain age are fetched alongside, and shown after the
    // result once they arrive.
    const history = checkHistory(domain, selector);
    const registration = import('./domain-age').then(m => m.checkRegistrations([domain], now))
      .then(found => found.get(domain)!)
      .catch((error: unknown) => unavailableRegistration(domain, error instanceof Error ? error.message || error.name : String(error)));
    const dns = await diagnoseAgreement(ownerName, activeProvider);
    const classified = dns.diag.state !== 'indeterminate' && !!dns.key;
    // This publisher diagnostic checks the optional website copy, not reader consent.
    const [https, pub] = await Promise.all([
      classified && dns.diag.state === 'insecure' ? inspectPublisherHttps(domain, selector) : undefined,
      classified && !dns.key!.revoked ? inspectPublicKeyFile(domain, selector) : undefined,
    ]);
    const blocks = render(resultEl, domain, selector, ownerName, endpoints[activeProvider], dns, https, pub);
    if (classified && !dns.key!.revoked && algorithmSpec(dns.key!.algorithm)) {
      const block = element('section', '');
      const button = element('button', 'Check public record');
      button.type = 'button';
      block.append(element('strong', 'Key record witnesses'), element('p',
        'Compare this DNS line with Arquivo.pt and check Wayback dates. Both services see the key URL and your address. This diagnostic does not authorize a key.'), button);
      blocks.history.before(block);
      button.addEventListener('click', async () => {
        button.disabled = true;
        const result = await checkPublicRecord(domain, selector, dns.key!.line);
        const finding = publicRecordFinding(result);
        button.remove();
        for (const detail of finding.details) block.append(element('p', detail));
        block.append(element('p', finding.summary));
        if (dns.diag.state === 'insecure') {
          blocks.badge.textContent = finding.badge;
          if (result.conflict != null) {
            blocks.badge.dataset.kind = 'invalid';
            blocks.summary.textContent = finding.summary;
          }
        }
      }, { once: true });
    }
    void history.then(checked => showHistory(blocks.history, checked, selector, comparableTxt(dns), now));
    void Promise.all([registration, history]).then(([found, checked]) => showAge(blocks.age, found, checked, domain, selector, now));
  });

  form.addEventListener('submit', event => {
    event.preventDefault();
    runCheck();
  });

  el('load-official').addEventListener('click', () => {
    domainInput.value = 'sdpp.net';
    selectorInput.value = 'pq1';
    runCheck();
  });
}

if (typeof document !== 'undefined' && document.getElementById('domain-form')) wireDomainChecker();
