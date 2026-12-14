import {
  algorithmLabel, algorithmSpec, FormatError, httpsKeyUrl, httpsLineMatches, isKeyCandidate, octets, owner,
  publicKeyUrl, revocationLine,
} from './core';
import { checkPublicKeyFile, pubFinding, verdict, type Finding } from './domain-helpers';
import { el, element } from './dom';
import { classifyDnsRecord, diagnoseDns, endpoints, type ClassifiedDns } from './doh';
import { findingRow, lookupHistory, requestFailed, summaryText, type HistoryLookup } from './history-ui';
import { compareHistoryDns } from './keyhistory';
import { inspectPublicKeyFile, inspectPublisherHttps, type HttpsCheck } from './network';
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
  dns: ClassifiedDns, https: HttpsCheck | undefined, pubCheck: HttpsCheck | undefined): HTMLElement {
  const pub = pubFinding(dns, pubCheck);
  const v = verdict(dns, https, pub, domain, selector, ownerName);
  const head = document.createElement('section');
  const badge = element('strong', v.badge);
  badge.dataset.kind = v.kind;
  head.append(badge, element('p', v.summary));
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
  target.replaceChildren(head,
    section('1. DNS TXT record and DNSSEC', dnsFinding(dns, ownerName)),
    section('2. Publisher HTTPS line', httpsFinding(dns, https)),
    section('3. Public key file (.pub, optional)', pub),
    history,
    element('p', `Resolver: ${resolverUrl}.`));
  return history;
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

/** Fills the key history block after the result; informational, it never changes the verdict. */
function showHistory(block: HTMLElement, lookup: HistoryLookup, selector: string, txt: string | null | undefined) {
  if (!block.isConnected) return;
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
  }
  rows.push(element('p', 'Key history is informational: it never changes the verdict above.'));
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
    // The optional key history is fetched alongside, and shown after the result once it arrives.
    const history = lookupHistory(domain);
    const dns = classifyDnsRecord(await diagnoseDns(ownerName, activeProvider));
    const classified = dns.diag.state !== 'indeterminate' && !!dns.key;
    // The HTTPS line is part of the setup only for a confirmed unsigned delegation (for a key or a revocation).
    const [https, pub] = await Promise.all([
      classified && dns.diag.state === 'insecure' ? inspectPublisherHttps(domain, selector) : undefined,
      classified && !dns.key!.revoked ? inspectPublicKeyFile(domain, selector) : undefined,
    ]);
    const block = render(resultEl, domain, selector, ownerName, endpoints[activeProvider], dns, https, pub);
    void history.then(lookup => showHistory(block, lookup, selector, comparableTxt(dns)));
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
