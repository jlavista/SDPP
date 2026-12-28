import {
  algorithmLabel, algorithmSpec, FormatError, httpsKeyUrl, httpsRecordLine, httpsRecordProblem, inspectPublicFile,
  MAX_PUB_FILE, octets, owner, parseHttpsRecord, publicKeyUrl, revocationLine,
} from './core';
import {
  checkPublicKeyFile, checkPublicRecord, pubFinding, publicRecordFinding, verdict, witnessFileWarning,
  type Finding,
} from './domain-helpers';
import { el, element } from './dom';
import { diagnoseAgreement, endpoints, type ClassifiedDns } from './doh';
import { registrationTexts, requestFailed, unavailableRegistration } from './registration-ui';
import { inspectPublicKeyFile, inspectPublisherHttps, type HttpsCheck } from './network';
import { inputDomain } from './results';
import type { Registration } from './rdap';
import { action, appendPermaLinks, provider } from './verifier-ui';
import type { Assessment } from './witness';
import { checkRelayedRecord } from './witness-relay';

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
    ? ` Key retirement cutoff na=${key.notAfter} (${new Date(key.notAfter * 1000).toISOString().replace('.000Z', 'Z')}): a trusted RFC 3161 timestamp must establish that the signature existed by the cutoff.`
    : '';
  return { kind: 'verified', summary: `${state} One well-formed key record for ${algorithmLabel(key.algorithm)}.${retiredNote}`, extras };
}

function httpsFinding(dns: ClassifiedDns, https: HttpsCheck | undefined, domain: string, selector: string): Finding {
  const { diag, key } = dns;
  if (!https) {
    if (diag.state !== 'indeterminate' && key?.revoked) return { kind: 'other', summary: 'Revoked: an empty ph cannot identify the prior filename.' };
    if (diag.state === 'secure') return { kind: 'verified', summary: 'Not required: DNSSEC already authenticates the key record. Verifiers never contact your server on this path.' };
    return { kind: 'other', summary: diag.state === 'indeterminate'
      ? 'Not checked: verifiers never contact the publisher while the DNSSEC state is indeterminate.'
      : 'Not checked: there is no usable DNS key record to confirm.' };
  }
  const extras: HTMLElement[] = https.hint ? [element('p', https.hint)] : [];
  if (!https.ok || !https.body || !key) return { kind: 'invalid', summary: https.reason, extras };
  const problem = httpsRecordProblem(https.body, domain, selector, key);
  if (!problem) {
    const warning = witnessFileWarning(https);
    return { kind: warning ? 'warn' : 'verified', summary: `${https.reason} The labeled record matches the DNS key and identity${https.redirectedTo ? ` (after an allowed redirect to ${https.redirectedTo})` : ''}.${warning ? ` ${warning}` : ''}` };
  }
  extras.push(lineDetails('Compare the two lines', [
    ['Expected HTTPS record', httpsRecordLine(domain, selector, key.line)], ['HTTPS body', quoted(https.body)],
  ]));
  return {
    kind: 'invalid',
    summary: `${https.reason} ${problem}.`,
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
  where.append('DNS record: ', code(ownerName));
  if (dns.key?.fingerprint && dns.diag.state !== 'indeterminate') {
    where.append(document.createElement('br'), 'HTTPS record: ', code(httpsKeyUrl(domain, selector, dns.key.fingerprint)),
      document.createElement('br'), 'Public key file: ', code(publicKeyUrl(domain, selector, dns.key.fingerprint)));
  }
  head.append(where);
  if (dns.key?.revoked === false && v.kind !== 'invalid') {
    const lifecycleLines: [string, string][] = [];
    if (dns.key.notAfter == null) {
      lifecycleLines.push(['Retire once (replace <unix-time>; the cutoff cannot be changed)', `${dns.key.line}; na=<unix-time>`]);
    }
    const revoked = revocationLine(dns.key.algorithm);
    lifecycleLines.push(['Revoke immediately in DNS (invalidates all files under this selector)', revoked],
      ['Replace the existing .txt at its original URL and remove the .pub', httpsRecordLine(domain, selector, revoked)]);
    head.append(lineDetails('How to retire or revoke this selector later', lifecycleLines));
  }
  const age = document.createElement('section');
  age.className = 'registration-block';
  age.append(element('strong', 'Domain age'), element('p', 'Checking when the domain was registered…'));
  target.replaceChildren(head,
    section('1. DNS TXT record and DNSSEC', dnsFinding(dns, ownerName)),
    section('2. Publisher HTTPS record', httpsFinding(dns, https, domain, selector)),
    section('3. Public key file (.pub, optional)', pub),
    age,
    element('p', `Resolver: ${dns.diag.resolvers?.join(', ') || resolverUrl}.`));
  function update(record: Assessment) {
    const result = verdict(dns, https, pub, domain, selector, ownerName, record);
    badge.textContent = result.badge;
    badge.dataset.kind = result.kind;
    summary.textContent = result.summary;
  }
  return { age, update };
}

function showAge(block: HTMLElement, registration: Registration, domain: string, selector: string, now: number) {
  if (!block.isConnected) return;
  const rows = registrationTexts(registration, now).map(text => element('p', text));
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

  function readIdentity() {
    if (!domainInput.value.trim()) throw new Error('Enter a signing domain name (for example, sdpp.net)');
    const domain = inputDomain(domainInput.value);
    const selector = selectorInput.value.trim().toLowerCase();
    if (!selector) throw new Error('Enter a key selector (for example, pq1)');
    const ownerName = owner(domain, selector);
    if (/(?:^|\.)(?:localhost|local|internal|home\.arpa)$/.test(domain)) {
      throw new Error('Domain check requires a public DNS domain name');
    }
    domainInput.value = domain;
    selectorInput.value = selector;
    return { domain, selector, ownerName };
  }

  const runCheck = () => void action(resultEl, async () => {
    const { domain, selector, ownerName } = readIdentity();
    const activeProvider = provider();
    const now = Math.floor(Date.now() / 1000);
    const registration = import('./domain-age').then(m => m.checkRegistrations([domain], now))
      .then(found => found.get(domain)!)
      .catch((error: unknown) => unavailableRegistration(domain, error instanceof Error ? error.message || error.name : String(error)));
    const dns = await diagnoseAgreement(ownerName, activeProvider);
    const classified = dns.diag.state !== 'indeterminate' && !!dns.key;
    // This is an explicit publisher diagnostic, not a reader's verification request.
    const [https, pub] = await Promise.all([
      classified && dns.diag.state === 'insecure' && dns.key?.fingerprint ? inspectPublisherHttps(domain, selector, dns.key.fingerprint) : undefined,
      classified && dns.key?.fingerprint ? inspectPublicKeyFile(domain, selector, dns.key.fingerprint) : undefined,
    ]);
    const blocks = render(resultEl, domain, selector, ownerName, endpoints[activeProvider], dns, https, pub);
    const unsigned = dns.diag.state === 'insecure' && !!dns.key && !dns.key.revoked;
    if (classified && !dns.key!.revoked && algorithmSpec(dns.key!.algorithm)) {
      const block = element('section', '');
      const button = element('button', 'Check public record');
      button.type = 'button';
      block.append(element('strong', 'Key record witnesses'), element('p', unsigned
        ? 'Compare DNS with Wayback, Arquivo.pt and Perma.cc records via the SDPP relay. It sees your IP address, domain, selector and public key fingerprint. Links alone do not count.'
        : 'Compare the labeled record with Arquivo.pt and check Wayback dates. Both services see the key URL and your address. This diagnostic does not authorize a key.'), button);
      blocks.age.before(block);
      button.addEventListener('click', async () => {
        button.disabled = true;
        const check = unsigned ? checkRelayedRecord : checkPublicRecord;
        const record = await check(domain, selector, dns.key!.line);
        const finding = publicRecordFinding(record);
        button.remove();
        for (const detail of finding.details) block.append(element('p', detail));
        appendPermaLinks(block, record.witnesses);
        block.append(element('p', finding.summary));
        if (unsigned) blocks.update(record);
      }, { once: true });
    }
    void registration.then(found => showAge(blocks.age, found, domain, selector, now));
  });

  form.addEventListener('submit', event => {
    event.preventDefault();
    runCheck();
  });

  const local = el<HTMLInputElement>('inspect-public-file');
  const offline = el('inspect-result');
  local.addEventListener('change', () => void action(offline, async () => {
    const file = local.files?.[0];
    if (!file) { offline.replaceChildren(); return; }
    if (file.size > MAX_PUB_FILE) throw new FormatError('Oversized public file');
    const info = inspectPublicFile(new Uint8Array(await file.arrayBuffer()));
    offline.replaceChildren(element('p', `Well-formed ${info.algorithm} record for ${info.domain}, selector ${info.selector}. ` +
      'Authorization and ownership not verified.'),
      element('p', info.url ? `Expected publication URL: ${info.url}` : 'Revocation: the original fingerprint is needed to recover the URL.'));
  }));

  const phInput = el<HTMLInputElement>('original-ph');
  const diagnostic = el('historical-result');
  for (const input of [domainInput, selectorInput, phInput]) input.addEventListener('input', () => diagnostic.replaceChildren());
  el('inspect-https').addEventListener('click', () => void action(diagnostic, async () => {
    const { domain, selector } = readIdentity();
    const ph = phInput.value;
    const url = httpsKeyUrl(domain, selector, ph);
    const file = await inspectPublisherHttps(domain, selector, ph);
    if (!file.ok || !file.body) throw new Error(file.reason);
    const record = parseHttpsRecord(octets(file.body).replace(/\n$/, ''));
    if (!record) throw new FormatError('Malformed public record');
    if (record.domain !== domain) throw new FormatError('Domain mismatch');
    if (record.selector !== selector) throw new FormatError('Selector mismatch');
    if (!record.revoked && record.fingerprint !== ph) throw new FormatError('Key hash mismatch');
    diagnostic.replaceChildren(element('p', `${url}: ${record.revoked ? 'Revocation marker found; live revocation was not checked' : 'The public fingerprint matches'}. ` +
      'No DNS authorization or historical ownership verified.'));
  }));

  el('load-official').addEventListener('click', () => {
    domainInput.value = 'sdpp.net';
    selectorInput.value = 'pq1';
    runCheck();
  });
}

if (typeof document !== 'undefined' && document.getElementById('domain-form')) wireDomainChecker();
