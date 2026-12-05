import {
  algorithmLabel, algorithmSpec, FormatError, fingerprint, from64, httpsKeyUrl, httpsLineMatches, octets, owner,
  publicKeyUrl, revocationLine, type KeyRecord,
} from './core';
import { el, element } from './dom';
import { classifyDnsRecord, diagnoseDns, endpoints, type ClassifiedDns } from './doh';
import { inspectPublicKeyFile, inspectPublisherHttps, type HttpsCheck } from './network';
import { action, provider } from './verifier-ui';

type Kind = 'verified' | 'invalid' | 'other' | 'warn';
interface Finding { kind: Kind; summary: string; extras?: HTMLElement[] }
interface Verdict { badge: string; kind: Kind; summary: string }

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

/** Checks the body of the optional `.pub` file against the key record's `ph`. */
export function checkPublicKeyFile(body: Uint8Array, key: KeyRecord): Finding {
  let text = octets(body);
  if (text.endsWith('\n')) text = text.slice(0, -1);
  let publicKey: Uint8Array;
  try {
    publicKey = from64(text);
  } catch {
    return {
      kind: 'warn',
      summary: 'Optional .pub key file must contain only the canonical padded Base64 public key, optionally followed by one LF. Verifiers never use .pub.',
    };
  }
  const spec = algorithmSpec(key.algorithm);
  if (spec && publicKey.length !== spec.publicKeyLength) {
    return {
      kind: 'warn',
      summary: `Optional .pub key file has ${publicKey.length} octets; ${spec.label} public keys have ${spec.publicKeyLength}. Verifiers never use .pub.`,
    };
  }
  if (fingerprint(publicKey) !== key.fingerprint) {
    return {
      kind: 'warn',
      summary: 'Optional .pub key file does not match ph in the DNS record (its SHA-512 differs): it is a different key. Verifiers never use .pub.',
    };
  }
  return { kind: 'verified', summary: `Present; its SHA-512 equals ph (${spec?.label ?? key.algorithm} public key).` };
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
  return { kind: 'verified', summary: `${state} One well-formed key record for ${algorithmLabel(key.algorithm)}.`, extras };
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

export function pubFinding(dns: ClassifiedDns, pub: HttpsCheck | undefined): Finding {
  if (!dns.key || dns.key.revoked || !pub) return { kind: 'other', summary: 'Not checked: there is no active key record.' };
  if (!pub.ok || !pub.body) {
    return {
      kind: 'warn',
      summary: `Optional .pub key file not available: ${pub.reason} Verifiers never use .pub; publishing the Base64 public key here only helps tools that audit your setup.`,
    };
  }
  const finding = checkPublicKeyFile(pub.body, dns.key);
  if (finding.kind === 'verified' && pub.contentType !== 'text/plain') {
    return { kind: 'warn', summary: `${finding.summary} Consider serving it as text/plain (the server sent ${pub.contentType}).` };
  }
  return finding;
}

export function verdict(dns: ClassifiedDns, https: HttpsCheck | undefined, pub: Finding, domain: string, selector: string, ownerName: string): Verdict {
  const { diag, key, dnsError } = dns;
  const httpsUrl = httpsKeyUrl(domain, selector);
  const notReady = (summary: string): Verdict => ({ badge: 'Not ready', kind: 'invalid', summary });
  if (diag.state === 'indeterminate') {
    return notReady(`The DNSSEC state of ${ownerName} could not be established. Verifiers stop here and report Unable to verify, without contacting your server (not even for a revocation). Fix DNSSEC validation first.`);
  }
  if (!key) return notReady(diag.rcode === 'NXDOMAIN' ? `No DNS TXT record exists at ${ownerName}.` : `${dnsError ?? 'No SDPP key record'} at ${ownerName}.`);
  const httpsMatches = !!https?.ok && !!https.body && httpsLineMatches(https.body, key.line);
  if (key.revoked) {
    if (diag.state === 'secure') {
      return { badge: 'Revoked (DNSSEC)', kind: 'invalid', summary: `Selector "${selector}" is revoked, authenticated by DNSSEC. Every signature under it is reported as Revoked.` };
    }
    if (httpsMatches) {
      return { badge: 'Revoked (DNS + HTTPS)', kind: 'invalid', summary: `Selector "${selector}" is revoked and the revocation is confirmed on both channels. Every signature under it is reported as Revoked.` };
    }
    return {
      badge: 'Revocation not confirmed', kind: 'warn',
      summary: `DNS revokes selector "${selector}", but ${domain} has no DNSSEC and ${httpsUrl} does not serve the same revocation line. Verifiers report Unable to verify (revocation not confirmed) until both channels agree.`,
    };
  }
  if (!algorithmSpec(key.algorithm)) return notReady(`The key record names an unregistered algorithm (a=${key.algorithm}).`);
  const pubWarning = pub.kind === 'warn' && !pub.summary.startsWith('Optional .pub key file not available:') && !pub.summary.startsWith('Present;')
    ? ` Warning: ${pub.summary}`
    : '';
  if (diag.state === 'secure') {
    return { badge: 'Ready (DNSSEC)', kind: 'verified', summary: `${domain} (selector "${selector}") is ready: files signed with this ${algorithmLabel(key.algorithm)} key verify as Verified (DNSSEC). No HTTPS file is required.${pubWarning}` };
  }
  if (httpsMatches) {
    return { badge: 'Ready (DNS + HTTPS)', kind: 'verified', summary: `${domain} (selector "${selector}") is ready: files signed with this ${algorithmLabel(key.algorithm)} key verify as Verified (DNS + HTTPS). The HTTPS line matches the DNS record byte for byte.${pubWarning}` };
  }
  return notReady(`${domain} has no DNSSEC, so the same line must also be served at ${httpsUrl}. ${https?.ok ? 'The served line differs from the DNS record.' : https?.reason ?? ''}`.trim());
}

function render(target: HTMLElement, domain: string, selector: string, ownerName: string, resolverUrl: string,
  dns: ClassifiedDns, https: HttpsCheck | undefined, pubCheck: HttpsCheck | undefined) {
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
    head.append(lineDetails('How to revoke this selector later', [['Publish this line instead', revocationLine(dns.key.algorithm)]]));
  }
  target.replaceChildren(head,
    section('1. DNS TXT record and DNSSEC', dnsFinding(dns, ownerName)),
    section('2. Publisher HTTPS line', httpsFinding(dns, https)),
    section('3. Public key file (.pub, optional)', pub),
    element('p', `Resolver: ${resolverUrl}.`));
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
    const dns = classifyDnsRecord(await diagnoseDns(ownerName, activeProvider));
    const classified = dns.diag.state !== 'indeterminate' && !!dns.key;
    // The HTTPS line is part of the setup only for a confirmed unsigned delegation (for a key or a revocation).
    const [https, pub] = await Promise.all([
      classified && dns.diag.state === 'insecure' ? inspectPublisherHttps(domain, selector) : undefined,
      classified && !dns.key!.revoked ? inspectPublicKeyFile(domain, selector) : undefined,
    ]);
    render(resultEl, domain, selector, ownerName, endpoints[activeProvider], dns, https, pub);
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
