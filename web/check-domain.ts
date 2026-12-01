import { equalBytes } from '@noble/curves/utils.js';
import { base64, DiscoveryError, FormatError, keyFromTxt, owner, Revoked } from './core';
import { el, element } from './dom';
import { diagnoseDns, endpoints, type DnsDiagnosis } from './doh';
import { inspectPublisherHttps, type HttpsCheck } from './network';
import { action, provider } from './verifier-ui';

function stepSection(heading: string, kind: 'verified' | 'invalid' | 'other' | 'warn', summaryText: string, extra?: HTMLElement[]) {
  const sec = document.createElement('section');
  const title = element('strong', heading);
  title.dataset.kind = kind;
  sec.append(title, element('p', summaryText));
  if (extra) sec.append(...extra);
  return sec;
}

function renderReport(
  target: HTMLElement,
  domain: string,
  selector: string,
  ownerName: string,
  resolverUrl: string,
  diag: DnsDiagnosis,
  dnsKey: Uint8Array | undefined,
  dnsError: string | undefined,
  revoked: boolean,
  observedEmpty: boolean,
  httpsCheck: HttpsCheck | undefined,
  keysMatch: boolean | undefined,
) {
  target.replaceChildren();
  const httpsUrl = `https://${domain}/.well-known/sdpp/${selector}.txt`;

  let badgeText = 'Setup incomplete';
  let badgeKind: 'verified' | 'invalid' | 'other' | 'warn' = 'invalid';
  let summary = '';

  // Same order as the verifier: an indeterminate DNSSEC state stops everything, including revocation.
  if (diag.state === 'indeterminate') {
    badgeText = 'DNSSEC indeterminate';
    summary = `${domain} could not be verified as either DNSSEC-authenticated or cleanly unsigned. Verifiers stop here: they make no publisher HTTPS request and report Unable to verify. Fix DNSSEC validation first.`;
  } else if (revoked) {
    badgeText = 'Revoked selector';
    summary = `${ownerName} explicitly revokes selector "${selector}" (empty p= in DNS TXT). All signatures with this selector fail as Revoked.`;
  } else if (diag.state === 'secure' && dnsKey) {
    badgeText = 'Ready (DNSSEC)';
    badgeKind = 'verified';
    summary = `${domain} (selector "${selector}") is ready for Verified (DNSSEC) checks. No publisher HTTPS file is required.`;
  } else if (diag.state === 'insecure' && dnsKey && httpsCheck?.ok && keysMatch) {
    badgeText = 'Ready (DNS + HTTPS)';
    badgeKind = 'verified';
    summary = `${domain} (selector "${selector}") is ready for Verified (DNS + HTTPS) checks. Both DNS TXT and publisher HTTPS match.`;
  } else if (diag.rcode === 'NXDOMAIN') {
    summary = `No DNS TXT record was found at ${ownerName} (NXDOMAIN).`;
  } else if (dnsError) {
    summary = dnsError;
  } else if (httpsCheck && !httpsCheck.ok) {
    summary = `DNS TXT is valid on an unsigned delegation, but the publisher HTTPS check failed: ${httpsCheck.reason}`;
  } else if (keysMatch === false) {
    summary = 'The DNS TXT public key and the publisher HTTPS key file do not match.';
  }

  const head = document.createElement('section');
  const badge = element('strong', badgeText);
  badge.dataset.kind = badgeKind;
  head.append(badge, element('p', summary));
  const targets = document.createElement('p');
  targets.className = 'domain-meta';
  targets.append('DNS record: ', element('code', ownerName), document.createElement('br'), 'HTTPS path: ', element('code', httpsUrl));
  head.append(targets);
  target.append(head);

  // Step 1: DNS TXT & DNSSEC
  let dnsKind: 'verified' | 'invalid' | 'other' | 'warn' = 'invalid';
  let dnsSummary: string;
  const dnsExtras: HTMLElement[] = [];
  const stateLabel = diag.state === 'secure'
    ? 'DNSSEC authenticated (AD=1)'
    : diag.state === 'insecure'
      ? 'Confirmed unsigned delegation (no DS record)'
      : 'DNSSEC state indeterminate (broken DNSSEC chain or resolver could not prove unsigned status)';

  if (revoked) {
    dnsSummary = `${stateLabel}. Explicit revocation record found (v=SDPP1; k=ed25519; p=).`;
  } else if (observedEmpty) {
    dnsKind = 'warn';
    dnsSummary = `${stateLabel}. The TXT record has an empty p=, but revocation isn't established while DNSSEC status is indeterminate.`;
  } else if (dnsKey) {
    dnsKind = diag.state === 'indeterminate' ? 'warn' : 'verified';
    dnsSummary = `${stateLabel}. Valid SDPP1 Ed25519 public key found in TXT.`;
    const details = document.createElement('details');
    details.append(
      element('summary', 'DNS TXT details'),
      element('p', `Public key (Base64): ${base64(dnsKey)}`),
      element('p', `TXT record: ${diag.txt.find(t => t.startsWith('v=SDPP1')) ?? ''}`),
    );
    dnsExtras.push(details);
  } else if (diag.rcode === 'NXDOMAIN') {
    dnsSummary = `${stateLabel}. No record exists at ${ownerName} yet (NXDOMAIN).`;
  } else {
    dnsSummary = `${stateLabel}. ${dnsError ?? 'Expected one valid v=SDPP1 TXT record.'}`;
    if (diag.txt.length) {
      const details = document.createElement('details');
      details.append(element('summary', `TXT values returned (${diag.txt.length})`), element('p', diag.txt.join(' | ')));
      dnsExtras.push(details);
    }
  }
  target.append(stepSection('1. DNS TXT & DNSSEC', dnsKind, dnsSummary, dnsExtras));

  // Step 2: HTTPS .well-known
  let httpsKind: 'verified' | 'invalid' | 'other' | 'warn' = 'other';
  let httpsSummary: string;
  const httpsExtras: HTMLElement[] = [];
  if (!httpsCheck) {
    httpsKind = diag.state === 'secure' ? 'verified' : 'other';
    httpsSummary = diag.state === 'secure'
      ? 'Not required — DNSSEC already authenticates the TXT key.'
      : diag.state === 'indeterminate'
        ? 'Not checked: verifiers never contact the publisher while DNSSEC status is indeterminate.'
        : 'Not checked: the selector is revoked.';
  } else if (httpsCheck.ok && keysMatch === true) {
    httpsKind = 'verified';
    httpsSummary = `${httpsCheck.reason} Exact byte match with the DNS TXT key.`;
  } else if (httpsCheck.ok && keysMatch === false) {
    httpsKind = 'invalid';
    httpsSummary = 'HTTPS file returned a valid key, but it does not match the DNS TXT public key.';
    if (httpsCheck.key) httpsExtras.push(element('p', `HTTPS key (Base64): ${base64(httpsCheck.key)}`));
  } else if (httpsCheck.ok) {
    httpsKind = 'warn';
    httpsSummary = `${httpsCheck.reason} Waiting for a valid matching DNS TXT key.`;
    if (httpsCheck.key) httpsExtras.push(element('p', `HTTPS key (Base64): ${base64(httpsCheck.key)}`));
  } else {
    httpsKind = diag.state === 'secure' ? 'warn' : 'invalid';
    httpsSummary = httpsCheck.reason;
    if (httpsCheck.hint) httpsExtras.push(element('p', httpsCheck.hint));
  }
  target.append(stepSection('2. Publisher HTTPS file', httpsKind, httpsSummary, httpsExtras));

  target.append(element('p', `Resolver: ${resolverUrl}.`));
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
    const rawDomain = domainInput.value.trim().replace(/\.+$/, '').toLowerCase();
    const rawSelector = selectorInput.value.trim().toLowerCase();
    if (!rawDomain) throw new Error('Enter a signing domain name (for example, sdpp.net)');
    if (!rawSelector) throw new Error('Enter a key selector (for example, demo1)');
    domainInput.value = rawDomain;
    selectorInput.value = rawSelector;

    let ownerName: string;
    try {
      ownerName = owner(rawDomain, rawSelector);
    } catch (error) {
      if (error instanceof FormatError) throw error;
      throw new Error('Invalid signing domain or selector');
    }
    if (/(?:^|\.)(?:localhost|local|internal|home\.arpa)$/.test(rawDomain)) {
      throw new Error('Domain check requires a public DNS domain name');
    }

    const activeProvider = provider();
    const diag = await diagnoseDns(ownerName, activeProvider);
    let dnsKey: Uint8Array | undefined;
    let dnsError = diag.aliasError;
    let emptyKey = false;
    if (!dnsError && diag.rcode === 'NOERROR') {
      try {
        dnsKey = keyFromTxt(diag.txt);
      } catch (error) {
        if (error instanceof Revoked) emptyKey = true;
        else if (error instanceof DiscoveryError) dnsError = error.message;
        else throw error;
      }
    }
    // Revocation counts only on a classified DNS path, exactly as in verification.
    const revoked = emptyKey && diag.state !== 'indeterminate';
    // Publisher HTTPS is part of setup only for a confirmed unsigned delegation.
    const httpsCheck = diag.state === 'insecure' && !revoked ? await inspectPublisherHttps(rawDomain, rawSelector) : undefined;
    const keysMatch = dnsKey && httpsCheck?.key ? equalBytes(dnsKey, httpsCheck.key) : undefined;

    renderReport(resultEl, rawDomain, rawSelector, ownerName, endpoints[activeProvider], diag, dnsKey, dnsError,
      revoked, emptyKey && !revoked, httpsCheck, keysMatch);
  });

  form.addEventListener('submit', event => {
    event.preventDefault();
    runCheck();
  });

  el('load-official').addEventListener('click', () => {
    domainInput.value = 'sdpp.net';
    selectorInput.value = 'demo1';
    runCheck();
  });
}

wireDomainChecker();
