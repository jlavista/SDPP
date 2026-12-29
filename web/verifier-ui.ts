import {
  algorithmLabel, fileReport, FormatError, httpsKeyUrl, MAX_SDPP, verify, type ArchiveEvidence, type Report, type Result,
  type TimeEvidence, type TimestampValidator,
} from './core';
import { download, el, element } from './dom';
import { endpoints, type Provider } from './doh';
import { bindingLabel, detect, extract, SUPPORTED_FORMATS, UnsupportedProfile } from './embed';
import { signalNote, signalRows, signedRecords, unavailableRegistration, type Signal } from './registration-ui';
import { offerReceipt, ReceiptRun, type RenderPdf } from './receipt';
import type { Witness } from './witness';
import { displayDomain, humanState, inputDomain, resembles, summarize } from './results';
import type { Registration } from './rdap';

export type TsaSource = 'public' | 'custom' | 'off';

export function provider(): Provider {
  const val = el<HTMLSelectElement>('provider').value;
  if (val === 'Cloudflare' || val === 'Google' || val === 'Quad9') return val;
  throw new Error('Unrecognized resolver');
}

function releaseOriginal(target: HTMLElement) {
  for (const link of target.querySelectorAll<HTMLAnchorElement>('#save-original, a[data-preserved]')) {
    URL.revokeObjectURL(link.href);
  }
}

function offerPreservation(target: HTMLElement, report: Report, file: File, bytes: Uint8Array,
  expected?: string, sidecar?: Uint8Array) {
  for (const [i, row] of report.records.entries()) {
    if (row.status !== 'Verified (DNSSEC)' || row.archiveEvidence ||
        (expected && row.domain !== expected)) continue;
    const section = document.createElement('section');
    const button = element('button', 'Preserve verification evidence');
    button.type = 'button';
    const status = element('p', '');
    status.setAttribute('role', 'status');
    section.append(element('p', `Record ${i + 1} (${row.domain}, ${row.selector}): save a copy with evidence from now, not the signing date. ` +
      'This checks DNSSEC with Cloudflare and sends a hash and nonce to Certum via rfc3161.ai.moda. ' +
      'The resolver and relay see your IP address. Neither receives your file.'), button, status);
    target.append(section);
    button.addEventListener('click', async () => {
      button.disabled = true;
      status.textContent = 'Checking DNSSEC and requesting a joint timestamp…';
      try {
        const { preserveEvidence } = await import('./sign-evidence');
        const output = await preserveEvidence(bytes, file.name, sidecar, i);
        if (!section.isConnected) return;
        const name = sidecar ? `${file.name}.sdpp` : file.name;
        const link = element('a', `Download ${name} with evidence`);
        link.id = `preserved-${i}`;
        link.dataset.preserved = '';
        status.replaceChildren(link, ` · Existed by ${new Date(Math.ceil(output.upper)).toISOString()}. ` +
          `Renew before ${formatUtc(output.renewBefore).human}.` + (sidecar ? ' Keep this sidecar with the unchanged file.' : '') +
          ' Verify the preserved copy again for a receipt including the new evidence.');
        download(link.id, name, output.bytes);
      } catch (error) {
        status.textContent = `Evidence not added: ${error instanceof Error ? error.message : String(error)}. Your copy is unchanged.`;
        button.disabled = false;
      }
    });
  }
}

export async function action(target: HTMLElement, work: () => Promise<void>) {
  const groups = document.querySelectorAll('fieldset');
  groups.forEach(group => { group.disabled = true; });
  releaseOriginal(target);
  target.textContent = 'Working...';
  try { await work(); } catch (error) {
    target.replaceChildren(element('strong', `Could not complete this action: ${error instanceof Error ? error.message : String(error)}`));
  } finally { groups.forEach(group => { group.disabled = false; }); }
}

export function scopeText(binding = 'detached') {
  return binding === 'detached'
    ? 'Signature location: separate .sdpp file. Checked: every byte of the file you selected.'
    : `Signature location: embedded in the ${bindingLabel(binding)} file. Checked: every byte of the file except the SDPP signature block.`;
}

function formatUtc(unixSeconds: number): { iso: string; human: string } {
  const d = new Date(unixSeconds * 1000);
  const iso = d.toISOString().replace('.000Z', 'Z');
  const human = d.toLocaleString('en-US', {
    year: 'numeric', month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
    hour12: false, timeZone: 'UTC', timeZoneName: 'short',
  });
  return { iso, human };
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

/** The authorization path as shown to people; never a blanket "post-quantum" claim (draft, Security Considerations). */
export function pathLabel(path: Result['path']): string {
  return path === 'dnssec' ? 'DNSSEC' : path === 'dns+https' ? 'DNS + HTTPS (classical)'
    : path === 'dns' ? 'DNS, 3 resolvers' : path === 'dns+public-record' ? 'DNS + public record' : 'Not established';
}

function statusIcon(kind: 'verified' | 'fixture' | 'invalid' | 'other'): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2.2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  svg.classList.add('verdict-icon');
  const circle = document.createElementNS(ns, 'circle');
  circle.setAttribute('cx', '12');
  circle.setAttribute('cy', '12');
  circle.setAttribute('r', '9.5');
  svg.append(circle);
  const path = document.createElementNS(ns, 'path');
  if (kind === 'verified' || kind === 'fixture') {
    path.setAttribute('d', 'm8.2 12.4 2.5 2.5 5.1-5.6');
  } else if (kind === 'invalid') {
    path.setAttribute('d', 'm9 9 6 6m0-6-6 6');
  } else {
    path.setAttribute('d', 'M12 8v4.5M12 16h.01');
  }
  svg.append(path);
  return svg;
}

function factRow(term: string, ...nodes: (Node | string)[]): HTMLDivElement {
  const row = document.createElement('div');
  row.className = 'verdict-fact';
  const dt = element('dt', term);
  const dd = document.createElement('dd');
  dd.append(...nodes);
  row.append(dt, dd);
  return row;
}

function sub(text: string) {
  const p = element('p', text);
  p.className = 'ts-sub';
  return p;
}

function badgeLine(text: string, badgeText: string, badgeClass: string) {
  const badge = element('span', badgeText);
  badge.className = `ts-badge ${badgeClass}`;
  const line = document.createElement('div');
  line.className = 'ts-primary';
  line.append(badge, element('span', text));
  return line;
}

function formatAccuracy(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return 'omitted by TSA (unknown uncertainty)';
  if (ms === 0) return '±0 ms';
  if (ms >= 1000 && ms % 1000 === 0) return `±${ms / 1000}s`;
  if (ms >= 1000) return `±${(ms / 1000).toFixed(3).replace(/0+$/, '').replace(/\.$/, '')}s`;
  return `±${ms} ms`;
}

function trustNote(proof: TimeEvidence['proofs'][number]) {
  const source = proof.trustVersion ? `built-in public TSA roots ${proof.trustVersion}` : 'user-supplied TSA roots';
  return sub(`Token ${proof.token}${proof.renewal ? ' (renewal)' : ''}: ${formatUtc(proof.time).iso} by ${proof.authority}. ` +
    `Checked locally against ${source}. Anchor SHA-256: ${proof.anchorSha256}.`);
}

function timestampFact(row: Result, time: TimeEvidence, tsaSource?: TsaSource): HTMLDivElement {
  if (time.status === 'trusted' && time.trustedTime !== null) {
    const ts = formatUtc(time.trustedTime);
    const nodes: Node[] = [
      badgeLine(`Signature existed by ${ts.iso} (${ts.human}).`, 'Verified', 'ts-trusted'),
      sub(`Timestamp authority: ${time.authority}. Accuracy: ${formatAccuracy(time.accuracyMs)}.`),
    ];
    if (time.imprint === 'joint') {
      nodes.push(sub('Joint archival imprint binding the signature and attached DNSSEC evidence (dns=).'));
    }
    if (time.chains && time.chains.length > 1) {
      time.chains.forEach((chain, i) => nodes.push(sub(
        `Chain ${i + 1}: ${formatUtc(chain.direct).iso} by ${chain.authority}; ` +
        (chain.renewed === null ? 'not renewed.' : `renewed ${formatUtc(chain.renewed).iso} by ${chain.renewedAuthority}.`))));
    } else if (time.renewedTime !== null) {
      nodes.push(sub(`Renewed on ${formatUtc(time.renewedTime).iso} by ${time.renewedAuthority}.`));
    }
    if (time.renewBefore !== null) {
      nodes.push(sub(`Renew before ${formatUtc(time.renewBefore).iso} (earliest certificate expiry in the latest timestamp's chain).`));
    }
    nodes.push(...time.proofs.map(trustNote));
    return factRow('Timestamp', ...nodes);
  }
  if (time.status === 'absent') {
    const nodes: Node[] = [element('span', 'No independent timestamp supplied.')];
    if (row.time !== null && row.status !== 'Invalid') {
      nodes.push(sub(`Signer claimed ${formatUtc(row.time).human} (self-reported, not independently verified).`));
    }
    return factRow('Timestamp', ...nodes);
  }
  if (time.status === 'not checked') {
    return factRow('Timestamp', badgeLine('Timestamp present, not checked: no TSA trust anchor was selected.', 'Not checked', 'ts-muted'));
  }
  const nodes: Node[] = [badgeLine('No trusted timestamp: none of the supplied tokens validated for this signature and your TSA trust anchors.', 'Not trusted', 'ts-warn')];
  if (tsaSource === 'public') nodes.push(sub('If this file was timestamped by a private or custom TSA, upload its root CA certificate (PEM) under Options.'));
  return factRow('Timestamp', ...nodes);
}

function archiveFact(row: Result, archive: ArchiveEvidence): HTMLDivElement {
  if (archive.status === 'verified' && archive.existedByMs !== null) {
    const bound = new Date(archive.existedByMs).toISOString();
    const nodes: Node[] = [
      badgeLine(
        `The signature and an authenticated DNSSEC record authorizing its key for ${row.domain} existed together by ${bound}. This does not date signing or identify the current domain owner.`,
        'Archived DNSSEC evidence verified',
        'ts-archive',
      ),
      sub(`Joint timestamp authority: ${archive.authority} · Root anchor: ${archive.rootAnchorId ?? 'pinned'} · Chain depth: ${archive.chainDepth ?? 0} zone cut(s)${archive.cnameHops ? `, ${archive.cnameHops} CNAME hop(s)` : ''}.`),
      ...archive.proofs.map(trustNote),
    ];
    if (archive.renewedTime !== null) {
      nodes.push(sub(`Archival proof renewed on ${formatUtc(archive.renewedTime).iso} by ${archive.renewedAuthority}.`));
    }
    if (row.status === 'Revoked') {
      nodes.push(sub('Warning: live DNS reports this selector as Revoked. This proof does not establish whether signing preceded revocation or compromise.'));
    } else if (!archive.revocationChecked) {
      nodes.push(sub('Warning: Offline mode; live revocation was not checked (or live DNS lookup did not complete).'));
    }
    return factRow('Archived DNSSEC', ...nodes);
  }
  if (archive.status === 'revoked') {
    return factRow('Archived DNSSEC', badgeLine(archive.reason, 'Archived key revoked', 'ts-revoked'));
  }
  if (archive.status === 'not checked') {
    return factRow('Archived DNSSEC', badgeLine(archive.reason, 'Not checked', 'ts-muted'));
  }
  return factRow('Archived DNSSEC', badgeLine(archive.reason, 'Archive unverified', 'ts-warn'));
}

function archiveLink(url: string, label: string) {
  const a = element('a', label);
  a.href = url;
  a.rel = 'noopener noreferrer';
  a.target = '_blank';
  return a;
}

export function appendPermaLinks(target: HTMLElement, witnesses: readonly Witness[]) {
  const perma = witnesses.find(w => w.id === 'perma');
  if (!perma) return;
  for (const o of perma.observations) {
    const id = o.url.slice('https://perma.cc/'.length);
    target.append(document.createElement('br'), archiveLink(o.url,
      `Perma.cc ${id} - captured ${formatUtc(o.at).iso} - ${o.match ? 'matches DNS' : 'differs from DNS'}`));
  }
  for (const url of perma.links) {
    if (perma.observations.some(o => o.url === url)) continue;
    const date = perma.listing?.dates[url];
    const label = date ? `Perma.cc ${url.slice('https://perma.cc/'.length)} - listed ${date}` : `Unverified link: ${url}`;
    target.append(document.createElement('br'), archiveLink(url, label));
  }
  if (perma.listing) {
    target.append(document.createElement('br'), archiveLink(perma.listing.timegate, 'Check the latest capture on Perma.cc (TimeGate)'));
  }
}

/** The per-record details panel: algorithm, authorization path and time evidence, each reported separately. */
function detailsPanel(row: Result, lookupNote: string): HTMLDetailsElement {
  const details = document.createElement('details');
  details.className = 'verdict-details';
  const list = document.createElement('dl');
  list.className = 'verdict-detail-list';
  const add = (term: string, value: string) => {
    const wrap = document.createElement('div');
    wrap.append(element('dt', term), element('dd', value));
    list.append(wrap);
  };
  const time = row.timeEvidence;
  const archive = row.archiveEvidence;
  const at = (seconds: number | null | undefined) => (seconds === null || seconds === undefined ? '-' : formatUtc(seconds).iso);
  add('Signature algorithm', row.algorithm ? algorithmLabel(row.algorithm) : '-');
  if (row.keyFingerprint && row.domain && row.selector) {
    add('Public key fingerprint (ph)', row.keyFingerprint);
    add('Record URL from the enclosed key', httpsKeyUrl(row.domain, row.selector, row.keyFingerprint));
  }
  add('Authorization path', pathLabel(row.path));
  if (row.selector) add('Selector', row.selector);
  if (row.keyNotAfter != null) add('Key retirement cutoff (na=)', `${at(row.keyNotAfter)} (Unix ${row.keyNotAfter})`);
  if (row.time !== null) add('Publisher-claimed time', `${formatUtc(row.time).human} (Unix ${row.time})`);
  add('Timestamp tokens', time ? String(time.tokens) : '-');
  add('Timestamp authority (TSA)', time?.authority ?? '-');
  add('Original time', at(time?.trustedTime));
  if (time?.status === 'trusted') {
    add('Timestamp accuracy', formatAccuracy(time.accuracyMs));
    add('Timestamp imprint', time.imprint === 'joint' ? 'Joint archival (binds dns=)' : 'Bare signature');
  }
  add('Latest renewal across chains', time?.renewedTime != null ? `${at(time.renewedTime)} (${time.renewedAuthority})` : '-');
  add('Renew before', at(time?.renewBefore));
  if (archive && archive.status !== 'absent') {
    add('Archived DNSSEC status', archive.status);
    if (archive.existedByMs != null) add('Existed by', new Date(archive.existedByMs).toISOString());
    if (archive.attestedTime != null) add('Archived attested time', `${at(archive.attestedTime)} (${formatAccuracy(archive.accuracyMs)})`);
    if (archive.rootAnchorId) add('Root trust anchor', archive.rootAnchorId);
    if (archive.chainDepth != null) add('Archived chain depth', `${archive.chainDepth} zone cut(s), ${archive.cnameHops ?? 0} CNAME hop(s)`);
    if (archive.algorithmsUsed.length) add('Archived DNSSEC algorithms', archive.algorithmsUsed.join(', '));
    add('Live revocation checked', archive.revocationChecked ? 'Yes' : 'No');
  }
  details.append(element('summary', 'Verification details'), list);
  if (time?.warnings.length) {
    const warnings = document.createElement('ul');
    warnings.className = 'verdict-warnings';
    for (const w of time.warnings) warnings.append(element('li', w));
    details.append(element('p', 'Timestamp warnings:'), warnings);
  }
  if (archive?.warnings.length) {
    const warnings = document.createElement('ul');
    warnings.className = 'verdict-warnings';
    for (const w of archive.warnings) warnings.append(element('li', w));
    details.append(element('p', 'Archived DNSSEC warnings:'), warnings);
  }
  if (row.resolvers?.length) add('DNS answers', row.resolvers.join(', '));
  if (row.witnesses?.length) {
    add('Public record policy', `${row.minWitnesses} matching witness(es); warns below ${row.threshold! / 86400} days`);
    if (row.relayed) add('Archive access', 'The SDPP relay supplies the records and dates. It could change or omit them. This browser compares the records with DNS.');
    for (const w of row.witnesses) {
      const name = { ia: 'Internet Archive', arquivo: 'Arquivo.pt', perma: 'Perma.cc' }[w.id];
      const section = element('p', `${name}: ${w.note}`);
      if (w.id === 'perma') {
        appendPermaLinks(section, row.witnesses);
      } else {
        for (const o of w.observations) {
          section.append(document.createElement('br'), archiveLink(o.url, `${at(o.at)} - ${o.match ? 'matches' : 'differs'}`));
        }
        for (const url of w.links) section.append(document.createElement('br'), archiveLink(url, 'View on Wayback Machine'));
      }
      details.append(section);
    }
  }
  details.append(element('p', lookupNote));
  return details;
}

/**
 * Shows a verification report. `signals`, given only when the reader opted in to the domain age check,
 * holds the informational rows of each record (see signalRows); they never change the results.
 */
export function show(
  target: HTMLElement,
  report: Report,
  fixture: boolean,
  scope?: string,
  tsaSource?: TsaSource,
  signals?: readonly (readonly Signal[])[],
  context?: { expected?: string; local: boolean; resolver: Provider; saved?: string[]; confirm: (domain: string) => void },
) {
  target.replaceChildren();
  if (context) {
    const summary = summarize(report, context.expected);
    if (context.expected) {
      const message = !summary.expectedDomainPresent ? 'No record from the expected domain'
        : !summary.expectedDomainVerified ? 'No verified signature from the expected domain'
        : summary.allRecordsVerified && summary.domains.length === 1 ? 'All signatures verified for the expected domain'
          : 'Expected signature verified, but other results require review';
      target.append(element('p', `${message}: ${displayDomain(context.expected)}.`));
    }
    if (report.records.length > 1) {
      const text = summary.domains.map(({ domain, records }) =>
        `${domain ? displayDomain(domain) : 'Unidentified'}: ${records.map(i => report.records[i].status).join(', ')}`).join('; ');
      target.append(element('p', `${summary.mixedResults ? 'Mixed results' : 'Signatures'} - ${text}`));
    }
    for (const { domain, records } of summary.domains) {
      if (!domain) continue;
      if (records.some(i => report.records[i].publisherConsentRequired)) {
        target.append(element('p', `Contacting ${domain} reveals your IP address, the request time and the 100-bit key fingerprint prefix in the URL.`));
        const button = element('button', `Confirm with ${domain} - shares your IP address`);
        button.type = 'button';
        button.addEventListener('click', () => context.confirm(domain), { once: true });
        target.append(button);
      }
      if (!records.some(i => summary.states[i] === 'Verified')) continue;
      const similar = [context.expected, ...context.saved ?? []].find(other => other && resembles(domain, other));
      if (similar) target.append(element('p', `Check spelling: ${domain} resembles ${similar}. These are different domains.`));
      else if (context.saved && !context.saved.includes(domain)) target.append(element('p', `${domain} is not in your saved domains.`));
    }
  }
  const lookupNote = fixture
    ? 'Offline fixture, no real domain authorization.'
    : report.keyLookups === 0 && report.httpsLookups === 0
      ? 'No network lookup performed.'
      : `Resolver: ${endpoints[context?.resolver ?? provider()]}. DNSSEC validation: ${context?.local ? 'on this device' : 'by the trusted resolver'}.`;
  for (const [index, row] of report.records.entries()) {
    const success = row.status.startsWith('Verified');
    const kind: 'verified' | 'fixture' | 'invalid' | 'other' =
      success ? (fixture ? 'fixture' : 'verified') : ['Invalid', 'Revoked'].includes(row.status) ? 'invalid' : 'other';

    const card = document.createElement('section');
    card.className = 'verdict-card';
    card.dataset.kind = kind;

    const head = document.createElement('div');
    head.className = 'verdict-head';
    const title = element('strong', fixture && success ? 'Signature matches the test key' : row.status);
    title.dataset.kind = kind;
    if (!fixture && !success) head.append(element('span', `${humanState(row.status)} - `));
    head.append(statusIcon(kind), title);

    const body = document.createElement('div');
    body.className = 'verdict-body';

    if (row.domain) {
      const headline = document.createElement('p');
      headline.className = 'verdict-headline';
      if (success && !fixture) {
        const domain = element('span', `${displayDomain(row.domain)}.`);
        domain.className = 'verdict-domain';
        headline.append('Signed by ', domain);
      } else if (fixture && success) {
        headline.textContent = `Test fixture domain: ${row.domain} (simulated, not live).`;
      } else if (row.status === 'Revoked') {
        headline.textContent = `Revoked key for ${displayDomain(row.domain)}.`;
      } else {
        headline.textContent = `Claimed domain: ${displayDomain(row.domain)} (not verified).`;
      }
      const reason = element('p', success && !fixture
        ? `Exact file match; no bytes changed since signing. ${row.reason}.`
        : row.reason);
      reason.className = 'verdict-reason';
      body.append(headline, reason);
      if (row.domain === 'sdpp.net' && row.selector === 'witness1') {
        const role = element('p', 'This result concerns the witness signature only. It does not verify current publisher authorization, prove when the record was fetched, or count as an independent archive capture.');
        role.className = 'verdict-warning';
        body.append(role);
      }
      if (success && !fixture && row.recent) {
        const warning = element('p', `Warning: the oldest public copy found of this key is less than ${
          row.threshold! / 86400} days old. If you didn't expect a new key, check with the publisher.`);
        warning.className = 'verdict-warning';
        body.append(warning);
      }
    } else {
      const reason = element('p', row.reason);
      reason.className = 'verdict-reason';
      body.append(reason);
    }

    const facts = document.createElement('dl');
    facts.className = 'verdict-facts';

    if (row.domain) {
      const authText = success && !fixture
        ? (row.path === 'dnssec' ? `${row.domain} · Authenticated via DNSSEC` : row.path === 'dns+https'
          ? `${row.domain} · Confirmed via DNS TXT + HTTPS` : `${row.domain} · Three DNS resolvers agree`)
        : fixture && success
          ? `${row.domain} · Simulated test key (not live)`
          : row.status === 'Revoked'
            ? `${row.domain} · Key withdrawn by domain`
            : `${row.domain} · Not verified`;
      facts.append(factRow('Domain', authText));
    }
    if (row.algorithm) facts.append(factRow('Algorithm', algorithmLabel(row.algorithm)));
    if (row.path && (success || row.status === 'Revoked')) {
      facts.append(factRow('Authorization', fixture ? `${pathLabel(row.path)}, simulated` : pathLabel(row.path)));
    }
    if (row.timeEvidence) facts.append(timestampFact(row, row.timeEvidence, tsaSource));
    if (row.archiveEvidence && row.archiveEvidence.status !== 'absent') {
      facts.append(archiveFact(row, row.archiveEvidence));
    }
    if (row.keyNotAfter != null) {
      facts.append(factRow('Key retirement', `Retired at ${formatUtc(row.keyNotAfter).iso} (na=${row.keyNotAfter}); requires a trusted timestamp before cutoff.`));
    }
    if (scope) facts.append(factRow('Signature', scope));
    if (row.witnesses?.length) {
      const since = row.onRecordSince, first = row.firstSeen;
      const noCapture = row.witnesses.some(w => w.listing && Object.keys(w.listing.dates).length)
        ? 'Perma.cc lists the URL, but no archived key text was available to compare. Open Verification details for links.'
        : 'No usable capture. See Details for availability.';
      facts.append(factRow(row.relayed ? 'Public record via SDPP relay' : 'Public record', row.conflict != null ? `Conflicting capture at ${formatUtc(row.conflict).iso}`
        : since != null ? `On record since ${formatUtc(since).iso}` : first != null
          ? `Key first seen ${formatUtc(first).iso}; ${row.minWitnesses} witnesses required` : noCapture));
    }
    for (const { label, rows } of signals?.[index] ?? []) {
      facts.append(factRow(label, element('span', rows[0]), ...rows.slice(1).map(sub)));
    }
    if (facts.childElementCount > 0) body.append(facts);

    if (success && !fixture) {
      const caveat = element('p', 'Links these exact bytes to a domain-authorized key. Does not certify authorship, truth, or safety.');
      caveat.className = 'verdict-caveat';
      body.append(caveat);
    }

    body.append(detailsPanel(row, lookupNote));
    card.append(head, body);
    target.append(card);
  }
  const signalText = signals ? signalNote(signals, 'the results above') : null;
  if (signalText) {
    const note = element('p', signalText);
    note.className = 'registration-note';
    target.append(note);
  }
  const footer = element('p', fixture
    ? `${report.keyLookups + report.httpsLookups} fixture lookup(s); 0 network lookups.`
    : `${report.keyLookups} DNS key lookup(s); ${report.httpsLookups} publisher HTTPS lookup(s).`);
  footer.className = 'result-lookups';
  target.append(footer);
  target.scrollIntoView?.({ block: 'nearest' });
}

let cachedPublicValidator: Promise<TimestampValidator> | undefined;

export function publicTsaValidator(): TimestampValidator {
  return async (token, target, options) => {
    cachedPublicValidator ??= import('./timestamps').then(ts => ts.publicTimestampValidator());
    return (await cachedPublicValidator)(token, target, options);
  };
}

function setInputFile(input: HTMLInputElement, file: File) {
  const dt = new DataTransfer();
  dt.items.add(file);
  input.files = dt.files;
}

export function wireFileVerifier(renderPdf: RenderPdf, onChange?: () => void) {
  const fileResult = el('file-result');
  const contentInput = el<HTMLInputElement>('content');
  const sigInput = el<HTMLInputElement>('sidecar');
  const tsaInput = el<HTMLInputElement>('tsa-ca');
  const tsaMode = document.getElementById('tsa-mode') as HTMLSelectElement | null;
  const verifyMode = document.getElementById('verify-mode') as HTMLSelectElement | null;
  const tsaLabel = document.getElementById('tsa-label');
  const builtInTsaLabel = tsaLabel?.textContent ?? 'Built-in TSA roots';
  const modeLabel = document.getElementById('mode-label');
  const publisher = el<HTMLInputElement>('publisher-opt-in');
  const witness = el<HTMLInputElement>('witness-check');
  const expected = el<HTMLInputElement>('expected-domain');
  const remember = el<HTMLInputElement>('remember-domains');
  const savedPanel = el('saved-domains');
  const list = el('domain-list');
  const storageKey = 'sdpp-saved-domains';
  function savedDomains(add?: string) {
    if (!remember.checked) return undefined;
    try {
      const now = Date.now();
      const parsed: unknown = JSON.parse(localStorage.getItem(storageKey) ?? '[]');
      if (!Array.isArray(parsed)) throw new Error('Invalid saved data');
      const kept = new Map<string, number>();
      for (const item of parsed) {
        if (!Array.isArray(item) || typeof item[0] !== 'string' || typeof item[1] !== 'number') continue;
        if (item[1] <= now && now - item[1] < 90 * 86400000 && inputDomain(item[0]) === item[0]) kept.set(item[0], item[1]);
      }
      if (add) kept.set(inputDomain(add), now);
      const entries = [...kept].slice(-100);
      localStorage.setItem(storageKey, JSON.stringify(entries));
      list.textContent = entries.map(([name, date]) => `${name} (${new Date(date).toISOString().slice(0, 10)})`).join(', ') || 'No saved domains.';
      return entries.map(([name]) => name);
    } catch (error) {
      list.textContent = `Cannot access saved domains: ${error instanceof Error ? error.message : String(error)}`;
      return undefined;
    }
  }
  const registrationInput = document.getElementById('registration-opt-in') as HTMLInputElement | null;
  const registrationLabel = document.getElementById('registration-label');
  const dropzone = document.getElementById('dropzone');
  const contentChip = document.getElementById('content-chip');
  const contentName = document.getElementById('content-name');
  const contentMeta = document.getElementById('content-meta');
  const contentClear = document.getElementById('content-clear');
  const sidecarClear = document.getElementById('sidecar-clear');
  const tsaClear = document.getElementById('tsa-clear');
  const twoAuthorities = document.querySelector<HTMLInputElement>('#two-authorities');
  let previewSeq = 0;
  let verificationSeq = 0;

  function currentTsaSource(): TsaSource {
    if (tsaInput.files?.[0]) return 'custom';
    const val = tsaMode?.value;
    if (val === 'off' || val === 'custom' || val === 'public') return val;
    return 'public';
  }

  function isOfflineArchiveOnly(): boolean {
    return verifyMode?.value === 'offline-archive';
  }

  function syncLabels() {
    publisher.disabled = isOfflineArchiveOnly();
    witness.disabled = isOfflineArchiveOnly();
    if (tsaClear) tsaClear.hidden = !tsaInput.files?.[0];
    if (sidecarClear) sidecarClear.hidden = !sigInput.files?.[0];
    if (tsaLabel) {
      const src = currentTsaSource();
      tsaLabel.textContent = src === 'custom'
        ? (tsaInput.files?.[0]?.name ? `Custom roots (${tsaInput.files[0].name})` : 'Custom TSA roots (none loaded)')
        : src === 'off' ? 'Timestamps off' : builtInTsaLabel;
    }
    if (modeLabel) {
      modeLabel.textContent = isOfflineArchiveOnly() ? ' · Offline archive-only'
        : `${verifyMode?.value === 'local' ? ' · Local DNSSEC' : ''}${publisher.checked ? ' · Publisher HTTPS' : ''}`;
    }
    if (registrationLabel) registrationLabel.textContent = registrationInput?.checked ? ' · Domain age' : '';
  }

  async function inspectSelection() {
    const seq = ++previewSeq;
    const file = contentInput.files?.[0];
    const sig = sigInput.files?.[0];
    if (!contentChip || !contentName || !contentMeta) return;
    if (!file) {
      contentChip.hidden = true;
      dropzone?.classList.remove('has-file');
      return;
    }
    contentChip.hidden = false;
    dropzone?.classList.add('has-file');
    contentName.textContent = file.name;
    const baseSize = formatBytes(file.size);
    if (file.size > 32 * 1024 * 1024) {
      contentMeta.textContent = `${baseSize} · Over 32 MiB browser limit`;
      return;
    }
    contentMeta.textContent = sig ? `${baseSize} · With ${sig.name}` : baseSize;
    if (sig) return;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (seq !== previewSeq) return;
      const detected = detect(bytes, file.name);
      if (!detected) {
        contentMeta.textContent = `${baseSize} · Add .sdpp file below to verify`;
        return;
      }
      try {
        const found = await extract(bytes, file.name);
        if (seq !== previewSeq) return;
        if (found?.payload) {
          const text = new TextDecoder().decode(found.payload);
          const hasTst = text.includes('; tst=');
          const hasDns = text.includes('; dns=');
          const extras = [hasTst ? 'timestamp' : '', hasDns ? 'archived DNSSEC' : ''].filter(Boolean);
          contentMeta.textContent = extras.length
            ? `${baseSize} · Embedded ${bindingLabel(found.binding)} signature + ${extras.join(' + ')} found`
            : `${baseSize} · Embedded ${bindingLabel(found.binding)} signature found`;
        } else {
          contentMeta.textContent = `${baseSize} · No embedded signature; add .sdpp file if separate`;
        }
      } catch (err) {
        if (seq !== previewSeq) return;
        if (err instanceof FormatError) {
          contentMeta.textContent = `${baseSize} · ${bindingLabel(detected.name)} file; click Verify for details`;
        }
      }
    } catch {
      // Ignore read preview errors; full check will report on Verify click.
    }
  }

  function clearResult() {
    ++verificationSeq;
    releaseOriginal(fileResult);
    fileResult.replaceChildren();
    syncLabels();
    void inspectSelection();
    onChange?.();
  }

  contentInput.addEventListener('change', () => { publisher.checked = false; clearResult(); });
  publisher.addEventListener('change', clearResult);
  witness.addEventListener('change', clearResult);
  expected.addEventListener('input', clearResult);
  remember.addEventListener('change', () => {
    savedPanel.hidden = !remember.checked;
    list.textContent = '';
    savedDomains();
    clearResult();
  });
  el('save-domain').addEventListener('click', () => {
    if (!expected.value.trim()) { list.textContent = 'Enter an expected domain first.'; return; }
    savedDomains(expected.value);
    clearResult();
  });
  el('clear-domains').addEventListener('click', () => {
    try {
      localStorage.removeItem(storageKey);
      list.textContent = 'Saved domains cleared.';
    } catch { list.textContent = 'Browser storage is unavailable. No domains were cleared.'; }
    clearResult();
  });
  sigInput.addEventListener('change', () => { publisher.checked = false; clearResult(); });
  el('provider').addEventListener('change', clearResult);
  verifyMode?.addEventListener('change', clearResult);
  twoAuthorities?.addEventListener('change', clearResult);
  registrationInput?.addEventListener('change', clearResult);

  tsaInput.addEventListener('change', () => {
    if (tsaMode) tsaMode.value = tsaInput.files?.[0] ? 'custom' : 'public';
    clearResult();
  });

  tsaMode?.addEventListener('change', () => {
    if (tsaMode.value !== 'custom' && tsaInput.files?.length) {
      tsaInput.value = '';
    }
    clearResult();
  });

  contentClear?.addEventListener('click', () => {
    contentInput.value = '';
    publisher.checked = false;
    clearResult();
  });

  sidecarClear?.addEventListener('click', () => {
    sigInput.value = '';
    publisher.checked = false;
    clearResult();
  });

  tsaClear?.addEventListener('click', () => {
    tsaInput.value = '';
    if (tsaMode) tsaMode.value = 'public';
    clearResult();
  });

  if (dropzone) {
    const setDrag = (on: boolean) => dropzone.classList.toggle('is-dragover', on);
    dropzone.addEventListener('click', e => {
      const target = e.target as HTMLElement | null;
      if (target && !target.closest('button, input, label, a')) contentInput.click();
    });
    dropzone.addEventListener('dragenter', e => { e.preventDefault(); setDrag(true); });
    dropzone.addEventListener('dragover', e => { e.preventDefault(); setDrag(true); });
    dropzone.addEventListener('dragleave', e => {
      if (!dropzone.contains(e.relatedTarget as Node | null)) setDrag(false);
    });
    dropzone.addEventListener('drop', e => {
      e.preventDefault();
      setDrag(false);
      const dropped = Array.from(e.dataTransfer?.files ?? []);
      if (!dropped.length) return;
      const sdppFile = dropped.find(f => f.name.toLowerCase().endsWith('.sdpp'));
      const mainFile = dropped.find(f => f !== sdppFile);
      publisher.checked = false;
      if (mainFile) setInputFile(contentInput, mainFile);
      if (sdppFile) setInputFile(sigInput, sdppFile);
      clearResult();
    });
  }

  syncLabels();

  // RDAP is opt-in; offline archive-only mode never queries a registry.
  async function signalsFor(report: Report, payload: Uint8Array): Promise<Signal[][] | undefined> {
    if (!registrationInput?.checked) return undefined;
    const records = signedRecords(payload, report.records.length).map((record, i) => {
      const status = report.records[i].status;
      return status.startsWith('Verified') || status === 'Revoked' ? record : null;
    });
    const domains = [...new Set(records.filter(r => r !== null).map(r => r.domain))];
    const now = Math.floor(Date.now() / 1000);
    const offline = isOfflineArchiveOnly() ? 'offline archive-only mode makes no network requests' : null;
    if (!domains.length) return undefined;
    const registrations: Map<string, Registration> = offline !== null
      ? new Map(domains.map(d => [d, unavailableRegistration(d, offline)]))
      : await import('./domain-age').then(m => m.checkRegistrations(domains, now))
        .catch((error: unknown) => {
          const reason = error instanceof Error ? error.message || error.name : String(error);
          return new Map(domains.map(d => [d, unavailableRegistration(d, reason)]));
        });
    return records.map(record => signalRows(record, registrations, now));
  }

  const runVerify = (confirmDomain?: string) => action(fileResult, async () => {
    const seq = ++verificationSeq;
    const context = {
      expected: expected.value.trim() ? inputDomain(expected.value) : undefined,
      local: verifyMode?.value === 'local', resolver: provider(), saved: savedDomains(),
      confirm: (domain: string) => { void runVerify(domain); },
    };
    const file = contentInput.files?.[0], sig = sigInput.files?.[0];
    if (!file) throw new Error('Choose a content file first');
    if (file.size > 32 * 1024 * 1024) throw new Error('Browser limit is 32 MiB; use the sdpp command-line tool for larger files');
    const offlineArchiveOnly = isOfflineArchiveOnly();
    const ca = tsaInput.files?.[0];
    const source = ca ? 'custom' : currentTsaSource() === 'public' ? 'public' : 'off';
    const minArchiveTsas = twoAuthorities?.checked ? 2 : 1;
    const run = new ReceiptRun({
      mode: offlineArchiveOnly ? 'offline-archive' : context.local ? 'local' : 'online',
      resolver: context.resolver, expectedDomain: context.expected, timestamps: source, minArchiveTsas,
      witnesses: !offlineArchiveOnly && witness.checked,
      contactPublisher: !offlineArchiveOnly && (publisher.checked || !!confirmDomain), confirmDomain,
    });
    const bytes = new Uint8Array(await file.arrayBuffer());
    const present = (report: Report, scope: string, content?: Uint8Array, payload?: Uint8Array, signals?: Signal[][]) => {
      if (seq !== verificationSeq) return;
      show(fileResult, report, false, scope, source, signals, context);
      offerReceipt(fileResult, file.name, run.snapshot(report, { bytes, content, payload, scope, signals }), renderPdf);
    };
    if (sig && sig.size > MAX_SDPP) {
      present(fileReport('detached', 'Invalid', `Invalid detached framing: sidecar exceeds ${MAX_SDPP} octets`),
        'Detached signature too large. The signature was neither checked nor saved.');
      return;
    }
    let tsa: TimestampValidator | undefined;
    if (ca) {
      if (ca.size > 1024 * 1024) throw new Error('TSA root bundle exceeds the browser limit of 1 MiB');
      tsa = (await import('./timestamps')).timestampValidator(await ca.text());
    } else if (source === 'public') {
      tsa = publicTsaValidator();
    }
    const options: import('./core').VerifyOptions = {
      ...run.options(), validateTimestamp: tsa,
      onAgreement: (domain, selector) => {
        if (seq === verificationSeq) {
          fileResult.textContent = `Three DNS resolvers agree on ${domain} (${selector}). Checking the public record via the SDPP relay...`;
        }
      },
    };
    let found, embedError: FormatError | undefined;
    try { found = await extract(bytes, file.name); } catch (error) {
      if (!(error instanceof FormatError)) throw error;
      embedError = error;
    }
    if (sig) {
      let scope = scopeText('detached');
      if (found?.payload || embedError) {
        scope += ` This ${bindingLabel(detect(bytes, file.name)!.name)} file also carries an embedded SDPP block, which was not evaluated; clear the .sdpp field to check it.`;
      }
      const sigBytes = new Uint8Array(await sig.arrayBuffer());
      const report = await verify(bytes, sigBytes, options);
      present(report, scope, bytes, sigBytes, await signalsFor(report, sigBytes));
      if (seq === verificationSeq && !offlineArchiveOnly && minArchiveTsas === 1) offerPreservation(fileResult, report, file, bytes, context.expected, sigBytes);
      return;
    }
    if (embedError) {
      const binding = detect(bytes, file.name)?.name ?? 'detached';
      const status = embedError instanceof UnsupportedProfile ? 'Unable to verify' : 'Invalid';
      present(fileReport(binding, status, embedError.message), 'The embedded signature could not be extracted.');
      return;
    }
    if (found?.payload) {
      const report = await verify(found.content, found.payload, { ...options, binding: found.binding });
      present(report, scopeText(found.binding), found.content, found.payload, await signalsFor(report, found.payload));
      if (seq !== verificationSeq) return;
      if (!offlineArchiveOnly && minArchiveTsas === 1) offerPreservation(fileResult, report, file, bytes, context.expected);
      if (found.binding === 'pdf' && report.records.length > 0 && report.records.every(row =>
        row.status.startsWith('Verified') && (!context.expected || row.domain === context.expected))) {
        const link = element('a', 'Save authenticated original PDF');
        link.id = 'save-original';
        fileResult.append(link, element('p', 'This is the exact PDF covered by the signatures, without the SDPP block. Verification does not make a PDF safe to open.'));
        download(link.id, 'authenticated-original.pdf', found.content);
      }
      return;
    }
    const reason = found ? `No .sdpp file selected and no signature embedded in this ${bindingLabel(found.binding)} file`
      : `No .sdpp file selected (embedded signatures are supported in ${SUPPORTED_FORMATS} files)`;
    present(fileReport(found?.binding ?? 'detached', 'Unsigned', reason), 'No signature was checked.');
  });

  el('file-verify').addEventListener('click', () => void runVerify());

  return {
    async loadAndVerify(file: File, sidecar?: File) {
      publisher.checked = false;
      setInputFile(contentInput, file);
      if (sidecar) setInputFile(sigInput, sidecar);
      else sigInput.value = '';
      clearResult();
      document.getElementById('files')?.scrollIntoView?.({ block: 'start' });
      await runVerify();
    },
  };
}
