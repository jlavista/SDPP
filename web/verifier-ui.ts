import {
  algorithmLabel, fileReport, FormatError, MAX_SDPP, verify, type ArchiveEvidence, type Report, type Result,
  type TimeEvidence, type TimestampValidator,
} from './core';
import { download, el, element } from './dom';
import { endpoints, liveResolver, type Provider } from './doh';
import { bindingLabel, detect, extract, SUPPORTED_FORMATS, UnsupportedProfile } from './embed';
import {
  checkLogs, fetchHistories, signalNote, signalRows, signedRecords, unavailableRegistration, type HistoryLookup,
  type Signal,
} from './history-ui';
import { publisherLine } from './network';
import type { Registration } from './rdap';
import type { LogCheck } from './sigsum';

export type TsaSource = 'public' | 'custom' | 'off';

export function provider(): Provider {
  const val = el<HTMLSelectElement>('provider').value;
  if (val === 'Cloudflare' || val === 'Google' || val === 'Quad9') return val;
  throw new Error('Unrecognized resolver');
}

function releaseOriginal(target: HTMLElement) {
  const link = target.querySelector<HTMLAnchorElement>('#save-original');
  if (link) URL.revokeObjectURL(link.href);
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
  return path === 'dnssec' ? 'DNSSEC' : path === 'dns+https' ? 'DNS + HTTPS (classical)' : 'Not established';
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
    const trustNote = tsaSource === 'public' ? 'Checked locally against built-in public TSA roots.'
      : tsaSource === 'custom' ? 'Checked locally against your selected TSA root file.' : '';
    if (trustNote) nodes.push(sub(trustNote));
    return factRow('Timestamp', ...nodes);
  }
  if (time.status === 'absent') {
    const nodes: Node[] = [element('span', 'No independent timestamp supplied.')];
    if (row.time !== null && row.status !== 'Invalid') {
      nodes.push(sub(`Publisher claimed ${formatUtc(row.time).human} (self-reported, not independently verified).`));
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
  if (archive.status === 'verified' && archive.attestedTime !== null) {
    const ts = formatUtc(archive.attestedTime);
    const nodes: Node[] = [
      badgeLine(
        `Historical DNSSEC key authorization proven at ${ts.iso} (${formatAccuracy(archive.accuracyMs)}).`,
        'Archived DNSSEC evidence verified',
        'ts-archive',
      ),
      sub(`Joint timestamp authority: ${archive.authority} · Root anchor: ${archive.rootAnchorId ?? 'pinned'} · Chain depth: ${archive.chainDepth ?? 0} zone cut(s)${archive.cnameHops ? `, ${archive.cnameHops} CNAME hop(s)` : ''}.`),
    ];
    if (archive.renewedTime !== null) {
      nodes.push(sub(`Archival proof renewed on ${formatUtc(archive.renewedTime).iso} by ${archive.renewedAuthority}.`));
    }
    if (row.status === 'Revoked') {
      nodes.push(sub('Warning: live DNS reports this selector as Revoked, which overrides archived DNSSEC evidence.'));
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
  details.append(element('p', lookupNote));
  return details;
}

/**
 * Shows a verification report. `signals`, given only when the reader opted in to the key history or the domain age,
 * holds the informational rows of each record (see signalRows); they never change the results.
 */
export function show(
  target: HTMLElement,
  report: Report,
  fixture: boolean,
  scope?: string,
  tsaSource?: TsaSource,
  signals?: readonly (readonly Signal[])[],
) {
  target.replaceChildren();
  const lookupNote = fixture
    ? 'Offline fixture, no real domain authorization.'
    : report.keyLookups === 0 && report.httpsLookups === 0
      ? 'No network lookup performed.'
      : `Resolver: ${endpoints[provider()]}.`;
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
    head.append(statusIcon(kind), title);

    const body = document.createElement('div');
    body.className = 'verdict-body';

    if (row.domain) {
      const headline = document.createElement('p');
      headline.className = 'verdict-headline';
      if (success && !fixture) {
        const domain = element('span', `${row.domain}.`);
        domain.className = 'verdict-domain';
        headline.append('Signed by ', domain);
      } else if (fixture && success) {
        headline.textContent = `Test fixture domain: ${row.domain} (simulated, not live).`;
      } else if (row.status === 'Revoked') {
        headline.textContent = `Revoked key for ${row.domain}.`;
      } else {
        headline.textContent = `Claimed domain: ${row.domain} (not verified).`;
      }
      const reason = element('p', success && !fixture
        ? `Exact file match; no bytes changed since signing. ${row.reason}.`
        : row.reason);
      reason.className = 'verdict-reason';
      body.append(headline, reason);
    } else {
      const reason = element('p', row.reason);
      reason.className = 'verdict-reason';
      body.append(reason);
    }

    const facts = document.createElement('dl');
    facts.className = 'verdict-facts';

    if (row.domain) {
      const authText = success && !fixture
        ? (row.path === 'dnssec' ? `${row.domain} · Authenticated via DNSSEC` : `${row.domain} · Confirmed via DNS TXT + HTTPS`)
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
    note.className = 'history-note';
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
    cachedPublicValidator ??= Promise.all([import('./timestamps'), import('./public-tsa-roots')])
      .then(([ts, roots]) => ts.timestampValidator(roots.PUBLIC_TSA_ROOTS_PEM));
    return (await cachedPublicValidator)(token, target, options);
  };
}

function setInputFile(input: HTMLInputElement, file: File) {
  const dt = new DataTransfer();
  dt.items.add(file);
  input.files = dt.files;
}

export function wireFileVerifier(onChange?: () => void) {
  const fileResult = el('file-result');
  const contentInput = el<HTMLInputElement>('content');
  const sigInput = el<HTMLInputElement>('sidecar');
  const tsaInput = el<HTMLInputElement>('tsa-ca');
  const tsaMode = document.getElementById('tsa-mode') as HTMLSelectElement | null;
  const verifyMode = document.getElementById('verify-mode') as HTMLSelectElement | null;
  const tsaLabel = document.getElementById('tsa-label');
  const modeLabel = document.getElementById('mode-label');
  const historyInput = document.getElementById('history-opt-in') as HTMLInputElement | null;
  const historyLabel = document.getElementById('history-label');
  const registrationInput = document.getElementById('registration-opt-in') as HTMLInputElement | null;
  const registrationLabel = document.getElementById('registration-label');
  const dropzone = document.getElementById('dropzone');
  const contentChip = document.getElementById('content-chip');
  const contentName = document.getElementById('content-name');
  const contentMeta = document.getElementById('content-meta');
  const contentClear = document.getElementById('content-clear');
  const sidecarClear = document.getElementById('sidecar-clear');
  const tsaClear = document.getElementById('tsa-clear');
  let previewSeq = 0;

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
    if (tsaClear) tsaClear.hidden = !tsaInput.files?.[0];
    if (sidecarClear) sidecarClear.hidden = !sigInput.files?.[0];
    if (tsaLabel) {
      const src = currentTsaSource();
      tsaLabel.textContent = src === 'custom'
        ? (tsaInput.files?.[0]?.name ? `Custom roots (${tsaInput.files[0].name})` : 'Custom TSA roots (none loaded)')
        : src === 'off' ? 'Timestamps off' : 'Built-in TSA roots';
    }
    if (modeLabel) {
      modeLabel.textContent = isOfflineArchiveOnly() ? ' · Offline archive-only' : '';
    }
    if (historyLabel) historyLabel.textContent = historyInput?.checked ? ' · Key history' : '';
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
    releaseOriginal(fileResult);
    fileResult.replaceChildren();
    syncLabels();
    void inspectSelection();
    onChange?.();
  }

  contentInput.addEventListener('change', clearResult);
  sigInput.addEventListener('change', clearResult);
  el('provider').addEventListener('change', clearResult);
  verifyMode?.addEventListener('change', clearResult);
  historyInput?.addEventListener('change', clearResult);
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
    clearResult();
  });

  sidecarClear?.addEventListener('click', () => {
    sigInput.value = '';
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
      if (mainFile) setInputFile(contentInput, mainFile);
      if (sdppFile) setInputFile(sigInput, sdppFile);
      clearResult();
    });
  }

  syncLabels();

  /**
   * The informational rows of each record when the reader opted in; nothing is fetched otherwise. The key history
   * comes with the Sigsum proofs of its entries (the public log), the domain age from RDAP. Offline archive-only mode
   * makes no network requests, so both are then unavailable.
   */
  async function signalsFor(report: Report, payload: Uint8Array): Promise<Signal[][] | undefined> {
    const history = !!historyInput?.checked, registration = !!registrationInput?.checked;
    if (!history && !registration) return undefined;
    const records = signedRecords(payload, report.records.length).map((record, i) => {
      const status = report.records[i].status;
      return status.startsWith('Verified') || status === 'Revoked' ? record : null;
    });
    const domains = [...new Set(records.filter(r => r !== null).map(r => r.domain))];
    const now = Math.floor(Date.now() / 1000);
    const offline = isOfflineArchiveOnly() ? 'offline archive-only mode makes no network requests' : null;
    const registrationsFound: Promise<Map<string, Registration>> = !registration ? Promise.resolve(new Map())
      : offline !== null ? Promise.resolve(new Map(domains.map(d => [d, unavailableRegistration(d, offline)])))
        : import('./domain-age').then(m => m.checkRegistrations(domains, now))
          .catch((error: unknown) => {
            const reason = error instanceof Error ? error.message || error.name : String(error);
            return new Map(domains.map(d => [d, unavailableRegistration(d, reason)]));
          });
    let histories = new Map<string, HistoryLookup>();
    if (history) {
      histories = await fetchHistories(records, offline !== null ? async () => ({ unavailable: offline }) : undefined);
    }
    // A log check that cannot run (its module failed to load) leaves out the public log rather than the result.
    const logs = await checkLogs(records, histories).catch(() => new Map<string, LogCheck>());
    const registrations = await registrationsFound;
    return records.map(record => signalRows(record, histories, logs, registrations, now));
  }

  const runVerify = () => action(fileResult, async () => {
    const file = contentInput.files?.[0], sig = sigInput.files?.[0];
    if (!file) throw new Error('Choose a content file first');
    if (file.size > 32 * 1024 * 1024) throw new Error('Browser limit is 32 MiB; use the sdpp command-line tool for larger files');
    if (sig && sig.size > MAX_SDPP) {
      show(fileResult, fileReport('detached', 'Invalid', `Invalid detached framing: sidecar exceeds ${MAX_SDPP} octets`), false);
      return;
    }
    const bytes = new Uint8Array(await file.arrayBuffer());
    const ca = tsaInput.files?.[0];
    const source = currentTsaSource();
    let tsa: TimestampValidator | undefined;
    let effectiveSource: TsaSource = source;
    if (ca) {
      if (ca.size > 1024 * 1024) throw new Error('TSA root bundle exceeds the browser limit of 1 MiB');
      tsa = (await import('./timestamps')).timestampValidator(await ca.text());
      effectiveSource = 'custom';
    } else if (source === 'public') {
      tsa = publicTsaValidator();
    } else {
      effectiveSource = 'off';
    }
    const offlineArchiveOnly = isOfflineArchiveOnly();
    const options = offlineArchiveOnly
      ? { offlineArchiveOnly: true, validateTimestamp: tsa }
      : { resolve: liveResolver(provider()), confirm: publisherLine, validateTimestamp: tsa };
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
      show(fileResult, report, false, scope, effectiveSource, await signalsFor(report, sigBytes));
      return;
    }
    if (embedError) {
      const binding = detect(bytes, file.name)?.name ?? 'detached';
      const status = embedError instanceof UnsupportedProfile ? 'Unable to verify' : 'Invalid';
      show(fileResult, fileReport(binding, status, embedError.message), false, scopeText(binding), effectiveSource);
      return;
    }
    if (found?.payload) {
      const report = await verify(found.content, found.payload, { ...options, binding: found.binding });
      show(fileResult, report, false, scopeText(found.binding), effectiveSource, await signalsFor(report, found.payload));
      if (found.binding === 'pdf' && report.records.length > 0 && report.records.every(row => row.status.startsWith('Verified'))) {
        const link = element('a', 'Save authenticated original PDF');
        link.id = 'save-original';
        fileResult.append(link, element('p', 'This is the exact PDF covered by the signatures, without the SDPP block. Verification does not make a PDF safe to open.'));
        download(link.id, 'authenticated-original.pdf', found.content);
      }
      return;
    }
    const reason = found ? `No .sdpp file selected and no signature embedded in this ${bindingLabel(found.binding)} file`
      : `No .sdpp file selected (embedded signatures are supported in ${SUPPORTED_FORMATS} files)`;
    show(fileResult, fileReport(found?.binding ?? 'detached', 'Unsigned', reason), false);
  });

  el('file-verify').addEventListener('click', () => void runVerify());

  return {
    async loadAndVerify(file: File, sidecar?: File) {
      setInputFile(contentInput, file);
      if (sidecar) setInputFile(sigInput, sidecar);
      else sigInput.value = '';
      clearResult();
      document.getElementById('files')?.scrollIntoView?.({ block: 'start' });
      await runVerify();
    },
  };
}
