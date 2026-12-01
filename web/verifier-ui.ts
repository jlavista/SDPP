import { FormatError, MAX_SIDECAR, verify, type Report, type TimestampValidator } from './core';
import { el, element } from './dom';
import { endpoints, liveResolver, type Provider } from './doh';
import { bindingLabel, detect, extract, SUPPORTED_FORMATS, UnsupportedProfile } from './embed';
import { publisherKey } from './network';

export type TsaSource = 'public' | 'custom' | 'off';

export function provider(): Provider {
  const val = el<HTMLSelectElement>('provider').value;
  if (val === 'Cloudflare' || val === 'Google') return val;
  throw new Error('Unrecognized resolver');
}

export async function action(target: HTMLElement, work: () => Promise<void>) {
  const groups = document.querySelectorAll('fieldset');
  groups.forEach(group => { group.disabled = true; });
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

export function show(
  target: HTMLElement,
  report: Report,
  fixture: boolean,
  scope?: string,
  tsaSource?: TsaSource,
) {
  target.replaceChildren();
  for (const row of report.records) {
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
        headline.append('Signed by ', element('span', `${row.domain}.`));
        headline.querySelector('span')!.className = 'verdict-domain';
      } else if (fixture && success) {
        headline.textContent = `Test fixture domain: ${row.domain} (simulated, not live).`;
      } else if (row.status === 'Revoked') {
        headline.textContent = `Revoked key for ${row.domain}.`;
      } else {
        headline.textContent = `Claimed domain: ${row.domain} (not verified).`;
      }
      const sub = element('p', success && !fixture
        ? `Exact file match — no bytes changed since signing. ${row.reason}.`
        : row.reason);
      sub.className = 'verdict-reason';
      body.append(headline, sub);
    } else {
      const sub = element('p', row.reason);
      sub.className = 'verdict-reason';
      body.append(sub);
    }

    const facts = document.createElement('dl');
    facts.className = 'verdict-facts';

    if (row.domain) {
      const authText = success && !fixture
        ? (row.status === 'Verified (DNSSEC)' ? `${row.domain} · Authenticated via DNSSEC` : `${row.domain} · Confirmed via DNS TXT + HTTPS`)
        : fixture && success
          ? `${row.domain} · Simulated test key (not live)`
          : row.status === 'Revoked'
            ? `${row.domain} · Key withdrawn by domain`
            : `${row.domain} · Not verified`;
      facts.append(factRow('Domain', authText));
    }

    const time = row.time_evidence;
    if (time) {
      if (time.status === 'trusted') {
        const ts = formatUtc(time.trusted_time);
        const badge = element('span', 'Verified');
        badge.className = 'ts-badge ts-trusted';
        const main = element('span', `Signature existed by ${ts.iso} (${ts.human}).`);
        const line1 = document.createElement('div');
        line1.className = 'ts-primary';
        line1.append(badge, main);
        const auth = element('p', `Timestamp authority: ${time.authority}.`);
        auth.className = 'ts-sub';
        const trustNote = tsaSource === 'public'
          ? 'Checked locally against built-in public TSA roots.'
          : tsaSource === 'custom'
            ? 'Checked locally against your selected TSA root file.'
            : '';
        const nodes: Node[] = [line1, auth];
        if (trustNote) {
          const note = element('p', trustNote);
          note.className = 'ts-sub';
          nodes.push(note);
        }
        facts.append(factRow('Timestamp', ...nodes));
      } else if (time.status === 'absent') {
        const nodes: Node[] = [element('span', 'No independent timestamp supplied.')];
        if (row.timestamp && row.status !== 'Invalid') {
          const claimed = formatUtc(row.timestamp);
          const note = element('p', `Publisher claimed ${claimed.human} (self-reported, not independently verified).`);
          note.className = 'ts-sub';
          nodes.push(note);
        }
        facts.append(factRow('Timestamp', ...nodes));
      } else if (time.status === 'not checked') {
        const badge = element('span', 'Not checked');
        badge.className = 'ts-badge ts-muted';
        const line = document.createElement('div');
        line.className = 'ts-primary';
        line.append(badge, element('span', 'Timestamp present, not checked: no TSA trust anchor was selected.'));
        facts.append(factRow('Timestamp', line));
      } else {
        const badge = element('span', 'Not trusted');
        badge.className = 'ts-badge ts-warn';
        const line = document.createElement('div');
        line.className = 'ts-primary';
        line.append(badge, element('span', 'No trusted timestamp: none of the supplied tokens validated for this signature and your TSA trust anchors.'));
        const nodes: Node[] = [line];
        if (tsaSource === 'public') {
          const hint = element('p', 'If this file was timestamped by a private or custom TSA, upload its root CA certificate (PEM) under Options.');
          hint.className = 'ts-sub';
          nodes.push(hint);
        }
        facts.append(factRow('Timestamp', ...nodes));
      }
    }

    if (scope) {
      facts.append(factRow('Signature', scope));
    }

    if (facts.childElementCount > 0) body.append(facts);

    if (success && !fixture) {
      const caveat = element('p', 'Proves which domain signed these exact bytes — not authorship, truth, or safety.');
      caveat.className = 'verdict-caveat';
      body.append(caveat);
    }

    const details = document.createElement('details');
    details.className = 'verdict-details';
    const lookupNote = fixture
      ? 'Offline fixture, no real domain authorization.'
      : report.key_lookups === 0 && report.https_lookups === 0
        ? 'No network lookup performed.'
        : `Resolver: ${endpoints[provider()]}.`;
    const claimedDetail = row.timestamp
      ? ` Publisher-claimed time: ${formatUtc(row.timestamp).human} (Unix ${row.timestamp}).`
      : '';
    const selectorDetail = row.selector ? ` Selector: ${row.selector}.` : '';
    details.append(
      element('summary', 'Verification details'),
      element('p', `${lookupNote}${selectorDetail}${claimedDetail}`),
    );
    body.append(details);

    card.append(head, body);
    target.append(card);
  }
  const footer = element('p', fixture
    ? `${report.key_lookups + report.https_lookups} fixture lookup(s); 0 network lookups.`
    : `${report.key_lookups} DNS key lookup(s); ${report.https_lookups} publisher HTTPS lookup(s).`);
  footer.className = 'result-lookups';
  target.append(footer);
  target.scrollIntoView?.({ block: 'nearest' });
}

let cachedPublicValidator: Promise<TimestampValidator> | undefined;

function publicTsaValidator(): TimestampValidator {
  return async (token, signature) => {
    cachedPublicValidator ??= Promise.all([import('./timestamps'), import('./public-tsa-roots')])
      .then(([ts, roots]) => ts.timestampValidator(roots.PUBLIC_TSA_ROOTS_PEM));
    return (await cachedPublicValidator)(token, signature);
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
  const tsaLabel = document.getElementById('tsa-label');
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

  function syncLabels() {
    if (tsaClear) tsaClear.hidden = !tsaInput.files?.[0];
    if (sidecarClear) sidecarClear.hidden = !sigInput.files?.[0];
    if (tsaLabel) {
      const src = currentTsaSource();
      tsaLabel.textContent = src === 'custom'
        ? (tsaInput.files?.[0]?.name ? `Custom roots (${tsaInput.files[0].name})` : 'Custom TSA roots')
        : src === 'off' ? 'Timestamps off' : 'Built-in TSA roots';
    }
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
          contentMeta.textContent = hasTst
            ? `${baseSize} · Embedded ${bindingLabel(found.binding)} signature + timestamp found`
            : `${baseSize} · Embedded ${bindingLabel(found.binding)} signature found`;
        } else {
          contentMeta.textContent = `${baseSize} · No embedded signature — add .sdpp file if separate`;
        }
      } catch (err) {
        if (seq !== previewSeq) return;
        if (err instanceof FormatError) {
          contentMeta.textContent = `${baseSize} · ${bindingLabel(detected.name)} file — click Verify for details`;
        }
      }
    } catch {
      // Ignore read preview errors; full check will report on Verify click.
    }
  }

  function clearResult() {
    fileResult.replaceChildren();
    syncLabels();
    void inspectSelection();
    onChange?.();
  }

  contentInput.addEventListener('change', clearResult);
  sigInput.addEventListener('change', clearResult);
  el('provider').addEventListener('change', clearResult);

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

  el('file-verify').addEventListener('click', () => void action(fileResult, async () => {
    const file = contentInput.files?.[0], sig = sigInput.files?.[0];
    if (!file) throw new Error('Choose a content file first');
    if (file.size > 32 * 1024 * 1024) throw new Error('Browser limit is 32 MiB; use the Python CLI for larger files');
    if (sig && sig.size > MAX_SIDECAR) {
      show(fileResult, { records: [{ status: 'Invalid', reason: 'Detached signature exceeds the framing limit' }], key_lookups: 0, https_lookups: 0 }, false);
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
    const resolver = liveResolver(provider());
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
      show(fileResult, await verify(bytes, new Uint8Array(await sig.arrayBuffer()), resolver, publisherKey, tsa), false, scope, effectiveSource);
      return;
    }
    if (embedError) {
      const status = embedError instanceof UnsupportedProfile ? 'Unable to verify' : 'Invalid';
      show(fileResult, { records: [{ status, reason: embedError.message }], key_lookups: 0, https_lookups: 0 }, false,
        scopeText(detect(bytes, file.name)?.name), effectiveSource);
      return;
    }
    if (found?.payload) {
      show(fileResult, await verify(found.content, found.payload, resolver, publisherKey, tsa, found.binding), false, scopeText(found.binding), effectiveSource);
      return;
    }
    const reason = found ? `No .sdpp file selected and no signature embedded in this ${bindingLabel(found.binding)} file`
      : `No .sdpp file selected (embedded signatures are supported in ${SUPPORTED_FORMATS} files)`;
    show(fileResult, { records: [{ status: 'Unsigned', reason }], key_lookups: 0, https_lookups: 0 }, false);
  }));
}
