import { FormatError, MAX_SIDECAR, verify, type Report, type TimestampValidator } from './core';
import { el, element } from './dom';
import { endpoints, liveResolver, type Provider } from './doh';
import { bindingLabel, detect, extract, UnsupportedProfile } from './embed';
import { publisherKey } from './network';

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

export function show(target: HTMLElement, report: Report, fixture: boolean, scope?: string) {
  target.replaceChildren();
  if (scope) {
    const summary = element('p', scope);
    summary.className = 'result-scope';
    target.append(summary);
  }
  for (const row of report.records) {
    const success = row.status.startsWith('Verified');
    const title = element('strong', fixture && success ? 'Signature matches the test key' : row.status);
    title.dataset.kind = success ? (fixture ? 'fixture' : 'verified') : ['Invalid', 'Revoked'].includes(row.status) ? 'invalid' : 'other';
    const section = document.createElement('section');
    let line: string;
    if (!row.domain) {
      line = row.reason;
    } else if (success && !fixture) {
      line = `Signed by ${row.domain}. ${row.reason}`;
    } else if (fixture && success) {
      line = `Test fixture domain: ${row.domain} (simulated, not live). ${row.reason}`;
    } else if (row.status === 'Revoked') {
      line = `Revoked key for ${row.domain}. ${row.reason}`;
    } else {
      line = `Claimed domain: ${row.domain} (not verified). ${row.reason}`;
    }
    section.append(title, element('p', line));
    const time = row.time_evidence;
    if (time) section.append(element('p', time.status === 'trusted'
      ? `Signature existed by ${new Date(time.trusted_time * 1000).toISOString().replace('.000Z', 'Z')} (TSA time, shown to the second). Timestamp authority: ${time.authority}.`
      : time.status === 'absent' ? 'No independent timestamp supplied.'
      : time.status === 'not checked' ? 'Timestamp present, not checked: no TSA trust anchor was selected.'
      : 'No trusted timestamp: none of the supplied tokens validated for this signature and your TSA trust anchors.'));
    const details = document.createElement('details');
    const lookupNote = fixture
      ? 'Offline fixture, no real domain authorization.'
      : report.key_lookups === 0 && report.https_lookups === 0
        ? 'No network lookup performed.'
        : `Resolver: ${endpoints[provider()]}.`;
    details.append(element('summary', 'Verification details'), element('p',
      `${lookupNote} ` +
      (row.selector ? `Selector: ${row.selector}. Publisher-claimed Unix time: ${row.timestamp}.` : '')));
    section.append(details);
    target.append(section);
  }
  target.append(element('p', fixture
    ? `${report.key_lookups + report.https_lookups} fixture lookup(s); 0 network lookups.`
    : `${report.key_lookups} DNS key lookup(s); ${report.https_lookups} publisher HTTPS lookup(s).`));
}

export function wireFileVerifier(onChange?: () => void) {
  const fileResult = el('file-result');
  const contentInput = el<HTMLInputElement>('content');
  const sigInput = el<HTMLInputElement>('sidecar');
  const tsaInput = el<HTMLInputElement>('tsa-ca');
  for (const input of [contentInput, sigInput, tsaInput, el('provider')]) {
    input.addEventListener('change', () => {
      fileResult.replaceChildren();
      onChange?.();
    });
  }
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
    let tsa: TimestampValidator | undefined;
    if (ca) {
      if (ca.size > 1024 * 1024) throw new Error('TSA root bundle exceeds the browser limit of 1 MiB');
      tsa = (await import('./timestamps')).timestampValidator(await ca.text());
    }
    const resolver = liveResolver(provider());
    let found, embedError: FormatError | undefined;
    try { found = await extract(bytes); } catch (error) {
      if (!(error instanceof FormatError)) throw error;
      embedError = error;
    }
    if (sig) {
      let scope = scopeText('detached');
      if (found?.payload || embedError) {
        scope += ` This ${bindingLabel(detect(bytes)!.name)} file also carries an embedded SDPP block, which was not evaluated; clear the .sdpp field to check it.`;
      }
      show(fileResult, await verify(bytes, new Uint8Array(await sig.arrayBuffer()), resolver, publisherKey, tsa), false, scope);
      return;
    }
    if (embedError) {
      const status = embedError instanceof UnsupportedProfile ? 'Unable to verify' : 'Invalid';
      show(fileResult, { records: [{ status, reason: embedError.message }], key_lookups: 0, https_lookups: 0 }, false,
        scopeText(detect(bytes)?.name));
      return;
    }
    if (found?.payload) {
      show(fileResult, await verify(found.content, found.payload, resolver, publisherKey, tsa, found.binding), false, scopeText(found.binding));
      return;
    }
    const reason = found ? `No .sdpp file selected and no signature embedded in this ${bindingLabel(found.binding)} file`
      : 'No .sdpp file selected (embedded signatures are supported in PNG, JPEG, PDF, MP4 and MP3 files)';
    show(fileResult, { records: [{ status: 'Unsigned', reason }], key_lookups: 0, https_lookups: 0 }, false);
  }));
}
