import { MAX_SIDECAR, parse, verify, type Report, type TimestampValidator } from './core';
import { download, el, element } from './dom';
import { endpoints, liveResolver, type Provider } from './doh';
import { fixtureBytes, fixtureConfirmation, fixtureResolver, fixtureSidecar, runVectors, stampedSidecar, testTsaRoot } from './fixtures';
import { publisherKey } from './network';
import officialContent from '../examples/dispatch.txt?url&no-inline';

const official = import.meta.glob<string>('/examples/dispatch.txt.sdpp', {
  eager: true, import: 'default', query: '?url&no-inline',
})['/examples/dispatch.txt.sdpp'];
function provider(): Provider {
  const val = el<HTMLSelectElement>('provider').value;
  if (val === 'Cloudflare' || val === 'Google' || val === 'Quad9') return val;
  throw new Error('Unrecognized resolver');
}
async function action(target: HTMLElement, work: () => Promise<void>) {
  const groups = document.querySelectorAll('fieldset');
  groups.forEach(group => { group.disabled = true; });
  target.textContent = 'Working...';
  try { await work(); } catch (error) {
    target.replaceChildren(element('strong', `Could not complete this action: ${error instanceof Error ? error.message : String(error)}`));
  } finally { groups.forEach(group => { group.disabled = false; }); }
}
function show(target: HTMLElement, report: Report, fixture: boolean) {
  target.replaceChildren();
  for (const row of report.records) {
    const success = row.status.startsWith('Verified');
    const title = element('strong', fixture && success ? 'Signature matches the test key' : row.status);
    title.dataset.kind = success ? (fixture ? 'fixture' : 'verified') : ['Invalid', 'Revoked'].includes(row.status) ? 'invalid' : 'other';
    const section = document.createElement('section');
    section.append(title, element('p', `${row.domain ? row.domain + ' - ' : ''}${row.reason}`));
    const time = row.time_evidence;
    if (time) section.append(element('p', time.status === 'trusted'
      ? `Signature existed by ${new Date(time.trusted_time * 1000).toISOString().replace('.000Z', 'Z')} (TSA time, shown to the second). Timestamp authority: ${time.authority}.`
      : time.status === 'absent' ? 'No independent timestamp supplied.'
      : time.status === 'not checked' ? 'Timestamp present, not checked: no TSA trust anchor was selected.'
      : 'No trusted timestamp: none of the supplied tokens validated for this signature and your TSA trust anchors.'));
    const details = document.createElement('details');
    details.append(element('summary', 'Verification details'), element('p',
      `${fixture ? 'Offline fixture, no real domain authorization.' : `Resolver: ${endpoints[provider()]}.`} ` +
      (row.selector ? `Selector: ${row.selector}. Publisher-claimed Unix time: ${row.timestamp}.` : '')));
    section.append(details);
    target.append(section);
  }
  target.append(element('p', fixture
    ? `${report.key_lookups + report.https_lookups} fixture lookup(s); 0 network lookups.`
    : `${report.key_lookups} DNS key lookup(s); ${report.https_lookups} publisher HTTPS lookup(s).`));
}

const mode = el<HTMLSelectElement>('sample');
const demoResult = el('demo-result'), fileResult = el('file-result');
let original: Uint8Array = fixtureBytes, sidecar: Uint8Array = fixtureSidecar;
let changed = false;
let ready = false;
function current() {
  const bytes = original.slice();
  if (changed) bytes[0] ^= 1;
  return bytes;
}
function displaySample() {
  const bytes = ready ? current() : undefined;
  const preview = el('sample-bytes');
  const text = bytes ? new TextDecoder().decode(bytes) : '';
  const [first] = text;
  if (changed && first) preview.replaceChildren(element('mark', first), text.slice(first.length));
  else preview.textContent = text;
  el('sample-state').textContent = ready ? (changed ? 'One byte changed' : 'Original bytes') : '';
  el('sample-size').textContent = bytes ? `${bytes.length} B` : '';
  el<HTMLButtonElement>('tamper').disabled = changed || !ready;
  el<HTMLButtonElement>('restore').disabled = !changed || !ready;
  el<HTMLButtonElement>('demo-verify').disabled = !ready;
  demoResult.replaceChildren();
}
async function localAsset(url: string) {
  const res = await fetch(url, { credentials: 'omit', redirect: 'error' });
  if (!res.ok) throw new Error(`Local example file unavailable (HTTP ${res.status})`);
  return new Uint8Array(await res.arrayBuffer());
}
async function selectSample() {
  ready = false;
  changed = false;
  for (const id of ['download-content', 'download-sidecar']) {
    const link = el<HTMLAnchorElement>(id);
    if (link.href.startsWith('blob:')) URL.revokeObjectURL(link.href);
    link.removeAttribute('href');
  }
  displaySample();
  const isOfficial = mode.value === 'official';
  el('sample-note').textContent = isOfficial
    ? 'Live example: check DNS and, only for a confirmed unsigned delegation, the publisher HTTPS key.'
    : mode.value === 'stamped' ? 'Real RFC 3161 token, checked offline against a test-only TSA root. Domain authorization is simulated.'
    : 'Test data only: both DNS and publisher HTTPS are simulated. No live authorization for example.org.';
  if (isOfficial) {
    if (!official) throw new Error('The official signed sample is not installed');
    [original, sidecar] = await Promise.all([localAsset(officialContent), localAsset(official)]);
    const text = new TextDecoder().decode(sidecar);
    if (!text.endsWith('\n')) throw new Error('Malformed official sidecar');
    const r = parse(text.slice(0, -1));
    if (r.domain !== 'verysimpleprovenance.org' || r.selector !== 'demo1') throw new Error('Unexpected official sample identity');
  } else { original = fixtureBytes; sidecar = mode.value === 'stamped' ? stampedSidecar : fixtureSidecar; }
  const filename = isOfficial ? 'dispatch.txt' : 'hello-sdpp.txt';
  download('download-content', filename, original);
  download('download-sidecar', filename + '.sdpp', sidecar);
  ready = true;
  displaySample();
}
if (official) {
  const option = el<HTMLOptionElement>('official-option');
  option.disabled = false;
  option.textContent = 'Official domain sample (live verification)';
  mode.value = 'official';
}
void action(demoResult, selectSample);
mode.addEventListener('change', () => void action(demoResult, selectSample));
el('tamper').addEventListener('click', () => { changed = true; displaySample(); });
el('restore').addEventListener('click', () => { changed = false; displaySample(); });
el('demo-verify').addEventListener('click', () => void action(demoResult, async () => {
  const fixture = mode.value !== 'official';
  const tsa = mode.value === 'stamped' ? (await import('./timestamps')).timestampValidator(testTsaRoot) : undefined;
  show(demoResult, await verify(current(), sidecar, fixture ? fixtureResolver : liveResolver(provider()),
    fixture ? fixtureConfirmation : publisherKey, tsa), fixture);
}));

const contentInput = el<HTMLInputElement>('content'), sigInput = el<HTMLInputElement>('sidecar'), tsaInput = el<HTMLInputElement>('tsa-ca');
for (const input of [contentInput, sigInput, tsaInput, el('provider')]) input.addEventListener('change', () => {
  fileResult.replaceChildren();
  if (mode.value === 'official') demoResult.replaceChildren();
});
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
  show(fileResult, await verify(bytes, sig ? new Uint8Array(await sig.arrayBuffer()) : undefined, liveResolver(provider()), publisherKey, tsa), false);
}));
el('run-vectors').addEventListener('click', () => void action(el('vector-result'), async () => {
  const checks = await runVectors(), passed = checks.filter(c => c.expected === c.actual).length;
  const details = document.createElement('details'), list = document.createElement('ul');
  details.append(element('summary', 'Expected and actual results'), list);
  for (const c of checks) list.append(element('li', `${c.name}: expected ${c.expected}; got ${c.actual}`));
  details.open = passed !== checks.length;
  el('vector-result').replaceChildren(element('strong', `${passed}/${checks.length} offline checks passed`), details);
}));
