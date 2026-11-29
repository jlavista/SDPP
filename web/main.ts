import { parse, verify } from './core';
import { download, el, element } from './dom';
import { liveResolver } from './doh';
import { fixtureBytes, fixtureConfirmation, fixtureResolver, fixtureSidecar, runVectors, stampedSidecar, testTsaRoot } from './fixtures';
import { publisherKey } from './network';
import { action, provider, show, wireFileVerifier } from './verifier-ui';
import officialContent from '../examples/dispatch.txt?url&no-inline';

const official = import.meta.glob<string>('/examples/dispatch.txt.sdpp', {
  eager: true, import: 'default', query: '?url&no-inline',
})['/examples/dispatch.txt.sdpp'];

const mode = el<HTMLSelectElement>('sample');
const demoResult = el('demo-result');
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
    if (r.domain !== 'sdpp.net' || r.selector !== 'demo1') throw new Error('Unexpected official sample identity');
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

wireFileVerifier(() => {
  if (mode.value === 'official') demoResult.replaceChildren();
});
el('run-vectors').addEventListener('click', () => void action(el('vector-result'), async () => {
  const checks = await runVectors(), passed = checks.filter(c => c.expected === c.actual).length;
  const details = document.createElement('details'), list = document.createElement('ul');
  details.append(element('summary', 'Expected and actual results'), list);
  for (const c of checks) list.append(element('li', `${c.name}: expected ${c.expected}; got ${c.actual}`));
  details.open = passed !== checks.length;
  el('vector-result').replaceChildren(element('strong', `${passed}/${checks.length} offline checks passed`), details);
}));
