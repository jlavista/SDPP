import { verify } from './core';
import { download, el, element } from './dom';
import { offerReceipt, ReceiptRun, type RenderPdf } from './receipt';
import { action, provider, publicTsaValidator, scopeText, show } from './verifier-ui';
import officialContent from '../examples/dispatch.txt?url&no-inline';

const official = import.meta.glob<string>('/examples/dispatch.txt.sdpp', {
  eager: true, import: 'default', query: '?url&no-inline',
})['/examples/dispatch.txt.sdpp'];

/** The domain that signs the official sample (any of its current selectors). */
export const OFFICIAL_DOMAIN = 'sdpp.net';

export function wireSampleDemo(renderPdf: RenderPdf): () => void {
  const mode = el<HTMLSelectElement>('sample');
  const demoResult = el('demo-result');
  let original: Uint8Array = new Uint8Array();
  let sidecar: Uint8Array = new Uint8Array();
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

  // Overlapping selections (a quick change while the previous sample loads) keep only the latest one.
  let generation = 0;
  let verificationSeq = 0;

  async function selectSample() {
    const run = ++generation;
    ready = false;
    changed = false;
    for (const id of ['download-content', 'download-sidecar']) {
      const link = el<HTMLAnchorElement>(id);
      if (link.href.startsWith('blob:')) URL.revokeObjectURL(link.href);
      link.removeAttribute('href');
    }
    displaySample();
    const sample = mode.value;
    const isOfficial = sample === 'official';
    el('sample-note').textContent = isOfficial
      ? 'Live example: checks the sdpp.net key record using DNSSEC. For proven unsigned DNS, three resolvers must agree before the public record is checked.'
      : sample === 'stamped'
        ? 'Real RFC 3161 tokens (an original timestamp and a renewal), checked offline against a test-only TSA root. Domain authorization is simulated.'
        : 'Test data only: three DNS answers and a dated public record are simulated. No live authorization for example.org.';
    let content: Uint8Array, signature: Uint8Array;
    if (isOfficial) {
      if (!official) throw new Error('The official signed sample is not installed');
      [content, signature] = await Promise.all([localAsset(officialContent), localAsset(official)]);
      if (run !== generation) return;
      const text = new TextDecoder().decode(signature);
      if (!text.endsWith('\n')) throw new Error('Malformed official sidecar');
      const domain = /(?:^|; )d=([^;]+)/.exec(text.split('\n')[0])?.[1];
      if (domain !== OFFICIAL_DOMAIN) throw new Error('Unexpected official sample identity');
    } else {
      const f = (await import('./fixtures')).demoFixture();
      if (run !== generation) return;
      content = f.content;
      if (sample === 'stamped') {
        if (!f.stampedSidecar) throw new Error('The timestamp fixture has not been regenerated yet');
        signature = f.stampedSidecar;
      } else {
        signature = f.sidecar;
      }
    }
    original = content;
    sidecar = signature;
    const filename = isOfficial ? 'dispatch.txt' : 'hello-sdpp.txt';
    download('download-content', filename, original);
    download('download-sidecar', filename + '.sdpp', sidecar);
    ready = true;
    displaySample();
  }

  const officialOption = el<HTMLOptionElement>('official-option');
  if (official) {
    officialOption.disabled = false;
    mode.value = 'official';
  } else {
    officialOption.disabled = true;
    officialOption.textContent = 'Official domain sample (not installed)';
    mode.value = 'fixture';
  }

  void action(demoResult, selectSample);
  mode.addEventListener('change', () => void action(demoResult, selectSample));
  el('tamper').addEventListener('click', () => { changed = true; displaySample(); });
  el('restore').addEventListener('click', () => { changed = false; displaySample(); });
  const checkSample = (confirmDomain?: string) => action(demoResult, async () => {
    const seq = ++verificationSeq;
    if (mode.value !== 'official') {
      const f = (await import('./fixtures')).demoFixture();
      const validateTimestamp = mode.value === 'stamped' && f.testTsaRoot
        ? (await import('./timestamps')).timestampValidator(f.testTsaRoot) : undefined;
      show(demoResult, await verify(current(), sidecar, { resolve: f.resolve, witness: f.witness, validateTimestamp }), true);
      return;
    }
    const verification = el<HTMLSelectElement>('verify-mode').value;
    const local = verification === 'local';
    const resolver = provider();
    const bytes = current(), payload = sidecar;
    const run = new ReceiptRun({
      mode: verification === 'offline-archive' ? verification : local ? 'local' : 'online',
      resolver, timestamps: 'public', minArchiveTsas: 1,
      witnesses: verification !== 'offline-archive' && el<HTMLInputElement>('witness-check').checked,
      contactPublisher: !!confirmDomain, confirmDomain,
    });
    const report = await verify(bytes, payload, { ...run.options(), validateTimestamp: publicTsaValidator() });
    if (seq !== verificationSeq) return;
    show(demoResult, report, false, undefined, 'public', undefined, { local, resolver, confirm: domain => { void checkSample(domain); } });
    offerReceipt(demoResult, 'dispatch.txt', run.snapshot(report, { bytes, content: bytes, payload, scope: scopeText() }), renderPdf);
  });
  el('demo-verify').addEventListener('click', () => void checkSample());

  return () => {
    ++verificationSeq;
    if (mode.value === 'official') demoResult.replaceChildren();
  };
}

