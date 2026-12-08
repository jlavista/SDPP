import { el } from './dom';
import { wireSampleDemo } from './sample-demo';
import { provider, wireFileVerifier } from './verifier-ui';

const clearOfficial = wireSampleDemo();
const providerLabel = el('provider-label');
const syncProviderLabel = () => { providerLabel.textContent = provider(); };
syncProviderLabel();

const verifier = wireFileVerifier(() => {
  syncProviderLabel();
  clearOfficial();
});

async function fetchExampleFile(url: string, name: string): Promise<File> {
  const res = await fetch(url, { cache: 'no-cache' });
  if (!res.ok) throw new Error(`Could not load example file ${name} (HTTP ${res.status})`);
  return new File([await res.arrayBuffer()], name);
}

for (const btn of document.querySelectorAll<HTMLButtonElement>('button[data-example-content]')) {
  btn.addEventListener('click', () => {
    const contentUrl = btn.dataset.exampleContent;
    const contentName = btn.dataset.exampleName;
    if (!contentUrl || !contentName) return;
    const sidecarUrl = btn.dataset.exampleSidecar;
    const sidecarName = btn.dataset.exampleSidecarName;
    const originalText = btn.textContent ?? 'Verify now';
    btn.disabled = true;
    btn.textContent = 'Loading…';
    void (async () => {
      try {
        const [contentFile, sidecarFile] = await Promise.all([
          fetchExampleFile(contentUrl, contentName),
          sidecarUrl && sidecarName ? fetchExampleFile(sidecarUrl, sidecarName) : Promise.resolve(undefined),
        ]);
        await verifier.loadAndVerify(contentFile, sidecarFile);
      } catch (err) {
        const target = el('file-result');
        const msg = document.createElement('p');
        msg.className = 'verdict-reason';
        msg.textContent = err instanceof Error ? err.message : String(err);
        target.replaceChildren(msg);
        document.getElementById('files')?.scrollIntoView?.({ block: 'start' });
      } finally {
        btn.disabled = false;
        btn.textContent = originalText;
      }
    })();
  });
}

function openHashTarget() {
  if (location.hash === '#guide') {
    const guide = document.getElementById('guide');
    if (guide instanceof HTMLDetailsElement) guide.open = true;
  }
}
openHashTarget();
window.addEventListener('hashchange', openHashTarget);

