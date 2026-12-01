import { el } from './dom';
import { wireSampleDemo } from './sample-demo';
import { provider, wireFileVerifier } from './verifier-ui';

const clearOfficial = wireSampleDemo();
const providerLabel = el('provider-label');
const syncProviderLabel = () => { providerLabel.textContent = provider(); };
syncProviderLabel();

wireFileVerifier(() => {
  syncProviderLabel();
  clearOfficial();
});

function openHashTarget() {
  if (location.hash === '#guide') {
    const guide = document.getElementById('guide');
    if (guide instanceof HTMLDetailsElement) guide.open = true;
  }
}
openHashTarget();
window.addEventListener('hashchange', openHashTarget);

