import './copy';
import { el, element } from './dom';
import { action } from './verifier-ui';

el('run-vectors').addEventListener('click', () => void action(el('vector-result'), async () => {
  const { runVectors } = await import('./fixtures');
  const checks = await runVectors();
  const passed = checks.filter(c => c.expected === c.actual).length;
  const details = document.createElement('details');
  const list = document.createElement('ul');
  details.append(element('summary', 'Expected and actual results'), list);
  for (const c of checks) list.append(element('li', `${c.name}: expected ${c.expected}; got ${c.actual}`));
  details.open = passed !== checks.length;
  el('vector-result').replaceChildren(element('strong', `${passed}/${checks.length} offline checks passed`), details);
}));
