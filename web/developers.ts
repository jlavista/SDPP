import './copy';
import { el, element } from './dom';
import { action } from './verifier-ui';

el('run-vectors').addEventListener('click', () => void action(el('vector-result'), async () => {
  const { runChecks } = await import('./conformance');
  const checks = await runChecks();
  const passed = checks.filter(c => c.pass).length;
  const details = document.createElement('details');
  const list = document.createElement('ul');
  details.append(element('summary', 'Expected and actual results'), list);
  for (const c of checks) {
    const item = element('li', `${c.pass ? 'PASS' : 'FAIL'} · ${c.group} · ${c.name}: expected ${c.expected}; got ${c.actual}`);
    item.dataset.pass = String(c.pass);
    list.append(item);
  }
  details.open = passed !== checks.length;
  el('vector-result').replaceChildren(element('strong', `${passed}/${checks.length} offline checks passed`), details);
}));
