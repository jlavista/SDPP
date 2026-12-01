import { wireCopyButton } from './clipboard';

// Progressive enhancement: adds a Copy button to each code block in a guide.
// The guides stay fully readable without JavaScript.
for (const pre of document.querySelectorAll<HTMLPreElement>('.primer-copy pre')) {
  const code = pre.querySelector('code');
  if (!code) continue;
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'copy-btn pre-copy';
  button.textContent = 'Copy';
  button.setAttribute('aria-label', 'Copy this code');
  wireCopyButton(button, () => code.textContent ?? '', code);
  const wrap = document.createElement('div');
  wrap.className = 'pre-wrap';
  pre.replaceWith(wrap);
  wrap.append(button, pre);
}
