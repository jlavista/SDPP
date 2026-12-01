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
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(code.textContent ?? '');
      button.textContent = 'Copied';
    } catch {
      const range = document.createRange();
      range.selectNodeContents(code);
      getSelection()?.removeAllRanges();
      getSelection()?.addRange(range);
      button.textContent = 'Selected';
    }
    setTimeout(() => { button.textContent = 'Copy'; }, 1500);
  });
  const wrap = document.createElement('div');
  wrap.className = 'pre-wrap';
  pre.replaceWith(wrap);
  wrap.append(button, pre);
}
