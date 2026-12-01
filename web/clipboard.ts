export function wireCopyButton(
  button: HTMLButtonElement,
  getText: () => string,
  fallbackTarget?: HTMLElement,
) {
  const idleLabel = button.textContent || 'Copy';
  button.addEventListener('click', async () => {
    const text = getText();
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = 'Copied';
    } catch {
      if (fallbackTarget) {
        const range = document.createRange();
        range.selectNodeContents(fallbackTarget);
        getSelection()?.removeAllRanges();
        getSelection()?.addRange(range);
        button.textContent = 'Selected';
      } else {
        button.textContent = 'Select text';
      }
    }
    setTimeout(() => { button.textContent = idleLabel; }, 1500);
  });
}
