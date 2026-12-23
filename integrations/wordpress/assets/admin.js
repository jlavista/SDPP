/* global SDPP_ADMIN */
(function () {
  if (typeof SDPP_ADMIN === 'undefined') return;

  let modPromise = null;
  function loadSdpp() {
    if (!modPromise) modPromise = import(SDPP_ADMIN.browserMod);
    return modPromise;
  }

  const $ = (id) => document.getElementById(id);
  const state = {
    domain: SDPP_ADMIN.settings.domain || '',
    selector: SDPP_ADMIN.settings.active_selector || 'press1',
    txt: '',
    pub: '',
  };

  const existing = SDPP_ADMIN.settings.selectors?.[state.selector];
  if (existing && existing.txt) {
    state.txt = existing.txt;
    state.pub = existing.pub || '';
  }

  function setStatus(el, kind, message, verifyUrl) {
    if (!el) return;
    el.className = `sdpp-status is-${kind}`;
    el.textContent = message;
    if (verifyUrl) {
      el.appendChild(document.createTextNode(' '));
      const a = document.createElement('a');
      a.href = verifyUrl;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.textContent = 'Verify on sdpp.net →';
      el.appendChild(a);
    }
  }

  function showStep(step) {
    const n = String(step);
    document.querySelectorAll('.sdpp-step').forEach((btn) => {
      btn.classList.toggle('is-active', btn.dataset.step === n);
    });
    for (let i = 1; i <= 4; i++) {
      const panel = $(`sdpp-step-${i}`);
      if (panel) panel.hidden = String(i) !== n;
    }
    if (n === '1' && SDPP_ADMIN.configured) {
      suggestNextSelectorForRotation();
    }
    if (n === '2') refreshDnsBox();
  }

  async function suggestNextSelectorForRotation() {
    const selInput = $('sdpp-selector');
    const preview = $('sdpp-selector-preview');
    if (!selInput) return;
    const existingKeys = Object.keys(SDPP_ADMIN.settings.selectors || {});
    if (!existingKeys.includes(selInput.value.trim())) return;
    try {
      const sdpp = await loadSdpp();
      const next = sdpp.suggestNextSelector(existingKeys, state.selector || 'press1');
      selInput.value = next;
      if (preview) preview.textContent = next;
    } catch {
      // Leave current selector value as-is.
    }
  }

  function downloadText(filename, text) {
    const blob = new Blob([text], { type: 'application/x-pem-file' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }

  async function saveSelectorToWordPress(domain, selector, txt, pub) {
    const res = await fetch(`${SDPP_ADMIN.restBase}/selector`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-WP-Nonce': SDPP_ADMIN.nonce,
      },
      body: JSON.stringify({ domain, selector, txt, pub, set_active: true }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);
    state.domain = data.domain;
    state.selector = data.selector;
    state.txt = txt;
    state.pub = pub;
    SDPP_ADMIN.configured = true;
    if (!SDPP_ADMIN.settings.selectors) SDPP_ADMIN.settings.selectors = {};
    SDPP_ADMIN.settings.selectors[data.selector] = { txt, pub };
    return data;
  }

  async function refreshDnsBox() {
    const urlEl = $('sdpp-live-wellknown-url');
    const hostEl = $('sdpp-dns-host');
    const hintEl = $('sdpp-dns-hint');
    const valEl = $('sdpp-dns-value');
    if (urlEl) urlEl.textContent = `https://${state.domain}/.well-known/sdpp/${state.selector}.txt`;
    if (valEl) valEl.textContent = state.txt || '(Create or save a key in Step 1 first)';
    try {
      const sdpp = await loadSdpp();
      const host = sdpp.suggestedDnsHost(state.domain, state.selector);
      if (hostEl) hostEl.textContent = host.shortHost;
      if (hintEl) hintEl.textContent = `${host.hint} (Full DNS name: ${host.fullHost})`;
    } catch {
      if (hostEl) hostEl.textContent = `${state.selector}._sdpp`;
    }
  }

  function updateSignButtonLabel() {
    const btn = $('sdpp-btn-sign-browser');
    const sel = $('sdpp-media-select');
    if (!btn || !sel) return;
    const id = Number(sel.value || 0);
    const item = (SDPP_ADMIN.media || []).find((m) => m.id === id);
    btn.textContent = item ? `Sign ${item.filename} in browser` : 'Sign selected file in browser';
  }

  function populateMediaSelect(filterText = '', preferId = 0) {
    const sel = $('sdpp-media-select');
    if (!sel) return;
    const prevValue = preferId ? String(preferId) : sel.value;
    sel.innerHTML = '';
    const q = filterText.trim().toLowerCase();
    const items = (Array.isArray(SDPP_ADMIN.media) ? SDPP_ADMIN.media : []).filter((item) => {
      if (!q) return true;
      return `${item.title} ${item.filename}`.toLowerCase().includes(q);
    });
    if (!items.length) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = q ? 'No matching Media Library files' : 'No Media Library uploads found yet';
      sel.appendChild(opt);
      updateSignButtonLabel();
      return;
    }
    for (const item of items) {
      const opt = document.createElement('option');
      opt.value = String(item.id);
      opt.textContent = `${item.title} (${item.filename})${item.signed ? ` — Signed (${item.mode})` : ''}`;
      sel.appendChild(opt);
    }
    if (prevValue && items.some((i) => String(i.id) === prevValue)) {
      sel.value = prevValue;
    }
    updateSignButtonLabel();
  }

  // Stepper buttons & active-banner jump links
  document.querySelectorAll('.sdpp-step').forEach((btn) => {
    btn.addEventListener('click', () => showStep(btn.dataset.step));
  });
  document.querySelectorAll('[data-sdpp-jump]').forEach((link) => {
    link.addEventListener('click', (e) => {
      e.preventDefault();
      showStep(link.dataset.sdppJump);
    });
  });

  $('sdpp-selector')?.addEventListener('input', () => {
    const preview = $('sdpp-selector-preview');
    if (preview) preview.textContent = ($('sdpp-selector')?.value || '').trim() || 'press1';
  });
  $('sdpp-media-filter')?.addEventListener('input', (e) => {
    populateMediaSelect(e.target.value || '');
  });
  $('sdpp-media-select')?.addEventListener('change', updateSignButtonLabel);

  // Copy buttons
  document.querySelectorAll('.sdpp-copy').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = $(btn.dataset.target);
      if (!target) return;
      try {
        await navigator.clipboard.writeText(target.textContent || '');
        const orig = btn.textContent;
        btn.textContent = 'Copied!';
        setTimeout(() => { btn.textContent = orig; }, 1500);
      } catch {
        // Fallback selection
      }
    });
  });

  // Step 1: Generate new ML-DSA-87 key locally in browser
  $('sdpp-btn-generate')?.addEventListener('click', async () => {
    const status = $('sdpp-step1-status');
    const domain = ($('sdpp-domain')?.value || '').trim();
    const selector = ($('sdpp-selector')?.value || '').trim();
    const pass1 = $('sdpp-pass1')?.value || '';
    const pass2 = $('sdpp-pass2')?.value || '';
    if (!domain || !selector) {
      setStatus(status, 'error', 'Enter both your domain and a short key selector (for example, press1).');
      return;
    }
    if (pass1.length < 8) {
      setStatus(status, 'error', 'Choose a passphrase of at least 8 characters to protect your private key.');
      return;
    }
    if (pass1 !== pass2) {
      setStatus(status, 'error', 'Passphrases do not match.');
      return;
    }
    try {
      setStatus(status, 'info', 'Generating ML-DSA-87 key in your browser...');
      const sdpp = await loadSdpp();
      const bundle = await sdpp.createKeyBundle(domain, selector, pass1, 'mldsa87');
      downloadText(`${bundle.selector}.pem`, bundle.pem);
      await saveSelectorToWordPress(bundle.domain, bundle.selector, bundle.txt, bundle.pub);
      setStatus(
        status,
        'ok',
        `Key created! Saved ${bundle.selector}.pem to your computer (keep it offline) and published /.well-known/sdpp/${bundle.selector}.txt on WordPress.`,
      );
      showStep(2);
    } catch (err) {
      setStatus(status, 'error', err?.message || String(err));
    }
  });

  // Step 1 alternate: Save existing .txt / .pub
  $('sdpp-btn-save-existing')?.addEventListener('click', async () => {
    const status = $('sdpp-step1-status');
    const domain = ($('sdpp-domain')?.value || '').trim();
    const selector = ($('sdpp-selector')?.value || '').trim();
    const txt = ($('sdpp-paste-txt')?.value || '').trim();
    const pub = ($('sdpp-paste-pub')?.value || '').trim();
    try {
      setStatus(status, 'info', 'Saving public key record to WordPress...');
      await saveSelectorToWordPress(domain, selector, txt, pub);
      setStatus(status, 'ok', `Saved /.well-known/sdpp/${selector}.txt to WordPress.`);
      showStep(2);
    } catch (err) {
      setStatus(status, 'error', err?.message || String(err));
    }
  });

  $('sdpp-goto-3')?.addEventListener('click', () => showStep(3));
  $('sdpp-goto-4')?.addEventListener('click', () => showStep(4));

  // Step 3: Live domain check
  $('sdpp-btn-check')?.addEventListener('click', async () => {
    const status = $('sdpp-check-status');
    if (!state.domain || !state.selector) {
      setStatus(status, 'error', 'Configure your domain and selector in Step 1 first.');
      return;
    }
    try {
      setStatus(status, 'info', `Checking ${state.domain} (${state.selector})...`);
      const sdpp = await loadSdpp();
      const result = await sdpp.checkDomainLive(state.domain, state.selector, state.txt || undefined, undefined, {
        witnesses: $('sdpp-check-witnesses').checked,
        website: $('sdpp-check-site').checked,
      });
      const extra = result.warnings.length ? ` Note: ${result.warnings.join(' ')}` : '';
      setStatus(status, result.ok ? 'ok' : 'error', `${result.badge}: ${result.summary}${extra}`);
    } catch (err) {
      setStatus(status, 'error', err?.message || String(err));
    }
  });

  // Step 4: Browser-side signing of Media Library attachment
  $('sdpp-btn-sign-browser')?.addEventListener('click', async () => {
    const status = $('sdpp-sign-status');
    const mediaId = Number($('sdpp-media-select')?.value || 0);
    const pemFile = $('sdpp-pem-file')?.files?.[0];
    const pass = $('sdpp-sign-pass')?.value || '';
    const item = (SDPP_ADMIN.media || []).find((m) => m.id === mediaId);
    if (!item) {
      setStatus(status, 'error', 'Choose a Media Library file first.');
      return;
    }
    if (!pemFile) {
      setStatus(status, 'error', 'Choose your local .pem private key file.');
      return;
    }
    try {
      setStatus(status, 'info', `Signing ${item.filename} locally in your browser...`);
      const sdpp = await loadSdpp();
      const pemBytes = new Uint8Array(await pemFile.arrayBuffer());
      const key = await sdpp.loadPrivateKey(pemBytes, pass || undefined);
      const fileResp = await fetch(item.url, { credentials: 'same-origin' });
      if (!fileResp.ok) throw new Error(`Could not fetch attachment (HTTP ${fileResp.status})`);
      const fileBytes = new Uint8Array(await fileResp.arrayBuffer());
      const local = await sdpp.signFile(fileBytes, item.filename, key, state.domain, state.selector, {
        embed: !!SDPP_ADMIN.settings.embed,
      });
      key.seed.fill(0);
      const { signed, notice } = await sdpp.addSigningEvidence(local, $('sdpp-browser-evidence').checked);

      if (signed.mode === 'embedded') {
        const form = new FormData();
        form.append('mode', 'embedded');
        form.append('domain', state.domain);
        form.append('selector', state.selector);
        form.append('signed_file', new Blob([signed.file]), item.filename);
        const res = await fetch(`${SDPP_ADMIN.restBase}/attachment/${item.id}/signed`, {
          method: 'POST',
          headers: { 'X-WP-Nonce': SDPP_ADMIN.nonce },
          body: form,
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);
        item.signed = true;
        item.mode = 'embedded';
        populateMediaSelect($('sdpp-media-filter')?.value || '', item.id);
        setStatus(
          status,
          'ok',
          `Signed ${item.filename} (embedded inside file) with ${state.selector}._sdpp.${state.domain}. ${notice}`,
          data.verify_url || 'https://sdpp.net/verify-file.html',
        );
      } else {
        const res = await fetch(`${SDPP_ADMIN.restBase}/attachment/${item.id}/signed`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-WP-Nonce': SDPP_ADMIN.nonce,
          },
          body: JSON.stringify({
            mode: 'detached',
            domain: state.domain,
            selector: state.selector,
            sidecar: signed.records,
          }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);
        item.signed = true;
        item.mode = 'detached';
        populateMediaSelect($('sdpp-media-filter')?.value || '', item.id);
        setStatus(
          status,
          'ok',
          `Signed ${item.filename} and saved ${item.filename}.sdpp sidecar. ${notice}`,
          data.verify_url || 'https://sdpp.net/verify-file.html',
        );
      }
    } catch (err) {
      setStatus(status, 'error', err?.message || String(err));
    }
  });

  const selectedId = Number(SDPP_ADMIN.selectedAttachmentId || 0);
  populateMediaSelect('', selectedId);
  if (window.location.hash === '#step-4' || selectedId > 0 || SDPP_ADMIN.configured) {
    showStep(4);
  } else if (window.location.hash === '#step-3') {
    showStep(3);
  } else if (window.location.hash === '#step-2') {
    showStep(2);
  } else if (state.txt) {
    refreshDnsBox();
  }
})();
