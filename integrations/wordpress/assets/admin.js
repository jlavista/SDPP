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
  };

  const existing = SDPP_ADMIN.settings.selectors?.[state.selector];
  if (existing && SDPP_ADMIN.settings.active_dns) {
    state.txt = SDPP_ADMIN.settings.active_dns;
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

  // A key record that may sign new files: not revoked and without a retirement cutoff.
  const ACTIVE_RECORD = /^v=SDPP1; a=(?:mldsa87|mldsa65); ph=[A-Za-z0-9+/]{86}==$/;

  /** This site's signing identity: its domain, active selector and that selector's published key record. */
  function activeKey() {
    const domain = SDPP_ADMIN.settings.domain || '';
    const selector = SDPP_ADMIN.settings.active_selector || '';
    const txt = SDPP_ADMIN.settings.active_dns || '';
    return { domain, selector, txt, name: `${selector}._sdpp.${domain}`, active: !!domain && !!selector && ACTIVE_RECORD.test(txt) };
  }

  /** Why a key file with this label cannot sign for this site, or '' when it names the active key. */
  function keyProblem(sdpp, label) {
    const site = activeKey();
    const name = sdpp.signerName(label.domain, label.selector);
    if (!site.active) {
      return `This key signs as ${name}, but this site has no active key record to sign with. Publish one in Step 1 first.`;
    }
    if (label.domain !== site.domain || label.selector !== site.selector) {
      return `This key signs as ${name}, but this site signs as ${site.name}. Choose the key file for ${site.name}.`;
    }
    return '';
  }

  /** Reads a chosen key file once and its label, which needs no passphrase. */
  async function readKeyFile(file) {
    const sdpp = await loadSdpp();
    if (file.size > sdpp.MAX_KEY_FILE) throw new Error('This does not look like a key file (larger than 16 KiB).');
    const bytes = new Uint8Array(await file.arrayBuffer());
    return { bytes, label: sdpp.keyFileLabel(bytes) };
  }

  // Step 4 signs with the key file bytes whose name was shown, never with a second read of the file.
  let chosenKey = null;

  function updateKeyHelp() {
    const help = $('sdpp-key-help');
    if (!help) return;
    const site = activeKey();
    if (!site.active) {
      help.textContent = 'Create or save an active key in Step 1 first.';
      return;
    }
    const code = document.createElement('code');
    code.textContent = site.name;
    help.replaceChildren('Choose the key file that signs as ', code, '.');
  }

  async function showKeyStatus() {
    const el = $('sdpp-key-status');
    const reading = chosenKey;
    if (!el) return;
    if (!reading) {
      setStatus(el, 'info', '');
      return;
    }
    try {
      const [sdpp, { label }] = await Promise.all([loadSdpp(), reading]);
      if (chosenKey !== reading) return;
      const problem = keyProblem(sdpp, label);
      setStatus(el, problem ? 'error' : 'info', problem || `This key signs as ${sdpp.signerName(label.domain, label.selector)}. ${
        label.encrypted ? 'Enter its passphrase to sign.' : 'It is not protected with a passphrase.'}`);
    } catch (err) {
      if (chosenKey === reading) setStatus(el, 'error', String(err?.message || err).replace(/\.?$/, '.'));
    }
  }

  async function saveSelectorToWordPress(domain, selector, line) {
    const sdpp = await loadSdpp();
    const json = sdpp.formBody(line);
    sdpp.readRecord(json, domain, selector);
    const res = await fetch(`${SDPP_ADMIN.restBase}/selector`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-WP-Nonce': SDPP_ADMIN.nonce,
      },
      body: JSON.stringify({ domain, selector, json, set_active: true }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);
    state.domain = data.domain;
    state.selector = data.selector;
    state.txt = data.dns_txt;
    SDPP_ADMIN.configured = true;
    if (!SDPP_ADMIN.settings.selectors) SDPP_ADMIN.settings.selectors = {};
    SDPP_ADMIN.settings.selectors[data.selector] = { d: data.domain, s: data.selector, ph: data.ph, json: json.slice(0, -1) };
    SDPP_ADMIN.settings.domain = data.domain;
    SDPP_ADMIN.settings.active_selector = data.active_selector;
    if (!data.active_selector || data.active_selector === data.selector) {
      SDPP_ADMIN.settings.active_dns = data.active_selector ? data.dns_txt : '';
    }
    updateKeyHelp();
    void showKeyStatus();
    return data;
  }

  async function refreshDnsBox() {
    const urlEl = $('sdpp-live-wellknown-url');
    const hostEl = $('sdpp-dns-host');
    const hintEl = $('sdpp-dns-hint');
    const valEl = $('sdpp-dns-value');
    if (urlEl) urlEl.textContent = '';
    if (valEl) valEl.textContent = state.txt || '(Create or save a key in Step 1 first)';
    try {
      const sdpp = await loadSdpp();
      const entry = SDPP_ADMIN.settings.selectors?.[state.selector];
      if (urlEl && state.txt && entry?.ph) {
        urlEl.textContent = !entry.json && !entry.pub && !state.txt.endsWith('ph=')
          ? 'Supply the original public key in Step 1 to publish JSON'
          : sdpp.httpsKeyUrl(state.domain, state.selector, entry.ph);
      }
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
      await saveSelectorToWordPress(bundle.domain, bundle.selector, bundle.json);
      setStatus(
        status,
        'ok',
        `Key created! It signs as ${sdpp.signerName(bundle.domain, bundle.selector)}. Saved ${bundle.selector}.pem to your computer (keep it offline) and published ${bundle.httpsUrl} on WordPress.`,
      );
      showStep(2);
    } catch (err) {
      setStatus(status, 'error', err?.message || String(err));
    }
  });

  // An existing key file names its own domain and selector; pasted JSON must match the fields above.
  let existingKey = null;
  $('sdpp-existing-pem')?.addEventListener('change', () => {
    const file = $('sdpp-existing-pem')?.files?.[0];
    const note = $('sdpp-existing-key-status');
    const reading = existingKey = file ? readKeyFile(file) : null;
    if (note) note.textContent = '';
    reading?.then(async ({ label }) => {
      const sdpp = await loadSdpp();
      if (existingKey === reading && note) {
        note.textContent = `This key signs as ${sdpp.signerName(label.domain, label.selector)}.${label.encrypted ? ' Enter its passphrase.' : ''}`;
      }
    }, (err) => {
      if (existingKey === reading && note) note.textContent = err?.message || String(err);
    });
  });

  $('sdpp-btn-save-existing')?.addEventListener('click', async () => {
    const status = $('sdpp-step1-status');
    const reading = existingKey;
    if (reading) {
      try {
        setStatus(status, 'info', 'Reading the public key from your key file...');
        const sdpp = await loadSdpp();
        const passEl = $('sdpp-existing-pass');
        const bundle = await sdpp.loadKeyBundle((await reading).bytes, passEl?.value || undefined);
        if (passEl) passEl.value = '';
        await saveSelectorToWordPress(bundle.domain, bundle.selector, bundle.json);
        if ($('sdpp-domain')) $('sdpp-domain').value = bundle.domain;
        if ($('sdpp-selector')) $('sdpp-selector').value = bundle.selector;
        if ($('sdpp-selector-preview')) $('sdpp-selector-preview').textContent = bundle.selector;
        setStatus(status, 'ok', `Saved ${bundle.httpsUrl} to WordPress for ${sdpp.signerName(bundle.domain, bundle.selector)}, the name in your key file.`);
        showStep(2);
      } catch (err) {
        setStatus(status, 'error', err?.message || String(err));
      }
      return;
    }
    const domain = ($('sdpp-domain')?.value || '').trim();
    const selector = ($('sdpp-selector')?.value || '').trim();
    const json = $('sdpp-paste-json')?.value || '';
    try {
      setStatus(status, 'info', 'Saving public key record to WordPress...');
      const saved = await saveSelectorToWordPress(domain, selector, json);
      setStatus(status, 'ok', `Saved ${saved.https_url} to WordPress.`);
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

  // Step 4: Browser-side signing of Media Library attachment, only as this site's active key.
  $('sdpp-pem-file')?.addEventListener('change', () => {
    const file = $('sdpp-pem-file')?.files?.[0];
    chosenKey = file ? readKeyFile(file) : null;
    chosenKey?.catch(() => {});
    void showKeyStatus();
  });

  $('sdpp-btn-sign-browser')?.addEventListener('click', async () => {
    const status = $('sdpp-sign-status');
    const mediaId = Number($('sdpp-media-select')?.value || 0);
    const pass = $('sdpp-sign-pass')?.value || '';
    const evidence = !!$('sdpp-browser-evidence')?.checked;
    const item = (SDPP_ADMIN.media || []).find((m) => m.id === mediaId);
    const reading = chosenKey;
    if (!item) {
      setStatus(status, 'error', 'Choose a Media Library file first.');
      return;
    }
    if (!reading) {
      setStatus(status, 'error', 'Choose your local .pem private key file.');
      return;
    }
    let sdpp = null;
    try {
      sdpp = await loadSdpp();
      const { bytes, label } = await reading;
      const site = activeKey();
      const problem = keyProblem(sdpp, label);
      if (problem) throw new Error(`${problem} Nothing was signed.`);
      const name = sdpp.signerName(label.domain, label.selector);
      setStatus(status, 'info', `Signing ${item.filename} locally in your browser as ${name}...`);
      const signer = await sdpp.loadKeyFile(bytes, pass || undefined);
      let local;
      let warning = '';
      try {
        if (sdpp.keyRecordLine(signer.key.algorithm, sdpp.publicKeyOf(signer.key)) !== site.txt) {
          throw new Error(`This key file names ${name}, but its key is not the one published for it. Nothing was signed.`);
        }
        const fileResp = await fetch(item.url, { credentials: 'same-origin' });
        if (!fileResp.ok) throw new Error(`Could not fetch attachment (HTTP ${fileResp.status})`);
        const fileBytes = new Uint8Array(await fileResp.arrayBuffer());
        if (evidence) {
          setStatus(status, 'info', `Checking ${name} in DNS...`);
          warning = await sdpp.checkSigningKey(signer);
        }
        local = await sdpp.signFile(fileBytes, item.filename, signer.key, signer.domain, signer.selector, {
          embed: !!SDPP_ADMIN.settings.embed,
        });
      } finally {
        signer.key.seed.fill(0);
      }
      const { signed, notice } = await sdpp.addSigningEvidence(local, evidence);
      const notes = `${warning ? `Warning: ${warning} ` : ''}${notice}`;

      if (signed.mode === 'embedded') {
        const form = new FormData();
        form.append('mode', 'embedded');
        form.append('domain', signer.domain);
        form.append('selector', signer.selector);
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
          `Signed ${item.filename} (embedded inside file) as ${name}. ${notes}`,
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
            domain: signer.domain,
            selector: signer.selector,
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
          `Signed ${item.filename} as ${name} and saved ${item.filename}.sdpp sidecar. ${notes}`,
          data.verify_url || 'https://sdpp.net/verify-file.html',
        );
      }
    } catch (err) {
      if (sdpp && err instanceof sdpp.PassphraseError) $('sdpp-sign-pass')?.focus();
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
