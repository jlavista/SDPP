(function () {
  const root = document.getElementById('sdpp-ojs-wizard');
  if (!root || root.dataset.sdppBound === '1') return;
  root.dataset.sdppBound = '1';

  const modUrl = root.dataset.browserMod;
  let existingSelectors = [];
  try {
    const parsed = JSON.parse(root.dataset.existingSelectors || '[]');
    if (Array.isArray(parsed)) existingSelectors = parsed;
  } catch {
    existingSelectors = [];
  }

  let modPromise = null;
  function loadMod() {
    if (!modPromise) modPromise = import(modUrl);
    return modPromise;
  }

  // OJS {fbvElement} appends a random uniqid() suffix to `id`, while keeping `name` stable.
  const field = (name, fallbackId) =>
    root.querySelector('[name="' + name + '"]') || document.getElementById(fallbackId);

  const domainEl = field('domain', 'sdpp_domain');
  const selectorEl = field('activeSelector', 'sdpp_selector');
  const txtEl = field('keyTxt', 'sdpp_txt');
  const pubEl = field('keyPub', 'sdpp_pub');
  const passEl = document.getElementById('sdpp_pass');
  const msgEl = document.getElementById('sdpp-ojs-msg');
  const dnsBox = document.getElementById('sdpp-ojs-dns');
  const dnsHost = document.getElementById('sdpp-ojs-dns-host');
  const dnsVal = document.getElementById('sdpp-ojs-dns-val');

  function setMsg(text, ok) {
    if (!msgEl) return;
    msgEl.textContent = text;
    msgEl.style.color = ok ? '#065f46' : '#991b1b';
  }

  function downloadFile(name, text) {
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function refreshDns() {
    if (!dnsBox || !dnsVal || !dnsHost) return;
    dnsBox.style.display = 'none';
    try {
      const mod = await loadMod();
      const domain = domainEl.value.trim().toLowerCase().replace(/\.$/, '');
      const selector = selectorEl.value.trim();
      dnsVal.textContent = mod.readRecord(txtEl.value, domain, selector).dns;
      dnsHost.textContent = mod.owner(domain, selector);
      dnsBox.style.display = 'block';
    } catch {
      // The form can be incomplete while a new record is being pasted.
    }
  }
  for (const input of [domainEl, selectorEl, txtEl]) input?.addEventListener('input', refreshDns);
  void refreshDns();

  const genBtn = document.getElementById('sdpp-ojs-gen-btn');
  if (genBtn) {
    genBtn.addEventListener('click', async () => {
      genBtn.disabled = true;
      setMsg('Generating ML-DSA-87 key pair in your browser...', true);
      try {
        const mod = await loadMod();
        const domain = ((domainEl && domainEl.value) || '').trim();
        let selector = ((selectorEl && selectorEl.value) || '').trim();
        const passphrase = passEl ? passEl.value : '';
        if (!domain || !domain.includes('.')) throw new Error('Enter a valid journal domain first.');
        if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(selector)) {
          throw new Error('Invalid selector (use lowercase letters, digits, hyphens).');
        }
        if (passphrase.length < 8) {
          throw new Error('Enter a passphrase of at least 8 characters to encrypt your downloaded .pem key.');
        }
        if (existingSelectors.includes(selector)) {
          selector = mod.suggestNextSelector(existingSelectors, selector);
          if (selectorEl) selectorEl.value = selector;
        }
        const bundle = await mod.createKeyBundle(domain, selector, passphrase, 'mldsa87');
        if (domainEl) domainEl.value = bundle.domain;
        if (txtEl) txtEl.value = bundle.httpsTxt;
        if (pubEl) pubEl.value = bundle.pub;
        if (passEl) passEl.value = '';
        downloadFile(bundle.selector + '.pem', bundle.pem);
        if (dnsHost) dnsHost.textContent = bundle.shortHost + ' (full: ' + bundle.ownerName + ')';
        if (dnsVal) dnsVal.textContent = bundle.txt;
        if (dnsBox) dnsBox.style.display = 'block';
        setMsg('Key pair generated for "' + bundle.selector + '"! Private key downloaded locally — click Save to publish ' + bundle.httpsTxtUrl, true);
      } catch (err) {
        setMsg(err && err.message ? err.message : String(err), false);
      } finally {
        genBtn.disabled = false;
      }
    });
  }

  const checkBtn = document.getElementById('sdpp-ojs-check-btn');
  if (checkBtn) {
    checkBtn.addEventListener('click', async () => {
      checkBtn.disabled = true;
      setMsg('Checking domain setup...', true);
      try {
        const mod = await loadMod();
        const domain = ((domainEl && domainEl.value) || '').trim();
        const selector = ((selectorEl && selectorEl.value) || '').trim();
        const expectedTxt = txtEl?.value ? mod.readRecord(txtEl.value, domain, selector).dns : undefined;
        const res = await mod.checkDomainLive(domain, selector, expectedTxt, undefined, {
          witnesses: document.getElementById('sdpp-check-witnesses').checked,
          website: document.getElementById('sdpp-check-site').checked,
        });
        const extra = res.warnings && res.warnings.length ? ' Note: ' + res.warnings.join(' ') : '';
        setMsg(res.badge + ': ' + res.summary + extra, res.ok);
      } catch (err) {
        setMsg(err && err.message ? err.message : String(err), false);
      } finally {
        checkBtn.disabled = false;
      }
    });
  }
})();
