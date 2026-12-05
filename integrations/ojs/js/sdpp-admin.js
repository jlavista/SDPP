(function () {
  const root = document.getElementById('sdpp-ojs-wizard');
  if (!root || root.dataset.sdppBound === '1') return;
  root.dataset.sdppBound = '1';

  const modUrl = root.dataset.browserMod;
  let modPromise = null;
  function loadMod() {
    if (!modPromise) modPromise = import(modUrl);
    return modPromise;
  }

  const domainEl = document.getElementById('sdpp_domain');
  const selectorEl = document.getElementById('sdpp_selector');
  const txtEl = document.getElementById('sdpp_txt');
  const pubEl = document.getElementById('sdpp_pub');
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

  const genBtn = document.getElementById('sdpp-ojs-gen-btn');
  if (genBtn) {
    genBtn.addEventListener('click', async () => {
      genBtn.disabled = true;
      setMsg('Generating ML-DSA-87 key pair in your browser...', true);
      try {
        const mod = await loadMod();
        const domain = (domainEl.value || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/\.$/, '');
        const selector = (selectorEl.value || '').trim().toLowerCase();
        const passphrase = passEl ? passEl.value : '';
        if (!domain || !domain.includes('.')) throw new Error('Enter a valid journal domain first.');
        if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(selector)) {
          throw new Error('Invalid selector (use lowercase letters, digits, hyphens).');
        }
        if (passphrase.length < 8) {
          throw new Error('Enter a passphrase of at least 8 characters to encrypt your downloaded .pem key.');
        }
        const bundle = await mod.createKeyBundle(domain, selector, passphrase, 'mldsa87');
        txtEl.value = bundle.txt;
        pubEl.value = bundle.pub;
        downloadFile(bundle.selector + '.pem', bundle.pem);
        if (dnsHost) dnsHost.textContent = bundle.shortHost + ' (full: ' + bundle.ownerName + ')';
        if (dnsVal) dnsVal.textContent = bundle.txt;
        if (dnsBox) dnsBox.style.display = 'block';
        setMsg('Key pair generated! Private key downloaded locally — click Save to publish /.well-known/sdpp/.', true);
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
      setMsg('Checking DNS and HTTPS...', true);
      try {
        const mod = await loadMod();
        const domain = (domainEl.value || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/\.$/, '');
        const selector = (selectorEl.value || '').trim().toLowerCase();
        const expectedTxt = (txtEl && txtEl.value ? txtEl.value.trim() : '') || undefined;
        const res = await mod.checkDomainLive(domain, selector, expectedTxt);
        const extra = res.warnings && res.warnings.length ? ' Note: ' + res.warnings.join(' ') : '';
        setMsg(res.summary + extra, res.ok);
      } catch (err) {
        setMsg(err && err.message ? err.message : String(err), false);
      } finally {
        checkBtn.disabled = false;
      }
    });
  }
})();
