/* global Drupal, drupalSettings */
(function (Drupal, drupalSettings) {
  'use strict';

  let modPromise = null;
  function loadSdpp() {
    if (!modPromise) {
      modPromise = import(drupalSettings.sdpp.browserMod);
    }
    return modPromise;
  }

  function downloadPem(filename, content) {
    const blob = new Blob([content], { type: 'application/x-pem-file' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }

  function setStatus(el, kind, text) {
    if (!el) return;
    el.className = `sdpp-status is-${kind}`;
    el.textContent = text;
  }

  Drupal.behaviors.sdppAdminWizard = {
    attach(context) {
      const genBtn = context.querySelector('#sdpp-wiz-generate');
      if (genBtn && !genBtn.dataset.sdppBound) {
        genBtn.dataset.sdppBound = '1';
        genBtn.addEventListener('click', async () => {
          const status = document.getElementById('sdpp-wiz-status');
          const domain = (document.getElementById('sdpp-field-domain')?.value || '').trim();
          const selector = (document.getElementById('sdpp-field-selector')?.value || '').trim();
          const pass1 = document.getElementById('sdpp-wiz-pass1')?.value || '';
          const pass2 = document.getElementById('sdpp-wiz-pass2')?.value || '';

          if (!domain || !selector) {
            setStatus(status, 'error', 'Enter your domain and key selector below first.');
            return;
          }
          if (pass1.length < 8) {
            setStatus(status, 'error', 'Choose a passphrase of at least 8 characters.');
            return;
          }
          if (pass1 !== pass2) {
            setStatus(status, 'error', 'Passphrases do not match.');
            return;
          }
          try {
            setStatus(status, 'info', 'Generating ML-DSA-87 key locally in your browser...');
            const sdpp = await loadSdpp();
            const bundle = await sdpp.createKeyBundle(domain, selector, pass1, 'mldsa87');
            downloadPem(`${bundle.selector}.pem`, bundle.pem);
            const txtEl = document.getElementById('sdpp-field-txt');
            const pubEl = document.getElementById('sdpp-field-pub');
            const ownerEl = document.getElementById('sdpp-dns-owner');
            if (txtEl) txtEl.value = bundle.txt;
            if (pubEl) pubEl.value = bundle.pub;
            if (ownerEl) ownerEl.textContent = bundle.ownerName;
            setStatus(
              status,
              'ok',
              `Key created! Keep ${bundle.selector}.pem offline, click "Save configuration" below to publish /.well-known/sdpp/${bundle.selector}.txt, and add the DNS TXT record.`,
            );
          } catch (err) {
            setStatus(status, 'error', err?.message || String(err));
          }
        });
      }

      const checkBtn = context.querySelector('#sdpp-wiz-check');
      if (checkBtn && !checkBtn.dataset.sdppBound) {
        checkBtn.dataset.sdppBound = '1';
        checkBtn.addEventListener('click', async () => {
          const status = document.getElementById('sdpp-check-status');
          const domain = (document.getElementById('sdpp-field-domain')?.value || '').trim();
          const selector = (document.getElementById('sdpp-field-selector')?.value || '').trim();
          const txt = (document.getElementById('sdpp-field-txt')?.value || '').trim();
          if (!domain || !selector) {
            setStatus(status, 'error', 'Enter a domain and selector first.');
            return;
          }
          try {
            setStatus(status, 'info', `Checking DNS and HTTPS for ${domain} (${selector})...`);
            const sdpp = await loadSdpp();
            const res = await sdpp.checkDomainLive(domain, selector, txt || undefined);
            const warn = res.warnings.length ? ` Note: ${res.warnings.join(' ')}` : '';
            setStatus(status, res.ok ? 'ok' : 'error', res.summary + warn);
          } catch (err) {
            setStatus(status, 'error', err?.message || String(err));
          }
        });
      }
    },
  };
})(Drupal, drupalSettings);
