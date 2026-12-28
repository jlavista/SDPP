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
      async function refreshDnsHint() {
        const domain = (document.getElementById('sdpp-field-domain')?.value || '').trim();
        const selector = (document.getElementById('sdpp-field-selector')?.value || '').trim();
        const ownerEl = document.getElementById('sdpp-dns-owner');
        const hintEl = document.getElementById('sdpp-dns-hint');
        const dnsEl = document.getElementById('sdpp-dns-value');
        if (dnsEl) dnsEl.textContent = '';
        if (!domain || !selector) return;
        try {
          const sdpp = await loadSdpp();
          const host = sdpp.suggestedDnsHost(domain, selector);
          if (ownerEl) ownerEl.textContent = host.shortHost;
          if (hintEl) hintEl.textContent = `${host.hint} (Full DNS name: ${host.fullHost})`;
          const body = document.getElementById('sdpp-field-txt')?.value;
          if (dnsEl && body) dnsEl.textContent = sdpp.readRecord(body, domain, selector).dns;
        } catch {
          if (ownerEl) ownerEl.textContent = `${selector}._sdpp.${domain}`;
        }
      }

      const genBtn = context.querySelector('#sdpp-wiz-generate');
      if (genBtn && !genBtn.dataset.sdppBound) {
        genBtn.dataset.sdppBound = '1';
        genBtn.addEventListener('click', async () => {
          const status = document.getElementById('sdpp-wiz-status');
          const domainEl = document.getElementById('sdpp-field-domain');
          const selectorEl = document.getElementById('sdpp-field-selector');
          const pass1El = document.getElementById('sdpp-wiz-pass1');
          const pass2El = document.getElementById('sdpp-wiz-pass2');
          const domain = (domainEl?.value || '').trim();
          let selector = (selectorEl?.value || '').trim();
          const pass1 = pass1El?.value || '';
          const pass2 = pass2El?.value || '';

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
            const existing = Array.isArray(drupalSettings.sdpp?.existingSelectors)
              ? drupalSettings.sdpp.existingSelectors
              : [];
            if (existing.includes(selector)) {
              const next = sdpp.suggestNextSelector(existing, selector);
              selector = next;
              if (selectorEl) selectorEl.value = next;
            }
            const bundle = await sdpp.createKeyBundle(domain, selector, pass1, 'mldsa87');
            downloadPem(`${bundle.selector}.pem`, bundle.pem);
            // Clear passphrase fields immediately so they are never sent in Drupal's form POST.
            if (pass1El) pass1El.value = '';
            if (pass2El) pass2El.value = '';
            const txtEl = document.getElementById('sdpp-field-txt');
            const pubEl = document.getElementById('sdpp-field-pub');
            if (domainEl) domainEl.value = bundle.domain;
            if (txtEl) txtEl.value = bundle.httpsTxt;
            if (pubEl) pubEl.value = bundle.pub;
            await refreshDnsHint();
            setStatus(
              status,
              'ok',
              `Key created for selector "${bundle.selector}"! Keep ${bundle.selector}.pem offline, click "Save configuration" below to publish ${bundle.httpsTxtUrl}, and add the DNS TXT record.`,
            );
          } catch (err) {
            setStatus(status, 'error', err?.message || String(err));
          }
        });
      }

      const checkBtn = context.querySelector('#sdpp-wiz-check');
      if (checkBtn && !checkBtn.dataset.sdppBound) {
        checkBtn.dataset.sdppBound = '1';
        for (const name of ['domain', 'selector', 'txt']) {
          document.getElementById(`sdpp-field-${name}`)?.addEventListener('input', refreshDnsHint);
        }
        refreshDnsHint();
        checkBtn.addEventListener('click', async () => {
          const status = document.getElementById('sdpp-check-status');
          const domain = (document.getElementById('sdpp-field-domain')?.value || '').trim();
          const selector = (document.getElementById('sdpp-field-selector')?.value || '').trim();
          const txt = document.getElementById('sdpp-field-txt')?.value;
          if (!domain || !selector) {
            setStatus(status, 'error', 'Enter a domain and selector first.');
            return;
          }
          try {
            setStatus(status, 'info', `Checking ${domain} (${selector})...`);
            const sdpp = await loadSdpp();
            const dns = txt ? sdpp.readRecord(txt, domain, selector).dns : undefined;
            const res = await sdpp.checkDomainLive(domain, selector, dns, undefined, {
              witnesses: document.getElementById('sdpp-check-witnesses').checked,
              website: document.getElementById('sdpp-check-site').checked,
            });
            const warn = res.warnings.length ? ` Note: ${res.warnings.join(' ')}` : '';
            setStatus(status, res.ok ? 'ok' : 'error', `${res.badge}: ${res.summary}${warn}`);
          } catch (err) {
            setStatus(status, 'error', err?.message || String(err));
          }
        });
      }
    },
  };
})(Drupal, drupalSettings);
