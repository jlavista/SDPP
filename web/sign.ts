import {
  algorithmLabel, DEFAULT_ALGORITHM, FormatError, httpsKeyUrl, httpsRecordLine, keyFileStem,
  owner, parsePublicKeyLine, PublicationIndex, publicKeyLine, publicKeyUrl, revocationLine, utf8,
} from './core';
import { wireCopyButton } from './clipboard';
import { displayDomain, inputDomain, signerName } from './results';
import { download, el, element } from './dom';
import { bindingLabel } from './embed';
import {
  exportPrivateKey, generateKey, KEY_ITERATIONS, keyFileLabel, loadKeyFile, MAX_KEY_FILE, PassphraseError, publicKeyOf,
  type KeyFile,
} from './keyfile';
import { signFile } from './sign-core';
import { addSigningEvidence } from './sign-evidence';
import { checkSigningKey } from './signing-key';

const MIN_PASSPHRASE = 8;

/** The record name relative to the zone a DNS console appends, or an explanation if it can't be derived. */
function relativeHostLabel(domain: string, selector: string, zone: string): { label?: string; note?: string } {
  const owner = `${selector}._sdpp.${domain}`;
  if (!zone) return { note: 'Enter the zone your DNS provider appends (for example example.co.uk) to get the short name.' };
  if (domain === zone) return { label: `${selector}._sdpp` };
  if (domain.endsWith(`.${zone}`)) return { label: owner.slice(0, -(zone.length + 1)) };
  return { note: `${domain} is not inside the zone ${zone}. Check which zone your DNS provider manages for this domain.` };
}

function serverSnippet(kind: string, domain: string, stem: string, line: string): { label: string; code: string } {
  const dir = '/.well-known/sdpp/';
  switch (kind) {
    case 'nginx':
      return {
        label: 'nginx server block',
        code: `location ^~ ${dir} {\n` +
              `    types { text/plain txt pub; }\n` +
              `    default_type text/plain;\n` +
              `    add_header Access-Control-Allow-Origin "*" always;\n` +
              `    add_header X-Content-Type-Options "nosniff" always;\n` +
              `    try_files $uri =404;\n` +
              `}`,
      };
    case 'apache':
      return {
        label: 'Apache (.htaccess or vhost)',
        code: `<LocationMatch "^/\\.well-known/sdpp/[a-z2-7]{4}(-[a-z2-7]{4}){4}\\.(txt|pub)$">\n` +
              `    ForceType text/plain\n` +
              `    Header always set Access-Control-Allow-Origin "*"\n` +
              `    Header always set X-Content-Type-Options "nosniff"\n` +
              `</LocationMatch>`,
      };
    case 'cloudflare-pages':
      return {
        label: 'Cloudflare Pages / Netlify (_headers)',
        code: `${dir}*\n` +
              `  Content-Type: text/plain; charset=utf-8\n` +
              `  Access-Control-Allow-Origin: *\n` +
              `  X-Content-Type-Options: nosniff`,
      };
    case 'cloudflare-worker':
      return {
        label: 'Cloudflare Worker',
        code: `const KEY_RECORD = "${line}";\n` +
              `if (url.hostname === "${domain}" && url.pathname === "${dir}${stem}.txt") {\n` +
              `  return new Response(KEY_RECORD + "\\n", {\n` +
              `    headers: {\n` +
              `      "Content-Type": "text/plain; charset=utf-8",\n` +
              `      "Access-Control-Allow-Origin": "*",\n` +
              `      "Cache-Control": "public, max-age=300",\n` +
              `    },\n` +
              `  });\n` +
              `}`,
      };
    case 'caddy':
      return {
        label: 'Caddy (Caddyfile)',
        code: `${domain} {\n` +
              `    @sdpp path ${dir}*\n` +
              `    header @sdpp Content-Type "text/plain; charset=utf-8"\n` +
              `    header @sdpp Access-Control-Allow-Origin "*"\n` +
              `}`,
      };
    default:
      return {
        label: 'GitHub Pages / static hosting',
        code: `# Place ${stem}.txt (and optionally ${stem}.pub) in:\n` +
              `.well-known/sdpp/   (Jekyll: add include: [".well-known"] to _config.yml)\n\n` +
              `# Requirements checked by SDPP verifiers:\n` +
              `# - https://${domain}${dir}${stem}.txt answers HTTP 200 over HTTPS\n` +
              `# - No redirects for witness captures\n` +
              `# - Content-Type: text/plain\n` +
              `# - Body: exactly the labeled .txt record plus one LF\n` +
              `# - Access-Control-Allow-Origin: * (lets browser verifiers read it)`,
      };
  }
}

export function wireSigner() {
  const domainInput = el<HTMLInputElement>('domain');
  const selectorInput = el<HTMLInputElement>('selector');
  const algorithmInput = el<HTMLSelectElement>('algorithm');
  const pubInput = el<HTMLTextAreaElement>('public-key');
  const importInput = el<HTMLInputElement>('import-key');
  const importPass = el<HTMLInputElement>('import-passphrase');
  const clearButton = el<HTMLButtonElement>('clear-key');
  const keyStatus = el('key-status');
  const keyDownloads = el('key-downloads');
  const exportPass = el<HTMLInputElement>('export-passphrase');
  const exportConfirm = el<HTMLInputElement>('export-passphrase-confirm');
  const exportPlain = el<HTMLInputElement>('export-plaintext');
  const exportStatus = el('export-status');
  const privButton = el<HTMLButtonElement>('download-priv-pem');
  const serverKind = el<HTMLSelectElement>('server-kind');
  const zoneInput = el<HTMLInputElement>('dns-zone');
  const configStatus = el('config-status');
  const configPanel = el('config-panel');
  const signFileInput = el<HTMLInputElement>('sign-file');
  const evidenceInput = el<HTMLInputElement>('sign-dns-evidence');
  const sourceUrlInput = el<HTMLInputElement>('source-url');
  const existingSidecarInput = el<HTMLInputElement>('existing-sidecar');
  const witnessInput = el<HTMLInputElement>('sign-witness');
  const embedInput = el<HTMLInputElement>('embed-mode');
  const syncEmbedMode = () => { el('existing-sidecar-wrap').hidden = embedInput.checked; };
  embedInput.addEventListener('change', syncEmbedMode);
  syncEmbedMode();
  const signBtn = el<HTMLButtonElement>('sign-btn');
  const signResult = el('sign-result');

  /** The key in memory and the name it signs for, fixed when the key was generated or loaded. */
  let active: (KeyFile & { publicKeyText: string; pub: ReturnType<typeof parsePublicKeyLine> }) | undefined;
  const exported = new PublicationIndex();
  let generatedRecordText = '';

  function normalizedInputs() {
    return {
      selector: selectorInput.value.trim().toLowerCase(),
      pubText: pubInput.value.replace(/\n$/, ''),
    };
  }

  function updateConfig() {
    const { selector, pubText } = normalizedInputs();
    let domain: string;
    let ownerName = '';
    if (!domainInput.value.trim()) {
      configStatus.textContent = 'Enter your signing domain and a selector, or load a private key.';
      configPanel.hidden = true;
      return;
    }
    try {
      domain = inputDomain(domainInput.value);
      ownerName = owner(domain, selector);
    } catch (error) {
      configStatus.textContent = error instanceof FormatError ? error.message : 'Enter a valid domain and selector.';
      configPanel.hidden = true;
      return;
    }

    if (!pubText) {
      configStatus.textContent = 'Generate a key pair, load a private key, or paste the full .pub record to get your DNS and web server records.';
      configPanel.hidden = true;
      return;
    }

    let pub: ReturnType<typeof parsePublicKeyLine>;
    try {
      pub = active?.pub ?? parsePublicKeyLine(pubText);
      if (pub.domain !== domain) throw new FormatError('Public key domain mismatch. Check the signing domain.');
      if (pub.selector !== selector) throw new FormatError('Public key selector mismatch. Check the key name.');
      exported.check(pub);
    } catch (error) {
      configStatus.textContent = error instanceof FormatError ? error.message : 'Invalid .pub record.';
      configPanel.hidden = true;
      return;
    }

    const { algorithm, fingerprint: ph } = pub;
    const line = `v=SDPP1; a=${algorithm}; ph=${ph}`;
    const httpsLine = httpsRecordLine(domain, selector, line);
    const stem = keyFileStem(ph);
    const url = httpsKeyUrl(domain, selector, ph);
    const display = displayDomain(domain);
    configStatus.textContent = display === domainInput.value ? '' : `Signing domain: ${display}`;
    configPanel.hidden = false;

    const zone = zoneInput.value.trim().replace(/\.+$/, '').toLowerCase();
    const relative = relativeHostLabel(domain, selector, zone);
    el('config-algorithm').textContent = algorithmLabel(algorithm);
    el('dns-owner-full').textContent = ownerName;
    el('dns-owner-short').textContent = relative.label ?? '';
    el('dns-owner-short-row').hidden = !relative.label;
    el('dns-zone-note').textContent = relative.note ?? '';
    el('dns-txt-value').textContent = line;
    el('dns-bind-line').textContent = `${ownerName}. 300 IN TXT "${line}"`;
    const revoked = revocationLine(algorithm);
    el('dns-revocation-value').textContent = revoked;
    el('https-revocation-value').textContent = httpsRecordLine(domain, selector, revoked);

    el('https-path-url').textContent = url;
    el('https-key-body').textContent = httpsLine;
    download('download-https-key', `${stem}.txt`, utf8.encode(httpsLine + '\n'));
    el('download-https-key').textContent = `Download ${stem}.txt`;

    el('pub-path-url').textContent = publicKeyUrl(domain, selector, ph);
    download('download-pub-key', `${stem}.pub`, utf8.encode(pubText + '\n'));
    el('download-pub-key').textContent = `Download ${stem}.pub`;

    const snippet = serverSnippet(serverKind.value, domain, stem, httpsLine);
    el('server-snippet-label').textContent = snippet.label;
    el('server-snippet').textContent = snippet.code;

    const verifyLink = el<HTMLAnchorElement>('check-setup-link');
    verifyLink.href = `./check-domain.html?domain=${encodeURIComponent(domain)}&selector=${encodeURIComponent(selector)}`;
  }

  function lockIdentity(locked: boolean) {
    domainInput.readOnly = selectorInput.readOnly = locked;
    clearButton.hidden = !locked;
  }

  function forgetKey() {
    active?.key.seed.fill(0);
    active = undefined;
    keyDownloads.hidden = true;
    lockIdentity(false);
  }

  function updateSignerAvailability() {
    const { pubText } = normalizedInputs();
    if (active && pubText !== active.publicKeyText) {
      forgetKey();
      keyStatus.replaceChildren(element('strong', 'Public key edited manually'));
      keyStatus.append(element('p', 'Paste the full .pub record for this domain and selector to prepare publishing instructions. Generate or load the matching private key to sign files in this browser.'));
    }
    signBtn.disabled = !active;
  }

  function activate(signer: KeyFile) {
    forgetKey();
    const publicKeyText = publicKeyLine(signer.domain, signer.selector, publicKeyOf(signer.key));
    active = { ...signer, publicKeyText, pub: parsePublicKeyLine(publicKeyText) };
    domainInput.value = signer.domain;
    selectorInput.value = signer.selector;
    pubInput.value = active.publicKeyText;
    lockIdentity(true);
    return active;
  }

  function keySummary({ domain, selector, key, pub }: ReturnType<typeof activate>) {
    const p = document.createElement('p');
    p.append('Signs as ', element('strong', signerName(domain, selector)), `. ${algorithmLabel(key.algorithm)}. Key fingerprint (`,
      element('code', 'ph'), '): ', element('code', pub.fingerprint));
    return p;
  }

  el('generate-key').addEventListener('click', () => {
    signResult.replaceChildren();
    const { selector } = normalizedInputs();
    let domain: string;
    try {
      domain = inputDomain(domainInput.value);
      owner(domain, selector);
    } catch (error) {
      if (!(error instanceof FormatError)) throw error;
      const problem = element('strong', `Could not create a key: ${error.message}`);
      problem.dataset.kind = 'invalid';
      keyStatus.replaceChildren(problem);
      domainInput.focus();
      return;
    }
    const signer = activate({ domain, selector, key: generateKey(algorithmInput.value || DEFAULT_ALGORITHM) });
    privButton.textContent = `Download ${selector}.pem (private key)`;
    exportStatus.replaceChildren();
    keyDownloads.hidden = false;
    const note = document.createElement('p');
    note.append(`Download ${selector}.pem now and keep it offline, outside your website and any synced folder: the key exists only in this tab. `,
      'Use DNSSEC if possible. For unsigned DNS, serve the labeled .txt record over HTTPS and confirm a witness capture before signing.');
    keyStatus.replaceChildren(element('strong', `${algorithmLabel(signer.key.algorithm)} key pair ready in memory`), keySummary(signer), note);
    updateConfig();
    updateSignerAvailability();
  });

  clearButton.addEventListener('click', () => {
    forgetKey();
    for (const input of [pubInput, importInput, importPass, exportPass, exportConfirm]) input.value = '';
    el('import-passphrase-wrap').hidden = true;
    keyStatus.replaceChildren();
    signResult.replaceChildren();
    updateConfig();
    updateSignerAvailability();
    domainInput.focus();
  });

  const syncPlain = () => {
    exportPass.disabled = exportPlain.checked;
    exportConfirm.disabled = exportPlain.checked;
  };
  exportPlain.addEventListener('change', syncPlain);
  syncPlain();

  privButton.addEventListener('click', async () => {
    exportStatus.replaceChildren();
    if (!active) return;
    const { domain, selector, key } = active;
    try {
      let passphrase: string | undefined;
      if (!exportPlain.checked) {
        passphrase = exportPass.value;
        if (passphrase.length < MIN_PASSPHRASE) throw new Error(`Choose a passphrase of at least ${MIN_PASSPHRASE} characters, or tick the unencrypted option.`);
        if (passphrase !== exportConfirm.value) throw new Error('The two passphrases differ.');
      }
      privButton.disabled = true;
      exportStatus.textContent = passphrase ? `Encrypting (PBKDF2-HMAC-SHA256, ${KEY_ITERATIONS.toLocaleString('en-US')} iterations)…` : '';
      const pem = await exportPrivateKey(key, domain, selector, passphrase);
      const a = document.createElement('a');
      a.download = `${selector}.pem`;
      a.href = URL.createObjectURL(new Blob([pem], { type: 'application/x-pem-file' }));
      a.hidden = true;
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 60_000);
      exportStatus.textContent = passphrase
        ? `Saved ${selector}.pem, encrypted with your passphrase (PKCS#8, AES-256-CBC). Every SDPP signing tool reads its domain and selector from the file.`
        : `Saved ${selector}.pem WITHOUT encryption. Anyone who copies this file can sign as ${domain}.`;
      exportStatus.dataset.kind = passphrase ? 'verified' : 'warn';
    } catch (error) {
      exportStatus.textContent = error instanceof Error ? error.message : String(error);
      exportStatus.dataset.kind = 'invalid';
    } finally {
      privButton.disabled = false;
    }
  });

  importInput.addEventListener('change', async () => {
    signResult.replaceChildren();
    const file = importInput.files?.[0];
    if (!file) return;
    let name = '';
    try {
      if (file.size > MAX_KEY_FILE) throw new Error('Key file exceeds 16 KiB');
      const raw = new Uint8Array(await file.arrayBuffer());
      const label = keyFileLabel(raw);
      name = signerName(label.domain, label.selector);
      el('import-passphrase-wrap').hidden = !label.encrypted;
      const signer = activate(await loadKeyFile(raw, importPass.value || undefined));
      keyStatus.replaceChildren(element('strong', `Private key loaded (${file.name})`), keySummary(signer));
      keyStatus.append(element('p', 'Derived the matching public key automatically. Ready to sign files locally.'));
      updateConfig();
      updateSignerAvailability();
    } catch (error) {
      forgetKey();
      keyStatus.replaceChildren(element('strong', error instanceof PassphraseError && !importPass.value
        ? `This key signs as ${name}. It is protected with a passphrase. Enter it above.`
        : `Could not load key: ${error instanceof Error ? error.message : String(error)}`));
      if (error instanceof PassphraseError) importPass.focus();
      updateSignerAvailability();
    }
  });

  importPass.addEventListener('change', () => importInput.dispatchEvent(new Event('change')));

  // A second render on blur replaces the download link's text between pointer down and up in WebKit.
  for (const input of [domainInput, selectorInput, pubInput, serverKind, zoneInput]) {
    input.addEventListener('input', () => {
      updateSignerAvailability();
      updateConfig();
    });
  }

  for (const input of [signFileInput, sourceUrlInput, existingSidecarInput, witnessInput, embedInput, evidenceInput, domainInput, selectorInput]) {
    input.addEventListener('input', () => signResult.replaceChildren());
    input.addEventListener('change', () => signResult.replaceChildren());
  }

  el('sign-form').addEventListener('submit', async event => {
    event.preventDefault();
    signResult.replaceChildren();
    const evidence = evidenceInput.checked;
    signBtn.disabled = true;
    try {
      if (!active) throw new Error('Generate or load an ML-DSA private key first');
      const { domain, selector, key } = active;
      const file = signFileInput.files?.[0];
      if (!file) throw new Error('Choose a file to sign first');
      if (file.size > 32 * 1024 * 1024) throw new Error('Browser limit is 32 MiB; use "sdpp sign" for larger files');

      const existingFile = embedInput.checked ? undefined : existingSidecarInput.files?.[0];
      if (existingFile && existingFile.size > 1048576) throw new Error('Existing .sdpp file exceeds the 1 MiB limit');
      const content = new Uint8Array(await file.arrayBuffer());
      let warning = '';
      if (evidence) {
        signResult.textContent = 'Checking your key in DNS…';
        warning = await checkSigningKey({ domain, selector, key });
      }
      const signed = await signFile(content, file.name, key, domain, selector, {
        embed: embedInput.checked,
        requireEmbed: embedInput.checked,
        source: sourceUrlInput.value,
        existingSidecar: existingFile ? new Uint8Array(await existingFile.arrayBuffer()) : undefined,
        witnessPointers: witnessInput.value.trim() ? witnessInput.value.trim().split(/\s*,\s*/) : [],
      });
      if (evidence) signResult.textContent = 'Signed locally. Checking DNSSEC and requesting a joint timestamp…';
      const { signed: res, archived, notice } = await addSigningEvidence(signed, evidence);
      const appended = res.records.trimEnd().includes('\n');
      generatedRecordText = res.records;
      const outName = res.mode === 'embedded' ? res.fileName : res.sidecarName!;
      const outBytes = res.mode === 'embedded' ? res.file : res.sidecar!;
      const ok = element('strong', appended
        ? 'Appended signature record'
        : res.mode === 'embedded' ? `Signed and embedded in the ${bindingLabel(res.binding)} file`
          : evidence ? 'Signed successfully' : 'Signed successfully offline');
      ok.dataset.kind = 'verified';

      const dlWrap = document.createElement('p');
      dlWrap.className = 'downloads';
      const dlLink = document.createElement('a');
      dlLink.id = 'download-sidecar-out';
      dlLink.textContent = `Download ${outName}`;
      dlWrap.append(dlLink);

      const box = document.createElement('div');
      box.className = 'code-box';
      const head = document.createElement('div');
      head.className = 'code-head';
      const copyOut = element('button', 'Copy') as HTMLButtonElement;
      copyOut.type = 'button';
      copyOut.className = 'copy-btn';
      const pre = document.createElement('pre');
      pre.id = 'generated-record';
      pre.textContent = res.records;
      wireCopyButton(copyOut, () => generatedRecordText, pre);
      head.append(element('strong', res.mode === 'embedded' ? 'Embedded signature records' : outName), copyOut);
      box.append(head, pre);

      const stamp = document.createElement('p');
      stamp.className = 'hint';
      stamp.textContent = notice;
      if (!archived) stamp.append(' To add evidence later, run ',
        element('code', `sdpp timestamp ${outName} --in-place`), ' with the command-line tool.');
      signResult.replaceChildren(
        ok,
        element('p', `${algorithmLabel(key.algorithm)} signature over the SHA-512 of ${res.signedBytes.toLocaleString('en-US')} bytes for ${domain} (selector "${selector}"). ` +
          (res.mode === 'embedded' ? 'The signature travels inside the downloaded file.' : 'Keep both files together.')),
        dlWrap,
        box,
        ...(warning ? [element('p', `Warning: ${warning}`)] : []),
        stamp,
      );
      download('download-sidecar-out', outName, outBytes);
    } catch (error) {
      const err = element('strong', `Could not sign file: ${error instanceof Error ? error.message : String(error)}`);
      err.dataset.kind = 'invalid';
      signResult.replaceChildren(err);
    } finally {
      updateSignerAvailability();
    }
  });

  wireCopyButton(el<HTMLButtonElement>('copy-txt-value'), () => el('dns-txt-value').textContent ?? '', el('dns-txt-value'));
  wireCopyButton(el<HTMLButtonElement>('copy-bind-line'), () => el('dns-bind-line').textContent ?? '', el('dns-bind-line'));
  for (const id of ['download-https-key', 'download-pub-key', 'copy-https-key', 'copy-server-snippet']) {
    el(id).addEventListener('click', () => {
      if (id === 'copy-server-snippet' && serverKind.value !== 'cloudflare-worker') return;
      exported.check(active?.pub ?? parsePublicKeyLine(normalizedInputs().pubText), true);
    });
  }
  wireCopyButton(el<HTMLButtonElement>('copy-https-key'), () => `${el('https-key-body').textContent}\n`, el('https-key-body'));
  wireCopyButton(el<HTMLButtonElement>('copy-server-snippet'), () => el('server-snippet').textContent ?? '', el('server-snippet'));

  updateConfig();
  updateSignerAvailability();
}

wireSigner();
