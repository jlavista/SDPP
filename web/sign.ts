import { ed25519 } from '@noble/curves/ed25519.js';
import { equalBytes } from '@noble/curves/utils.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  base64, canonicalPoint, checkSource, FormatError, from64, keyPrefix,
  MAX_RECORD, MAX_SIDECAR, octets, owner, parse, signingMessage, utf8,
} from './core';
import { download, el, element } from './dom';
import { bindingLabel, embedPayload, prepareForSigning } from './embed';

const PKCS8_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);
const OID_AND_KEY_PREFIX = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

function encodePkcs8Pem(seed: Uint8Array): string {
  const der = new Uint8Array(PKCS8_ED25519_PREFIX.length + seed.length);
  der.set(PKCS8_ED25519_PREFIX);
  der.set(seed, PKCS8_ED25519_PREFIX.length);
  const b64 = base64(der).match(/.{1,64}/g)!.join('\n');
  return `-----BEGIN PRIVATE KEY-----\n${b64}\n-----END PRIVATE KEY-----\n`;
}

function parsePrivateKeyFile(bytes: Uint8Array): Uint8Array {
  if (bytes.length === 32) return bytes;
  const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  if (text.includes('-----BEGIN ENCRYPTED PRIVATE KEY-----')) {
    throw new Error('Encrypted PKCS#8 PEM files require a passphrase. Use "sdpp sign" on your offline machine or export an unencrypted copy for this tool.');
  }
  const match = /-----BEGIN PRIVATE KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END PRIVATE KEY-----/.exec(text);
  if (!match) throw new Error('Expected a 32-byte .seed file or an unencrypted PKCS#8 .pem file (BEGIN PRIVATE KEY)');
  const der = from64(match[1].replace(/\s+/g, ''));
  // Find RFC 8410 Ed25519 AlgorithmIdentifier + OCTET STRING(34) -> OCTET STRING(32)
  for (let i = 0; i <= der.length - OID_AND_KEY_PREFIX.length - 32; i++) {
    if (OID_AND_KEY_PREFIX.every((b, idx) => der[i + idx] === b)) {
      const seedStart = i + OID_AND_KEY_PREFIX.length;
      if ((der[0] === 0x30) && (seedStart + 32 <= der.length)) {
        return der.slice(seedStart, seedStart + 32);
      }
    }
  }
  throw new Error('PEM file is not a valid Ed25519 PKCS#8 private key');
}

function wireCopy(button: HTMLButtonElement, getText: () => string) {
  button.addEventListener('click', async () => {
    const text = getText();
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      const prev = button.textContent;
      button.textContent = 'Copied';
      setTimeout(() => { button.textContent = prev; }, 1500);
    } catch {
      button.textContent = 'Select text manually';
      setTimeout(() => { button.textContent = 'Copy'; }, 1800);
    }
  });
}

/** The record name relative to the zone a DNS console appends, or an explanation if it can't be derived. */
function relativeHostLabel(domain: string, selector: string, zone: string): { label?: string; note?: string } {
  const owner = `${selector}._sdpp.${domain}`;
  if (!zone) return { note: 'Enter the zone your DNS provider appends (for example example.co.uk) to get the short name.' };
  if (domain === zone) return { label: `${selector}._sdpp` };
  if (domain.endsWith(`.${zone}`)) return { label: owner.slice(0, -(zone.length + 1)) };
  return { note: `${domain} is not inside the zone ${zone}. Check which zone your DNS provider manages for this domain.` };
}

function serverSnippet(kind: string, domain: string, selector: string): { label: string; code: string } {
  const path = `/.well-known/sdpp/${selector}.txt`;
  switch (kind) {
    case 'nginx':
      return {
        label: 'nginx server block',
        code: `location = ${path} {\n` +
              `    default_type text/plain;\n` +
              `    add_header Access-Control-Allow-Origin "*" always;\n` +
              `    add_header X-Content-Type-Options "nosniff" always;\n` +
              `    try_files $uri =404;\n` +
              `}`,
      };
    case 'apache':
      return {
        label: 'Apache (.htaccess or vhost)',
        code: `<Location "${path}">\n` +
              `    ForceType text/plain\n` +
              `    Header always set Access-Control-Allow-Origin "*"\n` +
              `    Header always set X-Content-Type-Options "nosniff"\n` +
              `</Location>`,
      };
    case 'cloudflare-pages':
      return {
        label: 'Cloudflare Pages / Netlify (_headers)',
        code: `/.well-known/sdpp/*\n` +
              `  Content-Type: text/plain; charset=utf-8\n` +
              `  Access-Control-Allow-Origin: *\n` +
              `  X-Content-Type-Options: nosniff`,
      };
    case 'cloudflare-worker':
      return {
        label: 'Cloudflare Worker',
        code: `if (url.pathname === "${path}") {\n` +
              `  return new Response(PUBLIC_KEY + "\\n", {\n` +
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
              `    @sdpp path ${path}\n` +
              `    header @sdpp Content-Type "text/plain; charset=utf-8"\n` +
              `    header @sdpp Access-Control-Allow-Origin "*"\n` +
              `}`,
      };
    default:
      return {
        label: 'GitHub Pages / static hosting',
        code: `# Place the ${selector}.txt file at:\n` +
              `public/.well-known/sdpp/${selector}.txt   (or .well-known/sdpp/${selector}.txt)\n\n` +
              `# Requirements checked by SDPP verifiers:\n` +
              `# - Exact domain (${domain}) with HTTPS 200 and NO redirects\n` +
              `# - Content-Type: text/plain\n` +
              `# - Access-Control-Allow-Origin: *\n` +
              `# - Body: bare 44-char padded Base64 key only`,
      };
  }
}

function urlBase64(text: string): string {
  return base64(utf8.encode(text)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function wireSigner() {
  const domainInput = el<HTMLInputElement>('domain');
  const selectorInput = el<HTMLInputElement>('selector');
  const pubInput = el<HTMLInputElement>('public-key');
  const importInput = el<HTMLInputElement>('import-key');
  const keyStatus = el('key-status');
  const keyDownloads = el('key-downloads');
  const serverKind = el<HTMLSelectElement>('server-kind');
  const zoneInput = el<HTMLInputElement>('dns-zone');
  const configStatus = el('config-status');
  const configPanel = el('config-panel');
  const signFileInput = el<HTMLInputElement>('sign-file');
  const sourceUrlInput = el<HTMLInputElement>('source-url');
  const existingSidecarInput = el<HTMLInputElement>('existing-sidecar');
  const embedInput = el<HTMLInputElement>('embed-mode');
  const syncEmbedMode = () => { el('existing-sidecar-wrap').hidden = embedInput.checked; };
  embedInput.addEventListener('change', syncEmbedMode);
  syncEmbedMode();
  const signBtn = el<HTMLButtonElement>('sign-btn');
  const signResult = el('sign-result');

  let activeSeed: Uint8Array | undefined;
  let activePublicKeyText = '';
  let generatedRecordText = '';

  const params = new URLSearchParams(window.location.search);
  if (params.get('domain')) domainInput.value = params.get('domain')!;
  if (params.get('selector')) selectorInput.value = params.get('selector')!;

  function normalizedInputs() {
    return {
      domain: domainInput.value.trim().replace(/\.+$/, '').toLowerCase(),
      selector: selectorInput.value.trim().toLowerCase(),
      pubText: pubInput.value.trim(),
    };
  }

  function updateConfig() {
    const { domain, selector, pubText } = normalizedInputs();
    let ownerName = '';
    try {
      ownerName = owner(domain, selector);
    } catch (error) {
      configStatus.textContent = error instanceof FormatError ? error.message : 'Enter a valid domain and selector.';
      configPanel.hidden = true;
      return;
    }

    let pubValid = false;
    if (pubText) {
      try {
        const raw = from64(pubText);
        const point = canonicalPoint(raw);
        pubValid = raw.length === 32 && !!point && !point.isSmallOrder();
      } catch {
        pubValid = false;
      }
    }
    if (!pubValid) {
      configStatus.textContent = pubText
        ? 'Public key must be a valid 44-character Base64 Ed25519 key.'
        : 'Generate a key pair or paste an existing Base64 public key to generate DNS and server configs.';
      configPanel.hidden = true;
      return;
    }

    configStatus.textContent = '';
    configPanel.hidden = false;

    const txtVal = `${keyPrefix}${pubText}`;
    const zone = zoneInput.value.trim().replace(/\.+$/, '').toLowerCase();
    const relative = relativeHostLabel(domain, selector, zone);
    el('dns-owner-full').textContent = ownerName;
    el('dns-owner-short').textContent = relative.label ?? '';
    el('dns-owner-short-row').hidden = !relative.label;
    el('dns-zone-note').textContent = relative.note ?? '';
    el('dns-txt-value').textContent = txtVal;
    el('dns-bind-line').textContent = `${ownerName}. 300 IN TXT "${txtVal}"`;

    el('https-path-url').textContent = `https://${domain}/.well-known/sdpp/${selector}.txt`;
    el('https-key-body').textContent = pubText;
    download('download-https-key', `${selector}.txt`, utf8.encode(pubText + '\n'));
    el('download-https-key').textContent = `Download ${selector}.txt`;

    const snippet = serverSnippet(serverKind.value, domain, selector);
    el('server-snippet-label').textContent = snippet.label;
    el('server-snippet').textContent = snippet.code;

    const verifyLink = el<HTMLAnchorElement>('check-setup-link');
    verifyLink.href = `./check-domain.html?domain=${encodeURIComponent(domain)}&selector=${encodeURIComponent(selector)}`;
  }

  function updateSignerAvailability() {
    const { pubText } = normalizedInputs();
    if (activeSeed && pubText !== activePublicKeyText) {
      activeSeed = undefined;
      activePublicKeyText = '';
      keyDownloads.hidden = true;
      keyStatus.replaceChildren(element('strong', 'Public key edited manually'));
      keyStatus.append(element('p', 'DNS and server configs updated for this public key. Generate or import the matching private key to sign files in this browser.'));
    }
    signBtn.disabled = !activeSeed;
  }

  el('generate-key').addEventListener('click', () => {
    signResult.replaceChildren();
    const { selector } = normalizedInputs();
    const sel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(selector) ? selector : 'press1';
    if (!selectorInput.value.trim()) selectorInput.value = sel;
    const pair = ed25519.keygen();
    const pubText = base64(pair.publicKey);
    activeSeed = pair.secretKey;
    activePublicKeyText = pubText;
    pubInput.value = pubText;

    download('download-pub-txt', `${sel}.txt`, utf8.encode(pubText + '\n'));
    download('download-priv-pem', `${sel}-private.pem`, utf8.encode(encodePkcs8Pem(pair.secretKey)));
    download('download-priv-seed', `${sel}.seed`, pair.secretKey);
    el('download-pub-txt').textContent = `${sel}.txt (public)`;
    el('download-priv-pem').textContent = `${sel}-private.pem (unencrypted PKCS#8)`;
    el('download-priv-seed').textContent = `${sel}.seed (32-byte raw)`;
    keyDownloads.hidden = false;
    const note = document.createElement('p');
    note.append('Save the public .txt file for your site, and store the private key offline outside your website folder. Browser-exported private keys are unencrypted; use ', element('code', 'sdpp keygen'), ' if you prefer a passphrase-encrypted key.');
    keyStatus.replaceChildren(element('strong', 'Ed25519 key pair ready in memory'), note);
    updateConfig();
    updateSignerAvailability();
  });

  importInput.addEventListener('change', async () => {
    signResult.replaceChildren();
    const file = importInput.files?.[0];
    if (!file) return;
    try {
      if (file.size > 16 * 1024) throw new Error('Key file exceeds 16 KiB');
      const raw = new Uint8Array(await file.arrayBuffer());
      const seed = parsePrivateKeyFile(raw);
      const pub = ed25519.getPublicKey(seed);
      const point = canonicalPoint(pub);
      if (!point || point.isSmallOrder()) throw new Error('Derived public key is invalid');
      const pubText = base64(pub);
      activeSeed = seed;
      activePublicKeyText = pubText;
      pubInput.value = pubText;
      keyDownloads.hidden = true;
      keyStatus.replaceChildren(element('strong', `Private key loaded (${file.name})`));
      keyStatus.append(element('p', 'Derived the matching Base64 public key automatically. Ready to sign files locally.'));
      updateConfig();
      updateSignerAvailability();
    } catch (error) {
      activeSeed = undefined;
      activePublicKeyText = '';
      keyDownloads.hidden = true;
      keyStatus.replaceChildren(element('strong', `Could not load key: ${error instanceof Error ? error.message : String(error)}`));
      updateSignerAvailability();
    }
  });

  for (const input of [domainInput, selectorInput, pubInput, serverKind, zoneInput]) {
    input.addEventListener('input', () => {
      updateSignerAvailability();
      updateConfig();
    });
    input.addEventListener('change', () => {
      updateSignerAvailability();
      updateConfig();
    });
  }

  for (const input of [signFileInput, sourceUrlInput, existingSidecarInput, embedInput, domainInput, selectorInput]) {
    input.addEventListener('input', () => signResult.replaceChildren());
    input.addEventListener('change', () => signResult.replaceChildren());
  }

  el('sign-form').addEventListener('submit', async event => {
    event.preventDefault();
    signResult.replaceChildren();
    try {
      if (!activeSeed) throw new Error('Generate or import an Ed25519 private key first');
      const { domain, selector } = normalizedInputs();
      owner(domain, selector);
      const file = signFileInput.files?.[0];
      if (!file) throw new Error('Choose a file to sign first');
      if (file.size > 32 * 1024 * 1024) throw new Error('Browser limit is 32 MiB; use "sdpp sign" for larger files');

      const pub = ed25519.getPublicKey(activeSeed);
      const pubText = base64(pub);
      if (!equalBytes(pub, from64(pubInput.value.trim()))) {
        throw new Error('Public key field does not match the active private key');
      }

      const fileBytes = new Uint8Array(await file.arrayBuffer());
      const embedMode = embedInput.checked;
      let binding = 'detached', existingPayload = '';
      let contentBytes: Uint8Array = fileBytes;
      if (embedMode) {
        const found = await prepareForSigning(fileBytes);
        if (!found) throw new Error('Embedding supports PNG, JPEG, PDF, MP4 and MP3 files; use a .sdpp file for other types');
        binding = found.binding;
        contentBytes = found.content;
        existingPayload = found.payload ? octets(found.payload) : '';
      }
      const contentHash = base64(sha256(contentBytes));
      const ts = Math.floor(Date.now() / 1000);

      let urlField = '';
      const rawUrl = sourceUrlInput.value.trim();
      if (rawUrl) {
        const encoded = urlBase64(rawUrl);
        checkSource(encoded);
        urlField = `; u=${encoded}`;
      }

      const unsigned = `v=1; a=ed25519-sha256; d=${domain}; s=${selector}; p=${pubText}; t=${ts}${urlField}; bh=${contentHash}; b=`;
      const sig = base64(ed25519.sign(signingMessage(unsigned, binding), activeSeed));
      const line = unsigned + sig;
      parse(line);

      let prefixLines = existingPayload;
      const existingFile = embedMode ? undefined : existingSidecarInput.files?.[0];
      if (existingFile) {
        if (existingFile.size > MAX_SIDECAR) throw new Error('Existing .sdpp file exceeds sidecar limit');
        const existingBytes = new Uint8Array(await existingFile.arrayBuffer());
        if (!existingBytes.length || existingBytes.at(-1) !== 10) {
          throw new Error('Existing .sdpp file must end with a single LF newline');
        }
        prefixLines = new TextDecoder('ascii', { fatal: false }).decode(existingBytes);
      }
      if (prefixLines) {
        const lines = prefixLines.slice(0, -1).split('\n');
        if (lines.length >= 32) throw new Error('The signature already has the maximum 32 records');
        if (lines.some(s => !s.length || s.length > MAX_RECORD || /[^ -~]/.test(s))) {
          throw new Error('Existing signature records have invalid framing');
        }
      }

      const fullSidecar = prefixLines + line + '\n';
      if (fullSidecar.length > MAX_SIDECAR) throw new Error('Combined signature exceeds maximum size');

      generatedRecordText = fullSidecar;
      const dot = file.name.lastIndexOf('.');
      const outName = embedMode
        ? (dot > 0 ? `${file.name.slice(0, dot)}-signed${file.name.slice(dot)}` : `${file.name}-signed`)
        : `${file.name}.sdpp`;
      const outBytes = embedMode ? await embedPayload(binding, contentBytes, utf8.encode(fullSidecar)) : utf8.encode(fullSidecar);
      const ok = element('strong', prefixLines
        ? 'Appended signature record'
        : embedMode ? `Signed and embedded in the ${bindingLabel(binding)} file` : 'Signed successfully offline');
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
      wireCopy(copyOut, () => generatedRecordText);
      head.append(element('strong', embedMode ? 'Embedded signature records' : outName), copyOut);
      const pre = document.createElement('pre');
      pre.id = 'generated-record';
      pre.textContent = fullSidecar;
      box.append(head, pre);

      signResult.replaceChildren(
        ok,
        element('p', embedMode
          ? `SHA-256 computed over the ${contentBytes.length.toLocaleString('en-US')} original bytes for ${domain} (selector "${selector}"). The signature travels inside the downloaded file. Zero network requests made.`
          : `SHA-256 computed over ${file.size.toLocaleString('en-US')} bytes for ${domain} (selector "${selector}"). Zero network requests made.`),
        dlWrap,
        box,
      );
      download('download-sidecar-out', outName, outBytes);
    } catch (error) {
      const err = element('strong', `Could not sign file: ${error instanceof Error ? error.message : String(error)}`);
      err.dataset.kind = 'invalid';
      signResult.replaceChildren(err);
    }
  });

  wireCopy(el<HTMLButtonElement>('copy-txt-value'), () => el('dns-txt-value').textContent ?? '');
  wireCopy(el<HTMLButtonElement>('copy-bind-line'), () => el('dns-bind-line').textContent ?? '');
  wireCopy(el<HTMLButtonElement>('copy-https-key'), () => el('https-key-body').textContent ?? '');
  wireCopy(el<HTMLButtonElement>('copy-server-snippet'), () => el('server-snippet').textContent ?? '');

  updateConfig();
  updateSignerAvailability();
}

wireSigner();
