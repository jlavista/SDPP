import { algorithmLabel, fingerprint, FormatError, keyRecordLine, owner } from './core';
import { el, element } from './dom';
import { displayDomain, inputDomain } from './results';
import { bindingLabel, detect, preferSidecar } from './embed';
import { isEncryptedKey, loadPrivateKey, PassphraseError, publicKeyOf, selectorFromKeyName, type PrivateKey } from './keyfile';
import { signFile, type SignResult } from './sign-core';
import { addSigningEvidence } from './sign-evidence';
import {
  readSigningHistory, signingHistoryPointer, signingHistoryRow, signingHistoryWarnings, type SigningHistory,
} from './sign-history';

const MAX_FILE = 32 * 1024 * 1024;
const DOMAIN_KEY = 'sdpp-sign-domain';

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function setInputFile(input: HTMLInputElement, file: File) {
  const dt = new DataTransfer();
  dt.items.add(file);
  input.files = dt.files;
}

function downloadButton(id: string, label: string, name: string, bytes: Uint8Array) {
  const a = document.createElement('a');
  a.id = id;
  a.className = 'button primary';
  a.textContent = label;
  a.download = name;
  a.href = URL.createObjectURL(new Blob([new Uint8Array(bytes)], { type: 'application/octet-stream' }));
  return a;
}

function card(kind: 'verified' | 'invalid', title: string, ...body: Node[]) {
  const section = document.createElement('section');
  section.className = 'verdict-card';
  section.dataset.kind = kind;
  const head = document.createElement('div');
  head.className = 'verdict-head';
  const strong = element('strong', title);
  strong.dataset.kind = kind;
  head.append(strong);
  const inner = document.createElement('div');
  inner.className = 'verdict-body';
  inner.append(...body);
  section.append(head, inner);
  return section;
}

function para(className: string, ...nodes: (Node | string)[]) {
  const p = document.createElement('p');
  p.className = className;
  p.append(...nodes);
  return p;
}

function code(text: string) {
  return element('code', text);
}

export function wireSimpleSigner() {
  const form = el<HTMLFormElement>('simple-sign-form');
  const contentInput = el<HTMLInputElement>('sign-content');
  const keyInput = el<HTMLInputElement>('sign-key');
  const passWrap = el('sign-passphrase-wrap');
  const passInput = el<HTMLInputElement>('sign-passphrase');
  const keyStatus = el('sign-key-status');
  const domainInput = el<HTMLInputElement>('sign-domain');
  const selectorInput = el<HTMLInputElement>('sign-selector');
  const embedInput = el<HTMLInputElement>('sign-embed');
  const evidenceInput = el<HTMLInputElement>('sign-dns-evidence');
  const sourceInput = el<HTMLInputElement>('sign-source');
  const historyInput = el<HTMLInputElement>('sign-history');
  const witnessInput = el<HTMLInputElement>('sign-witness');
  const result = el('simple-sign-result');
  const dropzone = el('sign-dropzone');
  const chip = el('sign-content-chip');
  const chipName = el('sign-content-name');
  const chipMeta = el('sign-content-meta');
  const keyHelp = Array.from(keyStatus.childNodes, n => n.cloneNode(true));

  const params = new URLSearchParams(window.location.search);
  try {
    domainInput.value = params.get('domain') ?? localStorage.getItem(DOMAIN_KEY) ?? '';
  } catch {
    domainInput.value = params.get('domain') ?? '';
  }
  if (params.get('selector')) selectorInput.value = params.get('selector')!;

  function previewDomain() {
    const preview = el('domain-preview');
    const value = domainInput.value.trim();
    try {
      const name = value && displayDomain(inputDomain(value));
      preview.textContent = name === value ? '' : `Signing domain: ${name}`;
    } catch (error) {
      if (!(error instanceof FormatError)) throw error;
      preview.textContent = error.message;
    }
    preview.hidden = !preview.textContent;
  }
  domainInput.addEventListener('input', previewDomain);
  previewDomain();

  const clear = () => result.replaceChildren();
  let explicitMode = false;
  embedInput.addEventListener('change', () => { explicitMode = true; void describeFile(); });

  async function describeFile() {
    const file = contentInput.files?.[0];
    if (!file) {
      chip.hidden = true;
      dropzone.classList.remove('has-file');
      return;
    }
    chip.hidden = false;
    dropzone.classList.add('has-file');
    chipName.textContent = file.name;
    if (file.size > MAX_FILE) {
      chipMeta.textContent = `${formatBytes(file.size)} · Over the 32 MiB browser limit; use the sdpp command-line tool`;
      return;
    }
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (contentInput.files?.[0] !== file) return;
    const kind = detect(bytes, file.name);
    if (!explicitMode) embedInput.checked = !preferSidecar(kind?.name);
    chipMeta.textContent = kind && embedInput.checked
      ? `${formatBytes(file.size)} · ${bindingLabel(kind.name)}: signature goes inside the file`
      : `${formatBytes(file.size)} · Signature goes in a separate .sdpp file`;
  }

  async function describeKey() {
    const file = keyInput.files?.[0];
    keyStatus.dataset.kind = '';
    if (!file) {
      passWrap.hidden = true;
      keyStatus.replaceChildren(...keyHelp.map(n => n.cloneNode(true)));
      return;
    }
    const guess = selectorFromKeyName(file.name);
    if (guess && !selectorInput.value.trim()) selectorInput.value = guess;
    if (file.size > 16 * 1024) {
      keyStatus.textContent = 'This does not look like a key file (larger than 16 KiB).';
      return;
    }
    const encrypted = isEncryptedKey(new Uint8Array(await file.arrayBuffer()));
    passWrap.hidden = !encrypted;
    keyStatus.textContent = encrypted
      ? `${file.name} is protected with a passphrase. Enter it above; it is used only in this tab.`
      : `${file.name} selected (not passphrase-protected).`;
    if (encrypted) passInput.focus();
  }

  contentInput.addEventListener('change', () => { explicitMode = false; clear(); void describeFile(); });
  keyInput.addEventListener('change', () => { clear(); void describeKey(); });
  for (const input of [passInput, domainInput, selectorInput, embedInput, sourceInput, witnessInput, evidenceInput]) {
    input.addEventListener('input', clear);
  }
  historyInput.addEventListener('change', clear);

  dropzone.addEventListener('click', e => {
    const target = e.target as HTMLElement | null;
    if (target && !target.closest('button, input, label, a')) contentInput.click();
  });
  const setDrag = (on: boolean) => dropzone.classList.toggle('is-dragover', on);
  dropzone.addEventListener('dragenter', e => { e.preventDefault(); setDrag(true); });
  dropzone.addEventListener('dragover', e => { e.preventDefault(); setDrag(true); });
  dropzone.addEventListener('dragleave', e => { if (!dropzone.contains(e.relatedTarget as Node | null)) setDrag(false); });
  dropzone.addEventListener('drop', e => {
    e.preventDefault();
    setDrag(false);
    const dropped = Array.from(e.dataTransfer?.files ?? []);
    const key = dropped.find(f => /\.(pem|key)$/i.test(f.name));
    const main = dropped.find(f => f !== key);
    if (main) {
      explicitMode = false;
      setInputFile(contentInput, main);
    }
    if (key) setInputFile(keyInput, key);
    clear();
    void describeFile();
    if (key) void describeKey();
  });

  function showSuccess({ signed: res, notice, archived }: Awaited<ReturnType<typeof addSigningEvidence>>,
    domain: string, selector: string, key: PrivateKey, publicKey: Uint8Array,
    history: SigningHistory | null, warnings: readonly string[]) {
    const downloads = document.createElement('div');
    downloads.className = 'actions';
    let headline: string, explain: (Node | string)[];
    if (res.mode === 'embedded') {
      headline = `Signed. Your file is ready (1 file).`;
      downloads.append(downloadButton('download-signed', `Download ${res.fileName}`, res.fileName, res.file));
      explain = [`The signature is inside this ${bindingLabel(res.binding)} file. Check it in the intended application before sharing. Anyone can verify it on the `, linkTo('./verify-file.html', 'verify page'), '.'];
    } else {
      headline = `Signed. Keep these 2 files together.`;
      downloads.append(
        downloadButton('download-sidecar', `Download ${res.sidecarName}`, res.sidecarName!, res.sidecar!),
        downloadButton('download-original', `Download ${res.fileName}`, res.fileName, res.file),
      );
      downloads.querySelector('#download-original')!.classList.remove('primary');
      explain = [
        res.fellBack ? 'The signature cannot go inside this file, so ' : 'Your file is unchanged; ',
        'the signature is in ', code(res.sidecarName!), '. Share both with the intended recipients. They can check them on the ',
        linkTo('./verify-file.html', 'verify page'), '.',
      ];
      if (res.fallbackReason) explain.push(` (${res.fallbackReason.replace(/\.$/, '')}.)`);
    }
    const count = res.records.trimEnd().split('\n').length;
    const facts = document.createElement('dl');
    facts.className = 'verdict-facts';
    facts.append(
      fact('Signed by', `${displayDomain(domain)} (key "${selector}")`),
      fact('Algorithm', algorithmLabel(key.algorithm)),
      fact('Covers', `${res.signedBytes.toLocaleString('en-US')} bytes, SHA-512`),
      fact('Records', `${count} signature${count === 1 ? '' : 's'} in this ${res.mode === 'embedded' ? 'file' : '.sdpp file'}`),
    );
    if (history) facts.append(fact('Key history', signingHistoryRow(history)));
    const warned = warnings.map(text => para('verdict-reason', `Warning: ${text}`));
    const details = document.createElement('details');
    details.className = 'verdict-details';
    const summary = element('summary', 'Show the signature record');
    const pre = element('pre', res.records);
    pre.id = 'simple-sign-record';
    details.append(summary, pre);
    const caveat = para('verdict-caveat', 'Verifiers will only show "Verified" once ', code(`${selector}._sdpp.${domain}`),
      ' publishes the key record ', code(keyRecordLine(key.algorithm, publicKey)),
      '. Use DNSSEC if possible. For unsigned DNS, maintain a signed key history and confirm a witness capture of the same line at ',
      code(`https://${domain}/.well-known/sdpp/${selector}.txt`), '. ',
      linkTo(`./check-domain.html?domain=${encodeURIComponent(domain)}&selector=${encodeURIComponent(selector)}`, 'Check your domain setup'), '.');
    const stamp = para('verdict-reason', notice);
    if (!archived) stamp.append(' To add evidence later, run ',
      code(`sdpp timestamp ${res.mode === 'embedded' ? res.fileName : res.sidecarName} --in-place`), '.');
    stamp.id = 'simple-sign-timestamp';
    result.replaceChildren(card('verified', headline, para('verdict-reason', ...explain), ...warned, downloads, facts, caveat, stamp, details));
  }

  form.addEventListener('submit', async event => {
    event.preventDefault();
    clear();
    const btn = el<HTMLButtonElement>('simple-sign-btn');
    const evidence = evidenceInput.checked;
    btn.disabled = true;
    try {
      const file = contentInput.files?.[0];
      if (!file) throw new Error('Choose a file to sign.');
      if (file.size > MAX_FILE) throw new Error('The browser signer handles files up to 32 MiB. Use "sdpp sign" for larger files.');
      const keyFile = keyInput.files?.[0];
      if (!keyFile) throw new Error('Choose your private key file (.pem).');
      if (keyFile.size > 16 * 1024) throw new Error('The key file is larger than 16 KiB; choose your .pem key file.');
      const domain = inputDomain(domainInput.value);
      domainInput.value = domain;
      const selector = selectorInput.value.trim().toLowerCase();
      if (!domain) throw new Error('Enter the domain you are signing for.');
      if (!selector) throw new Error('Enter the key selector.');
      owner(domain, selector);
      const historyFile = historyInput.files?.[0];
      const history = historyFile ? await readSigningHistory(historyFile, domain, selector) : null;

      let key: PrivateKey;
      try {
        key = await loadPrivateKey(new Uint8Array(await keyFile.arrayBuffer()), passInput.value || undefined);
      } catch (error) {
        if (error instanceof PassphraseError) {
          passWrap.hidden = false;
          passInput.focus();
        }
        throw error;
      }
      const publicKey = publicKeyOf(key);
      const warnings = history ? signingHistoryWarnings(history, selector, key.algorithm, publicKey) : [];
      const data = new Uint8Array(await file.arrayBuffer());
      let res: SignResult;
      try {
        res = await signFile(data, file.name, key, domain, selector, {
          embed: explicitMode ? embedInput.checked : undefined, source: sourceInput.value,
          historyPointer: history ? signingHistoryPointer(history) : undefined,
          witnessPointers: witnessInput.value.trim() ? witnessInput.value.trim().split(/\s*,\s*/) : [],
        });
      } finally {
        key.seed.fill(0);
      }
      try { localStorage.setItem(DOMAIN_KEY, domain); } catch { /* storage may be disabled */ }
      keyStatus.textContent = `Key loaded: ${algorithmLabel(key.algorithm)}, fingerprint (ph) ${fingerprint(publicKey)}`;
      if (evidence) result.textContent = 'Signed locally. Checking DNSSEC and requesting a joint timestamp…';
      const output = await addSigningEvidence(res, evidence);
      showSuccess(output, domain, selector, key, publicKey, history, warnings);
    } catch (error) {
      const message = error instanceof FormatError || error instanceof Error ? error.message : String(error);
      result.replaceChildren(card('invalid', 'Not signed', para('verdict-reason', message)));
    } finally {
      btn.disabled = false;
    }
  });
}

function fact(term: string, value: string) {
  const row = document.createElement('div');
  row.className = 'verdict-fact';
  row.append(element('dt', term), element('dd', value));
  return row;
}

function linkTo(href: string, text: string) {
  const a = element('a', text);
  a.href = href;
  return a;
}

wireSimpleSigner();
