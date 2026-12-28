import workerTemplate from '../integrations/cloudflare/src/worker.js?raw';
import { readRecord } from '../integrations/shared/publication';
import {
  DEFAULT_ALGORITHM, FormatError, httpsKeyUrl, httpsRecordLine, keyRecordLine, owner, parsePublicKeyLine,
  PublicationIndex, publicKeyLine, utf8, MAX_PUB_FILE, type Algorithm, type Publication,
} from './core';
import { suggestedDnsHost } from './domain-helpers';
import { wireCopyButton } from './clipboard';
import { download, el, element } from './dom';
import { exportPrivateKey, generateKey, publicKeyOf } from './keyfile';
import { inputDomain } from './results';

const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

const form = el<HTMLFormElement>('cf-form');
const domainInput = el<HTMLInputElement>('cf-domain');
const selectorInput = el<HTMLInputElement>('cf-selector');
const passInput = el<HTMLInputElement>('cf-pass');
const algSelect = el<HTMLSelectElement>('cf-alg');
const txtInput = el<HTMLTextAreaElement>('cf-txt');
const pubInput = el<HTMLTextAreaElement>('cf-pub');
const generateBtn = el<HTMLButtonElement>('cf-generate-btn');
const buildExistingBtn = el<HTMLButtonElement>('cf-build-existing');

const statusBox = el('cf-status');
const outputWrap = el('cf-output');
const pemBanner = el('cf-pem-banner');
const checkLink = el<HTMLAnchorElement>('cf-check-link');

const outHost = el('cf-out-host');
const outHostHint = el('cf-out-host-hint');
const outTxt = el('cf-out-txt');
const outRoute = el('cf-out-route');
const outWorker = el('cf-out-worker');
const outCli = el('cf-out-cli');

let currentHost = '';
let currentTxt = '';
let currentRoute = '';
let currentWorker = '';
let currentCli = '';
const exported = new PublicationIndex();
let currentPublication: Publication | undefined;

for (const id of ['cf-copy-worker', 'cf-copy-cli', 'cf-dl-worker']) {
  el(id).addEventListener('click', () => {
    if (currentPublication) exported.check(currentPublication, true);
  });
}
wireCopyButton(el<HTMLButtonElement>('cf-copy-host'), () => currentHost, outHost);
wireCopyButton(el<HTMLButtonElement>('cf-copy-txt'), () => currentTxt, outTxt);
wireCopyButton(el<HTMLButtonElement>('cf-copy-route'), () => currentRoute, outRoute);
wireCopyButton(el<HTMLButtonElement>('cf-copy-worker'), () => currentWorker, outWorker);
wireCopyButton(el<HTMLButtonElement>('cf-copy-cli'), () => currentCli, outCli);

function showStatus(kind: 'ready' | 'warn' | 'bad', message: string) {
  const p = element('p', message);
  p.dataset.kind = kind;
  statusBox.replaceChildren(p);
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function buildInlineWorkerScript(d: string, s: string, ph: string, txt: string, pub: string): string {
  const mapJson = JSON.stringify({ [s]: { d, s, ph, txt, pub } }, null, 2);
  const replacement = `export const INLINE_KEYS = ${mapJson};`;
  const updated = workerTemplate.replace(/export const INLINE_KEYS = \{[\s\S]*?\n\};/, () => replacement);
  if (!updated.includes(txt)) {
    throw new Error('Could not inject INLINE_KEYS into Cloudflare Worker template.');
  }
  return updated;
}

function renderOutput(domain: string, selector: string, record: ReturnType<typeof readRecord>, pub: string, pem?: string) {
  const { line: txt, ph, dns } = record;
  if (!ph) throw new Error('Revocation requires the original publication. Update the existing Worker with setup-cloudflare.mjs.');
  const publication = { domain, selector, algorithm: record.algorithm, fingerprint: ph, notAfter: record.notAfter };
  exported.check(publication);
  const host = suggestedDnsHost(domain, selector);
  currentHost = host.shortHost;
  currentTxt = dns;
  currentRoute = `${domain}/.well-known/sdpp/*`;
  currentWorker = buildInlineWorkerScript(domain, selector, ph, txt, pub);
  currentPublication = publication;
  el('cf-out-url').textContent = httpsKeyUrl(domain, selector, ph);

  const cliParts = [
    'export CLOUDFLARE_API_TOKEN="your-scoped-token"',
    `node setup-cloudflare.mjs --domain ${shellQuote(domain)} --selector ${shellQuote(selector)} --txt ${shellQuote(txt)}` +
      (pub ? ` --pub ${shellQuote(pub)}` : ''),
  ];
  currentCli = cliParts.join('\n');

  outHost.textContent = currentHost;
  outHostHint.textContent = `${host.hint} Full DNS name: ${host.fullHost}`;
  outTxt.textContent = currentTxt;
  outRoute.textContent = currentRoute;
  outWorker.textContent = currentWorker;
  outCli.textContent = currentCli;
  checkLink.href = `./check-domain.html?domain=${encodeURIComponent(domain)}&selector=${encodeURIComponent(selector)}`;

  download('cf-dl-worker', 'worker.js', utf8.encode(currentWorker));

  if (pem) {
    download('cf-dl-pem', `${selector}.pem`, utf8.encode(pem));
    pemBanner.hidden = false;
  } else {
    pemBanner.hidden = true;
  }

  outputWrap.hidden = false;
}

function validateDomainAndSelector(): { domain: string; selector: string } {
  const selector = selectorInput.value.trim();
  if (!domainInput.value.trim()) {
    throw new Error('Enter your website domain (for example, example.org).');
  }
  const domain = inputDomain(domainInput.value);
  if (!SELECTOR_RE.test(selector)) {
    throw new Error('Selector must use lowercase letters, digits, and hyphens (for example, press1).');
  }
  owner(domain, selector);
  domainInput.value = domain;
  selectorInput.value = selector;
  return { domain, selector };
}

form.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  generateBtn.disabled = true;
  try {
    const { domain, selector } = validateDomainAndSelector();
    const passphrase = passInput.value;
    if (passphrase.length < 8) {
      throw new Error('Choose a passphrase of at least 8 characters to encrypt your downloaded .pem private key.');
    }
    const alg = (algSelect.value === 'mldsa65' ? 'mldsa65' : DEFAULT_ALGORITHM) as Algorithm;
    showStatus('warn', `Generating ${alg.toUpperCase()} key pair locally in your browser...`);
    await new Promise((r) => setTimeout(r, 10));

    const key = generateKey(alg);
    try {
      const pubBytes = publicKeyOf(key);
      const txt = httpsRecordLine(domain, selector, keyRecordLine(alg, pubBytes));
      const pub = publicKeyLine(domain, selector, pubBytes);
      const pem = await exportPrivateKey(key, domain, selector, passphrase);

      txtInput.value = txt;
      pubInput.value = pub;
      passInput.value = '';
      renderOutput(domain, selector, readRecord(txt, domain, selector), pub, pem);
      showStatus('ready', `Worker ready for ${domain} (${selector}). Download your .pem private key below and keep it offline.`);
    } finally {
      key.seed.fill(0);
    }
  } catch (err) {
    outputWrap.hidden = true;
    showStatus('bad', err instanceof Error ? err.message : String(err));
  } finally {
    generateBtn.disabled = false;
  }
});

buildExistingBtn.addEventListener('click', () => {
  buildExistingBtn.disabled = true;
  try {
    const { domain, selector } = validateDomainAndSelector();
    const record = readRecord(txtInput.value, domain, selector);
    const pub = pubInput.value.replace(/\n$/, '');
    if (pubInput.value) {
      if (pubInput.value.length > MAX_PUB_FILE) throw new FormatError('Oversized .pub file');
      const file = parsePublicKeyLine(pub);
      if (file.domain !== domain) throw new FormatError('Public key domain mismatch');
      if (file.selector !== selector) throw new FormatError('Public key selector mismatch');
      if (file.algorithm !== record.algorithm) throw new FormatError('Public key algorithm mismatch');
      if (file.fingerprint !== record.ph) throw new FormatError('Public key hash mismatch');
    }
    renderOutput(domain, selector, record, pub);
    showStatus('ready', `Worker ready for ${domain} (${selector}) using your existing public key.`);
  } catch (err) {
    outputWrap.hidden = true;
    showStatus('bad', err instanceof Error ? err.message : String(err));
  } finally {
    buildExistingBtn.disabled = false;
  }
});
