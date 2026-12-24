import workerTemplate from '../integrations/cloudflare/src/worker.js?raw';
import {
  base64, DEFAULT_ALGORITHM, FormatError, keyRecordLine, owner, utf8, type Algorithm,
} from './core';
import { suggestedDnsHost } from './domain-helpers';
import { wireCopyButton } from './clipboard';
import { download, el, element } from './dom';
import { exportPrivateKey, generateKey, publicKeyOf } from './keyfile';

const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TXT_RE = /^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)$/;
const MAX_UNIX_TIME = 253402300799;
const PUB_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function isValidKeyRecord(line: string): boolean {
  const m = TXT_RE.exec(line);
  if (!m) return false;
  if (m[2] !== undefined && Number(m[2]) > MAX_UNIX_TIME) return false;
  return true;
}

const form = el<HTMLFormElement>('cf-form');
const domainInput = el<HTMLInputElement>('cf-domain');
const selectorInput = el<HTMLInputElement>('cf-selector');
const passInput = el<HTMLInputElement>('cf-pass');
const algSelect = el<HTMLSelectElement>('cf-alg');
const txtInput = el<HTMLInputElement>('cf-txt');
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

function normalizeDomain(raw: string): string {
  return raw.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/\.$/, '');
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function buildInlineWorkerScript(selector: string, txt: string, pub: string): string {
  const entry: { txt: string; pub?: string } = pub ? { txt, pub } : { txt };
  const mapJson = JSON.stringify({ [selector]: entry }, null, 2);
  const replacement = `export const INLINE_KEYS = ${mapJson};`;
  const updated = workerTemplate.replace(/export const INLINE_KEYS = \{[\s\S]*?\n\};/, () => replacement);
  if (!updated.includes(txt)) {
    throw new Error('Could not inject INLINE_KEYS into Cloudflare Worker template.');
  }
  return updated;
}

function renderOutput(domain: string, selector: string, txt: string, pub: string, pem?: string) {
  const host = suggestedDnsHost(domain, selector);
  currentHost = host.shortHost;
  currentTxt = txt;
  currentRoute = `${domain}/.well-known/sdpp/*`;
  currentWorker = buildInlineWorkerScript(selector, txt, pub);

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
  const domain = normalizeDomain(domainInput.value);
  const selector = (selectorInput.value.trim() || 'press1').toLowerCase();
  if (!domain || !domain.includes('.')) {
    throw new Error('Enter your website domain (for example, example.org).');
  }
  if (!SELECTOR_RE.test(selector)) {
    throw new Error('Selector must use lowercase letters, digits, and hyphens (for example, press1).');
  }
  try {
    owner(domain, selector);
  } catch (err) {
    throw new Error(err instanceof FormatError ? err.message : 'Enter a valid domain and selector.');
  }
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
      const txt = keyRecordLine(alg, pubBytes);
      const pub = base64(pubBytes);
      const pem = await exportPrivateKey(key, domain, selector, passphrase);

      txtInput.value = txt;
      pubInput.value = pub;
      passInput.value = '';
      renderOutput(domain, selector, txt, pub, pem);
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
  try {
    const { domain, selector } = validateDomainAndSelector();
    const txt = txtInput.value.trim();
    const pub = pubInput.value.trim();
    if (!isValidKeyRecord(txt)) {
      throw new Error('Enter a valid SDPP key record line (v=SDPP1; a=mldsa87|mldsa65; ph=...).');
    }
    if (pub && (pub.length < 2500 || pub.length > 4096 || !PUB_RE.test(pub))) {
      throw new Error('The pasted .pub value does not look like a valid Base64 ML-DSA public key.');
    }
    renderOutput(domain, selector, txt, pub);
    showStatus('ready', `Worker ready for ${domain} (${selector}) using your existing public key.`);
  } catch (err) {
    outputWrap.hidden = true;
    showStatus('bad', err instanceof Error ? err.message : String(err));
  }
});
