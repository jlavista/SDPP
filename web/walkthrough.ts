import { ALGORITHM_SPECS, algorithmLabel, base64, DiscoveryError, keyRecordLine, utf8, verify, type Answer } from './core';
import { download, el, element } from './dom';
import { exportPrivateKey, generateKey, publicKeyOf, type PrivateKey } from './keyfile';
import { historyAdd, historyUrl } from './keyhistory';
import { signRecord } from './sign-core';

const domain = 'publisher.example', selector = 'demo1', filename = 'document.txt';
const owner = `${selector}._sdpp.${domain}`, endpoint = `https://${domain}/.well-known/sdpp/${selector}.txt`;
const simulatedTime = Math.floor(Date.now() / 1000) - 31 * 86400;
const steps = ['keys', 'publish', 'sign', 'check'] as const;
type Step = typeof steps[number];
const button = (id: string) => el<HTMLButtonElement>(id);
const secure = el<HTMLInputElement>('secure-path'), unsigned = el<HTMLInputElement>('unsigned-path');
const editor = el<HTMLTextAreaElement>('document-text'), result = el('check-result');
let step: Step = 'keys', documentStarted = false;
let keys: { key: PrivateKey; publicKey: Uint8Array; line: string } | undefined;
let historyPublished = false;
let dns: Answer | undefined, httpsFile: Uint8Array | undefined;
let signed: { original: string; sidecar: Uint8Array } | undefined;

function published() {
  return dns?.state === 'secure' || (dns?.state === 'insecure' && historyPublished && !!httpsFile);
}
function unlocked(next: Step) {
  return next === 'keys' || (next === 'publish' ? !!keys : published() && (next === 'sign' || !!signed));
}
function editingState() {
  const edited = signed !== undefined && editor.value !== signed.original;
  button('restore-text').hidden = step !== 'check' || !edited;
  el('edit-state').textContent = step === 'check'
    ? (edited ? 'Edited since signing. Check again against the original .sdpp file.' : 'Showing the original signed text.')
    : 'Signed as UTF-8. Spaces and line breaks count.';
}
function render() {
  for (const id of steps) {
    const jump = button(`jump-${id}`);
    jump.disabled = !unlocked(id);
    if (step === id) jump.setAttribute('aria-current', 'step');
    else jump.removeAttribute('aria-current');
  }
  el('keys-panel').hidden = step !== 'keys';
  el('publish-panel').hidden = step !== 'publish';
  el('document-panel').hidden = step !== 'sign' && step !== 'check';
  button('generate').hidden = !!keys;
  el('key-files').hidden = !keys;
  el('history-target').hidden = el('website-target').hidden = secure.checked;
  el('history-download').hidden = !historyPublished;
  button('install-history').disabled = historyPublished;
  button('install-history').textContent = historyPublished ? 'Signed history published' : 'Publish signed history';
  button('install-txt').disabled = !!dns || (unsigned.checked && !historyPublished);
  button('install-txt').textContent = dns ? 'TXT installed' : 'Install DNS TXT';
  button('install-https').disabled = !dns || !!httpsFile;
  button('install-https').textContent = httpsFile ? 'HTTPS line installed' : 'Install HTTPS line';
  el('publication-hint').textContent = secure.checked
    ? (dns ? 'The simulated resolver marks this TXT record as DNSSEC-authenticated. No publisher HTTPS lookup is needed.'
      : 'DNSSEC authenticates the TXT record. No website file, key history or witness is required.')
    : (httpsFile ? 'Three independent resolvers agree. A witness saved the same line 31 days ago. Readers can compare it without visiting the website.'
      : dns ? 'TXT installed. Now serve the same line on the simulated website.'
      : historyPublished ? 'The signed history now lists your key. Install the matching DNS TXT record.'
      : 'An unsigned answer can be spoofed. Start the signed key history before publishing the DNS record.');
  button('create-document').hidden = !published();
  button('create-document').textContent = signed ? 'Return to authentication' : documentStarted ? 'Return to your document' : 'Create a document';

  const checking = step === 'check';
  el('document-step').textContent = checking ? 'Step 4 of 4 \u00b7 Reader' : 'Step 3 of 4 \u00b7 Publisher';
  el('document-title').textContent = checking ? 'Authenticate the document' : 'Write and sign a document';
  el('document-instructions').textContent = checking
    ? 'Your .sdpp file is ready. Check the text below, change a letter, and check again. Editing the text does not create a new signature.'
    : signed ? 'Signing again replaces the signed originals below. To check an edit against the existing signature instead, choose step 4.'
      : 'Use the greeting below or write something of your own. The private key signs exactly what is in this box; the signature goes in a separate .sdpp file.';
  button('sign').textContent = signed ? 'Sign this version and replace .sdpp' : 'Sign and create .sdpp';
  button('sign').hidden = checking;
  button('authenticate').hidden = !checking;
  el('signed-files').hidden = !signed;
  editingState();
}
function go(next: Step) {
  if (!unlocked(next)) throw new Error('Complete the previous step first.');
  step = next;
  if (next === 'sign') documentStarted = true;
  result.replaceChildren();
  render();
  el(next === 'keys' || next === 'publish' ? `${next}-title` : 'document-title').focus();
}
function action(id: string, work: () => void | Promise<void>) {
  button(id).addEventListener('click', async () => {
    const errorBox = el('workshop-error');
    errorBox.replaceChildren();
    try { await work(); } catch (error) {
      result.replaceChildren();
      errorBox.textContent = `Could not complete this action: ${error instanceof Error ? error.message : String(error)}`;
    }
  });
}

for (const id of steps) action(`jump-${id}`, () => go(id));
action('generate', async () => {
  const key = generateKey('mldsa87'), publicKey = publicKeyOf(key), line = keyRecordLine(key.algorithm, publicKey);
  download('public-file', `${selector}.txt`, utf8.encode(line + '\n'));
  download('pub-file', `${selector}.pub`, utf8.encode(base64(publicKey) + '\n'));
  download('private-file', `${selector}.pem`, utf8.encode(await exportPrivateKey(key)));
  el('record-value').textContent = el('txt-value').textContent = el('https-value').textContent = line;
  el('key-size').textContent = `${ALGORITHM_SPECS[key.algorithm].publicKeyLength.toLocaleString('en-US')}-byte ${ALGORITHM_SPECS[key.algorithm].label} public key`;
  keys = { key, publicKey, line };
  render();
  el('files-ready').focus();
});
action('choose-path', () => go('publish'));
for (const radio of [unsigned, secure]) radio.addEventListener('change', () => {
  historyPublished = false;
  dns = undefined;
  httpsFile = undefined;
  result.replaceChildren();
  render();
});
action('install-history', () => {
  if (!keys || !unsigned.checked) throw new Error('Choose unsigned DNS with a demo key first.');
  const entry = historyAdd([], domain, selector, keys.key, { time: simulatedTime });
  download('history-file', 'entries.txt', utf8.encode(entry + '\n'));
  historyPublished = true;
  render();
  button('install-txt').focus();
});
action('install-txt', () => {
  if (!keys) throw new Error('Create a key pair first.');
  if (unsigned.checked && !historyPublished) throw new Error('Publish the signed key history first.');
  dns = { txt: [keys.line], state: secure.checked ? 'secure' : 'insecure' };
  render();
  button(secure.checked ? 'create-document' : 'install-https').focus();
});
action('install-https', () => {
  if (!keys || dns?.state !== 'insecure') throw new Error('Install TXT for the unsigned delegation first.');
  httpsFile = utf8.encode(keys.line + '\n');
  render();
  button('create-document').focus();
});
action('create-document', () => go(signed ? 'check' : 'sign'));
action('sign', async () => {
  if (!keys || !published()) throw new Error('Publish the demo key record first.');
  const original = editor.value, content = utf8.encode(original);
  const line = await signRecord(content, keys.key, domain, selector);
  const sidecar = utf8.encode(line + '\n');
  download('signed-document', filename, content);
  download('signed-sidecar', `${filename}.sdpp`, sidecar);
  el('signed-record').textContent = line;
  el('signed-size').textContent = `${sidecar.length.toLocaleString('en-US')} bytes, most of them the public key (p=) and the signature (b=).`;
  signed = { original, sidecar };
  go('check');
});
function textChanged() {
  result.replaceChildren();
  editingState();
}
editor.addEventListener('input', textChanged);
action('restore-text', () => {
  if (!signed) throw new Error('Sign a document first.');
  editor.value = signed.original;
  textChanged();
  button('authenticate').focus();
});
action('authenticate', async () => {
  if (!signed || !published()) throw new Error('Sign the document and publish the key first.');
  const report = await verify(utf8.encode(editor.value), signed.sidecar, {
    resolve: async name => {
      if (name !== owner || !dns) throw new DiscoveryError('No matching TXT record in the demo DNS');
      return dns.state === 'secure' ? dns : { ...dns, resolvers: ['Example A', 'Example B', 'Example C'] };
    },
    witness: {
      witnesses: ['arquivo'],
      get: async url => {
        if (!httpsFile) throw new DiscoveryError('No simulated key record capture');
        const timestamp = new Date(simulatedTime * 1000).toISOString().replace(/\D/g, '').slice(0, 14);
        return url.includes('/cdx?') ? utf8.encode(JSON.stringify({ timestamp, url: endpoint, status: '200' })) : httpsFile;
      },
    },
  });
  const [row] = report.records, matches = row.status.startsWith('Verified');
  const title = element('strong', matches ? 'Signature verified' : row.status);
  title.dataset.kind = matches ? 'fixture' : row.status === 'Invalid' ? 'invalid' : 'other';
  result.replaceChildren(title, element('p', matches
    ? `The text matches the signed SHA-512 hash. The ${algorithmLabel(row.algorithm)} signature is valid for the public key in your .sdpp file.`
    : row.reason === 'Content digest mismatch'
      ? 'The SHA-512 hash of this text differs from the signed hash. Verification stopped before the signature and domain checks.'
      : row.reason));
  if (matches) result.append(element('p', `Domain authorization (simulated): ${row.status} for ${row.domain}.`),
    element('p', 'Signing time: publisher claim only. No independent timestamp was requested.'));
  if (row.onRecordSince != null) result.append(element('p',
    `Public record (simulated): three resolvers agree. On record since ${new Date(row.onRecordSince * 1000).toISOString().slice(0, 10)}. This is a key observation, not a signing date.`));
  result.append(element('p', `Simulated lookups: DNS TXT ${report.keyLookups}; publisher HTTPS ${report.httpsLookups}. No network requests.`));
});

el('dns-owner').textContent = owner;
el('history-url').textContent = historyUrl(domain);
el('https-url').textContent = endpoint;
secure.checked = true;
editor.value = editor.defaultValue;
render();
el('workshop').hidden = false;
