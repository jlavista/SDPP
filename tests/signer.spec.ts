// The signers: key & DNS setup (sign.html), the simple signer (sign-file.html), the 16 embedded formats, the PDF
// profile against real producers, and the developer page snippets.
import { expect, test } from '@playwright/test';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { inspectPublicFile, keyFileStem, parsePublicKeyLine } from '../web/core';
import { generateKey } from '../web/keyfile';
import { signFile } from '../web/sign-core';
import {
  captureBlobs, content, downloadBytes, FORMAT_LABEL, keyFiles, labeled, noOverflow, other, python, readBlob, ref, refKeyFile,
  REVOKED_TXT, secureDns, sha512b64, singleFormatCases,
} from './helpers';

const PASSPHRASE = 'correct horse battery';
const signedName = (name: string) => name.replace(/\.([^.]+)$/, '-signed.$1');

test('the HTML signature stays outside page markup regardless of the final parser state', async ({ page }) => {
  const key = generateKey();
  const tails = [
    '<script><!-- <script></script>', '<p "><textarea><p ">', '<svg><![CDATA[', '<svg><title><textarea>',
    '<script/>', '<textarea>', '<title>', '<noscript>', '<style/>', '<iframe>', '<xmp>', '',
  ];
  let bytes: Buffer;
  await page.route('**/render.html?*', route => route.fulfill({ contentType: 'text/html', body: bytes }));
  const render = async (data: Uint8Array, id: string) => {
    bytes = Buffer.from(data);
    await page.goto(`./render.html?${id}`);
    return page.evaluate(() => ({
      mode: document.compatMode, encoding: document.characterSet, markup: document.documentElement.outerHTML,
      text: document.body.innerText, first: document.firstChild?.nodeName,
    }));
  };
  for (const [i, tail] of tails.entries()) {
    const doctype = tail ? '<!doctype html>' : '';
    const input = Buffer.from(`${i % 2 ? '\ufeff' : ''}${doctype}<html><head><meta charset="utf-8"></head>` +
      `<body><p>caf\u00e9</p>${tail}</body></html>`);
    const result = await signFile(input, 'page.html', key, 'example.org', 'key1', { requireEmbed: true });
    expect(result.binding).toBe('html');
    const original = await render(input, `unsigned-${i}`);
    const signed = await render(result.file, `signed-${i}`);
    expect(signed, tail).toEqual({ ...original, first: '#comment' });
    expect(signed.mode).toBe(doctype ? 'CSS1Compat' : 'BackCompat');
    expect(signed.text).toContain('caf\u00e9');
  }
});

test('key & DNS setup: ML-DSA keys, DNS and HTTPS records, encrypted export, import and offline signing', async ({ page }) => {
  test.setTimeout(120_000);
  const calls: string[] = [];
  await page.route(/^https:\/\//, route => { calls.push(route.request().url()); return route.abort(); });
  await page.goto('./publishers.html');
  await page.getByRole('main').getByRole('link', { name: 'Key & DNS setup', exact: true }).click();
  await expect(page).toHaveURL(/\/sign\.html$/);
  await expect(page.locator('#sign-dns-evidence')).toBeChecked();
  await page.locator('#sign-dns-evidence').uncheck();

  const domain = page.getByLabel('Signing domain');
  const selector = page.getByLabel('Key selector');
  const status = page.locator('#key-status strong').first();
  const clearKey = page.getByRole('button', { name: 'Clear key to change its domain or selector' });
  await expect(domain).toHaveValue('');
  await page.getByRole('button', { name: 'Generate ML-DSA key pair' }).click();
  await expect(status).toHaveText('Could not create a key: Enter a domain name, not a URL or email address.');
  await domain.fill('acme.example.org');
  await selector.fill('press1');
  await expect(page.getByRole('button', { name: 'Sign file', exact: true })).toBeDisabled();
  await page.getByRole('button', { name: 'Generate ML-DSA key pair' }).click();
  await expect(status).toHaveText('ML-DSA-87 (post-quantum) key pair ready in memory');
  await expect(page.locator('#key-status')).toContainText('Signs as press1._sdpp.acme.example.org.');
  await expect(domain).not.toBeEditable();
  await expect(selector).not.toBeEditable();
  const pub = await page.locator('#public-key').inputValue();
  const publicKey = Buffer.from(parsePublicKeyLine(pub).publicKey);
  expect(publicKey).toHaveLength(2592);
  const ph = sha512b64(publicKey), stem = keyFileStem(ph);
  const line = `v=SDPP1; a=mldsa87; ph=${ph}`;
  const prefix = 'v=SDPP1; d=acme.example.org; s=press1; a=mldsa87; ';
  const website = `${prefix}ph=${ph}`;
  const baseUrl = `https://acme.example.org/.well-known/sdpp/${stem}`;
  expect(pub).toBe(`${prefix}p=${publicKey.toString('base64')}`);
  await expect(page.locator('#config-algorithm')).toHaveText('ML-DSA-87 (post-quantum)');
  await expect(page.locator('#dns-owner-full')).toHaveText('press1._sdpp.acme.example.org');

  const zone = page.getByLabel(/Zone your DNS provider appends/);
  const shortName = page.locator('#dns-owner-short');
  await zone.fill('example.org');
  await expect(shortName).toBeVisible();
  await expect(shortName).toHaveText('press1._sdpp.acme');
  await zone.fill('acme.example.org');
  await expect(shortName).toHaveText('press1._sdpp');
  await zone.fill('other.example');
  await expect(page.locator('#dns-owner-short-row')).toBeHidden();
  await expect(page.locator('#dns-zone-note')).toHaveText(
    'acme.example.org is not inside the zone other.example. Check which zone your DNS provider manages for this domain.');
  await zone.fill('');
  await expect(page.locator('#dns-owner-short-row')).toBeHidden();

  await expect(page.locator('#dns-txt-value')).toHaveText(line);
  await expect(page.locator('#dns-bind-line')).toHaveText(`press1._sdpp.acme.example.org. 300 IN TXT "${line}"`);
  await expect(page.locator('#dns-revocation-value')).toHaveText(REVOKED_TXT);
  await expect(page.locator('#https-revocation-value')).toHaveText(`${prefix}ph=`);
  await expect(page.locator('#https-path-url')).toHaveText(`${baseUrl}.txt`);
  await expect(page.locator('#https-key-body')).toHaveText(website);
  await expect(page.locator('#pub-path-url')).toHaveText(`${baseUrl}.pub`);
  await expect(page.locator('#check-setup-link')).toHaveAttribute('href', './check-domain.html?domain=acme.example.org&selector=press1');
  for (const [link, ext, expected] of [['#download-https-key', 'txt', website], ['#download-pub-key', 'pub', pub]]) {
    const bytes = await downloadBytes(page, page.locator(link), `${stem}.${ext}`);
    expect(bytes.toString()).toBe(expected + '\n');
    const renamed = new File([new Uint8Array(bytes)], 'download.txt');
    const offline = inspectPublicFile(new Uint8Array(await renamed.arrayBuffer()));
    expect(offline).toMatchObject({ domain: 'acme.example.org', selector: 'press1', algorithm: 'mldsa87',
      fingerprint: ph, filename: `${stem}.${ext}`, url: `${baseUrl}.${ext}`, authorized: false });
    for (const missing of ['d=acme.example.org; ', 's=press1; ']) {
      expect(() => inspectPublicFile(Buffer.from(expected.replace(missing, '') + '\n'), {
        domain: 'acme.example.org', selector: 'press1', algorithm: 'mldsa87', fingerprint: ph, filename: `${stem}.${ext}`,
      })).toThrow();
    }
  }
  const serverKind = page.getByLabel('Web server / CDN snippet');
  await serverKind.selectOption('nginx');
  await expect(page.locator('#server-snippet')).toContainText('location ^~ /.well-known/sdpp/ {');
  await serverKind.selectOption('cloudflare-pages');
  await expect(page.locator('#server-snippet')).toContainText('Access-Control-Allow-Origin: *');
  await serverKind.selectOption('cloudflare-worker');
  await expect(page.locator('#server-snippet')).toContainText(`/.well-known/sdpp/${stem}.txt`);
  await expect(page.locator('#server-snippet')).toContainText(website);

  const exportButton = page.locator('#download-priv-pem');
  const exportStatus = page.locator('#export-status');
  await expect(exportButton).toHaveText('Download press1.pem (private key)');
  await page.locator('#export-passphrase').fill('short');
  await exportButton.click();
  await expect(exportStatus).toHaveText('Choose a passphrase of at least 8 characters, or tick the unencrypted option.');
  await page.locator('#export-passphrase').fill(PASSPHRASE);
  await page.locator('#export-passphrase-confirm').fill('another horse battery');
  await exportButton.click();
  await expect(exportStatus).toHaveText('The two passphrases differ.');
  await page.locator('#export-passphrase-confirm').fill(PASSPHRASE);
  const encrypted = (await downloadBytes(page, exportButton, 'press1.pem')).toString();
  const label = 'SDPP-Domain: acme.example.org\nSDPP-Selector: press1\n\n';
  expect(encrypted.startsWith(`${label}-----BEGIN ENCRYPTED PRIVATE KEY-----\n`)).toBe(true);
  await expect(exportStatus).toContainText('Saved press1.pem, encrypted with your passphrase (PKCS#8, AES-256-CBC)');
  await page.locator('#export-plaintext').check();
  await expect(page.locator('#export-passphrase')).toBeDisabled();
  await expect(page.locator('#export-passphrase-confirm')).toBeDisabled();
  const plain = (await downloadBytes(page, exportButton, 'press1.pem')).toString();
  expect(plain.startsWith(`${label}-----BEGIN PRIVATE KEY-----\n`)).toBe(true);
  await expect(exportStatus).toContainText('Saved press1.pem WITHOUT encryption');

  const source = 'https://acme.example.org/report.txt';
  await page.getByLabel(/File to sign/).setInputFiles({ name: 'report.txt', mimeType: 'text/plain', buffer: content });
  await page.getByLabel(/Optional canonical HTTPS source URL/).fill(source);
  await page.getByRole('button', { name: 'Sign file', exact: true }).click();
  const result = page.locator('#sign-result');
  await expect(result.locator('strong').first()).toHaveText('Signed successfully offline');
  await expect(page.locator('#generated-record')).toContainText(`; u=${Buffer.from(source).toString('base64url')}; `);
  await expect(result).toContainText('sdpp timestamp report.txt.sdpp --in-place');
  const sidecar = await downloadBytes(page, page.locator('#download-sidecar-out'), 'report.txt.sdpp');
  expect(sidecar.toString().split('\n')).toHaveLength(2);

  // A fresh page: load the encrypted key under another file name, then co-sign the sidecar with a key of another domain.
  await page.goto('./sign.html');
  await page.locator('#sign-dns-evidence').uncheck();
  await domain.fill('typed.example');
  await page.locator('#import-key').setInputFiles({ name: 'key9 (1).pem', mimeType: 'application/x-pem-file', buffer: Buffer.from(encrypted) });
  await expect(status).toHaveText('This key signs as press1._sdpp.acme.example.org. It is protected with a passphrase. Enter it above.');
  const importPass = page.getByLabel('Key passphrase');
  await importPass.fill('wrong passphrase');
  await importPass.blur();
  await expect(status).toHaveText('Could not load key: Wrong passphrase for this key file');
  await importPass.fill(PASSPHRASE);
  await importPass.blur();
  await expect(status).toHaveText('Private key loaded (key9 (1).pem)');
  await expect(page.locator('#public-key')).toHaveValue(pub);
  await expect(domain).toHaveValue('acme.example.org');
  await expect(selector).toHaveValue('press1');
  await expect(domain).not.toBeEditable();
  expect((await downloadBytes(page, page.locator('#download-https-key'), `${stem}.txt`)).toString()).toBe(website + '\n');
  await clearKey.click();
  await expect(page.locator('#public-key')).toHaveValue('');
  await expect(page.getByRole('button', { name: 'Sign file', exact: true })).toBeDisabled();
  await domain.fill('partner.example.org');
  await selector.fill('audit1');
  await page.getByRole('button', { name: 'Generate ML-DSA key pair' }).click();
  await page.getByLabel(/File to sign/).setInputFiles({ name: 'report.txt', mimeType: 'text/plain', buffer: content });
  await page.getByLabel(/Optional existing .sdpp sidecar/).setInputFiles({ name: 'report.txt.sdpp', mimeType: 'text/plain', buffer: sidecar });
  await page.getByRole('button', { name: 'Sign file', exact: true }).click();
  await expect(result.locator('strong').first()).toHaveText('Appended signature record');
  const cosigned = await downloadBytes(page, page.locator('#download-sidecar-out'), 'report.txt.sdpp');
  const lines = cosigned.toString().trimEnd().split('\n');
  expect(lines).toHaveLength(2);
  expect(lines[0]).toBe(sidecar.toString().trimEnd());
  expect(lines[1]).toContain('; d=partner.example.org; s=audit1; ');

  expect(python(`
import base64, json, sys
import sdpp
x = json.load(sys.stdin)
pub = base64.b64decode(x["pub"])
for text, passphrase in ((x["encrypted"], x["passphrase"]), (x["plain"], None)):
    loaded = sdpp.load_key_file(text, passphrase)
    assert (loaded.domain, loaded.selector, sdpp.public_key(loaded.key)) == ("acme.example.org", "press1", pub)
assert sdpp.dns_txt_record(pub) == x["line"]
content = bytes.fromhex(x["content"])
results = sdpp.verify_offline(content, sidecar=x["cosigned"].encode())
assert [(r.domain, r.selector, r.algorithm, r.valid) for r in results] == [
    ("acme.example.org", "press1", "mldsa87", True), ("partner.example.org", "audit1", "mldsa87", True)], results
print("ok")
`, { pub: publicKey.toString('base64'), encrypted, plain, passphrase: PASSPHRASE, line, content: content.toString('hex'), cosigned: cosigned.toString() }).trim()).toBe('ok');

  // A pasted public key must match the configured identity. It cannot sign.
  await clearKey.click();
  const panel = page.locator('#config-panel'), config = page.locator('#config-status');
  await page.locator('#public-key').fill(publicKey.toString('base64'));
  await expect(panel).toBeHidden();
  await expect(config).toContainText('Malformed public key file');
  await page.locator('#public-key').fill(pub);
  await expect(config).toContainText('domain mismatch');
  await domain.fill('acme.example.org');
  await expect(config).toContainText('selector mismatch');
  await selector.fill('audit1');
  await page.locator('#public-key').fill(pub.replace('s=press1;', 's=audit1;'));
  await expect(config).toContainText('Conflicting record');
  await expect(panel).toBeHidden();
  await selector.fill('press1');
  await domain.fill('PRESS.example.co.uk.');
  await page.locator('#public-key').fill(pub.replace('acme.example.org', 'press.example.co.uk') + '\n');
  await zone.fill('example.co.uk');
  await expect(panel).toBeVisible();
  await expect(page.locator('#dns-owner-full')).toHaveText('press1._sdpp.press.example.co.uk');
  await expect(shortName).toHaveText('press1._sdpp.press');
  await expect(page.locator('#dns-txt-value')).toHaveText(line);
  await expect(page.locator('#https-path-url')).toHaveText(`https://press.example.co.uk/.well-known/sdpp/${stem}.txt`);
  await expect(page.getByRole('button', { name: 'Sign file', exact: true })).toBeDisabled();

  await page.getByLabel('Algorithm').selectOption('mldsa65');
  await page.getByRole('button', { name: 'Generate ML-DSA key pair' }).click();
  await expect(status).toHaveText('ML-DSA-65 (post-quantum) key pair ready in memory');
  const pub65 = parsePublicKeyLine(await page.locator('#public-key').inputValue()).publicKey;
  expect(pub65).toHaveLength(1952);
  await expect(page.locator('#dns-txt-value')).toHaveText(`v=SDPP1; a=mldsa65; ph=${sha512b64(pub65)}`);
  await expect(page.locator('#dns-revocation-value')).toHaveText('v=SDPP1; a=mldsa65; ph=');

  await page.setViewportSize({ width: 320, height: 800 });
  expect(await noOverflow(page)).toBe(true);
  expect(calls).toEqual([]);
});

test('the key loader accepts the fixture key files and refuses the others with a specific reason', async ({ page }) => {
  test.setTimeout(120_000);
  const reasons: Record<string, string> = {
    'mldsa65-both-mismatch': 'Could not load key: The expanded ML-DSA key does not match its seed',
    'mldsa65-expanded-only': 'Could not load key: Expanded-only ML-DSA private keys are refused; export the key with its seed',
    'mldsa87-wrong-passphrase': 'Could not load key: Wrong passphrase for this key file',
    'mldsa87-missing-passphrase': 'This key signs as key1._sdpp.example.org. It is protected with a passphrase. Enter it above.',
  };
  const notMlDsa = 'Could not load key: The key file is not an ML-DSA-65 or ML-DSA-87 private key';
  expect(keyFiles.filter(k => k.expect === 'load')).toHaveLength(4);
  expect(keyFiles.filter(k => k.expect === 'reject')).toHaveLength(6);
  const status = page.locator('#key-status strong').first();
  await page.goto('./sign.html');
  for (const buffer of [Buffer.from(ref.private_key_pem), Buffer.from(keyFiles[0].pem)]) {
    await page.locator('#import-key').setInputFiles({ name: 'key1.pem', mimeType: 'application/x-pem-file', buffer });
    await expect(status).toContainText('Could not load key: The key file must begin with the lines "SDPP-Domain: <domain>"');
    await expect(page.getByLabel('Key passphrase')).toBeHidden();
    await expect(page.getByRole('button', { name: 'Sign file', exact: true })).toBeDisabled();
  }
  for (const k of keyFiles) {
    await page.goto('./sign.html');
    await page.locator('#import-key').setInputFiles({ name: `${k.id}.pem`, mimeType: 'application/x-pem-file', buffer: labeled(k.pem) });
    if (k.pem.includes('ENCRYPTED')) await expect(status, k.id).toHaveText(reasons['mldsa87-missing-passphrase']);
    if (k.passphrase) {
      await page.getByLabel('Key passphrase').fill(k.passphrase);
      await page.getByLabel('Key passphrase').blur();
    }
    if (k.expect === 'load') {
      await expect(status, k.id).toHaveText(`Private key loaded (${k.id}.pem)`);
      const dsa = k.algorithm === 'mldsa65' ? ml_dsa65 : ml_dsa87;
      const expected = Buffer.from(dsa.keygen(Buffer.from(k.seed_hex!, 'hex')).publicKey).toString('base64');
      await expect(page.locator('#public-key'), k.id).toHaveValue(`v=SDPP1; d=example.org; s=key1; a=${k.algorithm}; p=${expected}`);
      await expect(page.getByRole('button', { name: 'Sign file', exact: true })).toBeEnabled();
    } else {
      await expect(status, k.id).toHaveText(reasons[k.id] ?? notMlDsa);
      await expect(page.getByRole('button', { name: 'Sign file', exact: true })).toBeDisabled();
    }
  }
});

test('the published key decides whether a signer page may sign; turning DNS evidence off asks nothing', async ({ page }) => {
  test.setTimeout(90_000);
  const lookups: string[] = [], state = { txt: '' };
  await secureDns(page, lookups, state);
  await page.clock.setFixedTime(new Date('2026-12-24T00:00:00Z'));
  const owner = 'key1._sdpp.example.org', na = (when: string) => `${ref.dns_txt}; na=${Date.parse(when) / 1000}`;
  const refused: [string, string][] = [
    [other.dns_txt, `DNS has a different key at ${owner}. Nothing was signed.`],
    [REVOKED_TXT, `DNS says the key at ${owner} is revoked. Nothing was signed.`],
    [na('2026-12-23T23:59:59Z'), `The key at ${owner} was retired on 2026-12-23 23:59:59 UTC. Nothing was signed.`],
    [`${ref.dns_txt};`, `DNS could not confirm the key for ${owner} (Malformed SDPP key record). Nothing was signed. ` +
      'To sign without checking DNS, turn off DNSSEC evidence.'],
  ];
  const accepted: [string, string][] = [
    ['v=spf1 -all', `Warning: DNS has no key record at ${owner} yet. Signatures verify only once it is published.`],
    [na('2026-12-24T00:00:00Z'), `Warning: The key at ${owner} retires on 2026-12-24 00:00:00 UTC. Every signature needs a trusted timestamp by then to verify.`],
    [ref.dns_txt, ''],
  ];
  const key = { name: 'key1.pem', mimeType: 'application/x-pem-file', buffer: refKeyFile };
  const file = { name: 'report.txt', mimeType: 'text/plain', buffer: content };
  for (const [path, keyInput, fileInput, button, result] of [
    ['./sign-file.html', '#sign-key', '#sign-content', '#simple-sign-btn', '#simple-sign-result'],
    ['./sign.html', '#import-key', '#sign-file', '#sign-btn', '#sign-result'],
  ]) {
    await page.goto(path);
    await page.locator(keyInput).setInputFiles(key);
    await page.locator(fileInput).setInputFiles(file);
    await expect(page.locator(path === './sign.html' ? '#key-status' : '#sign-key-status')).toContainText(`Signs as ${owner}.`);
    expect(lookups, 'choosing a key asks nothing').toEqual([]);
    for (const [txt, message] of refused) {
      state.txt = txt;
      await page.locator(button).click();
      await expect(page.locator(result)).toContainText(message);
      await expect(page.locator(`${result} a[download]`)).toHaveCount(0);
      expect(lookups).toEqual([`TXT ${owner}`]);
      lookups.length = 0;
    }
    for (const [txt, message] of accepted) {
      state.txt = txt;
      await page.locator(button).click();
      await expect(page.locator(`${result} a[download]`).first()).toBeVisible();
      if (message) await expect(page.locator(result)).toContainText(message);
      else await expect(page.locator(result)).not.toContainText('Warning: DNS');
      expect(lookups[0]).toBe(`TXT ${owner}`);
      lookups.length = 0;
    }
    state.txt = other.dns_txt;
    await page.locator('#sign-dns-evidence').uncheck();
    await page.locator(button).click();
    await expect(page.locator(`${result} a[download]`).first()).toBeVisible();
    expect(lookups).toEqual([]);
  }
});

test('the simple signer signs with the key it showed, whatever the address or a later change to the file says', async ({ page }) => {
  const path = test.info().outputPath('press9 (1).pem');
  writeFileSync(path, refKeyFile);
  await page.goto('./sign-file.html?domain=other.example&selector=key2');
  await page.evaluate(() => localStorage.setItem('sdpp-sign-domain', 'other.example'));
  await page.reload();
  await expect(page.locator('main')).not.toContainText('other.example');
  await expect(page.locator('#sign-domain, #sign-selector')).toHaveCount(0);
  await page.locator('#sign-dns-evidence').uncheck();
  await page.locator('#sign-key').setInputFiles(path);
  await expect(page.locator('#sign-key-status')).toHaveText('Signs as key1._sdpp.example.org. This key is not passphrase-protected.');
  writeFileSync(path, labeled(other.private_key_pem, 'other.example', 'key2'));
  await page.locator('#sign-content').setInputFiles({ name: 'a.txt', mimeType: 'text/plain', buffer: content });
  await page.locator('#simple-sign-btn').click();
  await expect(page.locator('#simple-sign-record')).toContainText('v=1; a=mldsa87; d=example.org; s=key1; ');
  const ph = sha512b64(Buffer.from(ref.public_key_base64, 'base64'));
  await expect(page.locator('#simple-sign-result')).toContainText(`v=SDPP1; d=example.org; s=key1; a=mldsa87; ph=${ph}`);
  await expect(page.locator('#simple-sign-result')).toContainText(`https://example.org/.well-known/sdpp/${keyFileStem(ph)}.txt`);

  for (const buffer of [Buffer.from(ref.private_key_pem), Buffer.from(keyFiles[0].pem)]) {
    await page.locator('#sign-key').setInputFiles({ name: 'example.org-key1.pem', mimeType: 'application/x-pem-file', buffer });
    const message = 'The key file must begin with the lines "SDPP-Domain: <domain>" and "SDPP-Selector: <selector>", then an empty line.';
    await expect(page.locator('#sign-key-status')).toContainText(message);
    await expect(page.getByLabel('Key passphrase')).toBeHidden();
    await page.locator('#simple-sign-btn').click();
    await expect(page.locator('#simple-sign-result')).toContainText(`Not signed${message}`);
  }
  await page.locator('#sign-key').setInputFiles({ name: 'k.pem', mimeType: 'application/x-pem-file',
    buffer: labeled(ref.private_key_pem, 'xn--exmple-4nf.org') });
  await expect(page.locator('#sign-key-status')).toContainText(
    'Signs as key1._sdpp.xn--exmple-4nf.org (\u2068ex\u0430mple.org\u2069) - mixed scripts; check the ASCII spelling');
});

test('signing checks DNSSEC by default; failure leaves a usable signature without partial evidence', async ({ page }) => {
  const calls: URL[] = [];
  await page.route(/^https:\/\//, route => {
    calls.push(new URL(route.request().url()));
    return route.abort();
  });
  await page.goto('./sign-file.html');
  await expect(page.locator('#sign-dns-evidence')).toBeChecked();
  await page.locator('#sign-key').setInputFiles({ name: 'key1.pem', mimeType: 'application/x-pem-file', buffer: refKeyFile });
  await page.locator('#sign-content').setInputFiles({ name: 'personal.txt', mimeType: 'text/plain', buffer: content });
  expect(calls).toHaveLength(0);
  await page.locator('#simple-sign-btn').click();
  await expect(page.locator('#simple-sign-timestamp')).toContainText('no lasting DNSSEC proof');
  await expect(page.locator('#simple-sign-result')).toContainText('Warning: DNS could not be reached to check key1._sdpp.example.org');
  expect(calls.map(u => u.origin + u.pathname)).toEqual(Array(2).fill('https://cloudflare-dns.com/dns-query'));
  const bytes = await downloadBytes(page, page.locator('#download-sidecar'), 'personal.txt.sdpp');
  expect(bytes.toString()).not.toMatch(/; (dns|tst)=/);
  expect(python(`
import json, sys, sdpp
x = json.load(sys.stdin)
print(sdpp.verify_offline(bytes.fromhex(x["data"]), sidecar=x["sig"].encode())[0].valid)
`, { data: content.toString('hex'), sig: bytes.toString() }).trim()).toBe('True');
});

test('the simple signer signs with a passphrase-protected key: 1 file when embedded, 2 when detached', async ({ page }) => {
  test.setTimeout(90_000);
  const calls: string[] = [];
  await page.route(/^https:\/\//, route => { calls.push(route.request().url()); return route.abort(); });
  await captureBlobs(page);
  const keyFile = keyFiles.find(k => k.id === 'mldsa87-pbes2-sha256-aes256')!;
  const pdf = singleFormatCases.find(c => c.binding === 'pdf')!;
  await page.goto('./sign-file.html');
  await page.locator('#sign-dns-evidence').uncheck();
  const result = page.locator('#simple-sign-result');
  const signButton = page.getByRole('button', { name: 'Sign file' });
  await page.getByLabel('Choose or drop a file').setInputFiles({
    name: 'report.pdf', mimeType: 'application/pdf', buffer: Buffer.from(pdf.unsigned_base64, 'base64'),
  });
  await expect(page.locator('#sign-content-meta')).toContainText('PDF: signature goes inside the file');
  await page.getByLabel(/Key file/).setInputFiles({ name: 'press1.pem', mimeType: 'application/x-pem-file',
    buffer: labeled(keyFile.pem, 'example.org', 'press1') });
  await expect(page.getByLabel('Key passphrase')).toBeVisible();
  await expect(page.locator('#sign-key-status')).toContainText('Signs as press1._sdpp.example.org. This key is protected with a passphrase.');

  await page.getByLabel('Key passphrase').fill('wrong passphrase');
  await signButton.click();
  await expect(result.locator('strong').first()).toHaveText('Not signed');
  await expect(result).toContainText('Wrong passphrase for this key file');

  await page.getByLabel('Key passphrase').fill(keyFile.passphrase!);
  await signButton.click();
  await expect(result.locator('strong').first()).toHaveText('Signed. Your file is ready (1 file).');
  await expect(result.locator('a[download]')).toHaveCount(1);
  await expect(result).toContainText('ML-DSA-87 (post-quantum)');
  await expect(page.locator('#simple-sign-timestamp')).toContainText('sdpp timestamp report-signed.pdf --in-place');
  const signedLink = page.locator('#download-signed');
  await expect(signedLink).toHaveAttribute('download', 'report-signed.pdf');
  const signedPdf = await readBlob(signedLink);

  await page.getByLabel('Choose or drop a file').setInputFiles({ name: 'notes.txt', mimeType: 'text/plain', buffer: content });
  await expect(page.locator('#sign-content-meta')).toContainText('Signature goes in a separate .sdpp file');
  await signButton.click();
  await expect(result.locator('strong').first()).toHaveText('Signed. Keep these 2 files together.');
  await expect(result.locator('a[download]')).toHaveCount(2);
  await expect(page.locator('#simple-sign-timestamp')).toContainText('sdpp timestamp notes.txt.sdpp --in-place');
  const sidecar = await downloadBytes(page, page.locator('#download-sidecar'), 'notes.txt.sdpp');

  expect(python(`
import base64, json, sys
import sdpp
x = json.load(sys.stdin)
signed = base64.b64decode(x["pdf"])
found = sdpp.extract_embedded(signed, "report-signed.pdf")
assert found.format == "pdf" and found.content == base64.b64decode(x["unsigned"])
for results in (sdpp.verify_offline(signed, filename="report-signed.pdf"),
                sdpp.verify_offline(bytes.fromhex(x["content"]), sidecar=x["sidecar"].encode())):
    assert [(r.domain, r.selector, r.algorithm, r.valid) for r in results] == [("example.org", "press1", "mldsa87", True)], results
print("ok")
`, { pdf: signedPdf.toString('base64'), unsigned: pdf.unsigned_base64, content: content.toString('hex'), sidecar: sidecar.toString() })
    .trim()).toBe('ok');
  expect(calls).toEqual([]);
});

test('the browser signer embeds and co-signs all 16 formats; the Python library verifies the results', async ({ page }) => {
  test.setTimeout(180_000);
  const calls: string[] = [];
  await page.route(/^https:\/\//, route => { calls.push(route.request().url()); return route.abort(); });
  await captureBlobs(page);
  await page.goto('./sign.html');
  await page.locator('#sign-dns-evidence').uncheck();
  await page.getByLabel('Signing domain').fill('partner.example');
  await page.getByLabel('Key selector').fill('audit1');
  await page.getByRole('button', { name: 'Generate ML-DSA key pair' }).click();
  await page.getByLabel(/Embed the signature inside the file/).check();
  await expect(page.getByLabel(/Optional existing .sdpp sidecar/)).toBeHidden();
  const fileInput = page.getByLabel(/File to sign/);
  const signButton = page.getByRole('button', { name: 'Sign file', exact: true });
  const status = page.locator('#sign-result strong').first();
  const link = page.locator('#download-sidecar-out');
  const outputs: { binding: string; filename: string; unsigned: string; fresh: string; cosigned: string }[] = [];
  expect(singleFormatCases).toHaveLength(16);
  for (const c of singleFormatCases) {
    await fileInput.setInputFiles({ name: c.filename, mimeType: 'application/octet-stream', buffer: Buffer.from(c.unsigned_base64, 'base64') });
    await signButton.click();
    await expect(status, `fresh ${c.id}`).toHaveText(`Signed and embedded in the ${FORMAT_LABEL[c.binding]} file`);
    await expect(link).toHaveAttribute('download', signedName(c.filename));
    const fresh = (await readBlob(link)).toString('base64');

    await fileInput.setInputFiles({ name: c.filename, mimeType: 'application/octet-stream', buffer: Buffer.from(c.signed_base64, 'base64') });
    await signButton.click();
    await expect(status, `co-sign ${c.id}`).toHaveText('Appended signature record');
    const cosigned = (await readBlob(link)).toString('base64');
    outputs.push({ binding: c.binding, filename: c.filename, unsigned: c.unsigned_base64, fresh, cosigned });
  }
  expect(python(`
import base64, json, sys
import sdpp
for c in json.load(sys.stdin):
    unsigned = base64.b64decode(c["unsigned"])
    for kind, count in (("fresh", 1), ("cosigned", 2)):
        data = base64.b64decode(c[kind])
        found = sdpp.extract_embedded(data, c["filename"])
        assert found is not None and found.format == c["binding"] and found.content == unsigned, (c["binding"], kind)
        results = sdpp.verify_offline(data, filename=c["filename"])
        assert len(results) == count and all(r.valid for r in results), (c["binding"], kind, results)
        assert (results[-1].domain, results[-1].selector) == ("partner.example", "audit1"), (c["binding"], kind)
print("ok")
`, outputs).trim()).toBe('ok');

  const rejections: [string, string, string][] = [
    ['notes.txt', 'plain text', 'Could not sign file: This file type cannot carry an embedded signature'],
    ['array.json', '[1, 2, 3]\n', 'JSON root must be an object'],
    ['broken.js', 'const x = 1; /* unclosed', 'Unclosed block comment'],
  ];
  for (const [name, text, message] of rejections) {
    await fileInput.setInputFiles({ name, mimeType: 'application/octet-stream', buffer: Buffer.from(text) });
    await signButton.click();
    await expect(status, name).toContainText('Could not sign file');
    await expect(status, name).toContainText(message);
  }
  expect(calls).toEqual([]);
});

test('strict PDF profile: the browser signer and the Python library agree on PDFs from real producers', async ({ page, browserName }) => {
  test.setTimeout(120_000);
  let corpus: { name: string; data: string; expected: boolean }[];
  try {
    corpus = JSON.parse(python('import base64, json, pdf_corpus; print(json.dumps([{"name": n, "data": base64.b64encode(d).decode(), ' +
      '"expected": e} for n, d, e in pdf_corpus.corpus()]))'));
  } catch (error) {
    if (process.env.CI) throw error;
    test.skip(true, 'The PDF corpus needs pikepdf, pypdf and reportlab');
    return;
  }
  if (browserName === 'chromium') {
    const printer = await page.context().newPage();
    await printer.setContent('<h1>Acme Corp press release</h1><p>Revenue rose to $12.4M.</p>');
    corpus.push({ name: 'chromium print to PDF', data: (await printer.pdf()).toString('base64'), expected: true });
    await printer.close();
  }
  expect(corpus.some(c => c.expected) && corpus.some(c => !c.expected)).toBe(true);
  await captureBlobs(page);
  await page.goto('./sign.html');
  await page.locator('#sign-dns-evidence').uncheck();
  await page.getByLabel('Signing domain').fill('example.org');
  await page.getByLabel('Key selector').fill('key1');
  await page.getByRole('button', { name: 'Generate ML-DSA key pair' }).click();
  await page.getByLabel(/Embed the signature inside the file/).check();
  const status = page.locator('#sign-result strong').first();
  const signed: Record<string, string> = {};
  for (const c of corpus) {
    await page.getByLabel(/File to sign/).setInputFiles({ name: 'doc.pdf', mimeType: 'application/pdf', buffer: Buffer.from(c.data, 'base64') });
    await page.getByRole('button', { name: 'Sign file', exact: true }).click();
    if (!c.expected) {
      await expect(status, c.name).toContainText('Could not sign file');
      continue;
    }
    await expect(status, c.name).toHaveText('Signed and embedded in the PDF file');
    signed[c.name] = (await readBlob(page.locator('#download-sidecar-out'))).toString('base64');
  }
  expect(python(`
import base64, json, sys
import sdpp
x = json.load(sys.stdin)
originals = {c["name"]: base64.b64decode(c["data"]) for c in x["corpus"]}
for name, data in x["signed"].items():
    data = base64.b64decode(data)
    found = sdpp.extract_embedded(data, "doc-signed.pdf")
    assert found.format == "pdf" and found.content == originals[name], name
    (result,) = sdpp.verify_offline(data, filename="doc-signed.pdf")
    assert result.valid, (name, result.reason)
print("ok")
`, { corpus, signed }).trim()).toBe('ok');
});

test('the developer page snippets sign the reference vector: deterministic byte for byte, hedged up to b=', async ({ browserName }) => {
  test.skip(browserName !== 'chromium', 'Runs the snippets once; no browser involved');
  test.setTimeout(300_000);
  const html = readFileSync('developers.html', 'utf8');
  const entities: Record<string, string> = { '&gt;': '>', '&lt;': '<', '&amp;': '&', '&quot;': '"' };
  const snippets = Object.fromEntries([...html.matchAll(/<h3>(Python|Node\.js|Go)\b[\s\S]*?<\/h3>\s*<pre><code>([\s\S]*?)<\/code><\/pre>/g)]
    .map(m => [m[1], m[2].replace(/&(?:gt|lt|amp|quot);/g, e => entities[e])]));
  expect(Object.keys(snippets).sort()).toEqual(['Go', 'Node.js', 'Python']);
  const expected = ref.record + '\n';
  const unsigned = ref.record.slice(0, ref.record.indexOf('; b=') + 4);
  const message = Buffer.from(ref.signing_input_hex, 'hex');
  expect(message.toString('latin1')).toBe(`SDPP1\0detached\0${unsigned}`);
  const publicKey = Buffer.from(ref.public_key_base64, 'base64');
  /** A hedged signature: the same record up to `b=`, a different signature that verifies. */
  const expectHedged = (output: string, language: string) => {
    expect(output.endsWith('\n') && output.startsWith(unsigned), language).toBe(true);
    expect(output, language).not.toBe(expected);
    const signature = Buffer.from(output.slice(unsigned.length, -1), 'base64');
    expect(ml_dsa87.verify(signature, message, publicKey), language).toBe(true);
  };
  const work = test.info().outputPath('snippets');
  mkdirSync(work, { recursive: true });

  writeFileSync(join(work, 'snippet.mjs'), `${snippets['Node.js']}
process.stdout.write(signBytes(Buffer.from("${ref.content_hex}", "hex"), Buffer.from("${ref.seed_hex}", "hex"), "example.org", "key1", ${ref.time}, process.argv[2] === "det"));
`);
  expect(execFileSync(process.execPath, [join(work, 'snippet.mjs'), 'det'], { encoding: 'utf8' }), 'Node.js').toBe(expected);
  expectHedged(execFileSync(process.execPath, [join(work, 'snippet.mjs')], { encoding: 'utf8' }), 'Node.js hedged');

  expectHedged(python(`${snippets.Python}
import sys
key = MLDSA87PrivateKey.from_seed_bytes(bytes.fromhex("${ref.seed_hex}"))
sys.stdout.buffer.write(sign_bytes(bytes.fromhex("${ref.content_hex}"), key, "example.org", "key1", ${ref.time}).encode())`), 'Python');

  writeFileSync(join(work, 'main.go'), snippets.Go.replace('package sdpp', 'package main')
    .replace('import (', 'import (\n\t"encoding/hex"\n\t"os"') + `
func main() {
	seed, _ := hex.DecodeString("${ref.seed_hex}")
	content, _ := hex.DecodeString("${ref.content_hex}")
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		panic(err)
	}
	out, err := SignBytes(content, key, "example.org", "key1", ${ref.time}, len(os.Args) > 1)
	if err != nil {
		panic(err)
	}
	os.Stdout.WriteString(out)
}
`);
  const go = process.env.GO_BIN ?? 'go';
  const runGo = (...args: string[]) => execFileSync(go, ['run', 'main.go', ...args], {
    cwd: work, encoding: 'utf8', env: { ...process.env, GOFLAGS: '-mod=mod' },
  });
  let goDeterministic: string | undefined;
  try {
    goDeterministic = runGo('det');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }
  if (goDeterministic === undefined) {
    test.info().annotations.push({ type: 'skipped', description: 'Go toolchain not found; the Go snippet was not run' });
  } else {
    expect(goDeterministic, 'Go').toBe(expected);
    expectHedged(runGo(), 'Go hedged');
  }
});
