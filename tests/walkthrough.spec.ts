import { expect, test, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

async function downloadFile(page: Page, name: string) {
  const pending = page.waitForEvent('download');
  await page.getByRole('link', { name, exact: true }).click();
  const file = await pending;
  expect(file.suggestedFilename()).toBe(name);
  const path = await file.path();
  if (!path) throw new Error(`Missing download: ${name}`);
  return readFileSync(path);
}

test('unsigned workshop signs exact text, checks edits offline, and exports an interoperable pair', async ({ page, context }) => {
  await page.setViewportSize({ width: 320, height: 720 });
  await page.goto('./');
  await page.getByRole('navigation', { name: 'Main', exact: true }).getByRole('link', { name: 'Guided demo' }).click();
  const makeKeys = page.getByRole('button', { name: 'Create demo keys' });
  await expect(page.getByText('Only domain authorization is simulated.', { exact: true })).toBeVisible();
  await expect(makeKeys).toBeVisible();
  const requests: string[] = [];
  page.on('request', r => { if (/^https?:/.test(r.url())) requests.push(r.url()); });
  await context.setOffline(true);
  await expect(page.getByRole('button', { name: '03 Sign' })).toBeDisabled();
  await makeKeys.click();
  const pub = (await downloadFile(page, 'demo1.txt')).toString('ascii');
  const seed = await downloadFile(page, 'demo-private.seed');
  await page.getByRole('button', { name: 'Choose a publication path' }).click();
  await page.getByText('See the TXT value', { exact: true }).click();
  await expect(page.locator('#txt-value')).toHaveText(`v=SDPP1; k=ed25519; p=${pub.trimEnd()}`);
  const installHttps = page.getByRole('button', { name: 'Install HTTPS key file' });
  await expect(installHttps).toBeDisabled();
  await page.getByRole('button', { name: 'Install DNS TXT' }).click();
  await expect(page.getByRole('button', { name: 'Create a document' })).toBeHidden();
  await page.getByText('See the public key file', { exact: true }).click();
  await expect(page.locator('#https-value')).toHaveText(pub.trimEnd());
  await installHttps.click();
  await page.getByRole('button', { name: 'Create a document' }).click();
  const editor = page.getByRole('textbox', { name: 'Document text' });
  await expect(editor).toHaveValue('hello world SDPP');
  const text = '  Caf\u00e9\nPress release: $12.4M \u{1f680}  \n';
  await editor.fill(text);
  await page.getByRole('button', { name: 'Sign and create .sdpp' }).click();
  const check = page.getByRole('button', { name: 'Authenticate this text' }), result = page.locator('#check-result');
  await check.click();
  await expect(result.locator('strong')).toHaveText('Signature verified');
  await expect(result).toContainText('Domain authorization (simulated): Verified (DNS + HTTPS)');
  await expect(result).toContainText('DNS TXT 1; publisher HTTPS 1');
  const sidecar = await downloadFile(page, 'document.txt.sdpp');
  await editor.fill(text.replace('12.4', '19.4'));
  await expect(result).toBeEmpty();
  await check.click();
  await expect(result.locator('strong')).toHaveText('Invalid');
  await expect(result).toContainText('Verification stopped before the signature and domain checks.');
  await expect(result).toContainText('DNS TXT 0; publisher HTTPS 0');
  expect((await downloadFile(page, 'document.txt.sdpp')).equals(sidecar)).toBe(true);
  const content = await downloadFile(page, 'document.txt');
  expect(content.toString('utf8')).toBe(text);
  execFileSync('python', ['-c', `
import base64, hashlib, json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sdpp.core import b64, parse, sign
x = json.load(sys.stdin)
key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(x['seed']))
assert x['pub'] == b64(key.public_key().public_bytes_raw()) + '\\n'
pair = base64.b64decode(x['sidecar'])
r = parse(pair.decode('ascii').removesuffix('\\n'))
assert pair == sign(hashlib.sha256(base64.b64decode(x['content'])).digest(), key, 'publisher.example', 'demo1', r.timestamp)
`], { env: { ...process.env, PYTHONPATH: resolve('python') },
    input: JSON.stringify({ seed: seed.toString('base64'), pub, sidecar: sidecar.toString('base64'), content: content.toString('base64') }) });
  await page.getByRole('button', { name: 'Restore signed text' }).click();
  await expect(editor).toHaveValue(text);
  await check.click();
  await expect(result.locator('strong')).toHaveText('Signature verified');
  await page.getByText('See inside the .sdpp file', { exact: true }).click();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
  expect(requests).toEqual([]);
});

test('DNSSEC needs only TXT; switching paths requires republishing, not re-signing', async ({ page }) => {
  await page.goto('./demo.html');
  await page.getByRole('button', { name: 'Create demo keys' }).click();
  const publicKey = await page.locator('#public-value').innerText();
  await page.getByRole('button', { name: 'Choose a publication path' }).click();
  await page.getByRole('radio', { name: /^DNSSEC/ }).check();
  await expect(page.getByRole('button', { name: 'Install HTTPS key file' })).toBeHidden();
  await page.getByRole('button', { name: 'Install DNS TXT' }).click();
  await page.getByRole('button', { name: 'Create a document' }).click();
  await page.getByRole('button', { name: 'Sign and create .sdpp' }).click();
  const sidecar = await downloadFile(page, 'document.txt.sdpp');
  const check = page.getByRole('button', { name: 'Authenticate this text' }), result = page.locator('#check-result');
  await check.click();
  await expect(result).toContainText('Domain authorization (simulated): Verified (DNSSEC)');
  await expect(result).toContainText('DNS TXT 1; publisher HTTPS 0');
  await page.getByRole('button', { name: '02 Publish' }).click();
  await page.getByRole('radio', { name: /^DNS \(unsigned\)/ }).check();
  await expect(page.getByRole('button', { name: '04 Check' })).toBeDisabled();
  await page.getByRole('button', { name: 'Install DNS TXT' }).click();
  await expect(page.getByRole('button', { name: '04 Check' })).toBeDisabled();
  await page.getByRole('button', { name: 'Install HTTPS key file' }).click();
  await page.getByRole('button', { name: 'Return to authentication' }).click();
  await expect(result).toBeEmpty();
  await check.click();
  await expect(result).toContainText('Domain authorization (simulated): Verified (DNS + HTTPS)');
  expect((await downloadFile(page, 'document.txt.sdpp')).equals(sidecar)).toBe(true);
  await page.getByRole('link', { name: 'Start a fresh demo' }).click();
  await expect(page.getByRole('button', { name: '04 Check' })).toBeDisabled();
  await page.getByRole('button', { name: 'Create demo keys' }).click();
  await expect(page.locator('#public-value')).not.toHaveText(publicKey);
});
