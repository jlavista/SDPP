import { expect, test, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { keyFileStem, parseHttpsRecord, parsePublicKeyLine } from '../web/core';

async function downloadFile(page: Page, name: string) {
  const pending = page.waitForEvent('download');
  await page.getByRole('link', { name, exact: true }).click();
  const file = await pending;
  expect(file.suggestedFilename()).toBe(name);
  const path = await file.path();
  if (!path) throw new Error(`Missing download: ${name}`);
  return readFileSync(path);
}

// The Python reference library loads the demo key, rebuilds the key record and verifies the downloaded pair.
const PYTHON_PARITY = `
import base64, json, sys
import sdpp
x = json.load(sys.stdin)
key = sdpp.load_key_file(base64.b64decode(x['pem']))
assert (key.domain, key.selector) == ('publisher.example', 'demo1'), key
pub = sdpp.public_key(key.key)
prefix = 'v=SDPP1; d=publisher.example; s=demo1; a=mldsa87; '
assert prefix + 'p=' + base64.b64encode(pub).decode('ascii') + '\\n' == x['pub'], 'Public key differs from the private key'
line = sdpp.dns_txt_record(pub)
digest = sdpp.key_fingerprint(pub)
assert prefix + 'ph=' + digest + '\\n' == x['txt'], 'Website file differs from the key record'
lookups = []
def lookup(name, provider):
    assert name.rstrip('.') == 'demo1._sdpp.publisher.example', name
    lookups.append(provider)
    return {'txt': [line], 'state': 'insecure'}
def fetch(domain, selector, ph):
    assert (domain, selector, ph) == ('publisher.example', 'demo1', digest), (domain, selector, ph)
    return x['txt'].encode('ascii')
report = sdpp.verify(base64.b64decode(x['content']), sidecar=base64.b64decode(x['sidecar']), lookup_provider=lookup,
                     witnesses=(), fetch_https_key=fetch)
assert len(report.records) == 1, report
r = report.records[0]
assert r.status == sdpp.VERIFIED_DNS_HTTPS, (r.status, r.reason)
assert (r.domain, r.selector, r.algorithm) == ('publisher.example', 'demo1', 'mldsa87'), r
assert len(set(lookups)) == 3, lookups
`;

test('unsigned workshop signs exact text, checks edits offline, and exports an interoperable pair', async ({ page, context }) => {
  await page.setViewportSize({ width: 320, height: 720 });
  await page.goto('./', { waitUntil: 'domcontentloaded' });
  await page.locator('main').getByRole('link', { name: 'Try the guided demo' }).click();
  const makeKeys = page.getByRole('button', { name: 'Create demo keys' });
  await expect(page.getByText('Domain authorization and the public record are simulated.', { exact: true })).toBeVisible();
  await expect(makeKeys).toBeVisible();
  const requests: string[] = [];
  page.on('request', r => { if (/^https?:/.test(r.url())) requests.push(r.url()); });
  await context.setOffline(true);
  await expect(page.getByRole('button', { name: '03 Sign' })).toBeDisabled();
  await makeKeys.click();
  await expect(page.locator('#files-ready')).toBeVisible();
  const line = await page.locator('#record-value').innerText();
  const { fingerprint: ph } = parseHttpsRecord(line)!;
  const stem = keyFileStem(ph);
  const txt = (await downloadFile(page, `${stem}.txt`)).toString('utf8');
  const pub = (await downloadFile(page, `${stem}.pub`)).toString('utf8');
  const pem = await downloadFile(page, 'demo1.pem');
  const prefix = 'v=SDPP1; d=publisher.example; s=demo1; a=mldsa87; ';
  expect(txt).toBe(`${prefix}ph=${ph}\n`);
  const key = parsePublicKeyLine(pub.replace(/\n$/, ''));
  expect(key.publicKey).toHaveLength(2592);
  expect(key.fingerprint).toBe(ph);
  expect(pub).toBe(`${prefix}p=${Buffer.from(key.publicKey).toString('base64')}\n`);
  expect(pem.toString('ascii')).toMatch(/^SDPP-Domain: publisher\.example\nSDPP-Selector: demo1\n\n-----BEGIN PRIVATE KEY-----\n/);
  expect(line).toBe(txt.trimEnd());
  await page.getByRole('button', { name: 'Choose a publication path' }).click();
  await page.getByRole('radio', { name: /^DNS \(unsigned\)/ }).check();
  await expect(page.getByRole('button', { name: 'Install DNS TXT' })).toBeEnabled();
  await page.getByText('See the TXT value', { exact: true }).click();
  await expect(page.locator('#txt-value')).toHaveText(`v=SDPP1; a=mldsa87; ph=${ph}`);
  await expect(page.locator('#dns-owner')).toHaveText('demo1._sdpp.publisher.example');
  const installHttps = page.getByRole('button', { name: 'Install HTTPS line' });
  await expect(installHttps).toBeDisabled();
  await page.getByRole('button', { name: 'Install DNS TXT' }).click();
  await expect(page.getByRole('button', { name: 'TXT installed' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Create a document' })).toBeHidden();
  await page.getByText('See the HTTPS line', { exact: true }).click();
  await expect(page.locator('#https-url')).toHaveText(`https://publisher.example/.well-known/sdpp/${stem}.txt`);
  await expect(page.locator('#https-value')).toHaveText(line);
  await installHttps.click();
  await expect(page.getByRole('button', { name: 'HTTPS line installed' })).toBeVisible();
  await page.getByRole('button', { name: 'Create a document' }).click();
  const editor = page.getByRole('textbox', { name: 'Document text' });
  await expect(editor).toHaveValue('hello world SDPP');
  const text = '  Caf\u00e9\nPress release: $12.4M \u{1f680}  \n';
  await editor.fill(text);
  await page.getByRole('button', { name: 'Sign and create .sdpp' }).click();
  const check = page.getByRole('button', { name: 'Authenticate this text' }), result = page.locator('#check-result');
  await check.click();
  await expect(result.locator('strong')).toHaveText('Signature verified');
  await expect(result).toContainText('Domain authorization (simulated): Verified (DNS + public record) for publisher.example.');
  await expect(result).toContainText('On record since');
  await expect(result).toContainText('Simulated lookups: DNS TXT 1; publisher HTTPS 0. No network requests.');
  const sidecar = await downloadFile(page, 'document.txt.sdpp');
  expect(sidecar.toString('ascii')).toMatch(/^v=1; a=mldsa87; d=publisher\.example; s=demo1; /);
  await editor.fill(text.replace('12.4', '19.4'));
  await expect(result).toBeEmpty();
  await check.click();
  await expect(result.locator('strong')).toHaveText('Invalid');
  await expect(result).toContainText('Verification stopped before the signature and domain checks.');
  await expect(result).toContainText('DNS TXT 0; publisher HTTPS 0');
  expect((await downloadFile(page, 'document.txt.sdpp')).equals(sidecar)).toBe(true);
  const content = await downloadFile(page, 'document.txt');
  expect(content.toString('utf8')).toBe(text);
  execFileSync('python', ['-c', PYTHON_PARITY], {
    env: { ...process.env, PYTHONPATH: resolve('python') },
    input: JSON.stringify({ pem: pem.toString('base64'), pub, txt, sidecar: sidecar.toString('base64'), content: content.toString('base64') }),
  });
  await page.getByRole('button', { name: 'Restore signed text' }).click();
  await expect(editor).toHaveValue(text);
  await check.click();
  await expect(result.locator('strong')).toHaveText('Signature verified');
  await page.getByText('See inside the .sdpp file', { exact: true }).click();
  await expect(page.locator('#signed-record')).toHaveText(sidecar.toString('ascii').trimEnd());
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
  expect(requests).toEqual([]);
});

test('DNSSEC needs only TXT; switching paths requires republishing, not re-signing', async ({ page }) => {
  await page.goto('./demo.html');
  await page.getByRole('button', { name: 'Create demo keys' }).click();
  const keyRecord = await page.locator('#record-value').innerText();
  await page.getByRole('button', { name: 'Choose a publication path' }).click();
  await expect(page.getByRole('radio', { name: /^DNSSEC/ })).toBeChecked();
  await expect(page.getByRole('button', { name: 'Install HTTPS line' })).toBeHidden();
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
  await page.getByRole('button', { name: 'Install HTTPS line' }).click();
  await page.getByRole('button', { name: 'Return to authentication' }).click();
  await expect(result).toBeEmpty();
  await check.click();
  await expect(result).toContainText('Domain authorization (simulated): Verified (DNS + public record)');
  expect((await downloadFile(page, 'document.txt.sdpp')).equals(sidecar)).toBe(true);
  await page.getByRole('link', { name: 'Start a fresh demo' }).click();
  await expect(page.getByRole('button', { name: '04 Check' })).toBeDisabled();
  await page.getByRole('button', { name: 'Create demo keys' }).click();
  await expect(page.locator('#record-value')).not.toHaveText(keyRecord);
});
