import { createHash } from 'node:crypto';
import { expect, test, type Locator } from '@playwright/test';
import { ACAO, clickVerify, content, downloadBytes, openAdvanced, outcome, python, ref, secureDns, selectFiles } from './helpers';
import type { Receipt } from '../web/receipt';
import stamped from '../fixtures/sdpp-timestamp-example-00.json' with { type: 'json' };

const sha512 = (data: Buffer) => createHash('sha512').update(data).digest('base64');
const download = (target: Locator, type: 'PDF' | 'JSON', filename = 'sdpp-receipt') =>
  downloadBytes(target.page(), target.getByRole('button', { name: `Download ${type}` }), `${filename}.${type.toLowerCase()}`);

function inspect(pdf: Buffer) {
  return JSON.parse(python(`
from base64 import b64decode, b64encode
from hashlib import sha512
from io import BytesIO
from pypdf import PdfReader
import json, sys
r = PdfReader(BytesIO(b64decode(json.load(sys.stdin))), strict=True)
data, = r.attachments['sdpp-receipt.json']
text = ' '.join(page.extract_text() for page in r.pages)
assert b64encode(sha512(data).digest()).decode() in ''.join(text.split())
print(json.dumps({'hash': b64encode(sha512(data).digest()).decode(), 'text': text, 'pages': len(r.pages)}))
`, pdf.toString('base64'))) as { hash: string; text: string; pages: number };
}

test('PDF and JSON share the original check, with private names opt-in and no export requests', async ({ page, context }) => {
  const calls: string[] = [];
  await secureDns(page, calls);
  await page.goto('./verify-file.html');
  const sidecar = Buffer.from(ref.record + '\n');
  await selectFiles(page, content, sidecar, 'internal report.txt');
  await clickVerify(page);
  const result = outcome(page);
  await expect(result.locator('strong')).toHaveText('Verified (DNSSEC)');
  const requests: string[] = [];
  page.on('request', request => { if (request.url().startsWith('http')) requests.push(request.url()); });
  await context.setOffline(true);
  const json = await download(result, 'JSON');
  const receipt: Receipt = JSON.parse(json.toString());
  expect(receipt.file).toMatchObject({ name: null, size: content.length, sha512: sha512(content), checkedSha512: sha512(content) });
  expect(receipt.signed).toBe(false);
  expect(receipt.signaturePayload?.base64).toBe(sidecar.toString('base64'));
  expect(receipt.dns.replies[0].answer?.txt).toEqual([ref.dns_txt]);
  expect(receipt.dns.packets[0].type).toBe('TXT');
  expect(receipt.dns.validatedChains).toEqual([]);
  expect(receipt.archives.status).toBe('not checked');
  expect(json.toString()).not.toContain('internal report');
  const report = inspect(await download(result, 'PDF'));
  expect(report.hash).toBe(sha512(json));
  expect(report.text).toContain('Not signed or issued by sdpp.net');
  expect(report.text).not.toContain('internal report');
  expect(report.text).toContain('resolver reports DNSSEC');
  await result.getByLabel('Include the file name').check();
  const named = 'internal report.txt.sdpp-receipt';
  const disclosed = await download(result, 'JSON', named);
  const updated = inspect(await download(result, 'PDF', named));
  expect(updated.hash).toBe(sha512(disclosed));
  expect(updated.text).toContain('internal report.txt');
  expect(JSON.parse(disclosed.toString())).toEqual({ ...receipt, file: { ...receipt.file, name: 'internal report.txt' } });
  expect(requests).toEqual([]);
  expect(calls).toEqual(['TXT key1._sdpp.example.org']);
  await openAdvanced(page);
  await page.locator('#expected-domain').fill('different.example');
  await expect(result.locator('.receipt')).toHaveCount(0);
});

test('unsigned files and malformed sidecars never export the original content', async ({ page }) => {
  await page.goto('./verify-file.html');
  const secret = 'private text not intended for export';
  await selectFiles(page, Buffer.from(secret));
  await clickVerify(page);
  const unsigned = await download(outcome(page), 'JSON');
  expect(JSON.parse(unsigned.toString()).verdict).toBe('Unsigned');
  expect(unsigned.toString()).not.toContain(secret);
  await selectFiles(page, content, secret);
  await clickVerify(page);
  const bad = await download(outcome(page), 'JSON');
  expect(bad.toString()).not.toContain(secret);
  expect(bad.toString()).not.toContain(Buffer.from(secret).toString('base64'));
  expect(JSON.parse(bad.toString())).toMatchObject({ verdict: 'Invalid', signaturePayload: { base64: null } });
  expect(inspect(await download(outcome(page), 'PDF')).text).toContain('The signature did not pass');
});

test('mixed signatures and an unexpected domain cannot create a positive headline', async ({ page }) => {
  await secureDns(page, []);
  await page.goto('./verify-file.html');
  await openAdvanced(page);
  await page.locator('#expected-domain').fill('other.example');
  const broken = ref.record.replace(/; bh=./, value => value.endsWith('A') ? '; bh=B' : '; bh=A');
  await selectFiles(page, content, `${ref.record}\n${broken}\n`);
  await clickVerify(page);
  const result = outcome(page);
  const data: Receipt = JSON.parse((await download(result, 'JSON')).toString());
  expect(data.records.map(r => r.status)).toEqual(['Verified (DNSSEC)', 'Invalid']);
  expect(data.expectedDomainVerified).toBe(false);
  const pdf = inspect(await download(result, 'PDF'));
  expect(pdf.text).toContain('The expected domain is missing');
  expect(pdf.text).toContain('Record 2 of 2');
  expect(pdf.text).toMatch(/example.org\s+.\s+Invalid/);
  expect(pdf.text).toMatch(/example.org\s+.\s+Verified \(DNSSEC\)/);
  expect(pdf.text).not.toContain('The signed content matches');
});

test('a malformed neighbor does not discard a valid line or disclose the malformed text', async ({ page }) => {
  await secureDns(page, []);
  await page.goto('./verify-file.html');
  await selectFiles(page, content, `${ref.record}\nprivate malformed neighbor\n`);
  await clickVerify(page);
  const raw = await download(outcome(page), 'JSON');
  const data: Receipt = JSON.parse(raw.toString());
  expect(data.verdict).toBe('Mixed results');
  expect(data.signaturePayload?.base64).toBeNull();
  expect(data.records[0].signatureLine).toBe(ref.record);
  expect(raw.toString()).not.toContain('private malformed neighbor');
});

test('rejected DNS is not an outage or a different signer, and custom mode needs loaded roots', async ({ page }) => {
  await page.route(/^https:\/\//, route => route.fulfill({ headers: ACAO, contentType: 'application/dns-message', body: 'bad' }));
  await page.goto('./verify-file.html');
  await openAdvanced(page);
  await page.locator('#expected-domain').fill(ref.domain);
  await page.locator('#tsa-mode').selectOption('custom');
  await selectFiles(page, content, ref.record + '\n');
  await clickVerify(page);
  const data: Receipt = JSON.parse((await download(outcome(page), 'JSON')).toString());
  expect(data.policy.timestamps).toBe('off');
  expect(data.dns.replies[0].failure).toBe('rejected');
  expect(data.verdict).toBe('Unable to verify');
  expect(data.expectedDomainPresent).toBe(true);
  expect(data.expectedDomainVerified).toBe(false);
  const { text } = inspect(await download(outcome(page), 'PDF'));
  expect(text).toContain('answer rejected');
  expect(text).not.toContain('another domain');
});

test('a trusted time remains visible in an offline result without exporting custom roots', async ({ page }) => {
  await page.goto('./verify-file.html');
  await openAdvanced(page);
  await page.locator('#verify-mode').selectOption('offline-archive');
  await page.locator('#tsa-ca').setInputFiles({ name: 'private-root.pem', mimeType: 'text/plain', buffer: Buffer.from(stamped.tsa_root_pem) });
  await selectFiles(page, content, stamped.record_with_tokens + '\n');
  await clickVerify(page);
  const raw = await download(outcome(page), 'JSON');
  const data: Receipt = JSON.parse(raw.toString());
  expect(data.records[0].timeEvidence?.status).toBe('trusted');
  expect(raw.toString()).not.toContain('BEGIN CERTIFICATE');
  expect(raw.toString()).not.toContain('private-root.pem');
  const { text } = inspect(await download(outcome(page), 'PDF'));
  expect(text).toContain('Signature existed by 2026-11-21T18:01:00Z');
  expect(text).toContain('Live revocation was not checked');
});

test('sample receipts are tied to the official bytes only, never a simulated authorization', async ({ page }) => {
  await page.goto('./verify-file.html');
  await openAdvanced(page);
  await page.locator('#verify-mode').selectOption('offline-archive');
  const result = page.locator('#demo-result');
  await page.locator('#demo-verify').click();
  const first: Receipt = JSON.parse((await download(result, 'JSON')).toString());
  expect(first.policy.mode).toBe('offline-archive');
  expect(first.dns.replies).toEqual([]);
  await page.locator('#tamper').click();
  await expect(result).toBeEmpty();
  await page.locator('#demo-verify').click();
  const changed: Receipt = JSON.parse((await download(result, 'JSON')).toString());
  expect(changed.file.sha512).not.toBe(first.file.sha512);
  expect(changed.verdict).toBe('Invalid');
  await page.locator('#sample').selectOption('fixture');
  await page.locator('#demo-verify').click();
  await expect(result).toContainText('Signature matches the test key');
  await expect(result.locator('.receipt')).toHaveCount(0);
});
