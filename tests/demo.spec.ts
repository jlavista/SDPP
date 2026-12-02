import { test, expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { AUTHENTIC_DATA, decode, encode, RECURSION_AVAILABLE, type Packet, type SoaAnswer } from '@leichtgewicht/dns-packet';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import vectors from '../fixtures/sdpp-test-vectors-00.json' with { type: 'json' };
import stamped from '../fixtures/sdpp-timestamp-example-00.json' with { type: 'json' };
import embedded from '../fixtures/sdpp-embedded-vectors-00.json' with { type: 'json' };

const p = vectors.positive;
const content = Buffer.from(p.content_hex, 'hex');
async function selectFiles(page: Page, data = content, text?: string) {
  await page.getByLabel('Content file', { exact: true }).setInputFiles({ name: 'file.txt', mimeType: 'application/octet-stream', buffer: data });
  if (text !== undefined) await page.getByLabel('Detached signature').setInputFiles({
    name: 'file.txt.sdpp', mimeType: 'application/octet-stream', buffer: Buffer.from(text),
  });
}
const outcome = (page: Page) => page.locator('#file-result');
const clickVerify = (page: Page) => page.getByRole('button', { name: 'Verify selected file' }).click();
async function openAdvanced(page: Page) {
  const details = page.locator('#advanced-options');
  if ((await details.getAttribute('open')) === null) await details.locator('summary').click();
}

test('inline tokens give an independent time only with a trusted TSA, never domain authorization', async ({ page }) => {
  const earlier: typeof stamped = JSON.parse(execFileSync('python', ['-c',
    'import json; from timestamp_fixture import public_example, GEN_TIME; print(json.dumps(public_example(GEN_TIME-30)))'],
    { encoding: 'utf8', env: { ...process.env, PYTHONPATH: resolve('python', 'tests') } }));
  let txt = p.dns_txt;
  await page.route(/^https:\/\//, async route => {
    const url = new URL(route.request().url());
    expect(url.origin + url.pathname).toBe('https://dns.google/dns-query');
    const q = decode(Buffer.from(url.searchParams.get('dns')!, 'base64'));
    expect(q.questions?.[0]).toMatchObject({ name: 'key1._sdpp.example.org', type: 'TXT' });
    await route.fulfill({ contentType: 'application/dns-message', headers: { 'Access-Control-Allow-Origin': '*' },
      body: Buffer.from(encode({ id: q.id, type: 'response', questions: q.questions, flags: AUTHENTIC_DATA | RECURSION_AVAILABLE,
        answers: [{ name: q.questions![0].name, type: 'TXT', class: 'IN', data: [txt] }] })) });
  });
  await page.goto('./verify-file.html');
  await page.locator('#sample').selectOption('stamped');
  await page.click('#demo-verify');
  await expect(page.locator('#demo-result')).toContainText('Signature existed by 2026-11-21T18:01:00');
  await expect(page.locator('#demo-result')).toContainText('Test fixture domain: example.org (simulated, not live).');
  await expect(page.locator('#demo-result')).not.toContainText('Signed by');
  await openAdvanced(page);
  await page.locator('#provider').selectOption('Google');
  await expect(page.locator('#provider-label')).toHaveText('Google');
  const line = `${p.record}; tst=${stamped.token_base64}`;
  await selectFiles(page, content, line + '\n');
  await clickVerify(page);
  await expect(outcome(page)).toContainText('Verified (DNSSEC)');
  await expect(outcome(page)).toContainText('Signed by example.org.');
  await expect(outcome(page)).toContainText('No trusted timestamp');
  await page.locator('#tsa-mode').selectOption('off');
  await clickVerify(page);
  await expect(outcome(page)).toContainText('Timestamp present, not checked');
  const root = (pem: string) => page.locator('#tsa-ca').setInputFiles({ name: 'roots.pem', mimeType: 'text/plain', buffer: Buffer.from(pem) });
  await root(earlier.tsa_root_pem);
  await expect(page.locator('#tsa-mode')).toHaveValue('custom');
  await clickVerify(page);
  await expect(outcome(page)).toContainText('No trusted timestamp');
  await root(stamped.tsa_root_pem + earlier.tsa_root_pem);
  await selectFiles(page, content, `${line}; tst=!; tst=${earlier.token_base64}\n`);
  await clickVerify(page);
  await expect(outcome(page)).toContainText('Signature existed by 2026-11-21T18:00:30');
  txt = 'v=SDPP1; k=ed25519; p=';
  await clickVerify(page);
  await expect(outcome(page).locator('strong')).toHaveText('Revoked');
  await expect(outcome(page)).toContainText('Revoked key for example.org.');
  await expect(outcome(page)).not.toContainText('Signed by');
  await expect(outcome(page)).toContainText('Signature existed by 2026-11-21T18:00:30');
  await selectFiles(page, Buffer.from('edited'), line + '\n');
  await clickVerify(page);
  await expect(outcome(page)).toContainText('Content digest mismatch');
  await expect(outcome(page)).toContainText('Claimed domain: example.org (not verified).');
  await expect(outcome(page)).not.toContainText('Signed by');
  await expect(outcome(page)).not.toContainText('Signature existed by');
  await expect(outcome(page)).toContainText('0 DNS key lookup(s); 0 publisher HTTPS lookup(s)');
});

test('guided verification, tampering, downloads, and vectors stay offline', async ({ page }) => {
  const outbound: string[] = [];
  page.on('request', req => { if (req.url().startsWith('https:')) outbound.push(req.url()); });
  await page.goto('./verify-file.html');
  await page.locator('#sample').selectOption('fixture');
  const result = page.locator('#demo-result');
  await page.getByRole('button', { name: 'Verify example' }).click();
  await expect(result).toContainText('Signature matches the test key');
  await expect(result).toContainText('Test fixture domain: example.org (simulated, not live).');
  await expect(result).not.toContainText('Signed by');
  await expect(result).not.toContainText('Verified (DNS');
  await page.getByRole('button', { name: 'Change one byte' }).click();
  await expect(result).toBeEmpty();
  await expect(page.locator('#sample-state')).toHaveText('One byte changed');
  await expect(page.locator('#sample-bytes mark')).toHaveText('I');
  await page.getByRole('button', { name: 'Verify example' }).click();
  await expect(result).toContainText('Invalid');
  await expect(result).toContainText('Claimed domain: example.org (not verified).');
  await expect(result).not.toContainText('Signed by');
  await expect(result).toContainText('0 fixture lookup(s); 0 network lookups');
  await page.getByRole('button', { name: 'Restore original' }).click();
  await expect(page.locator('#sample-state')).toHaveText('Original bytes');
  await expect(page.locator('#sample-bytes')).toHaveText('Hello, SDPP!');
  const download = page.waitForEvent('download');
  await page.getByRole('link', { name: '.sdpp signature' }).click();
  const file = await download;
  expect(file.suggestedFilename()).toBe('hello-sdpp.txt.sdpp');
  const stream = await file.createReadStream(), chunks = [];
  for await (const chunk of stream!) chunks.push(chunk);
  expect(Buffer.concat(chunks).toString()).toBe(p.record + '\n');
  await page.goto('./developers.html#implementers');
  await page.getByRole('button', { name: 'Run offline checks' }).click();
  await expect(page.locator('#vector-result')).toContainText(/(\d+)\/\1 offline checks passed/);
  await expect(page.locator('#vector-result')).toContainText('unsigned-wrong-https-key: expected Unable to verify; got Unable to verify');
  expect(outbound).toEqual([]);
});

test('verify-file.html shows the verifier first on mobile and legacy verify.html preserves hashes', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 700 });
  await page.goto('./verify-file.html#files');
  await expect(page.getByRole('heading', { name: 'Verify your file' })).toBeInViewport();
  await expect(page.getByLabel('Content file', { exact: true })).toBeInViewport();
  await expect(page.locator('#advanced-options')).not.toHaveAttribute('open', '');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);

  for (const [from, to] of [
    ['./verify.html', /\/verify-file\.html#files$/],
    ['./verify.html#demo', /\/verify-file\.html#demo$/],
    ['./verify.html#guide', /\/verify-file\.html#guide$/],
    ['./verify.html#implementers', /\/developers\.html#implementers$/],
  ] as const) {
    await page.goto(from);
    await expect(page, from).toHaveURL(to);
  }
});

test('desktop masthead stays on a single row at 1030px through 1440px', async ({ page, browserName }) => {
  test.skip(browserName !== 'chromium', 'Layout geometry check');
  for (const width of [1030, 1100, 1280, 1440]) {
    await page.setViewportSize({ width, height: 800 });
    for (const path of ['./', './verify-file.html']) {
      await page.goto(path);
      const metrics = await page.evaluate(() => {
        const header = document.querySelector('header.mast')!;
        const items = [...header.querySelectorAll('.brand, nav a, .launch')];
        const centers = items.map(el => {
          const r = el.getBoundingClientRect();
          return r.top + r.height / 2;
        });
        const spread = Math.max(...centers) - Math.min(...centers);
        return {
          height: header.getBoundingClientRect().height,
          spread,
          overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
        };
      });
      expect(metrics.overflow, `${path} @ ${width}px overflow`).toBe(false);
      expect(metrics.height, `${path} @ ${width}px header height`).toBeLessThan(90);
      expect(metrics.spread, `${path} @ ${width}px vertical alignment`).toBeLessThan(12);
    }
  }
});

test.describe('Reading guides without JavaScript', () => {
  test.use({ javaScriptEnabled: false, viewport: { width: 320, height: 700 } });

  test('the home page explains SDPP in plain language and leads to the signed sample', async ({ page }) => {
    await page.goto('./');
    await expect(page.getByRole('heading', { name: 'Check which domain signed a file, and whether it changed.', level: 1 })).toBeVisible();
    for (const name of [/SDPP in under 2 minutes/, /Files lose their origin/, /Three steps/, /What a check tells you/]) {
      await expect(page.getByRole('heading', { name, level: 2 })).toBeVisible();
    }
    const video = page.locator('#overview-video video');
    await expect(video).toBeVisible();
    for (const asset of ['media/sdpp-explainer.mp4', 'media/sdpp-explainer-poster.jpg', 'media/sdpp-explainer.vtt']) {
      const response = await page.request.head(new URL(asset, page.url()).href);
      expect(response.ok(), asset).toBe(true);
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
    for (const name of ['dispatch.txt', 'dispatch.txt.sdpp']) {
      const href = await page.getByRole('link', { name, exact: true }).getAttribute('href');
      const response = await page.request.get(new URL(href!, page.url()).href);
      expect((await response.body()).equals(readFileSync(`examples/${name}`)), name).toBe(true);
    }
    await page.getByRole('link', { name: 'Check the signed sample' }).click();
    await expect(page).toHaveURL(/\/verify-file\.html#demo$/);
    await expect(page.getByRole('heading', { name: 'Try a signed sample: change one byte' })).toBeInViewport();
  });

  test('the top-right Verify a file button opens the consolidated file-verification page', async ({ page }) => {
    await page.goto('./');
    await page.getByRole('banner').getByRole('link', { name: /Verify a file/ }).click();
    await expect(page).toHaveURL(/\/verify-file\.html$/);
    await expect(page.getByRole('heading', { name: 'Check which domain signed your file.', level: 1 })).toBeVisible();
    await expect(page.getByLabel('Content file', { exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Verify selected file' })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
  });

  test('legacy verify.html offers accessible no-JS fallback links without meta refresh', async ({ page }) => {
    await page.goto('./verify.html');
    await expect(page.locator('meta[http-equiv="refresh"]')).toHaveCount(0);
    await expect(page.getByRole('heading', { name: 'Verification tools have a single home.', level: 1 })).toBeVisible();
    await expect(page.locator('main').getByRole('link', { name: /Verify your file/ })).toHaveAttribute('href', './verify-file.html#files');
    await expect(page.locator('main').getByRole('link', { name: /Offline conformance checks/ })).toHaveAttribute('href', './developers.html#implementers');
  });

  test('How it works connects the publisher FAQ and the one-byte experiment', async ({ page }) => {
    const mainNav = page.getByRole('navigation', { name: 'Main', exact: true });
    await page.goto('./');
    await mainNav.getByRole('link', { name: 'How it works' }).click();
    await expect(page.getByRole('heading', { name: 'How SDPP works', level: 1 })).toBeVisible();
    await page.getByRole('navigation', { name: 'On this page' }).getByRole('link', { name: 'Try it yourself' }).click();
    await expect(page.getByRole('heading', { name: 'Try it yourself' })).toBeInViewport();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
    await page.getByRole('link', { name: 'publisher FAQ' }).click();
    await expect(page.getByRole('heading', { name: 'Publishing', exact: true })).toBeInViewport();
    await mainNav.getByRole('link', { name: 'How it works' }).click();
    await page.getByRole('link', { name: 'one-byte experiment' }).click();
    await expect(page.getByRole('heading', { name: 'Try a signed sample: change one byte' })).toBeInViewport();
  });

  test('a reader can find a topic, expand an answer, and return to the verifier', async ({ page }) => {
    await page.goto('./');
    await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'FAQ' }).click();
    await expect(page).toHaveURL(/\/faq\.html$/);
    await expect(page.getByRole('heading', { name: 'Frequently asked questions' })).toBeVisible();
    await page.getByRole('navigation', { name: 'FAQ topics' }).getByRole('link', { name: /Checking a file/ }).click();
    await expect(page.getByRole('heading', { name: 'Checking a file' })).toBeInViewport();
    await page.getByText('What do I do with a .sdpp file?', { exact: true }).press('Enter');
    const verifier = page.locator('main').getByRole('link', { name: 'file verifier', exact: true });
    await expect(verifier).toBeVisible();
    await verifier.click();
    await expect(page).toHaveURL(/\/verify-file\.html$/);
    await expect(page.getByRole('heading', { name: 'Check which domain signed your file.' })).toBeInViewport();
  });

  test('readers can navigate the main sections and footer guides cleanly', async ({ page }) => {
    const nav = page.getByRole('navigation', { name: 'Main', exact: true });
    const footerNav = page.getByRole('navigation', { name: 'Footer', exact: true });
    await page.goto('./');
    for (const [section, title] of [
      ['How it works', 'How SDPP works'],
      ['Publishers', 'Publish a signed file'],
      ['Developers', 'Build with SDPP'],
      ['Specifications', 'Specifications'],
      ['Downloads', 'Downloads'],
      ['FAQ', 'Frequently asked questions'],
    ]) {
      await nav.getByRole('link', { name: section, exact: true }).click();
      await page.waitForLoadState('load');
      await expect(nav.locator('a[aria-current="page"]')).toHaveText(section);
      await expect(page.getByRole('heading', { name: title, level: 1 })).toBeVisible();
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
    }
    await footerNav.getByRole('link', { name: 'Principles', exact: true }).click();
    await expect(page).toHaveURL(/\/principles\.html$/);
    await expect(page.locator('.primer-copy h2')).toHaveCount(8);
    await expect(page.getByRole('heading', { name: /8\. Keep the protocol open/ })).toBeVisible();
    await footerNav.getByRole('link', { name: 'History', exact: true }).click();
    await expect(page).toHaveURL(/\/history\.html$/);
    await expect(page.getByRole('heading', { name: /Met Object 326912/ })).toBeVisible();
    await expect(page.locator('img[src$="met-326912-stamp-seal.jpg"]')).toBeVisible();
    await footerNav.getByRole('link', { name: 'Publishers', exact: true }).click();
    await page.locator('main').getByRole('link', { name: 'Install the signer', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Install the signer' })).toBeInViewport();
    const archive = page.getByRole('link', { name: 'Download the Python CLI source archive' });
    const pending = page.waitForEvent('download');
    await archive.click();
    const download = await pending;
    expect(download.suggestedFilename()).toBe('sdpp-cli.tar');
    const downloaded = await download.path();
    expect(downloaded && readFileSync(downloaded).equals(readFileSync('public/downloads/sdpp-cli.tar'))).toBe(true);
    await footerNav.getByRole('link', { name: 'Reader guide', exact: true }).click();
    await page.locator('main').getByRole('link', { name: 'Open the file verifier' }).click();
    await expect(page.getByLabel('Content file', { exact: true })).toBeInViewport();
  });

  test('developers reach the draft text and download the same sources and vectors the site uses', async ({ page }) => {
    async function checkDownload(name: string, file: string) {
      const link = page.getByRole('link', { name, exact: true });
      const url = new URL((await link.getAttribute('href'))!, page.url());
      const response = await page.request.get(url.href);
      expect(response.ok(), name).toBe(true);
      expect((await response.body()).equals(readFileSync(file)), name).toBe(true);
    }
    await page.goto('./developers.html');
    await checkDownload('Cryptographic test vectors (JSON)', 'fixtures/sdpp-test-vectors-00.json');
    await checkDownload('DNS and HTTPS assurance cases (JSON)', 'fixtures/sdpp-dns-assurance-cases-00.json');
    await checkDownload('web/core.ts', 'web/core.ts');
    await page.getByRole('link', { name: 'canonical signing input' }).click();
    await expect(page.getByRole('heading', { name: 'Signing Input and Protected Content' })).toBeInViewport();
    await expect(page.getByRole('heading', { name: 'Reference Positive Test Vector' })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
    await checkDownload('Download the core draft (IETF Markdown)', 'public/drafts/draft-lavista-sdpp-04.md');
    await checkDownload('Download the PDF-binding draft (IETF Markdown)', 'public/drafts/draft-lavista-sdpp-pdf-00.md');
    await page.getByText('Read the full experimental PDF proposal', { exact: true }).click();
    await expect(page.getByRole('heading', { name: 'PDF Comment Block Grammar' })).toBeVisible();
  });
});

test('preflight failures never invoke a resolver; malformed is not unsigned', async ({ page }) => {
  const calls: string[] = [];
  await page.route(/^https:\/\//, route => { calls.push(route.request().url()); return route.abort(); });
  await page.goto('./verify-file.html');
  await selectFiles(page);
  await clickVerify(page);
  await expect(outcome(page)).toContainText('Unsigned');
  for (const [bytes, sidecar, expected] of [
    [content, '', 'Invalid detached framing'],
    [content, p.record + '\r\n', 'Invalid detached framing'],
    [Buffer.from('different'), p.record + '\n', 'Content digest mismatch'],
    [content, 'v=2; a=unknown\n', 'Unsupported SDPP version'],
    [content, p.record.replace('ed25519-sha256', 'future-alg') + '\n', 'Malformed SDPP record'],
    [content, p.record.replace('example.org', 'xn--a.org') + '\n', 'Invalid IDNA domain'],
    [content, p.record.replace(`; p=${p.public_key_base64}`, '') + '\n', 'Malformed SDPP record'],
    [content, p.record.replace('1795284000', '1795284001') + '\n', 'Signature does not match the enclosed key'],
    [content, ('v=2; ').padEnd(32768, 'x') + '\n', 'Unsupported SDPP version'],
    [content, ('v=2; ').padEnd(32769, 'x') + '\n', 'Invalid detached framing'],
    [content, p.record + '; tst=!; b=extra\n', 'Malformed SDPP record'],
  ] as const) {
    await selectFiles(page, bytes, sidecar);
    await clickVerify(page);
    await expect(outcome(page)).toContainText(expected);
    await expect(outcome(page)).not.toContainText('Signed by');
    await expect(outcome(page)).toContainText('0 DNS key lookup(s); 0 publisher HTTPS lookup(s)');
  }
  expect(calls).toEqual([]);
});

test('dedicated verify-file page validates files locally and handles preflight failures without network calls', async ({ page }) => {
  const calls: string[] = [];
  await page.route(/^https:\/\//, route => { calls.push(route.request().url()); return route.abort(); });
  await page.goto('./');
  await page.getByRole('banner').getByRole('link', { name: /Verify a file/ }).click();
  await expect(page).toHaveURL(/\/verify-file\.html$/);
  await selectFiles(page);
  await clickVerify(page);
  await expect(outcome(page)).toContainText('Unsigned');
  await selectFiles(page, Buffer.from('tampered'), p.record + '\n');
  await clickVerify(page);
  await expect(outcome(page)).toContainText('Content digest mismatch');
  await expect(outcome(page)).toContainText('Claimed domain: example.org (not verified).');
  await expect(outcome(page)).not.toContainText('Signed by');
  await expect(outcome(page)).toContainText('No network lookup performed.');
  await expect(outcome(page)).toContainText('0 DNS key lookup(s); 0 publisher HTTPS lookup(s)');
  expect(calls).toEqual([]);
});

test('live wire paths: authenticated TXT or proven unsigned delegation with one publisher confirmation', async ({ page, browserName }) => {
  const sample: { content: string; record: string; txt: string; body: string; proofs: Record<string, [string, string]> } =
    JSON.parse(execFileSync('python', [resolve('python', 'tests', 'wire_fixture.py')],
      { encoding: 'utf8', env: { ...process.env, PYTHONPATH: resolve('python') } }));
  const requests: string[] = [];
  let mode = 'secure';
  const soa = (name: string): SoaAnswer => ({ name, type: 'SOA', class: 'IN',
    data: { mname: 'ns.example.org', rname: 'hostmaster.example.org', serial: 1 } });
  const ede = { type: 'OPT', name: '.', udpPayloadSize: 1232, options: [{ code: 15, data: new Uint8Array(2) }] } as unknown as NonNullable<Packet['additionals']>[number];
  await page.route(/^https:\/\//, async route => {
    const request = route.request(), url = new URL(request.url());
    expect(request.method()).toBe('GET');
    expect(request.postData()).toBeNull();
    expect(request.headers().referer).toBeUndefined();
    expect(request.headers().cookie).toBeUndefined();
    if (url.href === p.https_url) {
      requests.push('publisher');
      if (mode === 'https-error') return route.abort();
      if (mode === 'redirect') return route.fulfill({ status: 302, headers: { Location: 'https://other.example/key', 'Access-Control-Allow-Origin': '*' } });
      return route.fulfill({ status: mode === 'missing-https' ? 404 : 200, contentType: mode === 'wrong-type' ? 'text/html' : 'text/plain',
        headers: { 'Access-Control-Allow-Origin': '*' },
        body: mode === 'wrong-key' ? p.https_body : mode === 'oversize' ? sample.body + 'x' : sample.body });
    }
    expect(url.origin + url.pathname).toBe('https://dns.google/dns-query');
    expect([...url.searchParams.keys()]).toEqual(['dns']);
    const query = decode(Buffer.from(url.searchParams.get('dns')!, 'base64url'));
    expect(query.questions).toHaveLength(1);
    expect(query.flag_cd).toBeFalsy();
    expect(query.additionals?.[0]).toMatchObject({ type: 'OPT', flag_do: true });
    const { name, type } = query.questions![0];
    requests.push(`${type} ${name}`);
    let response: Packet = { id: query.id, type: 'response', questions: query.questions, flags: RECURSION_AVAILABLE };
    if (type === 'TXT') {
      expect(name + '.').toBe(p.dns_owner);
      if (mode === 'dns-error') return route.abort();
      if (mode === 'bogus') response.flags! |= 2; // SERVFAIL, as returned by validating resolvers.
      if (mode === 'secure') {
        response.flags! |= AUTHENTIC_DATA;
        response.answers = [{ name, type: 'CNAME', class: 'IN', data: 'key.example.org' },
          { name: 'key.example.org', type, class: 'IN', data: [sample.txt.slice(0, 7), sample.txt.slice(7)] }];
      } else {
        const txt = mode === 'revoked' ? 'v=SDPP1; k=ed25519; p=' : mode === 'dns-mismatch' ? p.dns_txt : sample.txt;
        response.answers = [{ name: mode === 'unrelated' ? 'other.example.org' : name, type, class: 'IN', data: [txt] }];
      }
    } else if (type === 'SOA' && name + '.' === p.dns_owner) {
      response.authorities = [soa('example.org')];
    } else if (mode.startsWith('optout') && ((type === 'DS' && name === 'example.org') || (type === 'DNSKEY' && name === 'org'))) {
      const proof = sample.proofs[mode === 'optout-rsa' ? '8' : '13'];
      response = decode(Buffer.from(proof[type === 'DS' ? 0 : 1], 'base64'));
      if (mode === 'optout-no-ad' && type === 'DNSKEY') response.flags! &= ~AUTHENTIC_DATA;
      if (mode === 'optout-bad-signature') {
        for (const rr of response.authorities ?? []) if (rr.type === 'RRSIG') rr.data.signature.fill(0);
      }
    } else if (type === 'DS' && name === 'example.org') {
      if (mode !== 'unknown') { response.flags! |= AUTHENTIC_DATA; response.authorities = [soa('org')]; }
    } else if (type === 'SOA' && name === 'example.org') {
      response.answers = [soa('example.org')];
    } else throw new Error(`Unexpected DNS query: ${type} ${name}`);
    // Quad9 marks a cached DS denial with informational EDE 29; a stale answer (EDE 3) must still fail.
    const edeCode = mode === 'synthesized' && type === 'DS' ? 29 : mode === 'stale' && type === 'TXT' ? 3 : 0;
    if (edeCode) response.additionals = [ede];
    const body = Buffer.from(encode(response));
    // dns-packet encodes generic option data as zeros, so write the EDE INFO-CODE: the message's last two bytes.
    if (edeCode) body.writeUInt16BE(edeCode, body.length - 2);
    await route.fulfill({ contentType: 'application/dns-message', headers: { 'Access-Control-Allow-Origin': '*' }, body });
  });
  await page.goto('./verify-file.html');
  await openAdvanced(page);
  await page.getByLabel('Trusted DNS-over-HTTPS resolver').selectOption('Google');
  await selectFiles(page, Buffer.from(sample.content, 'base64'), `v=2; ignored\n${sample.record}\n${sample.record}\n`);
  expect(requests).toEqual([]);
  const scenarios: [string, string, boolean][] = [
    ['secure', 'Verified (DNSSEC)', false], ['unsigned', 'Verified (DNS + HTTPS)', true],
    ['synthesized', 'Verified (DNS + HTTPS)', true], ['stale', 'Unable to verify', false],
    ['optout-ecdsa', 'Verified (DNS + HTTPS)', true], ['optout-rsa', 'Verified (DNS + HTTPS)', true],
    ['optout-bad-signature', 'Unable to verify', false], ['optout-no-ad', 'Unable to verify', false],
    ['unknown', 'Unable to verify', false], ['bogus', 'Unable to verify', false],
    ['unrelated', 'Unable to verify', false], ['revoked', 'Revoked', false], ['dns-mismatch', 'Unable to verify', false],
    ['dns-error', 'Unable to verify', false], ['missing-https', 'Unable to verify', true],
    ['wrong-key', 'Unable to verify', true], ['wrong-type', 'Unable to verify', true],
    ['oversize', 'Unable to verify', true], ['https-error', 'Unable to verify', true],
  ];
  // Only Chromium supports fulfilling a routed request with a redirect in Playwright.
  if (browserName === 'chromium') scenarios.push(['redirect', 'Unable to verify', true]);
  for (const [scenario, expected, publisher] of scenarios) {
    mode = scenario;
    requests.length = 0;
    await clickVerify(page);
    await expect(outcome(page).locator('strong'), mode).toHaveText(['Unable to verify', expected, expected]);
    if (expected.startsWith('Verified')) {
      await expect(outcome(page), mode).toContainText('Signed by example.org.');
    } else if (expected === 'Revoked') {
      await expect(outcome(page), mode).toContainText('Revoked key for example.org.');
      await expect(outcome(page), mode).not.toContainText('Signed by');
    } else {
      await expect(outcome(page), mode).toContainText('Claimed domain: example.org (not verified).');
      await expect(outcome(page), mode).not.toContainText('Signed by');
    }
    expect(requests.filter(v => v.startsWith('TXT ')), mode).toEqual(['TXT key1._sdpp.example.org']);
    expect(requests.filter(v => v === 'publisher'), mode).toHaveLength(publisher ? 1 : 0);
    if (mode === 'secure') expect(requests).toHaveLength(1);
    if (publisher) expect(requests.at(-1)).toBe('publisher');
  }
});

test('domain setup checker validates syntax offline and diagnoses DNSSEC, unsigned HTTPS, revocation, and NXDOMAIN', async ({ page }) => {
  const sample: { txt: string; body: string } =
    JSON.parse(execFileSync('python', [resolve('python', 'tests', 'wire_fixture.py')],
      { encoding: 'utf8', env: { ...process.env, PYTHONPATH: resolve('python') } }));
  const requests: string[] = [];
  let mode = 'secure';
  const soa = (name: string): SoaAnswer => ({ name, type: 'SOA', class: 'IN',
    data: { mname: 'ns.example.org', rname: 'hostmaster.example.org', serial: 1 } });

  await page.route(/^https:\/\//, async route => {
    const url = new URL(route.request().url());
    if (url.href === p.https_url) {
      requests.push('publisher');
      if (mode === 'missing-https') return route.fulfill({ status: 404, contentType: 'text/plain', headers: { 'Access-Control-Allow-Origin': '*' }, body: 'Not found' });
      if (mode === 'wrong-type') return route.fulfill({ status: 200, contentType: 'text/html', headers: { 'Access-Control-Allow-Origin': '*' }, body: sample.body });
      if (mode === 'oversize-txt') return route.fulfill({ status: 200, contentType: 'text/plain', headers: { 'Access-Control-Allow-Origin': '*' }, body: sample.txt });
      if (mode === 'wrong-key') return route.fulfill({ status: 200, contentType: 'text/plain', headers: { 'Access-Control-Allow-Origin': '*' }, body: p.https_body });
      return route.fulfill({ status: 200, contentType: 'text/plain', headers: { 'Access-Control-Allow-Origin': '*' }, body: sample.body });
    }
    const query = decode(Buffer.from(url.searchParams.get('dns')!, 'base64url'));
    const { name, type } = query.questions![0];
    requests.push(`${type} ${name}`);
    const response: Packet = { id: query.id, type: 'response', questions: query.questions, flags: RECURSION_AVAILABLE };
    if (type === 'TXT') {
      if (mode === 'nxdomain') {
        response.flags! |= 3; // NXDOMAIN
        response.authorities = [soa('example.org')];
      } else if (mode === 'secure') {
        response.flags! |= AUTHENTIC_DATA;
        response.answers = [{ name, type, class: 'IN', data: [sample.txt] }];
      } else {
        const txt = mode === 'revoked' || mode === 'indeterminate-revoked' ? 'v=SDPP1; k=ed25519; p=' : sample.txt;
        response.answers = [{ name, type, class: 'IN', data: [txt] }];
      }
    } else if (type === 'SOA' && name + '.' === p.dns_owner) {
      if (mode === 'nxdomain') response.flags! |= 3;
      response.authorities = [soa('example.org')];
    } else if (type === 'DS' && name === 'example.org') {
      if (!mode.startsWith('indeterminate')) { response.flags! |= AUTHENTIC_DATA; response.authorities = [soa('org')]; }
    } else if (type === 'SOA' && name === 'example.org') {
      response.answers = [soa('example.org')];
    }
    await route.fulfill({ contentType: 'application/dns-message', headers: { 'Access-Control-Allow-Origin': '*' }, body: Buffer.from(encode(response)) });
  });

  await page.goto('./publishers.html');
  await page.getByRole('link', { name: /check your domain/ }).click();
  await expect(page).toHaveURL(/\/check-domain\.html$/);
  await expect(page.getByRole('heading', { name: 'Check your domain’s SDPP setup.' })).toBeVisible();

  // Preflight blocks malformed and local hostnames without hitting the network
  await page.getByLabel('Signing domain').fill('localhost');
  await page.getByLabel('Key selector').fill('demo1');
  await page.getByRole('button', { name: 'Check domain setup' }).click();
  const res = page.locator('#domain-result');
  await expect(res).toContainText('Invalid signing domain or selector');
  await page.getByLabel('Signing domain').fill('printer.local');
  await page.getByRole('button', { name: 'Check domain setup' }).click();
  await expect(res).toContainText('public DNS domain');
  expect(requests).toEqual([]);

  await page.getByLabel('Signing domain').fill('example.org');
  await page.getByLabel('Key selector').fill('key1');

  // 1. DNSSEC ready without contacting HTTPS
  mode = 'secure';
  await page.getByRole('button', { name: 'Check domain setup' }).click();
  await expect(res).toContainText('Ready (DNSSEC)');
  expect(requests.filter(r => r === 'publisher')).toHaveLength(0);

  // 2. The checker has no opt-in HTTPS probe: DNSSEC setups never need a publisher file
  await expect(page.getByRole('checkbox')).toHaveCount(0);

  // 3. Confirmed unsigned delegation + valid HTTPS
  mode = 'unsigned';
  requests.length = 0;
  await page.getByRole('button', { name: 'Check domain setup' }).click();
  await expect(res).toContainText('Ready (DNS + HTTPS)');
  expect(requests.filter(r => r === 'publisher')).toHaveLength(1);

  // 4. Diagnostic failures
  for (const [scenario, expected] of [
    ['missing-https', 'Server returned HTTP 404'],
    ['wrong-type', 'Content-Type was text/html'],
    ['oversize-txt', 'contains a full DNS TXT record'],
    ['wrong-key', 'does not match the DNS TXT public key'],
    ['nxdomain', 'NXDOMAIN'],
    ['revoked', 'Revoked selector'],
    ['indeterminate', 'DNSSEC indeterminate'],
  ] as const) {
    mode = scenario;
    await page.getByRole('button', { name: 'Check domain setup' }).click();
    await expect(res, scenario).toContainText(expected);
  }

  // 5. Indeterminate DNSSEC stops like the verifier: no publisher request, and an empty p= is not called a revocation
  for (const scenario of ['indeterminate', 'indeterminate-revoked']) {
    mode = scenario;
    requests.length = 0;
    await page.getByRole('button', { name: 'Check domain setup' }).click();
    await expect(res.locator('strong').first(), scenario).toHaveText('DNSSEC indeterminate');
    await expect(res, scenario).not.toContainText('Revoked selector');
    expect(requests.filter(r => r === 'publisher'), scenario).toHaveLength(0);
  }

  await page.setViewportSize({ width: 320, height: 700 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
});

test('browser signer generates keys, DNS/server configs, signs files offline with Python parity, and appends co-signatures', async ({ page }) => {
  const calls: string[] = [];
  await page.route(/^https:\/\//, route => { calls.push(route.request().url()); return route.abort(); });
  await page.goto('./publishers.html');
  await page.locator('main').getByRole('link', { name: 'Key & DNS setup', exact: true }).click();
  await expect(page).toHaveURL(/\/sign\.html$/);

  await page.getByLabel('Signing domain').fill('acme.example.org');
  await page.getByLabel('Key selector').fill('press1');
  await page.getByRole('button', { name: 'Generate Ed25519 key pair' }).click();

  const pubKey = (await page.getByLabel('Public key (44-char Base64 Ed25519)').inputValue()).trim();
  expect(pubKey).toMatch(/^[A-Za-z0-9+/]{43}=$/);
  await expect(page.locator('#dns-owner-full')).toHaveText('press1._sdpp.acme.example.org');
  await expect(page.locator('#dns-owner-short')).toBeHidden();
  await page.getByLabel(/Zone your DNS provider appends/).fill('example.org');
  await expect(page.locator('#dns-owner-short')).toHaveText('press1._sdpp.acme');
  // Multi-label public suffixes and delegated zones need the zone, not a two-label guess
  await page.getByLabel('Signing domain').fill('press.example.co.uk');
  await page.getByLabel(/Zone your DNS provider appends/).fill('example.co.uk');
  await expect(page.locator('#dns-owner-short')).toHaveText('press1._sdpp.press');
  await page.getByLabel(/Zone your DNS provider appends/).fill('other.example');
  await expect(page.locator('#dns-owner-short')).toBeHidden();
  await expect(page.locator('#dns-zone-note')).toContainText('is not inside the zone');
  await page.getByLabel('Signing domain').fill('acme.example.org');
  await page.getByLabel(/Zone your DNS provider appends/).fill('');
  await expect(page.locator('#dns-txt-value')).toHaveText(`v=SDPP1; k=ed25519; p=${pubKey}`);
  await expect(page.locator('#server-snippet')).toContainText('location = /.well-known/sdpp/press1.txt');
  await page.getByLabel('Web server / CDN snippet').selectOption('cloudflare-pages');
  await expect(page.locator('#server-snippet')).toContainText('Access-Control-Allow-Origin: *');

  // Download generated PKCS#8 PEM so we can test importing it back and Python interoperability
  const pemPending = page.waitForEvent('download');
  await page.locator('#download-priv-pem').click();
  const pemPath = await (await pemPending).path();
  const pemBytes = readFileSync(pemPath!);

  // Sign a payload with optional source URL
  const payload = Buffer.from('Acme Q4 revenue report\n', 'utf8');
  await page.getByLabel(/File to sign/).setInputFiles({ name: 'report.txt', mimeType: 'text/plain', buffer: payload });
  await page.getByLabel(/Optional canonical HTTPS source URL/).fill('https://acme.example.org/report.txt');
  await page.getByRole('button', { name: 'Sign file', exact: true }).click();

  const recordLine = (await page.locator('#generated-record').innerText()).trim();
  expect(recordLine).toContain('; d=acme.example.org; s=press1;');
  expect(recordLine).toContain('; u=');

  // Verify Python reference core parses and strictly verifies the browser-generated sidecar and PEM
  execFileSync('python', ['-c', `
import base64, hashlib, json, sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sdpp.core import b64, message, parse, strict_verify

x = json.load(sys.stdin)
pem_key = serialization.load_pem_private_key(base64.b64decode(x['pem']), password=None)
assert isinstance(pem_key, Ed25519PrivateKey)
assert b64(pem_key.public_key().public_bytes_raw()) == x['pub']
rec = parse(x['line'])
assert rec.digest == hashlib.sha256(base64.b64decode(x['payload'])).digest()
assert strict_verify(rec.public_key, rec.signature, message(rec.unsigned))
`, ], {
    input: JSON.stringify({ pem: pemBytes.toString('base64'), pub: pubKey, line: recordLine, payload: payload.toString('base64') }),
    env: { ...process.env, PYTHONPATH: resolve('python') },
  });

  // Reload cleanly, import the PEM file, and append a second signature to an existing sidecar
  await page.reload();
  await page.getByLabel('Signing domain').fill('partner.example.org');
  await page.getByLabel('Key selector').fill('audit1');
  await page.getByLabel(/Or load an existing private key/).setInputFiles({ name: 'press1-private.pem', mimeType: 'application/x-pem-file', buffer: pemBytes });
  await expect(page.locator('#key-status')).toContainText('Private key loaded');
  expect((await page.getByLabel('Public key (44-char Base64 Ed25519)').inputValue()).trim()).toBe(pubKey);

  await page.getByLabel(/File to sign/).setInputFiles({ name: 'report.txt', mimeType: 'text/plain', buffer: payload });
  await page.getByLabel(/Optional existing .sdpp sidecar/).setInputFiles({ name: 'report.txt.sdpp', mimeType: 'text/plain', buffer: Buffer.from(recordLine + '\n') });
  await page.getByRole('button', { name: 'Sign file', exact: true }).click();
  await expect(page.locator('#sign-result')).toContainText('Appended signature record');
  const twoLines = (await page.locator('#generated-record').innerText()).trim().split('\n');
  expect(twoLines).toHaveLength(2);
  expect(twoLines[1]).toContain('; d=partner.example.org; s=audit1;');

  await page.setViewportSize({ width: 320, height: 700 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
  expect(calls).toEqual([]);
});

test('key rotation helper plans rotations, catches selector collisions, builds revocation records, and checks live DNS', async ({ page }) => {
  const sample: { txt: string } =
    JSON.parse(execFileSync('python', [resolve('python', 'tests', 'wire_fixture.py')],
      { encoding: 'utf8', env: { ...process.env, PYTHONPATH: resolve('python') } }));
  const soa = (name: string): SoaAnswer => ({ name, type: 'SOA', class: 'IN',
    data: { mname: 'ns.example.org', rname: 'hostmaster.example.org', serial: 1 } });

  await page.route(/^https:\/\//, async route => {
    const url = new URL(route.request().url());
    const query = decode(Buffer.from(url.searchParams.get('dns')!, 'base64url'));
    const { name, type } = query.questions![0];
    const response: Packet = { id: query.id, type: 'response', questions: query.questions, flags: RECURSION_AVAILABLE };
    if (type === 'TXT' && name === 'key1._sdpp.example.org') {
      response.flags! |= AUTHENTIC_DATA;
      response.answers = [{ name, type, class: 'IN', data: [sample.txt] }];
    } else if (type === 'TXT' && name === 'key2._sdpp.example.org') {
      response.flags! |= 3 | AUTHENTIC_DATA;
      response.authorities = [soa('example.org')];
    } else if (type === 'TXT' && name === 'indet1._sdpp.example.org') {
      response.answers = [{ name, type, class: 'IN', data: [sample.txt] }];
    } else if (type === 'TXT' && name === 'indet2._sdpp.example.org') {
      response.answers = [{ name, type, class: 'IN', data: ['v=SDPP1; k=ed25519; p='] }];
    } else if (type === 'SOA' && name.endsWith('._sdpp.example.org')) {
      response.authorities = [soa('example.org')];
    } else if (type === 'SOA' && name === 'example.org') {
      response.answers = [soa('example.org')];
    }
    await route.fulfill({ contentType: 'application/dns-message', headers: { 'Access-Control-Allow-Origin': '*' }, body: Buffer.from(encode(response)) });
  });

  await page.goto('./rotate.html');
  await page.getByLabel('Signing domain').fill('example.org');
  await page.getByLabel('Current selector').fill('key1');
  await page.getByLabel('New selector').fill('key1');
  await expect(page.locator('#plan-output')).toContainText('Selector collision');

  await page.getByLabel('New selector').fill('key2');
  await expect(page.locator('#plan-output')).toContainText('Planned rotation: "key1" → "key2"');

  await page.getByRole('button', { name: 'Check selectors in live DNS' }).click();
  await expect(page.locator('#live-status')).toContainText('Active key published');
  await expect(page.locator('#live-status')).toContainText('Not published (NXDOMAIN)');

  // Indeterminate DNSSEC must never be reported as Active or Revoked
  await page.getByLabel('Current selector').fill('indet1');
  await page.getByLabel('New selector').fill('indet2');
  await page.getByRole('button', { name: 'Check selectors in live DNS' }).click();
  await expect(page.locator('#live-status')).toContainText('DNSSEC indeterminate');
  await expect(page.locator('#live-status')).not.toContainText('Active key published');
  await expect(page.locator('#live-status')).not.toContainText('Revoked (empty p=)');

  await page.getByLabel(/Emergency revocation/).check();
  await expect(page.locator('#plan-output')).toContainText('v=SDPP1; k=ed25519; p=');

  await page.setViewportSize({ width: 320, height: 700 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
});

test('developers page includes Python, Node.js, Go, and Rust signing snippets without JavaScript', async ({ browser }) => {
  const ctx = await browser.newContext({ javaScriptEnabled: false });
  const page = await ctx.newPage();
  await page.goto('./developers.html');
  await page.getByRole('link', { name: 'Multi-language snippets' }).click();
  await expect(page.getByRole('heading', { name: 'Multi-language snippets' })).toBeInViewport();
  for (const lang of ['Python', 'Node.js', 'Go', 'Rust']) {
    await expect(page.getByRole('heading', { name: new RegExp(`^${lang}`) })).toBeVisible();
  }
  await ctx.close();
});



const fileName: Record<string, string> = {
  png: 'photo.png', jpeg: 'photo.jpg', webp: 'photo.webp', gif: 'anim.gif',
  pdf: 'release.pdf', mov: 'clip.mov', mp4: 'clip.mp4', webm: 'clip.webm', mp3: 'tone.mp3',
  docx: 'memo.docx', xlsx: 'sheet.xlsx', pptx: 'deck.pptx',
  html: 'page.html', js: 'app.js', css: 'styles.css', json: 'data.json',
};

async function secureDns(page: Page, lookups: string[]) {
  await page.route(/^https:\/\//, async route => {
    const url = new URL(route.request().url());
    const query = decode(Buffer.from(url.searchParams.get('dns')!, 'base64url'));
    const { name, type } = query.questions![0];
    lookups.push(`${type} ${name}`);
    const response: Packet = { id: query.id, type: 'response', questions: query.questions, flags: RECURSION_AVAILABLE | AUTHENTIC_DATA };
    if (type === 'TXT' && name === 'key1._sdpp.example.org') response.answers = [{ name, type, class: 'IN', data: [p.dns_txt] }];
    await route.fulfill({ contentType: 'application/dns-message', headers: { 'Access-Control-Allow-Origin': '*' }, body: Buffer.from(encode(response)) });
  });
}

test('embedded signatures across all 16 formats verify without a .sdpp file; edits fail offline', async ({ page }) => {
  test.setTimeout(90_000);
  const lookups: string[] = [];
  await secureDns(page, lookups);
  await page.goto('./verify-file.html');
  expect(embedded.cases).toHaveLength(16);
  for (const c of embedded.cases) {
    const signed = Buffer.from(c.signed_base64, 'base64');
    // Signed files self-identify even if renamed without an extension.
    await page.getByLabel('Content file', { exact: true }).setInputFiles({ name: 'downloaded.bin', mimeType: 'application/octet-stream', buffer: signed });
    await clickVerify(page);
    await expect(outcome(page).locator('strong'), c.binding).toHaveText(['Verified (DNSSEC)']);
    await expect(outcome(page), c.binding).toContainText(
      /embedded in the (PNG|JPEG|WebP|GIF|PDF|MOV|MP4|WebM|MP3|DOCX|XLSX|PPTX|HTML|JavaScript|CSS|JSON) file/,
    );

    lookups.length = 0;
    const tampered = Buffer.from(signed);
    const at = Math.max(0, signed.length - 48);
    tampered[at] ^= 1;
    await page.getByLabel('Content file', { exact: true }).setInputFiles({ name: fileName[c.binding], mimeType: 'application/octet-stream', buffer: tampered });
    await clickVerify(page);
    await expect(outcome(page).locator('strong').first(), c.binding).toHaveText('Invalid');
    expect(lookups, c.binding).toEqual([]);

    await page.getByLabel('Content file', { exact: true }).setInputFiles({
      name: fileName[c.binding], mimeType: 'application/octet-stream', buffer: Buffer.from(c.unsigned_base64, 'base64'),
    });
    await clickVerify(page);
    await expect(outcome(page), c.binding).toContainText('Unsigned');
  }
});

test('embedded PNG, PDF, DOCX and JSON signatures carry RFC 3161 timestamps verified in the browser', async ({ page }) => {
  const built: { root: string; png: string; pdf: string; docx: string; json: string } = JSON.parse(execFileSync('python', ['-c', `
import base64, json, sys
from pathlib import Path
from sdpp import core, embed, timestamps
from timestamp_fixture import GEN_TIME, issue_chain
root, reply = issue_chain()
cases = {c["binding"]: base64.b64decode(c["signed_base64"]) for c in json.loads(Path("fixtures/sdpp-embedded-vectors-00.json").read_bytes())["cases"]}
out = {"root": root.decode()}
for fmt in ("png", "pdf", "docx", "json"):
    found = embed.extract(cases[fmt])
    line = core.split_sidecar(found.payload)[0]
    rec = core.parse(line.decode())
    tsq = timestamps.request(rec.signature)
    tok = timestamps.response_token(reply(tsq, GEN_TIME), tsq, rec.signature)
    stamped = embed.detect(cases[fmt]).insert(found.content, line + b"; tst=" + core.b64(tok).encode() + b"\\n")
    out[fmt] = base64.b64encode(stamped).decode()
print(json.dumps(out))
`], { encoding: 'utf8', env: { ...process.env, PYTHONPATH: [resolve('python'), resolve('python', 'tests')].join(delimiter) } }));
  const lookups: string[] = [];
  await secureDns(page, lookups);
  await page.goto('./verify-file.html');
  const items = [
    ['png', 'photo.png', 'PNG', built.png],
    ['pdf', 'release.pdf', 'PDF', built.pdf],
    ['docx', 'memo.docx', 'DOCX', built.docx],
    ['json', 'data.json', 'JSON', built.json],
  ] as const;
  for (const [fmt, name, label, b64] of items) {
    await page.getByLabel('Content file', { exact: true }).setInputFiles({
      name, mimeType: 'application/octet-stream', buffer: Buffer.from(b64, 'base64'),
    });
    await expect(page.locator('#content-meta'), fmt).toContainText(`Embedded ${label} signature + timestamp found`);
    await clickVerify(page);
    await expect(outcome(page).locator('strong'), fmt).toHaveText(['Verified (DNSSEC)']);
    await expect(outcome(page), fmt).toContainText('No trusted timestamp');
  }
  await openAdvanced(page);
  await page.locator('#tsa-mode').selectOption('off');
  await clickVerify(page);
  await expect(outcome(page)).toContainText('Timestamp present, not checked');
  await page.locator('#tsa-ca').setInputFiles({ name: 'tsa-roots.pem', mimeType: 'text/plain', buffer: Buffer.from(built.root) });
  for (const [fmt, name, , b64] of items) {
    await page.getByLabel('Content file', { exact: true }).setInputFiles({
      name, mimeType: 'application/octet-stream', buffer: Buffer.from(b64, 'base64'),
    });
    await clickVerify(page);
    await expect(outcome(page).locator('strong'), fmt).toHaveText(['Verified (DNSSEC)']);
    await expect(outcome(page), fmt).toContainText('Signature existed by 2026-11-21T18:01:00Z');
  }
  await page.locator('#content-clear').click();
  await expect(page.locator('#content-chip')).toBeHidden();
  await expect(outcome(page)).toBeEmpty();
});

test('dropping a file and .sdpp sidecar together onto the dropzone pairs both automatically', async ({ page }) => {
  const lookups: string[] = [];
  await secureDns(page, lookups);
  await page.goto('./verify-file.html');
  await page.evaluate(({ contentB64, record }) => {
    const raw = Uint8Array.from(atob(contentB64), c => c.charCodeAt(0));
    const dt = new DataTransfer();
    dt.items.add(new File([raw], 'report.txt', { type: 'text/plain' }));
    dt.items.add(new File([record + '\n'], 'report.txt.sdpp', { type: 'text/plain' }));
    document.getElementById('dropzone')!.dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: dt }));
  }, { contentB64: content.toString('base64'), record: p.record });
  await expect(page.locator('#content-name')).toHaveText('report.txt');
  await expect(page.locator('#content-meta')).toContainText('With report.txt.sdpp');
  await clickVerify(page);
  await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNSSEC)']);
  await expect(outcome(page)).toContainText('Signed by example.org.');
  await expect(outcome(page)).toContainText('No independent timestamp supplied.');
});

test('the simple signer signs with a passphrase-protected sdpp keygen key: 1 file when embedded, 2 when detached', async ({ page }) => {
  test.setTimeout(60_000);
  const calls: string[] = [];
  await page.route(/^https:\/\//, route => { calls.push(route.request().url()); return route.abort(); });
  const pem = execFileSync('python', ['-c', `
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("${p.seed_hex}"))
sys.stdout.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
    serialization.BestAvailableEncryption(b"correct horse")).decode())`], { encoding: 'utf8' });
  expect(pem).toContain('BEGIN ENCRYPTED PRIVATE KEY');
  await page.goto('./sign-file.html');
  const pdfCase = embedded.cases.find(c => c.binding === 'pdf')!;
  await page.getByLabel('Choose or drop a file').setInputFiles({ name: 'report.pdf', mimeType: 'application/pdf', buffer: Buffer.from(pdfCase.unsigned_base64, 'base64') });
  await expect(page.locator('#sign-content-meta')).toContainText('PDF: signature goes inside the file');
  await page.getByLabel(/Key file/).setInputFiles({ name: 'press1.pem', mimeType: 'application/x-pem-file', buffer: Buffer.from(pem) });
  await expect(page.getByLabel('Key passphrase')).toBeVisible();
  await expect(page.getByLabel('Key selector')).toHaveValue('press1');
  await page.getByLabel('Domain', { exact: true }).fill('example.org');

  await page.getByLabel('Key passphrase').fill('wrong');
  await page.getByRole('button', { name: 'Sign file' }).click();
  await expect(page.locator('#simple-sign-result')).toContainText('Wrong passphrase');

  await page.getByLabel('Key passphrase').fill('correct horse');
  await page.getByRole('button', { name: 'Sign file' }).click();
  await expect(page.locator('#simple-sign-result')).toContainText('Your file is ready (1 file)');
  await expect(page.locator('#simple-sign-result a[download]')).toHaveCount(1);
  const [pdfDl] = await Promise.all([page.waitForEvent('download'), page.locator('#download-signed').click()]);
  expect(pdfDl.suggestedFilename()).toBe('report-signed.pdf');
  const signedPdf = readFileSync((await pdfDl.path())!).toString('base64');

  await page.getByLabel('Choose or drop a file').setInputFiles({ name: 'notes.txt', mimeType: 'text/plain', buffer: content });
  await expect(page.locator('#sign-content-meta')).toContainText('separate .sdpp file');
  await page.getByRole('button', { name: 'Sign file' }).click();
  await expect(page.locator('#simple-sign-result')).toContainText('Keep these 2 files together');
  await expect(page.locator('#simple-sign-result a[download]')).toHaveCount(2);
  const [sideDl] = await Promise.all([page.waitForEvent('download'), page.locator('#download-sidecar').click()]);
  expect(sideDl.suggestedFilename()).toBe('notes.txt.sdpp');
  const sidecar = readFileSync((await sideDl.path())!).toString('base64');

  execFileSync('python', ['-c', `
import base64, hashlib, json, sys
from sdpp import core, embed
x = json.load(sys.stdin)
found = embed.extract(base64.b64decode(x["pdf"]))
assert found.binding == "pdf" and found.content == base64.b64decode(x["orig"])
for payload, digest, binding in ((found.payload, hashlib.sha256(found.content).digest(), "pdf"),
                                 (base64.b64decode(x["sidecar"]), hashlib.sha256(bytes.fromhex(x["content"])).digest(), "detached")):
    (line,) = core.split_sidecar(payload)
    r = core.parse(line.decode())
    assert r.domain == "example.org" and r.selector == "press1" and r.digest == digest
    assert core.strict_verify(r.public_key, r.signature, core.message(r.unsigned, binding))
`], { input: JSON.stringify({ pdf: signedPdf, orig: pdfCase.unsigned_base64, sidecar, content: p.content_hex }), env: { ...process.env, PYTHONPATH: resolve('python') } });
  expect(calls).toEqual([]);
});

test('browser signer embeds and co-signs all 16 formats with Python parity', async ({ page }) => {
  test.setTimeout(90_000);
  const calls: string[] = [];
  await page.route(/^https:\/\//, route => { calls.push(route.request().url()); return route.abort(); });
  await page.addInitScript(() => {
    const orig = URL.createObjectURL.bind(URL);
    const map = new Map<string, Blob>();
    (window as unknown as { __sdppBlobs: Map<string, Blob> }).__sdppBlobs = map;
    URL.createObjectURL = (obj: Blob | MediaSource) => {
      const url = orig(obj);
      if (obj instanceof Blob) map.set(url, obj);
      return url;
    };
  });
  await page.goto('./sign.html');
  await page.getByLabel('Signing domain').fill('partner.example');
  await page.getByLabel('Key selector').fill('audit1');
  await page.getByRole('button', { name: 'Generate Ed25519 key pair' }).click();
  await page.getByLabel(/Embed the signature inside the file/).check();
  await expect(page.getByLabel(/Optional existing .sdpp sidecar/)).toBeHidden();
  async function readDownloadLink(expectedName: string, triggerBrowserDownload: boolean): Promise<string> {
    const link = page.locator('#download-sidecar-out');
    await expect(link).toHaveAttribute('download', expectedName);
    if (triggerBrowserDownload) {
      const [dl] = await Promise.all([page.waitForEvent('download'), link.click()]);
      expect(dl.suggestedFilename()).toBe(expectedName);
      return readFileSync((await dl.path())!).toString('base64');
    }
    return link.evaluate(async a => {
      const blob = (window as unknown as { __sdppBlobs: Map<string, Blob> }).__sdppBlobs.get((a as HTMLAnchorElement).href);
      if (!blob) throw new Error('Missing download blob');
      const bytes = new Uint8Array(await blob.arrayBuffer());
      let bin = '';
      for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
      return btoa(bin);
    });
  }
  const freshOut: Record<string, string> = {};
  const cosignedOut: Record<string, string> = {};
  for (const c of embedded.cases) {
    const expectedName = fileName[c.binding].replace('.', '-signed.');
    const clickDownload = c.binding === 'png' || c.binding === 'pdf';
    // 1. Freshly sign unsigned content in the browser.
    await page.getByLabel(/File to sign/).setInputFiles({
      name: fileName[c.binding], mimeType: 'application/octet-stream', buffer: Buffer.from(c.unsigned_base64, 'base64'),
    });
    await page.getByRole('button', { name: 'Sign file', exact: true }).click();
    await expect(page.locator('#sign-result'), `fresh ${c.binding}`).toContainText('Signed and embedded in the');
    freshOut[c.binding] = await readDownloadLink(expectedName, clickDownload);

    // 2. Co-sign the Python-signed fixture in the browser.
    await page.getByLabel(/File to sign/).setInputFiles({
      name: fileName[c.binding], mimeType: 'application/octet-stream', buffer: Buffer.from(c.signed_base64, 'base64'),
    });
    await page.getByRole('button', { name: 'Sign file', exact: true }).click();
    await expect(page.locator('#sign-result'), `co-sign ${c.binding}`).toContainText('Appended signature record');
    cosignedOut[c.binding] = await readDownloadLink(expectedName, false);
  }
  execFileSync('python', ['-c', `
import base64, hashlib, json, sys
from sdpp import core, embed
x = json.load(sys.stdin)
for case in x["cases"]:
    b = case["binding"]
    orig = base64.b64decode(case["unsigned_base64"])
    f1 = embed.extract(base64.b64decode(x["fresh"][b]))
    assert f1 is not None and f1.binding == b and f1.content == orig, b
    (l1,) = core.split_sidecar(f1.payload)
    r1 = core.parse(l1.decode())
    assert r1.digest == hashlib.sha256(orig).digest()
    assert core.strict_verify(r1.public_key, r1.signature, core.message(r1.unsigned, b))

    f2 = embed.extract(base64.b64decode(x["cosigned"][b]))
    assert f2 is not None and f2.binding == b and f2.content == orig, b
    lines = core.split_sidecar(f2.payload)
    assert len(lines) == 2 and b"d=partner.example; s=audit1;" in lines[1], b
    for line in lines:
        r = core.parse(line.decode())
        assert r.digest == hashlib.sha256(orig).digest()
        assert core.strict_verify(r.public_key, r.signature, core.message(r.unsigned, b))
`], { input: JSON.stringify({ cases: embedded.cases, fresh: freshOut, cosigned: cosignedOut }), env: { ...process.env, PYTHONPATH: resolve('python') } });

  // Unsupported formats and profiles are rejected cleanly offline.
  await page.getByLabel(/File to sign/).setInputFiles({ name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('plain text') });
  await page.getByRole('button', { name: 'Sign file', exact: true }).click();
  await expect(page.locator('#sign-result')).toContainText('Embedding supports PNG, JPEG, WebP, GIF, PDF');
  await page.getByLabel(/File to sign/).setInputFiles({ name: 'array.json', mimeType: 'application/json', buffer: Buffer.from('[1, 2, 3]\n') });
  await page.getByRole('button', { name: 'Sign file', exact: true }).click();
  await expect(page.locator('#sign-result')).toContainText('JSON root must be an object');
  await page.getByLabel(/File to sign/).setInputFiles({ name: 'broken.js', mimeType: 'text/javascript', buffer: Buffer.from('const x = 1; /* unclosed') });
  await page.getByRole('button', { name: 'Sign file', exact: true }).click();
  await expect(page.locator('#sign-result')).toContainText('Unclosed block comment');
  expect(calls).toEqual([]);
});
test('strict PDF profile: the browser signer and the Python verifier agree on PDFs from real producers', async ({ page, browserName }) => {
  test.setTimeout(90_000);
  let corpus: { name: string; data: string; expected: boolean }[];
  try {
    corpus = JSON.parse(execFileSync('python', ['-c',
      'import base64, json, pdf_corpus; print(json.dumps([{"name": n, "data": base64.b64encode(d).decode(), "expected": e} for n, d, e in pdf_corpus.corpus()]))'],
      { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, env: { ...process.env, PYTHONPATH: [resolve('python'), resolve('python', 'tests')].join(delimiter) } }));
  } catch {
    test.skip(true, 'PDF corpus needs pikepdf, pypdf and reportlab');
    return;
  }
  if (browserName === 'chromium') {
    const printer = await page.context().newPage();
    await printer.setContent('<h1>Acme Corp press release</h1><p>Revenue rose to $12.4M.</p>');
    corpus.push({ name: 'chromium print to PDF', data: (await printer.pdf()).toString('base64'), expected: true });
    await printer.close();
  }
  await page.goto('./sign.html');
  await page.getByLabel('Signing domain').fill('example.org');
  await page.getByLabel('Key selector').fill('key1');
  await page.getByRole('button', { name: 'Generate Ed25519 key pair' }).click();
  await page.getByLabel(/Embed the signature inside the file/).check();
  const signed: Record<string, string> = {};
  for (const c of corpus) {
    await page.getByLabel(/File to sign/).setInputFiles({ name: 'doc.pdf', mimeType: 'application/pdf', buffer: Buffer.from(c.data, 'base64') });
    await page.getByRole('button', { name: 'Sign file', exact: true }).click();
    if (!c.expected) {
      await expect(page.locator('#sign-result'), c.name).toContainText('Could not sign file');
      continue;
    }
    await expect(page.locator('#sign-result'), c.name).toContainText('Signed and embedded in the PDF file');
    const pending = page.waitForEvent('download');
    await page.locator('#download-sidecar-out').click();
    signed[c.name] = readFileSync((await (await pending).path())!).toString('base64');
  }
  execFileSync('python', ['-c', `
import base64, hashlib, json, sys
from sdpp import core, embed
x = json.load(sys.stdin)
originals = {c["name"]: base64.b64decode(c["data"]) for c in x["corpus"]}
for name, data in x["signed"].items():
    found = embed.extract(base64.b64decode(data))
    assert found.binding == "pdf" and found.content == originals[name], name
    (line,) = core.split_sidecar(found.payload)
    r = core.parse(line.decode())
    assert r.digest == hashlib.sha256(found.content).digest(), name
    assert core.strict_verify(r.public_key, r.signature, core.message(r.unsigned, "pdf")), name
`], { input: JSON.stringify({ corpus, signed }), env: { ...process.env, PYTHONPATH: resolve('python') } });
});
test('the developer page snippets reproduce the positive test vector byte for byte', async ({ browserName }) => {
  test.skip(browserName !== 'chromium', 'Runs the snippets once; no browser involved');
  const html = readFileSync('developers.html', 'utf8');
  const entities: Record<string, string> = { '&gt;': '>', '&lt;': '<', '&amp;': '&', '&quot;': '"' };
  const snippets = Object.fromEntries([...html.matchAll(/<h3>(Python|Node\.js|Go|Rust)\b[\s\S]*?<\/h3>\s*<pre><code>([\s\S]*?)<\/code><\/pre>/g)]
    .map(m => [m[1], m[2].replace(/&(?:gt|lt|amp|quot);/g, e => entities[e])]));
  expect(Object.keys(snippets).sort()).toEqual(['Go', 'Node.js', 'Python', 'Rust']);
  const expected = p.record + '\n';
  const work = mkdtempSync(join(tmpdir(), 'sdpp-snippets-'));
  try {
    const py = execFileSync('python', ['-c', `${snippets.Python}
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import sys
key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("${p.seed_hex}"))
sys.stdout.buffer.write(sign_bytes(bytes.fromhex("${p.content_hex}"), key, "example.org", "key1", 1795284000).encode())`], { encoding: 'utf8' });
    expect(py, 'Python').toBe(expected);

    writeFileSync(join(work, 'snippet.mjs'), `${snippets['Node.js']}
import { createPrivateKey } from "node:crypto";
const seed = Buffer.from("${p.seed_hex}", "hex");
const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
const pub = Buffer.from("${p.public_key_base64}", "base64");
process.stdout.write(signBytes(Buffer.from("${p.content_hex}", "hex"), key, pub, "example.org", "key1", 1795284000));
`);
    expect(execFileSync(process.execPath, [join(work, 'snippet.mjs')], { encoding: 'utf8' }), 'Node.js').toBe(expected);

    const go = process.env.GO_BIN ?? 'go';
    writeFileSync(join(work, 'main.go'), snippets.Go.replace('package sdpp', 'package main')
      .replace('import (', 'import (\n\t"encoding/hex"\n\t"os"') + `
func main() {
	seed, _ := hex.DecodeString("${p.seed_hex}")
	content, _ := hex.DecodeString("${p.content_hex}")
	os.Stdout.WriteString(SignBytes(content, ed25519.NewKeyFromSeed(seed), "example.org", "key1", 1795284000))
}
`);
    let goOut: string | undefined;
    try { goOut = execFileSync(go, ['run', join(work, 'main.go')], { encoding: 'utf8', env: { ...process.env, GOFLAGS: '-mod=mod', GOCACHE: join(work, 'gocache') } }); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
    if (goOut === undefined) test.info().annotations.push({ type: 'skipped', description: 'Go toolchain not found; Go snippet not run' });
    else expect(goOut, 'Go').toBe(expected);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
test('every page passes an automated WCAG 2.2 AA accessibility check', async ({ page, browserName }) => {
  test.skip(browserName !== 'chromium', 'Page structure is browser-independent');
  test.setTimeout(120_000);
  await page.route(/^https:\/\//, route => route.abort());
  const pages = ['./', 'verify-file.html', 'check-domain.html', 'sign.html', 'sign-file.html', 'cli.html', 'desktop.html', 'downloads.html', 'rotate.html', 'demo.html', 'basics.html',
    'principles.html', 'history.html', 'faq.html', 'publishers.html', 'users.html', 'developers.html', 'specifications.html', '404.html'];
  const failures: string[] = [];
  for (const path of pages) {
    await page.goto(path);
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    for (const v of violations) failures.push(`${path}: ${v.id} (${v.impact}) x${v.nodes.length}: ${v.nodes[0]?.target.join(' ')}`);
  }
  // Block only verify.html's redirect script so axe-core audits verify.html's own DOM rather than the redirect target
  await page.route(/\/assets\/verify-[^/]+\.js$/, route => route.abort());
  await page.goto('verify.html');
  await expect(page).toHaveURL(/\/verify\.html$/);
  const { violations: stubViolations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
  for (const v of stubViolations) failures.push(`verify.html: ${v.id} (${v.impact}) x${v.nodes.length}: ${v.nodes[0]?.target.join(' ')}`);
  expect(failures).toEqual([]);
});
test('the publisher guide offers the GitHub Actions workflow exactly as it is in the repository', async ({ page, browserName }) => {
  test.skip(browserName !== 'chromium', 'Static download check');
  await page.goto('./publishers.html');
  await page.getByRole('link', { name: 'Sign automatically with GitHub Actions' }).click();
  await expect(page.getByRole('heading', { name: 'Sign automatically with GitHub Actions' })).toBeInViewport();
  const link = page.getByRole('link', { name: /Download sign-documents\.yml/ });
  const response = await page.request.get(new URL((await link.getAttribute('href'))!, page.url()).href);
  expect((await response.body()).equals(readFileSync('examples/github-action/sign-documents.yml'))).toBe(true);
});