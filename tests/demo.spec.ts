// The verifier's samples, the site's static guides, accessibility and downloads.
import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { readFileSync } from 'node:fs';
import stamped from '../fixtures/sdpp-timestamp-example-00.json' with { type: 'json' };
import assurance from '../fixtures/sdpp-dns-assurance-cases-02.json' with { type: 'json' };
import trust from '../fixtures/sdpp-timestamp-trust-00.json' with { type: 'json' };
import {
  clickVerify, content, downloadBytes, keyLineFor, noOverflow, openAdvanced, outcome, recordField, ref, requirePostQuantum,
  REVOKED_TXT, sdppNetInsecure, secureDns, selectFiles,
} from './helpers';

test('timestamp provenance follows the selected roots, not the certificates inside the token', async ({ page }) => {
  await page.route(/^https:\/\//, route => route.abort());
  await page.goto('./verify-file.html');
  await openAdvanced(page);
  const p = trust.expected_public;
  await expect(page.locator('#tsa-label')).toContainText(p.trust_version);
  await page.locator('#verify-mode').selectOption('offline-archive');
  await selectFiles(page, Buffer.from(trust.content_hex, 'hex'), `${trust.record}\n`);
  const result = outcome(page);
  await clickVerify(page);
  await expect(result).toContainText(p.authority);
  await expect(result).toContainText(`built-in public TSA roots ${p.trust_version}. Anchor SHA-256: ${p.anchor_sha256}`);
  const roots = `public-tsa-roots-${p.trust_version}.pem`;
  await page.locator('#tsa-ca').setInputFiles({ name: roots, mimeType: 'application/x-pem-file', buffer: readFileSync(`trust/${roots}`) });
  await clickVerify(page);
  await expect(result).toContainText(`user-supplied TSA roots. Anchor SHA-256: ${p.anchor_sha256}`);
  await page.locator('#tsa-mode').selectOption('off');
  await clickVerify(page);
  await expect(result).toContainText('Timestamp present, not checked');
  await expect(result).not.toContainText(p.anchor_sha256);
  await page.locator('#tsa-mode').selectOption('public');
  await expect(page.locator('#tsa-label')).toContainText(p.trust_version);
  await page.getByRole('link', { name: 'built-in list of 16 TSA roots' }).click();
  for (const name of [`public-tsa-roots-${p.trust_version}.pem`, `tsa-policy-${p.trust_version}.txt`]) {
    const link = page.locator(`#timestamp-trust a[href$="${name}"]`);
    const response = await page.request.get(new URL((await link.getAttribute('href'))!, page.url()).href);
    expect((await response.body()).equals(readFileSync(`trust/${name}`)), name).toBe(true);
  }
});

test('timestamps give an independent time only with a trusted TSA, never domain authorization', async ({ page }) => {
  const lookups: string[] = [];
  const dns = { txt: ref.dns_txt };
  await secureDns(page, lookups, dns);
  await page.goto('./verify-file.html');
  await page.locator('#sample').selectOption('stamped');
  await expect(page.locator('#sample-state')).toHaveText('Original bytes');
  await page.getByRole('button', { name: 'Verify example' }).click();
  const demo = page.locator('#demo-result');
  await expect(demo.locator('strong')).toHaveText(['Signature matches the test key']);
  await expect(demo).toContainText('Test fixture domain: example.org (simulated, not live).');
  await expect(demo).toContainText('ML-DSA-87 (post-quantum)');
  await expect(demo).toContainText('Signature existed by 2026-11-21T18:01:00Z');
  await expect(demo).toContainText('Renewed on 2027-11-21T18:01:00Z');
  await expect(demo).not.toContainText('Signed by');
  expect(lookups).toEqual([]);

  await openAdvanced(page);
  await page.locator('#provider').selectOption('Google');
  await expect(page.locator('#provider-label')).toHaveText('Google');
  const result = outcome(page);
  const check = async (record: string, data: Buffer = content) => {
    await selectFiles(page, data, record + '\n');
    await clickVerify(page);
  };
  await check(stamped.record_with_tokens);
  await expect(result.locator('strong')).toHaveText(['Verified (DNSSEC)']);
  await expect(result).toContainText('Signed by example.org.');
  await expect(result).toContainText('ML-DSA-87 (post-quantum)');
  await expect(result).toContainText('No trusted timestamp');
  expect(lookups).toEqual(['TXT key1._sdpp.example.org']);

  await page.locator('#tsa-mode').selectOption('off');
  await clickVerify(page);
  await expect(result).toContainText('Timestamp present, not checked');

  // A root that issued none of the tokens gives no time; the test root gives the original time and the renewal.
  const roots = (pem: string) => page.locator('#tsa-ca').setInputFiles({ name: 'roots.pem', mimeType: 'text/plain', buffer: Buffer.from(pem) });
  await roots(stamped.pq.tsa_root_pem);
  await expect(page.locator('#tsa-mode')).toHaveValue('custom');
  await clickVerify(page);
  await expect(result.locator('strong')).toHaveText(['Verified (DNSSEC)']);
  await expect(result).toContainText('No trusted timestamp');
  await roots(`${stamped.tsa_root_pem}\n${stamped.pq.tsa_root_pem}`);
  await clickVerify(page);
  await expect(result).toContainText('Signature existed by 2026-11-21T18:01:00Z');
  await expect(result).toContainText(`Timestamp authority: ${stamped.expected_time_evidence.authority}.`);
  await expect(result).toContainText('Token 2 (renewal)');
  await expect(result).toContainText(`user-supplied TSA roots. Anchor SHA-256: ${stamped.expected_time_evidence.proofs[1].anchor_sha256}`);
  await expect(result).toContainText('Renewed on 2027-11-21T18:01:00Z');
  await expect(result).toContainText('Renew before 2031-01-01T00:00:00Z');

  await check(stamped.record_with_backdated_renewal);
  await expect(result).toContainText('Timestamp 2 renews timestamp 1 but has an earlier time; ignored');
  await expect(result).toContainText('Signature existed by 2026-11-21T18:01:00Z');
  await expect(result).not.toContainText('Renewed on');
  await expect(result).not.toContainText('Token 2 (renewal)');

  // A token signed by an ML-DSA TSA is reported, not trusted: RFC 3161 validation here supports classical TSAs only.
  await check(stamped.pq.record_with_token);
  await expect(result).toContainText('unsupported token algorithm');
  await expect(result).toContainText('No trusted timestamp');
  await expect(result.locator('strong')).toHaveText(['Verified (DNSSEC)']);

  dns.txt = REVOKED_TXT;
  await check(stamped.record_with_tokens);
  await expect(result.locator('strong')).toHaveText(['Revoked']);
  await expect(result).toContainText('Revoked key for example.org.');
  await expect(result).not.toContainText('Signed by');
  await expect(result).toContainText('Signature existed by 2026-11-21T18:01:00Z');

  lookups.length = 0;
  await check(stamped.record_with_tokens, Buffer.from('edited'));
  await expect(result).toContainText('Content digest mismatch');
  await expect(result).toContainText('Claimed domain: example.org (not verified).');
  await expect(result).not.toContainText('Signed by');
  await expect(result).not.toContainText('Signature existed by');
  await expect(result).toContainText('0 DNS key lookup(s); 0 publisher HTTPS lookup(s)');
  expect(lookups).toEqual([]);
});

test('the offline sample, tampering, downloads and conformance checks make no network request', async ({ page }) => {
  test.setTimeout(240_000);
  const outbound: string[] = [];
  page.on('request', req => { if (req.url().startsWith('https:')) outbound.push(req.url()); });
  await page.goto('./verify-file.html');
  await page.locator('#sample').selectOption('fixture');
  await expect(page.locator('#sample-state')).toHaveText('Original bytes');
  const result = page.locator('#demo-result');
  await page.getByRole('button', { name: 'Verify example' }).click();
  await expect(result.locator('strong')).toHaveText(['Signature matches the test key']);
  await expect(result).toContainText('Test fixture domain: example.org (simulated, not live).');
  await expect(result).toContainText('On record since 2020-01-01');
  await expect(result).toContainText('ML-DSA-87 (post-quantum)');
  await expect(result).not.toContainText('Signed by');
  await expect(result).not.toContainText('Verified (DNS');
  await page.getByRole('button', { name: 'Change one byte' }).click();
  await expect(result).toBeEmpty();
  await expect(page.locator('#sample-state')).toHaveText('One byte changed');
  await expect(page.locator('#sample-bytes mark')).toHaveText('I');
  await page.getByRole('button', { name: 'Verify example' }).click();
  await expect(result.locator('strong')).toHaveText(['Invalid']);
  await expect(result).toContainText('Content digest mismatch');
  await expect(result).toContainText('Claimed domain: example.org (not verified).');
  await expect(result).toContainText('0 fixture lookup(s); 0 network lookups');
  await page.getByRole('button', { name: 'Restore original' }).click();
  await expect(page.locator('#sample-state')).toHaveText('Original bytes');
  await expect(page.locator('#sample-bytes')).toHaveText('Hello, SDPP!');
  const sidecar = await downloadBytes(page, page.getByRole('link', { name: '.sdpp signature' }), 'hello-sdpp.txt.sdpp');
  expect(sidecar.toString('ascii')).toBe(ref.record + '\n');
  const sample = await downloadBytes(page, page.getByRole('link', { name: 'Content file', exact: true }), 'hello-sdpp.txt');
  expect(sample.equals(content)).toBe(true);

  await page.goto('./developers.html#implementers');
  await page.getByRole('button', { name: 'Run offline checks' }).click();
  const vectors = page.locator('#vector-result');
  await expect(vectors.locator('strong')).toContainText('offline checks passed', { timeout: 200_000 });
  expect(await vectors.locator('li[data-pass="false"]').allTextContents()).toEqual([]);
  await expect(vectors.locator('strong')).toHaveText(/^(\d+)\/\1 offline checks passed$/);
  for (const [group, count] of [['Negative vectors', 1], ['DNS and HTTPS assurance', assurance.cases.length + assurance.wire_cases.length],
    ['HTTPS redirects', assurance.redirect_cases.length],
    ['Key record witnesses', 28],
    ['Timestamps', 1], ['Embedded signatures', 1], ['Key files', 1]] as const) {
    const items = vectors.locator('li', { hasText: `· ${group} ·` });
    if (count === 1) expect(await items.count(), group).toBeGreaterThan(0);
    else await expect(items, group).toHaveCount(count);
  }
  expect(outbound).toEqual([]);
});

test('offline archive mode never sends the official sample to discovery', async ({ page }) => {
  const calls: string[] = [];
  await page.route(/^https:\/\//, route => {
    calls.push(route.request().url());
    return route.abort();
  });
  await page.goto('./verify-file.html');
  await expect(page.locator('#sample')).toHaveValue('official');
  await openAdvanced(page);
  await page.locator('#verify-mode').selectOption('offline-archive');
  await page.getByRole('button', { name: 'Verify example' }).click();
  await expect(page.locator('#demo-result')).toContainText('No network lookup performed.');
  expect(calls).toEqual([]);
});

test('the official samples verify through DNS + HTTPS and fail after a one-byte change', async ({ page }) => {
  const sidecars = Object.fromEntries(['dispatch', 'mldsa65', 'revoked']
    .map(name => [name, readFileSync(`examples/${name}.txt.sdpp`, 'ascii')]));
  requirePostQuantum(...Object.values(sidecars));
  // Derived from the samples themselves, so that re-signing them with another key keeps this test meaningful.
  const lines: Record<string, string> = {};
  for (const sidecar of Object.values(sidecars)) lines[recordField(sidecar, 's')!] = keyLineFor(sidecar.split('\n')[0]);
  const revokedSelector = recordField(sidecars.revoked, 's')!;
  lines[revokedSelector] = `v=SDPP1; a=${recordField(sidecars.revoked, 'a')}; ph=`;
  expect(recordField(sidecars.dispatch, 'd')).toBe('sdpp.net');
  expect(recordField(sidecars.dispatch, 's')).toBe('pq1');
  const unexpected: string[] = [];
  await sdppNetInsecure(page, lines, unexpected);

  await page.goto('./verify-file.html');
  await expect(page.locator('#sample')).toHaveValue('official');
  await expect(page.locator('#sample-state')).toHaveText('Original bytes');
  const demo = page.locator('#demo-result');
  await page.getByRole('button', { name: 'Verify example' }).click();
  await expect(demo.locator('strong')).toHaveText(['Verified (DNS, 3 resolvers)']);
  await expect(demo).toContainText('0 publisher HTTPS lookup(s)');
  await demo.getByRole('button', { name: 'Confirm with sdpp.net' }).click();
  await expect(demo.locator('strong')).toHaveText(['Verified (DNS + HTTPS)']);
  await expect(demo).toContainText('Signed by sdpp.net.');
  await expect(demo).toContainText('ML-DSA-87 (post-quantum)');
  await expect(demo).toContainText('DNS + HTTPS (classical)');
  await expect(demo).toContainText('1 DNS key lookup(s); 1 publisher HTTPS lookup(s)');
  await expect(demo).not.toContainText('post-quantum verified');
  await page.getByRole('button', { name: 'Change one byte' }).click();
  await page.getByRole('button', { name: 'Verify example' }).click();
  await expect(demo.locator('strong')).toHaveText(['Invalid']);
  await expect(demo).toContainText('Content digest mismatch');
  await expect(demo).toContainText('0 DNS key lookup(s); 0 publisher HTTPS lookup(s)');
  await page.getByRole('button', { name: 'Restore original' }).click();
  const downloaded = await downloadBytes(page, page.getByRole('link', { name: 'Content file', exact: true }), 'dispatch.txt');
  expect(downloaded.equals(readFileSync('examples/dispatch.txt'))).toBe(true);
  const signature = await downloadBytes(page, page.getByRole('link', { name: '.sdpp signature' }), 'dispatch.txt.sdpp');
  expect(signature.toString('ascii')).toBe(sidecars.dispatch);

  await selectFiles(page, readFileSync('examples/mldsa65.txt'), sidecars.mldsa65, 'mldsa65.txt');
  await clickVerify(page);
  await outcome(page).getByRole('button', { name: 'Confirm with sdpp.net' }).click();
  await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNS + HTTPS)']);
  await expect(outcome(page)).toContainText('ML-DSA-65 (post-quantum)');
  await selectFiles(page, readFileSync('examples/revoked.txt'), sidecars.revoked, 'revoked.txt');
  await clickVerify(page);
  await expect(outcome(page).locator('strong')).toHaveText(['Revoked']);
  await expect(outcome(page).getByRole('button', { name: 'Confirm with sdpp.net' })).toHaveCount(0);
  await expect(outcome(page)).toContainText('Revoked key for sdpp.net.');
  expect(unexpected).toEqual([]);
});

test('verify-file.html lists the signed example documents with working download and verify buttons', async ({ page }) => {
  const sidecars = Object.fromEntries(['dispatch', 'mldsa65', 'revoked']
    .map(name => [name, readFileSync(`examples/${name}.txt.sdpp`, 'ascii')]));
  const lines: Record<string, string> = {};
  for (const sidecar of Object.values(sidecars)) lines[recordField(sidecar, 's')!] = keyLineFor(sidecar.split('\n')[0]);
  lines[recordField(sidecars.revoked, 's')!] = `v=SDPP1; a=${recordField(sidecars.revoked, 'a')}; ph=`;
  const unexpected: string[] = [];
  await sdppNetInsecure(page, lines, unexpected);

  await page.goto('./verify-file.html');
  const section = page.locator('#examples');
  await expect(section.getByRole('heading', { name: 'Signed example files' })).toBeVisible();
  await expect(section.locator('.example-file-row')).toHaveCount(9);
  for (const name of [
    'sdpptest.pdf',
    'sdpptest_embebed_with_timestamp.pdf',
    'sdpp_This is a word test.docx',
    'sdpp_jpg_example.jpg',
    'sdpp_html_example.html',
    'signing-test.txt',
    'sample-signed.png',
    'mldsa65.txt',
    'revoked.txt',
  ]) {
    await expect(section.locator('.example-file-name', { hasText: name })).toBeVisible();
  }

  // Verify every download link resolves to the exact signed bytes on disk.
  for (const [label, diskPath] of [
    ['Download sdpptest.pdf', 'examples/documents/sdpptest.pdf'],
    ['Download sdpptest_embebed_with_timestamp.pdf', 'examples/documents/sdpptest_embebed_with_timestamp.pdf'],
    ['Download sdpp_This is a word test.docx', 'examples/documents/sdpp_This is a word test.docx'],
    ['Download sdpp_jpg_example.jpg', 'examples/documents/sdpp_jpg_example.jpg'],
    ['Download sdpp_html_example.html', 'examples/documents/sdpp_html_example.html'],
    ['File: signing-test.txt', 'examples/documents/signing-test.txt'],
    ['.sdpp: signing-test.txt.sdpp', 'examples/documents/signing-test.txt.sdpp'],
    ['Download sample-signed.png', 'releases/sample-signed.png'],
  ]) {
    const href = await section.getByRole('link', { name: label, exact: true }).getAttribute('href');
    const resp = await page.request.get(new URL(href!, page.url()).href);
    expect(resp.ok(), label).toBe(true);
    expect((await resp.body()).equals(readFileSync(diskPath)), label).toBe(true);
  }

  // Detached example first, then embedded examples (ensures switching clears the prior .sdpp sidecar).
  await section.getByRole('button', { name: 'Verify now: signing-test.txt with signing-test.txt.sdpp' }).click();
  await outcome(page).getByRole('button', { name: 'Confirm with sdpp.net' }).click();
  await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNS + HTTPS)']);
  await expect(outcome(page)).toContainText('Signed by sdpp.net.');
  await expect(outcome(page)).toContainText('Organization: DigiCert, Inc.');

  for (const [btnLabel, expectedName] of [
    ['Verify now: sdpptest.pdf', 'sdpptest.pdf'],
    ['Verify now: sdpp_This is a word test.docx', 'sdpp_This is a word test.docx'],
    ['Verify now: sdpp_jpg_example.jpg', 'sdpp_jpg_example.jpg'],
    ['Verify now: sdpp_html_example.html', 'sdpp_html_example.html'],
  ]) {
    await section.getByRole('button', { name: btnLabel }).click();
    await expect(page.locator('#content-name')).toHaveText(expectedName);
    await outcome(page).getByRole('button', { name: 'Confirm with sdpp.net' }).click();
    await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNS + HTTPS)']);
    await expect(outcome(page)).toContainText('Signed by sdpp.net.');
    await expect(outcome(page)).toContainText('Organization: DigiCert, Inc.');
  }

  await section.getByRole('button', { name: 'Verify now: revoked.txt with revoked.txt.sdpp' }).click();
  await expect(outcome(page).locator('strong')).toHaveText(['Revoked']);
  await expect(outcome(page)).toContainText('Revoked key for sdpp.net.');
  expect(unexpected).toEqual([]);
});

test('verify-file.html shows the verifier first on mobile and legacy verify.html preserves hashes', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 700 });
  await page.goto('./verify-file.html#files');
  await expect(page.getByRole('heading', { name: 'Verify your file' })).toBeInViewport();
  await expect(page.getByLabel('Content file', { exact: true })).toBeInViewport();
  await expect(page.locator('#advanced-options')).not.toHaveAttribute('open', '');
  expect(await noOverflow(page)).toBe(true);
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

test('desktop masthead stays on a single row at 1024px through 1920px', async ({ page, browserName }) => {
  test.skip(browserName !== 'chromium', 'Layout geometry check');
  for (const width of [1024, 1030, 1100, 1280, 1440, 1920]) {
    await page.setViewportSize({ width, height: 800 });
    for (const path of ['./', './verify-file.html']) {
      await page.goto(path);
      const metrics = await page.evaluate(() => {
        const header = document.querySelector('header.mast')!;
        const centers = [...header.querySelectorAll('.brand, nav > a, .resources-toggle, .mast-sign, .launch')].map(el => {
          const r = el.getBoundingClientRect();
          return r.top + r.height / 2;
        });
        return {
          height: header.getBoundingClientRect().height,
          spread: Math.max(...centers) - Math.min(...centers),
          overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
        };
      });
      expect(metrics.overflow, `${path} @ ${width}px overflow`).toBe(false);
      expect(metrics.height, `${path} @ ${width}px header height`).toBeLessThan(90);
      expect(metrics.spread, `${path} @ ${width}px vertical alignment`).toBeLessThan(12);
    }
  }
});

test('the overview waits for Play before requesting the video', async ({ page }) => {
  const requests: string[] = [];
  page.on('request', request => {
    if (request.url().endsWith('.mp4')) requests.push(request.url());
  });
  await page.goto('./#overview-video');
  const video = page.locator('#overview-video video');
  await expect(video).toBeHidden();
  await expect(video).not.toHaveAttribute('src');
  await expect(video).toHaveJSProperty('currentSrc', '');
  expect(requests).toEqual([]);
  await page.getByRole('link', { name: 'Play video' }).press('Enter');
  await expect(video).toBeVisible();
  await expect(video).toBeFocused();
  // WebKit's native player can load media outside Playwright's request events.
  await expect(video).toHaveJSProperty('currentSrc', new URL('media/sdpp-explainer.mp4', page.url()).href);
});

test.describe('Reading guides without JavaScript', () => {
  test.use({ javaScriptEnabled: false, viewport: { width: 320, height: 700 } });

  test('the home page explains SDPP in plain language and leads to the signed sample', async ({ page }) => {
    await page.goto('./');
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Know where a file came from. Know if it changed.');
    await expect(page.locator('main h2')).toHaveText([
      'Interactive example', 'How do you know where a file came from?', 'SDPP in under two minutes', 'Why SDPP?',
      'How it works', 'Where SDPP can help', 'A proven idea, extended to digital files',
      'What does a verified signature mean?', 'An open protocol for everyone', 'Get started with SDPP',
    ]);
    const status = page.locator('.home-status');
    await expect(status).toContainText('not an adopted IETF standard');
    await expect(status).toContainText('has not undergone an independent security audit');
    await expect(page.locator('.hero-actions').getByRole('link', { name: 'Verify a file' })).toHaveAttribute('href', './verify-file.html');
    await expect(page.getByRole('link', { name: 'Start signing' })).toHaveAttribute('href', './setup.html');
    await expect(page.locator('#overarching-principle').getByRole('link', { name: 'Fundamental requirements' })).toHaveAttribute('href', './requirements.html');
    await expect(page.locator('#overarching-principle').getByRole('link', { name: 'Source code' })).toHaveAttribute('href', 'https://github.com/jlavista/SDPP');
    await page.getByRole('link', { name: 'Watch the 2-minute overview' }).click();
    const play = page.getByRole('link', { name: 'Play video' });
    await expect(play).toBeInViewport();
    await expect(play).toHaveAttribute('href', './media/sdpp-explainer.mp4');
    const video = page.locator('#overview-video video');
    await expect(video).toHaveAttribute('preload', 'none');
    await expect(video).not.toHaveAttribute('autoplay');
    await expect(video.locator('track[kind=captions]')).toHaveAttribute('srclang', 'en');
    for (const asset of ['media/sdpp-explainer.mp4', 'media/sdpp-explainer-poster.jpg', 'media/sdpp-explainer.vtt']) {
      const response = await page.request.head(new URL(asset, page.url()).href);
      expect(response.ok(), asset).toBe(true);
    }
    expect(await noOverflow(page)).toBe(true);
    for (const name of ['dispatch.txt', 'dispatch.txt.sdpp']) {
      const href = await page.getByRole('link', { name, exact: true }).getAttribute('href');
      const response = await page.request.get(new URL(href!, page.url()).href);
      expect((await response.body()).equals(readFileSync(`examples/${name}`)), name).toBe(true);
    }
    await page.getByRole('link', { name: 'Check the signed sample' }).click();
    await expect(page).toHaveURL(/\/verify-file\.html#demo$/);
    await expect(page.getByRole('heading', { name: 'Try a signed sample: change one byte' })).toBeInViewport();
  });

  test('the illustrative report can be changed and restored offline without network requests', async ({ page, context }) => {
    await page.goto('./', { waitUntil: 'domcontentloaded' });
    const example = page.getByRole('region', { name: 'Interactive example' });
    await expect(example).toContainText('domain authorization and timestamp are simulated');
    const requests: string[] = [];
    page.on('request', req => {
      // WebKit also reports local blob URLs, which do not use the network.
      if (!req.url().startsWith('blob:')) requests.push(req.url());
    });
    await context.setOffline(true);
    const status = example.getByRole('status');
    const change = example.locator('.demo-change summary');
    const details = example.getByText('View details', { exact: true });
    await expect(example.locator('.demo-info p').first()).toBeHidden();
    await details.press('Enter');
    await expect(example.locator('.demo-info p').first()).toBeVisible();
    for (let i = 0; i < 3; i++) {
      await expect(status.getByText('example.org')).toBeVisible();
      await expect(status.getByText('Unchanged')).toBeVisible();
      await change.press('Enter');
      await expect(status.getByText('Document modified')).toBeVisible();
      await expect(status).not.toContainText('Verified', { useInnerText: true });
      await expect(change).toHaveAccessibleName('Restore original');
      await page.keyboard.press('Space');
      await expect(change).toHaveAccessibleName('Change the document');
      await expect(status.locator('.verdict-head strong:visible')).toHaveText('Verified');
      await expect(example.locator('.demo-info p').first()).toBeHidden();
    }
    expect(requests).toEqual([]);
    expect(await noOverflow(page)).toBe(true);
  });

  test('Resources supports keyboard entry, traversal and Escape without scripts', async ({ page }) => {
    await page.goto('./', { waitUntil: 'domcontentloaded' });
    const nav = page.getByRole('navigation', { name: 'Main', exact: true });
    const resources = nav.getByRole('button', { name: 'Resources' });
    await resources.press('Enter');
    await expect(nav.getByRole('link', { name: 'Publishers' })).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(nav.getByRole('link', { name: 'Setup wizard' })).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(resources).toBeFocused();
    await expect(page.locator('#site-resources')).toBeHidden();
    await nav.getByRole('link', { name: 'Use cases' }).click();
    await expect(page.getByRole('heading', { name: 'Where SDPP can help' })).toBeInViewport();
    await page.locator('.mast-sign').click();
    await expect(page).toHaveURL(/\/sign-file\.html$/);
    await expect(page.locator('.draft-status')).toContainText('independent security audit');
    await nav.getByRole('link', { name: 'Use cases' }).click();
    await expect(page).toHaveURL(/\/#use-cases$/);
  });

  test('the top-right Verify a file button opens the consolidated file-verification page', async ({ page }) => {
    await page.goto('./', { waitUntil: 'domcontentloaded' });
    await page.getByRole('banner').getByRole('link', { name: /Verify a file/ }).click();
    await expect(page).toHaveURL(/\/verify-file\.html$/);
    await expect(page.getByRole('heading', { name: 'Check which domain signed your file.', level: 1 })).toBeVisible();
    await expect(page.getByLabel('Content file', { exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Verify selected file' })).toBeVisible();
    expect(await noOverflow(page)).toBe(true);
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
    await page.goto('./', { waitUntil: 'domcontentloaded' });
    await mainNav.getByRole('link', { name: 'How it works' }).click();
    await expect(page.getByRole('heading', { name: 'How SDPP works', level: 1 })).toBeVisible();
    await page.getByRole('navigation', { name: 'On this page' }).getByRole('link', { name: 'Try it yourself' }).click();
    await expect(page.getByRole('heading', { name: 'Try it yourself' })).toBeInViewport();
    expect(await noOverflow(page)).toBe(true);
    await page.getByRole('link', { name: 'publisher FAQ' }).click();
    await expect(page.getByRole('heading', { name: 'Signing and publishing', exact: true })).toBeInViewport();
    await page.locator('#key-file summary').press('Enter');
    await expect(page.locator('#key-file').getByRole('link', { name: 'setup wizard' })).toHaveAttribute('href', './setup.html');
    await mainNav.getByRole('link', { name: 'How it works' }).click();
    await page.getByRole('link', { name: 'one-byte experiment' }).click();
    await expect(page.getByRole('heading', { name: 'Try a signed sample: change one byte' })).toBeInViewport();
  });

  test('a reader can find an FAQ topic, expand an answer, and return to the verifier', async ({ page }) => {
    await page.goto('./', { waitUntil: 'domcontentloaded' });
    const nav = page.getByRole('navigation', { name: 'Main', exact: true });
    await nav.getByRole('button', { name: 'Resources' }).click();
    await nav.getByRole('link', { name: 'FAQ' }).click();
    await expect(page).toHaveURL(/\/faq\.html$/);
    await expect(page.getByRole('heading', { name: 'Frequently asked questions' })).toBeVisible();
    const topics = page.getByRole('navigation', { name: 'FAQ topics' }).getByRole('link');
    await expect(topics).toHaveCount(5);
    await expect(page.locator('.faq-topic summary')).toHaveCount(31);
    await topics.filter({ hasText: 'Verifying a file' }).click();
    await expect(page.getByRole('heading', { name: 'Verifying a file' })).toBeInViewport();
    const question = page.getByText('How do I verify a file?', { exact: true });
    await page.keyboard.press('Tab');
    await expect(question).toBeFocused();
    await expect(question).not.toHaveCSS('outline-style', 'none');
    await page.keyboard.press('Enter');
    const verifier = page.locator('main').getByRole('link', { name: 'file verifier', exact: true });
    await expect(verifier).toBeVisible();
    await page.keyboard.press('Space');
    await expect(verifier).toBeHidden();
    await page.keyboard.press('Enter');
    await verifier.click();
    await expect(page).toHaveURL(/\/verify-file\.html#files$/);
    await expect(page.getByLabel('Content file', { exact: true })).toBeInViewport();
  });

  test('FAQ bookmarks still reach the relevant questions and distinguish conflicts from missing evidence', async ({ page }) => {
    for (const [fragment, question] of [
      ['lookalike', 'What does Verified mean?'],
      ['key-file', 'What do I need to start signing files?'],
      ['implementing', 'Which file formats can I check?'],
      ['post-quantum', 'Is SDPP quantum-resistant?'],
      ['witnesses', 'What is a key record witness?'],
    ]) {
      await page.goto(`./faq.html#${fragment}`);
      const summary = page.locator(`#${fragment} summary`);
      await expect(summary).toHaveText(question);
      await expect(summary).toBeInViewport();
    }
    const witnesses = page.locator('#witnesses');
    await witnesses.locator('summary').press('Enter');
    await expect(witnesses).toContainText(/no usable copies.*Verified \(DNS, 3 resolvers\)/);
    await expect(witnesses).toContainText(/newest usable copy conflicts.*Unable to verify/);
    await expect(witnesses).toContainText('Direct confirmation cannot override a conflict');
    expect(await noOverflow(page)).toBe(true);
  });

  test('FAQ tables have accessible labels and fit a narrow screen', async ({ page }) => {
    await page.goto('./faq.html');
    for (const summary of await page.locator('.faq-topic details:has(table) summary').all()) {
      await summary.press('Enter');
    }
    const tables = page.getByRole('table');
    await expect(tables).toHaveCount(3);
    for (const table of await tables.all()) {
      await expect(table).toHaveAccessibleName(/.+/);
      await expect(table.getByRole('columnheader').first()).toBeVisible();
      await expect(table.getByRole('rowheader').first()).toBeVisible();
    }
    await expect(page.getByRole('table', { name: /each result/ }).getByRole('rowheader'))
      .toHaveText(['Verified', 'Invalid', 'Revoked', 'Unable to verify', 'Unsigned']);
    expect(await noOverflow(page)).toBe(true);
  });

  test('readers can navigate the main sections and footer guides cleanly', async ({ page }) => {
    const nav = page.getByRole('navigation', { name: 'Main', exact: true });
    const footerNav = page.getByRole('navigation', { name: 'Footer', exact: true });
    await page.goto('./', { waitUntil: 'domcontentloaded' });
    for (const [section, title] of [
      ['How it works', 'How SDPP works'],
      ['Publishers', 'Sign a file with your domain'],
      ['Developers', 'Build with SDPP'],
      ['Specifications', 'Specifications'],
      ['Downloads', 'Downloads'],
      ['FAQ', 'Frequently asked questions'],
    ]) {
      if (section !== 'How it works' && section !== 'Developers') {
        await nav.getByRole('button', { name: 'Resources' }).click();
      }
      await nav.getByRole('link', { name: section, exact: true }).click();
      await page.waitForLoadState('load');
      await expect(nav.locator('a[aria-current="page"]')).toHaveText(section);
      await expect(page.getByRole('heading', { name: title, level: 1 })).toBeVisible();
      expect(await noOverflow(page)).toBe(true);
    }
    await footerNav.getByRole('link', { name: 'DNSSEC vs. unsigned DNS', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'DNSSEC vs. unsigned DNS', level: 1 })).toBeVisible();
    await expect(page.getByRole('table', { name: 'What the domain owner needs' })).toBeVisible();
    expect(await noOverflow(page)).toBe(true);
    await footerNav.getByRole('link', { name: 'Fundamental requirements', exact: true }).click();
    await expect(page).toHaveURL(/\/requirements\.html$/);
    await expect(page.getByRole('heading', { name: 'Fundamental requirements for digital provenance', level: 1 })).toBeVisible();
    await expect(page.locator('.primer-copy h2')).toHaveCount(5);
    await expect(page.locator('.primer-copy h3')).toHaveCount(21);
    await expect(page.getByRole('heading', { name: /11\. Format independence/ })).toBeVisible();
    await expect(page.getByRole('heading', { name: /12\. Backward compatibility/ })).toBeVisible();
    await expect(page.getByRole('heading', { name: /21\. Transparency of verification/ })).toBeVisible();
    expect(await noOverflow(page)).toBe(true);
    await footerNav.getByRole('link', { name: 'Principles', exact: true }).click();
    await expect(page).toHaveURL(/\/principles\.html$/);
    await expect(page.locator('#principles-video video')).toBeVisible();
    for (const asset of ['media/sdpp-principles.mp4', 'media/sdpp-principles-poster.jpg', 'media/sdpp-principles.vtt']) {
      const response = await page.request.head(new URL(asset, page.url()).href);
      expect(response.ok(), asset).toBe(true);
    }
    await expect(page.locator('.primer-copy h2')).toHaveCount(8);
    await expect(page.getByRole('heading', { name: /8\. Keep the protocol open/ })).toBeVisible();
    await footerNav.getByRole('link', { name: 'History', exact: true }).click();
    await expect(page).toHaveURL(/\/history\.html$/);
    await expect(page.getByRole('heading', { name: /Met Object 326912/ })).toBeVisible();
    await expect(page.locator('img[src$="met-326912-stamp-seal.jpg"]')).toBeVisible();
    await footerNav.getByRole('link', { name: 'Publishers', exact: true }).click();
    await page.locator('main').getByRole('link', { name: 'Install the signer', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Install the signer' })).toBeInViewport();
    await footerNav.getByRole('link', { name: 'Reader guide', exact: true }).click();
    await page.locator('main').getByRole('link', { name: 'Open the file verifier' }).click();
    await expect(page.getByLabel('Content file', { exact: true })).toBeInViewport();
  });

  test('developers download the conformance files and reach the draft text the site implements', async ({ page }) => {
    async function checkDownload(name: string, file: string) {
      const link = page.getByRole('link', { name, exact: true }).first();
      const response = await page.request.get(new URL((await link.getAttribute('href'))!, page.url()).href);
      expect(response.ok(), name).toBe(true);
      expect((await response.body()).equals(readFileSync(file)), name).toBe(true);
    }
    await page.goto('./developers.html');
    for (const [name, file] of [
      ['Cryptographic test vectors (JSON)', 'sdpp-test-vectors-02.json'],
      ['Negative vectors (JSON)', 'sdpp-negative-vectors-00.json'],
      ['Evidence and retirement vectors (JSON)', 'sdpp-evidence-vectors-00.json'],
      ['DNS and HTTPS assurance cases (JSON)', 'sdpp-dns-assurance-cases-02.json'],
      ['Key record witness cases (JSON)', 'sdpp-witness-cases-03.json'],
      ['CLI publication cases (JSON)', 'sdpp-cli-publication-01.json'],
      ['RFC 3161 timestamp example (JSON)', 'sdpp-timestamp-example-00.json'],
      ['Embedded signature test vectors (JSON)', 'sdpp-embedded-vectors-00.json'],
    ]) await checkDownload(name, `fixtures/${file}`);
    await checkDownload('web/core.ts', 'web/core.ts');
    await expect(page.locator('main')).not.toContainText(/ed25519/i);
    await page.getByRole('link', { name: 'signing input', exact: true }).click();
    await expect(page).toHaveURL(/\/specifications\.html#core-signing-input-and-protected-content$/);
    await expect(page.getByRole('heading', { name: 'Signing Input and Protected Content' })).toBeInViewport();
    await expect(page.getByRole('heading', { name: 'Reference Test Vector' })).toBeVisible();
    expect(await noOverflow(page)).toBe(true);
    await checkDownload('Download the core draft (IETF Markdown)', 'public/drafts/draft-lavista-sdpp-06.md');
    await checkDownload('Download the witness draft (IETF Markdown)', 'public/drafts/draft-lavista-sdpp-witness-05.md');
    await checkDownload('Witness policy (JSON)', 'trust/witness-policy-2026-12-28.json');
    for (const [label, part, revision, anchor] of [
      ['evidence', 'evidence', '05', 'trust-policy-and-reporting'],
      ['embedded-bindings', 'embedded', '05', 'html'],
    ]) {
      await checkDownload(`Download the ${label} draft (IETF Markdown)`, `public/drafts/draft-lavista-sdpp-${part}-${revision}.md`);
      const id = `${part}-${anchor}`;
      await page.locator(`a[href="#${id}"]`).first().click();
      await expect(page.locator(`#${id}`)).toBeInViewport();
      expect(await noOverflow(page)).toBe(true);
    }
    await page.locator('a[href="#embedded-pdf"]').first().click();
    await expect(page.locator('#embedded-pdf')).toBeInViewport();
    await expect(page.locator('#embedded-pdf').locator('xpath=ancestor::details')).toContainText('%SDPP-BEGIN');
  });

  test('the developers page shows Python, Node.js and Go signing snippets', async ({ page }) => {
    await page.goto('./developers.html');
    await page.getByRole('link', { name: 'Multi-language snippets' }).click();
    await expect(page.getByRole('heading', { name: 'Multi-language snippets' })).toBeInViewport();
    const snippets = page.locator('h2#snippets + p ~ h3');
    await expect(snippets).toHaveText([/^Python/, /^Node\.js/, /^Go/]);
  });

  test('the rotation guide separates DNS revocation from refreshing archive copies', async ({ page }) => {
    await page.goto('./rotate.html');
    await expect(page.getByRole('heading', { name: 'Rotate or revoke a signing key.', level: 1 })).toBeVisible();
    await page.getByRole('navigation', { name: 'On this page' }).getByRole('link', { name: 'Revoke a compromised key' }).click();
    await expect(page.getByRole('heading', { name: 'Revoke a compromised key' })).toBeInViewport();
    await expect(page.locator('main code', { hasText: /^v=SDPP1; a=mldsa87; ph=$/ })).toBeVisible();
    await expect(page.locator('main')).toContainText('DNS revocation takes effect without a website check');
    await expect(page.locator('main')).toContainText('sdpp witness save --domain acme.example.org --selector press2');
    await expect(page.locator('main')).not.toContainText(/ed25519/i);
    expect(await noOverflow(page)).toBe(true);
  });
});

test('every page passes an automated WCAG 2.2 AA accessibility check', async ({ page, browserName }) => {
  test.skip(browserName !== 'chromium', 'Page structure is browser-independent');
  test.setTimeout(150_000);
  await page.route(/^https:\/\//, route => route.abort());
  const pages = ['./', 'setup.html', 'integrations.html', 'verify-file.html', 'check-domain.html', 'sign.html', 'sign-file.html', 'cli.html', 'desktop.html',
    'downloads.html', 'rotate.html', 'demo.html', 'basics.html', 'requirements.html', 'principles.html', 'history.html', 'faq.html',
    'publishers.html', 'users.html', 'developers.html', 'specifications.html', '404.html'];
  const failures: string[] = [];
  const audit = async (path: string) => {
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    for (const v of violations) failures.push(`${path}: ${v.id} (${v.impact}) x${v.nodes.length}: ${v.nodes[0]?.target.join(' ')}`);
  };
  for (const path of pages) {
    await page.goto(path);
    await audit(path);
  }
  // Block only verify.html's redirect script so that axe audits verify.html's own DOM rather than the redirect target.
  await page.route(/\/assets\/verify-[^/]+\.js$/, route => route.abort());
  await page.goto('verify.html');
  await expect(page).toHaveURL(/\/verify\.html$/);
  await audit('verify.html');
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
