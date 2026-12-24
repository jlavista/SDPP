import { expect, test } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { get, type IncomingMessage } from 'node:http';
import { resolve } from 'node:path';
import { buffer } from 'node:stream/consumers';
import { ACAO, AUTHENTIC_DATA, answerDns, dnsResponse, dohQuery, other, ref, REVOKED_TXT, routeHttps, soa } from './helpers';

const version = '0.4.0-preview.6';

test('bundled CMS checker respects network choices and requires the website record and a capture for unsigned DNS', async ({ page }) => {
  const bundle = execFileSync('tar', ['-xOf', resolve('dist', 'downloads', `sdpp-drupal-${version}.tar.gz`),
    'sdpp/js/sdpp-browser.js'], { maxBuffer: 4 * 1024 * 1024 });
  await page.route('**/cms.html', route => route.fulfill({ contentType: 'text/html', body: '<title>CMS</title>' }));
  await page.route('**/sdpp-browser.js', route => route.fulfill({ contentType: 'text/javascript', body: bundle }));
  await page.goto('./cms.html');
  await page.clock.setFixedTime(new Date('2026-12-22T00:00:00Z'));
  const hosts = new Set<string>();
  let mode: string;
  await routeHttps(page, route => {
    const url = new URL(route.request().url());
    hosts.add(url.hostname);
    const query = dohQuery(url);
    if (query) {
      const reply = dnsResponse(query);
      const { name, type } = query.questions![0];
      if (type === 'TXT') {
        if (mode === 'secure') reply.flags! |= AUTHENTIC_DATA;
        const line = url.hostname !== 'dns.google' ? ref.dns_txt :
          mode === 'disagree' ? other.dns_txt : mode === 'revoked' ? REVOKED_TXT : ref.dns_txt;
        reply.answers = [{ name, type, class: 'IN', data: [line] }];
      } else if (type === 'DS') {
        if (mode !== 'indeterminate') { reply.flags! |= AUTHENTIC_DATA; reply.authorities = [soa('org')]; }
      } else if (name === 'example.org') reply.answers = [soa(name)];
      else reply.authorities = [soa('example.org')];
      return answerDns(route, reply);
    }
    const target = `https://example.org/.well-known/sdpp/${mode}.txt`;
    if (url.hostname === 'archive.org') return route.fulfill({ headers: ACAO, body: '{}' });
    if (url.hostname === 'arquivo.pt' && url.pathname === '/wayback/cdx' && url.searchParams.get('url') === target) {
      return route.fulfill({ headers: ACAO, body: mode === 'absent' ? '' : JSON.stringify({
        timestamp: '20261122000000', url: target, status: '200',
      }) });
    }
    if (url.href === `https://arquivo.pt/noFrame/replay/20261122000000id_/${target}`) {
      return route.fulfill({ headers: ACAO, body: (mode === 'conflict' ? REVOKED_TXT : ref.dns_txt) + '\n' });
    }
    if (url.hostname === 'example.org') {
      expect([target, target.replace(/\.txt$/, '.pub')]).toContain(url.href);
      const body = url.href === target ? ref.https_body : ref.public_key_base64;
      return route.fulfill({ headers: ACAO, contentType: 'text/plain', body });
    }
    return route.abort();
  });
  const check = (selector: string, options: { website?: boolean; witnesses?: boolean } = {}) => {
    hosts.clear();
    mode = selector;
    return page.evaluate(async ({ path, selector, txt, options }) => {
      const cms: typeof import('../integrations/shared/sdpp-browser') = await import(path);
      return cms.checkDomainLive('example.org', selector, txt, undefined, options);
    }, { path: './sdpp-browser.js', selector, txt: selector === 'wrong' ? other.dns_txt : ref.dns_txt, options });
  };
  const dns = ['cloudflare-dns.com', 'dns.google', 'dns.quad9.net'];
  expect(await check('secure')).toMatchObject({ ok: true, verdict: 'ready-dnssec' });
  expect([...hosts]).toEqual([dns[0]]);
  for (const [selector, verdict] of [['disagree', 'dns-indeterminate'], ['indeterminate', 'dns-indeterminate'],
    ['revoked', 'revoked'], ['wrong', 'dns-mismatch']]) {
    expect(await check(selector, { website: true })).toMatchObject({ ok: false, verdict });
    expect([...hosts].sort()).toEqual(selector === 'indeterminate' ? [dns[0]] : dns);
  }
  expect(await check('match')).toMatchObject({ ok: false, verdict: 'publication-incomplete',
    publicRecord: { onRecordSince: 1795305600 } });
  expect([...hosts].sort()).toEqual(['archive.org', 'arquivo.pt', ...dns]);
  expect(await check('match', { website: true })).toMatchObject({ ok: true, badge: 'Ready (DNS + public record)' });
  expect(await check('absent', { website: true })).toMatchObject({ ok: false, verdict: 'publication-incomplete' });
  expect(await check('conflict', { website: true })).toMatchObject({
    ok: false, verdict: 'witness-conflict', httpsMatched: true, pubPresent: true,
  });
  expect(await check('match', { witnesses: false })).toMatchObject({ ok: false, verdict: 'publication-incomplete' });
  expect([...hosts].sort()).toEqual(dns);
  expect(await check('match', { website: true, witnesses: false })).toMatchObject({
    ok: false, verdict: 'publication-incomplete', httpsMatched: true,
  });
  expect([...hosts].sort()).toEqual([...dns, 'example.org']);
});

test.describe('Platform Integrations page (integrations.html)', () => {
  test('generates ML-DSA-87 key and ready-to-deploy Cloudflare Worker locally with custom selector', async ({ page }) => {
    const errors: string[] = [];
    page.on('pageerror', (err) => errors.push(err.message));

    await page.goto('./integrations.html');
    await expect(page.getByRole('heading', { level: 1 })).toContainText('Ready-made platform integrations');

    // Fill domain and passphrase, then open Advanced to customize selector.
    await page.fill('#cf-domain', 'news.example.org');
    await page.fill('#cf-pass', 'strong-passphrase-123');
    await page.locator('#cf-advanced-details summary').click();
    await page.fill('#cf-selector', 'press2026');
    await page.click('#cf-generate-btn');

    await expect(page.locator('#cf-output')).toBeVisible({ timeout: 20_000 });
    await expect(page.locator('#cf-pem-banner')).toBeVisible();
    await expect(page.locator('#cf-out-host')).toHaveText('press2026._sdpp.news');
    await expect(page.locator('#cf-out-route')).toHaveText('news.example.org/.well-known/sdpp/*');

    const checkHref = await page.locator('#cf-check-link').getAttribute('href');
    expect(checkHref).toBe('./check-domain.html?domain=news.example.org&selector=press2026');

    const txt = (await page.locator('#cf-out-txt').textContent()) ?? '';
    expect(txt).toMatch(/^v=SDPP1; a=mldsa87; ph=[A-Za-z0-9+/]{86}==$/);

    const workerCode = (await page.locator('#cf-out-worker').textContent()) ?? '';
    expect(workerCode).toContain('"press2026"');
    expect(workerCode).toContain(txt);
    expect(workerCode).toContain('export default');
    const { handleSdppRequest } = await import(`data:text/javascript;base64,${Buffer.from(workerCode).toString('base64')}`);
    const get = (tail: string, method: string) => handleSdppRequest(
      new Request(`https://news.example.org/.well-known/sdpp/${tail}`, { method }), {}, () => { throw new Error('Unexpected origin fetch'); });
    expect(await (await get('press2026.txt', 'GET')).text()).toBe(`${txt}\n`);
    for (const method of ['GET', 'HEAD']) expect((await get('history/entries.txt', method)).status).toBe(404);

    const cliCmd = (await page.locator('#cf-out-cli').textContent()) ?? '';
    expect(cliCmd).toContain("node setup-cloudflare.mjs --domain 'news.example.org' --selector 'press2026'");

    const pemHref = await page.locator('#cf-dl-pem').getAttribute('href');
    expect(pemHref).toMatch(/^blob:/);
    const workerHref = await page.locator('#cf-dl-worker').getAttribute('href');
    expect(workerHref).toMatch(/^blob:/);

    // Invalid retry must hide stale generated output instead of leaving old secrets/code visible.
    await page.fill('#cf-pass', 'short');
    await page.click('#cf-generate-btn');
    await expect(page.locator('#cf-output')).toBeHidden();
    await expect(page.locator('#cf-status')).toContainText('at least 8 characters');

    expect(errors).toEqual([]);
  });

  test('builds Cloudflare Worker from pasted existing key record and handles .co.uk apex domains', async ({ page }) => {
    await page.goto('./integrations.html');
    await page.fill('#cf-domain', 'example.co.uk');
    await page.locator('#cf-advanced-details summary').click();
    await page.fill('#cf-selector', 'key1');
    await page.locator('#cf-existing-details summary').click();

    const sampleTxt = 'v=SDPP1; a=mldsa87; ph=' + 'A'.repeat(86) + '==';
    await page.fill('#cf-txt', sampleTxt);
    await page.click('#cf-build-existing');

    await expect(page.locator('#cf-output')).toBeVisible();
    await expect(page.locator('#cf-pem-banner')).toBeHidden();
    await expect(page.locator('#cf-out-host')).toHaveText('key1._sdpp');
    await expect(page.locator('#cf-out-txt')).toHaveText(sampleTxt);
    await expect(page.locator('#cf-out-worker')).toContainText(sampleTxt);
    await expect(page.locator('#cf-check-link')).toHaveAttribute(
      'href',
      './check-domain.html?domain=example.co.uk&selector=key1',
    );
  });

  test('serves all preview integration downloads and SHA256SUMS cleanly', async ({ request, baseURL }) => {
    const files = [
      `./downloads/sdpp-wordpress-${version}.zip`,
      `./downloads/sdpp-cloudflare-${version}.zip`,
      `./downloads/sdpp-cloudflare-worker-${version}.js`,
      `./downloads/sdpp-drupal-${version}.tar.gz`,
      `./downloads/sdpp-ojs-${version}.tar.gz`,
    ];
    const manifest = await request.get(`./downloads/sdpp-integrations-${version}-SHA256SUMS.txt`);
    expect(manifest.status()).toBe(200);
    const sums = (await manifest.text()).trim().split(/\r?\n/);
    expect(sums).toHaveLength(files.length);
    for (const file of files) {
      // Vite labels .tar.gz as Content-Encoding: gzip. Hash the archive before HTTP decoding.
      const res = await new Promise<IncomingMessage>((accept, reject) =>
        get(new URL(file, baseURL), accept).on('error', reject));
      const body = await buffer(res);
      expect(res.statusCode, `HTTP 200 for ${file}`).toBe(200);
      expect(body.length, `non-empty ${file}`).toBeGreaterThan(100);
      expect(sums).toContain(`${createHash('sha256').update(body).digest('hex')}  ${file.split('/').pop()}`);
    }
  });
});
