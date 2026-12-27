// The 4-step Domain Setup Wizard (setup.html): creating a key, DNS copy-paste instructions, live DNS checking,
// publication requirements for unsigned DNS, and the DNSSEC path without captures.
import { expect, test } from '@playwright/test';
import {
  ACAO, answerDns, archiveReply, AUTHENTIC_DATA, dnsResponse, dohQuery, downloadBytes, keyFiles, labeled, noOverflow, other, permaReply, python, relayUrl,
  RECURSION_AVAILABLE, ref, routeHttps, soa,
} from './helpers';

const PASSPHRASE = 'correct horse battery';

test('setup wizard walks a publisher through key creation, DNS check, website files and live verification', async ({ page }) => {
  test.setTimeout(120_000);
  const state = { dnsMode: 'nxdomain', httpsLive: false, pubLive: false, capture: 'conflict' };
  const archiveRequests: string[] = [];
  const keyUrl = 'https://acme.org/.well-known/sdpp/press1.txt';
  let generatedTxt = '';
  let generatedPub = '';

  const stopRouting = await routeHttps(page, async route => {
    const url = new URL(route.request().url());
    if (url.href === keyUrl) {
      return state.httpsLive
        ? route.fulfill({ status: 200, contentType: 'text/plain', headers: ACAO, body: `${generatedTxt}\n` })
        : route.fulfill({ status: 404, contentType: 'text/plain', headers: ACAO, body: 'not found' });
    }
    if (url.href === 'https://acme.org/.well-known/sdpp/press1.pub') {
      return state.pubLive
        ? route.fulfill({ status: 200, contentType: 'text/plain', headers: ACAO, body: `${generatedPub}\n` })
        : route.fulfill({ status: 404, contentType: 'text/plain', headers: ACAO, body: 'not found' });
    }
    if (url.href === `${relayUrl}?domain=acme.org&selector=press1`) {
      archiveRequests.push(url.href);
      const line = state.capture === 'conflict' ? other.dns_txt : state.capture === 'missing' ? undefined : generatedTxt;
      const reply = line ? permaReply('acme.org', 'press1', line, '2026-01-01T00:00:06.100Z') : archiveReply('acme.org', 'press1');
      return route.fulfill({ headers: ACAO, contentType: 'application/json', body: JSON.stringify(reply) });
    }
    const query = dohQuery(url);
    if (query) {
      if (state.dnsMode === 'unsigned' && url.hostname === 'dns.quad9.net') return route.abort();
      const { name, type } = query.questions![0];
      const response = dnsResponse(query);
      if (type === 'TXT' && name === 'press1._sdpp.acme.org') {
        if (state.dnsMode === 'wrong') response.answers = [{ name, type, class: 'IN', data: [other.dns_txt] }];
        else if (state.dnsMode === 'unsigned') response.answers = [{ name, type, class: 'IN', data: [generatedTxt] }];
      } else if (type === 'SOA' && name === 'press1._sdpp.acme.org') {
        response.authorities = [soa('acme.org')];
      } else if (type === 'DS' && name === 'acme.org') {
        response.flags! |= AUTHENTIC_DATA;
        response.authorities = [soa('org')];
      } else if (type === 'SOA' && name === 'acme.org') {
        response.answers = [soa('acme.org')];
      }
      return answerDns(route, response);
    }
    throw new Error(`Unexpected outbound request: ${url.href}`);
  });

  await page.clock.setFixedTime(new Date('2026-01-02T00:00:00Z'));
  await page.goto('./setup.html');
  await expect(page.getByRole('heading', { name: 'Set up your domain in 4 steps.' })).toBeVisible();
  expect(await noOverflow(page)).toBe(true);

  // Step 1: Passphrase validation then key creation.
  await page.getByLabel('Your signing domain').fill('acme.org');
  await page.getByLabel('Key name (selector)').fill('press1');
  await page.getByLabel('Passphrase to lock your private key').fill('short');
  await page.getByLabel('Repeat passphrase').fill('short');
  await page.locator('#w1-create').click();
  await expect(page.locator('#w1-status')).toContainText('at least 8 characters');

  await page.getByLabel('Passphrase to lock your private key').fill(PASSPHRASE);
  await page.getByLabel('Repeat passphrase').fill(PASSPHRASE);
  await page.locator('#w1-create').click();
  await expect(page.locator('#w1-ready')).toBeVisible();

  // Clicking Next before downloading reminds the user to save the private key.
  await page.locator('#w1-next').click();
  await expect(page.locator('#w1-download-reminder')).toBeVisible();

  // Download the encrypted .pem and verify the Python reference library can unlock it.
  const pemBytes = await downloadBytes(page, page.locator('#w-dl-pem'), 'press1.pem');
  await expect(page.locator('#w-pem-saved-badge')).toBeVisible();
  const pyOut = python(
    'import base64, json, sys; from sdpp import load_key_file, public_key; ' +
    'd = json.load(sys.stdin); k = load_key_file(d["pem"].encode(), d["pass"]); ' +
    'assert (k.domain, k.selector) == ("acme.org", "press1"); print(base64.b64encode(public_key(k.key)).decode())',
    { pem: pemBytes.toString('utf8'), pass: PASSPHRASE },
  ).trim();
  expect(Buffer.from(pyOut, 'base64')).toHaveLength(2592);

  // Step 2: Smart DNS copy-paste instructions.
  await page.locator('#w1-next').click();
  await expect(page.locator('#wizard-step-2')).toBeVisible();
  await expect(page.locator('#w2-host-short')).toHaveText('press1._sdpp');
  await expect(page.locator('#w2-host-full')).toHaveText('press1._sdpp.acme.org');
  generatedTxt = (await page.locator('#w2-txt-value').textContent())!.trim();
  expect(generatedTxt).toMatch(/^v=SDPP1; a=mldsa87; ph=[A-Za-z0-9+/]{86}==$/);

  // Step 3: Live DNS check — NXDOMAIN -> wrong value -> matching unsigned DNS.
  await page.locator('#w2-next').click();
  await expect(page.locator('#wizard-step-3')).toBeVisible();
  await expect(page.locator('#w3-result')).toContainText('Not visible in DNS yet');

  state.dnsMode = 'wrong';
  await page.locator('#w3-recheck').click();
  await expect(page.locator('#w3-result')).toContainText('does not match this key');
  await expect(page.locator('#w3-result')).toContainText('Do not overwrite an existing selector');

  state.dnsMode = 'unsigned';
  await page.locator('#w3-recheck').click();
  await expect(page.locator('#w3-result')).toContainText('DNS record found and matches your key!');
  expect(archiveRequests).toEqual([]);

  // Step 4: Website files (.txt & .pub), hosting config switcher, and live verification.
  await page.locator('#w3-next').click();
  await expect(page.locator('#wizard-step-4')).toBeVisible();
  await expect(page.locator('#w4-txt-badge')).toHaveText('Required for unsigned DNS');
  await expect(page.locator('#w4-tree')).toContainText('press1.txt');
  await expect(page.locator('#w4-witness-command')).toHaveText('sdpp witness save --domain acme.org --selector press1');
  await expect(page.locator('#w4-txt-url')).toHaveText('https://acme.org/.well-known/sdpp/press1.txt');
  await expect(page.locator('#w4-pub-url')).toHaveText('https://acme.org/.well-known/sdpp/press1.pub');

  const txtBytes = await downloadBytes(page, page.locator('#w-dl-txt'), 'press1.txt');
  expect(txtBytes.toString('utf8')).toBe(`${generatedTxt}\n`);
  const pubBytes = await downloadBytes(page, page.locator('#w-dl-pub'), 'press1.pub');
  generatedPub = pubBytes.toString('utf8').trim();
  expect(generatedPub).toBe(pyOut);

  await page.locator('#w4-host').selectOption('nginx');
  await expect(page.locator('#w4-host-code')).toContainText('location ^~ /.well-known/sdpp/');

  // A conflicting replay blocks readiness even with agreement from the reserve resolver.
  await expect(page.locator('#w4-witnesses')).toBeChecked();
  await page.locator('#w4-verify').click();
  await expect(page.locator('#w4-verify-result')).toContainText('Not ready');
  await expect(page.locator('#w4-verify-result')).toContainText('Newest capture differs');
  await expect(page.locator('#w4-done')).toBeHidden();
  expect(archiveRequests).toEqual([`${relayUrl}?domain=acme.org&selector=press1`]);

  // Disabling archive access must not turn agreement into a completed setup.
  await page.locator('#w4-witnesses').uncheck();
  await page.locator('#w4-verify').click();
  await expect(page.locator('#w4-verify-result')).toContainText('Setup incomplete');
  await expect(page.locator('#w4-verify-result')).toContainText('Cloudflare, Google, DNSSB');
  await expect(page.locator('#w4-done')).toBeHidden();

  state.httpsLive = true;
  state.pubLive = true;
  await page.locator('#w4-verify').click();
  await expect(page.locator('#w4-verify-result')).toContainText('Witness check skipped');
  await expect(page.locator('#w4-verify-result')).toContainText('Live and matches DNS byte for byte.');
  await expect(page.locator('#w4-done')).toBeHidden();
  expect(archiveRequests).toHaveLength(1);

  state.capture = 'missing';
  await page.locator('#w4-witnesses').check();
  await page.locator('#w4-verify').click();
  await expect(page.locator('#w4-verify-result')).toContainText('No usable capture');
  await expect(page.locator('#w4-verify-result a[href="https://perma.cc/AB12-CD34"]')).toContainText('listed 2026-01-01');
  await expect(page.locator('#w4-verify-result').getByRole('link', { name: /TimeGate/ })).toHaveAttribute('href', `https://perma.cc/timegate/${keyUrl}`);
  await expect(page.locator('#w4-done')).toBeHidden();

  // Recheck after publication without reloading the page or waiting for the reader cache to expire.
  state.capture = 'match';
  await page.locator('#w4-verify').click();
  await expect(page.locator('#w4-verify-result')).toContainText('Ready (DNS + public record)');
  await expect(page.locator('#w4-verify-result')).toContainText('Perma.cc AB12-CD34 - captured 2026-01-01T00:00:06Z - matches DNS');
  await expect(page.locator('#w4-verify-result')).toContainText('Readers also see a new-key warning until that copy is 30 days old.');
  await expect(page.locator('#w4-done')).toBeVisible();
  await expect(page.locator('#w4-sign-link')).toHaveAttribute('href', './sign-file.html');
  await expect(page.locator('#w4-rev-line')).toHaveText('v=SDPP1; a=mldsa87; ph=');

  await stopRouting();
});

test('setup wizard takes the domain and selector of an existing private key from the file', async ({ page }) => {
  const calls: string[] = [];
  await page.route(/^https:\/\//, route => { calls.push(route.request().url()); return route.abort(); });
  await page.goto('./setup.html');
  await page.getByLabel('Your signing domain').fill('typed.example');
  await page.locator('#w1-existing-box summary').click();
  const choose = (pem: Buffer) => page.locator('#w-existing-pem').setInputFiles({
    name: 'press9 (1).pem', mimeType: 'application/x-pem-file', buffer: pem });
  await choose(Buffer.from(ref.private_key_pem));
  await expect(page.locator('#w1-status')).toContainText('Could not load keyThe key file must begin with the lines "SDPP-Domain: <domain>"');
  const locked = keyFiles.find(k => k.id === 'mldsa87-pbes2-sha256-aes256')!;
  await choose(labeled(locked.pem, 'news.example.org', 'key1'));
  await expect(page.locator('#w1-status')).toHaveText('This key signs as key1._sdpp.news.example.org. Enter its passphrase, then click Unlock key.');
  await page.getByLabel('Passphrase for this key').fill(locked.passphrase!);
  await page.locator('#w-existing-unlock').click();
  await expect(page.locator('#wizard-step-2')).toBeVisible();
  await expect(page.locator('#w2-host-full')).toHaveText('key1._sdpp.news.example.org');
  await expect(page.locator('#w2-txt-value')).toHaveText(ref.dns_txt);
  await page.locator('#w2-back').click();
  await expect(page.getByLabel('Your signing domain')).toHaveValue('news.example.org');
  await expect(page.getByLabel('Key name (selector)')).toHaveValue('key1');
  expect(calls).toEqual([]);
});

test('setup wizard handles existing public key + DNSSEC and stays free of overflow on mobile', async ({ page }) => {
  const stopRouting = await routeHttps(page, async route => {
    const url = new URL(route.request().url());
    if (url.href === 'https://news.example.org/.well-known/sdpp/key1.pub') {
      return route.fulfill({ status: 404, contentType: 'text/plain', headers: ACAO, body: 'missing' });
    }
    const query = dohQuery(url);
    if (query) {
      const { name, type } = query.questions![0];
      const response = dnsResponse(query, RECURSION_AVAILABLE | AUTHENTIC_DATA);
      if (type === 'TXT' && name === 'key1._sdpp.news.example.org') {
        response.answers = [{ name, type, class: 'IN', data: [ref.dns_txt] }];
      }
      return answerDns(route, response);
    }
    throw new Error(`Unexpected outbound request: ${url.href}`);
  });

  await page.setViewportSize({ width: 360, height: 740 });
  await page.goto('./setup.html');
  expect(await noOverflow(page)).toBe(true);

  await page.getByLabel('Your signing domain').fill('news.example.org');
  await page.getByLabel('Key name (selector)').fill('key1');
  await page.locator('#w1-existing-box summary').click();
  await page.locator('#w-existing-pub').fill(ref.public_key_base64);
  await page.locator('#w-existing-use-pub').click();

  // Subdomain short host suggestion
  await expect(page.locator('#wizard-step-2')).toBeVisible();
  await expect(page.locator('#w2-host-short')).toHaveText('key1._sdpp.news');
  await page.locator('#w2-zone').selectOption('news.example.org');
  await expect(page.locator('#w2-host-short')).toHaveText('key1._sdpp');
  await expect(page.locator('#w2-host-full')).toHaveText('key1._sdpp.news.example.org');
  expect(await noOverflow(page)).toBe(true);

  // Step 3 detects DNSSEC
  await page.locator('#w2-next').click();
  await expect(page.locator('#w3-result')).toContainText('DNS verified (DNSSEC)');

  // Step 4 marks .txt optional and final check reports Ready (DNSSEC)
  await page.locator('#w3-next').click();
  await expect(page.locator('#w4-dnssec-note')).toBeVisible();
  await expect(page.locator('#w4-unsigned')).toBeHidden();
  await expect(page.locator('#w4-txt-badge')).toHaveText('Optional (DNSSEC)');
  await page.locator('#w4-verify').click();
  await expect(page.locator('#w4-verify-result')).toContainText('Ready (DNSSEC)');
  await expect(page.locator('#w4-done')).toBeVisible();

  await stopRouting();
});
