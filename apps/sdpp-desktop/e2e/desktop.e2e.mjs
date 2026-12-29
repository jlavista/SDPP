// End-to-end test of the SDPP desktop GUI: starts the real sdpp binary headlessly and drives it with Playwright.
//
//   node apps/sdpp-desktop/e2e/desktop.e2e.mjs [path-to-sdpp-binary]
//
// Environment: SDPP_E2E_WORK (scratch folder, default ./e2e-work next to this script),
// SDPP_E2E_SHOTS (screenshot folder, default <work>/shots), PLAYWRIGHT_BROWSERS_PATH as usual.
// The app runs with a throwaway home folder so keys and signed files never touch the real one.
// Steps marked "network; soft" need the internet (DNS over HTTPS, timestamp authorities) and only
// print a note when it is unavailable; every other step works offline.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { chromium } from '@playwright/test';

const here = dirname(fileURLToPath(import.meta.url));
const appDir = resolve(here, '..');
const root = resolve(appDir, '..', '..');
const exe = resolve(process.argv[2] || join(appDir, process.platform === 'win32' ? 'sdpp.exe' : 'sdpp'));
const work = resolve(process.env.SDPP_E2E_WORK || join(here, 'e2e-work'));
const shots = resolve(process.env.SDPP_E2E_SHOTS || join(work, 'shots'));
const home = join(work, 'home');
const downloads = join(home, 'Downloads');

assert.ok(existsSync(exe), `sdpp binary not found at ${exe}; build it first (go build -o sdpp.exe .)`);
rmSync(home, { recursive: true, force: true });
mkdirSync(downloads, { recursive: true });
mkdirSync(shots, { recursive: true });

const vectors = JSON.parse(readFileSync(join(root, 'fixtures', 'sdpp-embedded-vectors-00.json'), 'utf8'));
const pdf = Buffer.from(vectors.cases.find(c => c.binding === 'pdf').unsigned_base64, 'base64');
const note = Buffer.from('Press release: SDPP desktop end-to-end test.\n');
const sample = readFileSync(join(root, 'fixtures', 'embedded', 'sample.png'));
const algLabel = 'ML-DSA-87, post-quantum signature';

function startApp() {
  const child = spawn(exe, ['app', '--no-browser', '--no-native-dialogs'], {
    env: { ...process.env, USERPROFILE: home, HOME: home },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  const url = new Promise((resolveUrl, reject) => {
    const timer = setTimeout(() => reject(new Error(`no URL printed:\n${output}`)), 15000);
    const onData = chunk => {
      output += chunk;
      const m = output.match(/http:\/\/127\.0\.0\.1:\d+\/\?t=[0-9a-f]+/);
      if (m) { clearTimeout(timer); resolveUrl(m[0]); }
    };
    child.stdout.on('data', onData);
    child.stderr.on('data', onData);
    child.on('exit', code => reject(new Error(`sdpp exited early (${code}):\n${output}`)));
  });
  const exited = new Promise(r => child.on('exit', code => r(code)));
  return { child, url, exited, output: () => output };
}

const results = {};
const step = async (name, fn) => {
  process.stdout.write(`- ${name} … `);
  await fn();
  console.log('ok');
};

const app = startApp();
const url = await app.url;
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1180, height: 900 }, deviceScaleFactor: 1 });
const consoleErrors = [];
page.on('console', m => { if (m.type() === 'error') consoleErrors.push(m.text()); });
page.on('pageerror', e => consoleErrors.push(e.message));

try {
  await step('security: page without the token is refused', async () => {
    const res = await page.request.get(url.replace(/\?t=.*/, ''));
    assert.equal(res.status(), 403);
    const rebind = await page.request.get(url.replace('127.0.0.1', 'localhost'));
    assert.equal(rebind.status(), 403);
  });

  await step('open the app', async () => {
    await page.goto(url);
    await page.getByRole('tab', { name: 'Verify' }).waitFor();
    assert.equal(await page.getByRole('tab', { name: 'Verify' }).getAttribute('aria-selected'), 'true');
    await page.screenshot({ path: join(shots, '0-verify-start.png'), fullPage: true });
  });

  await step('setup wizard: generate ML-DSA-87 key, check DNS values and export website JSON', async () => {
    await page.getByRole('tab', { name: 'Keys' }).click();
    assert.ok(await page.locator('#keys-mode-wizard').isChecked(), 'Setup wizard is the default Keys mode');
    await page.locator('#kg-domain').fill('example.com');
    await page.locator('#kg-selector').fill('press1');
    await page.locator('#kg-pass').fill('correct horse battery');
    await page.locator('#kg-pass2').fill('correct horse battery');
    await page.locator('#keygen-btn').click();
    const result = page.locator('#keygen-result .verdict-card[data-kind=verified]');
    await result.waitFor({ timeout: 30000 });
    await assertText(result, 'Key created');
    await assertText(result, algLabel);
    assert.equal(await result.locator('.saved-list li').count(), 2);
    const keys = join(home, 'sdpp-keys');
    const keyFile = join(keys, 'press1.pem');
    assert.match(readFileSync(keyFile, 'utf8'),
      /^SDPP-Domain: example\.com\nSDPP-Selector: press1\n\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n/);
    const recordName = readdirSync(keys).find(name => name.endsWith('.json'));
    assert.match(recordName, /^[a-z2-7]{4}(-[a-z2-7]{4}){4}\.json$/);
    const line = readFileSync(join(keys, recordName), 'utf8');
    const { p, ph } = JSON.parse(line);
    assert.equal(line, `{"v":"SDPP1","d":"example.com","s":"press1","a":"mldsa87","p":"${p}","ph":"${ph}"}\n`);
    assert.match(p, /^[A-Za-z0-9+/]{3456}$/);
    assert.equal(ph, createHash('sha512').update(Buffer.from(p, 'base64')).digest('base64'));
    results.url = `https://example.com/.well-known/sdpp/${recordName}`;
    results.key = keyFile;
    await page.screenshot({ path: join(shots, '1-keys.png'), fullPage: true });

    // Step 2: DNS values
    await page.locator('#wiz-1-next').click();
    await page.locator('#wiz-step-2').waitFor();
    await assertText(page.locator('#wiz-host-short'), 'press1._sdpp');
    await assertText(page.locator('#wiz-host-full'), 'press1._sdpp.example.com');
    results.txt = (await page.locator('#wiz-txt-val').textContent()).trim();
    assert.equal(results.txt, `v=SDPP1; a=mldsa87; ph=${ph}`);
    await page.screenshot({ path: join(shots, '1a-wizard-dns.png'), fullPage: true });

    const checks = [];
    await page.route('**/api/check-domain', async route => {
      const req = route.request().postDataJSON();
      checks.push(req);
      const dns = { name: 'press1._sdpp.example.com', state: 'insecure', level: 'ok', record: results.txt };
      const file = { url: results.url, level: 'ok', summary: 'Matches DNS' };
      await route.fulfill({ json: req.dnsOnly ? { dns } : {
        domain: req.domain, selector: req.selector, dns, ready: !req.noWitness, https: file,
        kind: req.noWitness ? 'other' : 'verified', registrationRows: [],
        summary: req.noWitness ? 'Witness check skipped.' : 'Matching website record and capture.',
      } });
    });
    await page.locator('#wiz-2-next').click();
    await assertText(page.locator('#wiz-dns-result'), 'Three resolvers agree');
    assert.equal(checks[0].dnsOnly, true);
    await page.locator('#wiz-3-next').click();
    await page.locator('#wiz-step-4').waitFor();
    assert.equal(await page.locator('#https-file pre').textContent(), line);
    for (const host of ['cf-netlify', 'azure', 'nginx', 'apache', 'caddy']) {
      await page.locator('#wiz-4-host').selectOption(host);
      await assertText(page.locator('#wiz-4-host-code'), 'application/json');
      await assertText(page.locator('#wiz-4-host-code'), recordName);
    }
    await assertText(page.locator('#wiz-4-unsigned'), 'confirm a matching replay');
    assert.ok(await page.locator('#wiz-witnesses').isChecked());
    await page.locator('#wiz-witnesses').uncheck();
    await page.locator('#wiz-verify-btn').click();
    await assertText(page.locator('#wiz-verify-result'), 'Witness check skipped.');
    assert.equal(await page.locator('#wiz-verify-result [data-kind=verified]').count(), 0);
    assert.equal(checks[1].noWitness, true);
    await page.locator('#wiz-witnesses').check();
    await page.locator('#wiz-verify-btn').click();
    await assertText(page.locator('#wiz-verify-result'), 'All set! example.com is ready.');
    assert.equal(checks[2].noWitness, false);
    await page.unroute('**/api/check-domain');

    // Export .well-known/sdpp/ directly into a scratch website folder.
    const siteRoot = join(work, 'site-root');
    rmSync(siteRoot, { recursive: true, force: true });
    mkdirSync(siteRoot, { recursive: true });
    await page.locator('#wiz-export-folder').fill(siteRoot);
    await page.locator('#wiz-export-go').click();
    await page.locator('#wiz-export-result .verdict-card[data-kind=verified]').waitFor({ timeout: 15000 });
    assert.deepEqual(readdirSync(join(siteRoot, '.well-known', 'sdpp')), [recordName]);
    assert.equal(readFileSync(join(siteRoot, '.well-known', 'sdpp', recordName), 'utf8'), line);
    await page.screenshot({ path: join(shots, '1c-wizard-files.png'), fullPage: true });
    await page.locator('#keys-mode-check').check();
    await page.locator('#inspect-key-file').setInputFiles({ name: 'download.json', mimeType: 'application/json', buffer: Buffer.from(line) });
    await page.locator('#inspect-key-form button').click();
    await assertText(page.locator('#inspect-key-result'), results.url);
    await assertText(page.locator('#inspect-key-result'), 'unverified');
    await page.locator('#inspect-key-file').setInputFiles({ name: 'download.json', mimeType: 'application/json',
      buffer: Buffer.from('{"v":"SDPP1","d":"example.com","s":"press1","a":"mldsa87","ph":""}\n') });
    await page.locator('#inspect-key-form button').click();
    await assertText(page.locator('#inspect-key-result'), 'Revoked file');
    await assertText(page.locator('#inspect-key-result'), 'unknown without the original fingerprint');
    await page.locator('#keys-mode-wizard').check();
  });

  await step('scheduled and past retirement do not promise unconditional verification (mocked)', async () => {
    await page.locator('#keys-mode-check').check();
    const result = page.locator('#check-result');
    for (const retired of [false, true]) {
      const file = { url: results.url, level: 'ok', summary: 'Matches DNS' };
      await page.route('**/api/check-domain', route => route.fulfill({ json: {
        domain: 'example.com', selector: 'press1', ready: !retired, retired, not_after: retired ? 0 : 2500000000,
        kind: retired ? 'invalid' : 'verified', verdict: retired ? 'Not ready' : 'Ready (DNSSEC)',
        summary: 'A trusted RFC 3161 timestamp is required.',
        dns: { name: 'press1._sdpp.example.com', record: results.txt, level: retired ? 'error' : 'warning' },
        https: file, registrationRows: [],
      } }));
      await page.locator('#check-btn').click();
      await assertText(result, retired ? 'Retired — not ready' : 'Retirement scheduled');
      await assertText(result, 'trusted RFC 3161 timestamp');
      assert.doesNotMatch(await result.innerText(), /will verify/);
      await page.unroute('**/api/check-domain');
    }
    await page.locator('#keys-mode-wizard').check();
  });

  await step('check domain: the new key is not published (network; soft)', async () => {
    await page.locator('#keys-mode-check').check();
    assert.equal(await page.locator('#ck-domain').inputValue(), 'example.com');
    assert.equal(await page.locator('#ck-selector').inputValue(), 'press1');
    await page.locator('#check-btn').click();
    const card = page.locator('#check-result .verdict-card:not([data-kind=busy])');
    await card.first().waitFor({ timeout: 60000 });
    const text = await card.first().innerText();
    if (/Not ready/.test(text)) {
      assert.match(text, /Setup is incomplete for example\.com/);
      await page.screenshot({ path: join(shots, '1b-check-domain.png'), fullPage: true });
    } else {
      console.log(`(network unavailable? got "${text.split('\n')[0]}") `);
    }
    await page.locator('#keys-mode-wizard').check();
    await page.locator('#wiz-nav-1').click();
  });

  await step('save a selector and check a recent Internet Archive capture (mocked)', async () => {
    const url = results.url.replace('example.com', 'example.org');
    const calls = [];
    await page.route('**/api/witness', async route => {
      const req = route.request().postDataJSON();
      calls.push(req);
      if (req.action === 'status') {
        const at = Math.floor(Date.now() / 1000) - 86400;
        return route.fulfill({ json: {
          url, dns: req.ph ? 'v=SDPP1; a=mldsa87; ph=' : results.txt, revoked: !!req.ph,
          threshold: 2592000, min_witnesses: 1, on_record_since: at, recent: true,
          witnesses: [{ id: 'ia', observations: [{ at, match: true, url: `https://web.archive.org/web/*/${url}` }] }],
        } });
      }
      await route.fulfill({ json: { url, dns: results.txt, saves: [
        req.confirm ? { id: 'ia', status: 'archived', pointer: 'ia:20261201123456' }
          : { id: 'ia', status: 'manual', link: `https://web.archive.org/save/${url}` },
      ] } });
    });
    await page.locator('#keys-mode-witness').check();
    await page.locator('#witness-domain').fill('example.org');
    await page.locator('#witness-selector').fill('key1');
    const save = page.locator('#witness-form button[value=save]');
    const confirm = page.locator('#witness-confirm');
    const result = page.locator('#witness-result');
    await save.click();
    await assertText(result, 'ia: manual');
    assert.equal(await result.locator('a').getAttribute('href'), `https://web.archive.org/save/${url}`);
    await confirm.check();
    await page.locator('#witness-selector').fill('key2');
    assert.equal(await confirm.isChecked(), false);
    await page.locator('#witness-selector').fill('key1');
    await confirm.check();
    await save.click();
    await assertText(result, 'wit=ia:20261201123456');
    assert.deepEqual(calls.map(c => [c.action, c.domain, c.selector, c.confirm]),
      [['save', 'example.org', 'key1', false], ['save', 'example.org', 'key1', true]]);
    assert.equal(await confirm.isChecked(), false);
    await page.locator('#witness-form button[value=status]').click();
    await assertText(result, 'On record since');
    await assertText(result.locator('.note.warn'), 'less than 30 days old');
    await assertText(result, 'Internet Archive');
    await page.locator('#witness-ph').fill(results.txt.split('; ph=')[1]);
    await page.locator('#witness-form button[value=status]').click();
    await assertText(result, 'DNS revokes this selector');
    await assertText(result, 'cannot restore authorization');
    await assertText(result, 'On record since');
    assert.equal(await result.locator('.note.warn').count(), 0);
    await page.unroute('**/api/witness');
    await page.locator('#keys-mode-wizard').check();
  });

  await step('sign a PDF (embedded, 1 file)', async () => {
    await page.locator('#use-key-btn').click();
    assert.equal(await page.getByRole('tab', { name: 'Sign' }).getAttribute('aria-selected'), 'true');
    await assertText(page.locator('#sign-key'), 'Signs as press1._sdpp.example.com');
    assert.equal(await page.locator('#sign-domain, #sign-selector').count(), 0, 'nothing asks who is signing');
    assert.ok(await page.locator('#sign-pass').isVisible(), 'passphrase field shown for the encrypted key');
    assert.ok(await page.locator('#sign-ts').isChecked(), 'trusted timestamps are on by default');
    assert.ok(await page.locator('#sign-dns').isChecked(), 'DNSSEC evidence is on by default');
    await assertText(page.locator('#sign-ts-hint'), 'never your file or key');
    await assertText(page.locator('#sign-dns-hint'), 'asks Certum to timestamp it together with the signature');
    await page.locator('#sign-ts').uncheck(); // the offline steps sign without a timestamp
    assert.ok(await page.locator('#sign-dns').isDisabled(), 'offline signing also disables DNS evidence');
    await page.locator('#sign-pass').fill('correct horse battery');
    await page.locator('#sign-file-input').setInputFiles({ name: 'brochure.pdf', mimeType: 'application/pdf', buffer: pdf });
    await assertText(page.locator('#sign-drop'), 'signature goes inside the file');
    assert.ok(await page.locator('#sign-embed').isChecked());
    await page.locator('#sign-btn').click();
    const result = page.locator('#sign-result .verdict-card[data-kind=verified]');
    await result.waitFor({ timeout: 30000 });
    await assertText(result, 'Signed. Your file is ready (1 file).');
    await assertText(result, algLabel);
    await assertText(result, 'Not requested');
    assert.equal(await result.locator('.saved-list li').count(), 1);
    results.pdf = join(downloads, 'brochure-signed.pdf');
    assert.ok(existsSync(results.pdf), 'signed PDF saved in Downloads');
    const [download] = await Promise.all([page.waitForEvent('download'), result.getByRole('link', { name: /Save a copy/ }).click()]);
    assert.equal(download.suggestedFilename(), 'brochure-signed.pdf');
    assert.deepEqual(readFileSync(await download.path()), readFileSync(results.pdf));
    await page.screenshot({ path: join(shots, '2-sign-embedded.png'), fullPage: true });
  });

  await step('wrong passphrase is reported on the field', async () => {
    await page.locator('#sign-pass').fill('not the passphrase');
    await page.locator('#sign-file-input').setInputFiles({ name: 'press-note.txt', mimeType: 'text/plain', buffer: note });
    await page.locator('#sign-btn').click();
    await assertText(page.locator('#sign-result .verdict-card[data-kind=invalid]'), 'Wrong passphrase');
    assert.equal(await page.locator('#sign-pass').getAttribute('aria-invalid'), 'true');
  });

  await step('choose the key again under another name: the file says who signs', async () => {
    const renamed = { name: 'example.org-key9 (1).pem', mimeType: 'application/x-pem-file', buffer: readFileSync(results.key) };
    await page.locator('#sign-key-input').setInputFiles(renamed);
    await assertText(page.locator('#sign-key'), 'Signs as press1._sdpp.example.com');
    const bare = Buffer.from(readFileSync(results.key, 'utf8').split('\n\n')[1]);
    await page.locator('#sign-key-input').setInputFiles({ ...renamed, buffer: bare });
    await assertText(page.locator('#sign-key'), 'must begin with the lines "SDPP-Domain: <domain>"');
    await page.locator('#sign-btn').click();
    await assertText(page.locator('#sign-result .verdict-card[data-kind=invalid]'), 'must begin with the lines "SDPP-Domain: <domain>"');
    await page.locator('#sign-key-input').setInputFiles(renamed);
    await page.locator('#sign-pass').waitFor();
  });

  await step('sign a text file (detached, 2 files)', async () => {
    await page.locator('#sign-pass').fill('correct horse battery');
    await page.locator('#sign-btn').click();
    const result = page.locator('#sign-result .verdict-card[data-kind=verified]');
    await result.waitFor();
    await assertText(result, 'Signed. Keep these 2 files together.');
    assert.equal(await result.locator('.saved-list li').count(), 2);
    results.txtFile = join(downloads, 'press-note.txt');
    results.sidecar = join(downloads, 'press-note.txt.sdpp');
    assert.deepEqual(readFileSync(results.txtFile), note);
    assert.match(readFileSync(results.sidecar, 'utf8'), /^v=1; a=mldsa87; d=example\.com; s=press1;/);
    assert.doesNotMatch(readFileSync(results.sidecar, 'utf8'), /; (dns|tst)=/);
    await page.screenshot({ path: join(shots, '3-sign-detached.png'), fullPage: true });
  });

  await step('sign a folder (signature inside where possible), then again: nothing to sign', async () => {
    const kit = join(work, 'press-kit');
    rmSync(kit, { recursive: true, force: true });
    mkdirSync(kit, { recursive: true });
    writeFileSync(join(kit, 'photo.png'), sample);
    writeFileSync(join(kit, 'notes.txt'), note);
    await page.locator('label', { hasText: 'A whole folder' }).click();
    assert.equal(await page.locator('#sign-btn').innerText(), 'Sign folder');
    await page.locator('#sign-folder').fill(kit);
    assert.ok(!(await page.locator('#sign-ts').isChecked()), 'timestamps still off');
    await page.locator('#sign-btn').click();
    const result = page.locator('#sign-result .verdict-card[data-kind=verified]');
    await result.waitFor({ timeout: 30000 });
    await assertText(result, 'Folder signed');
    await assertText(result, 'Signed 2 files as example.com');
    await assertText(result, algLabel);
    assert.ok(existsSync(join(kit, 'notes.txt.sdpp')), 'text file signed in a .sdpp file');
    assert.ok(!existsSync(join(kit, 'photo.png.sdpp')), 'no .sdpp file for the PNG');
    assert.notDeepEqual(readFileSync(join(kit, 'photo.png')), sample, 'signature embedded in the PNG');
    await page.screenshot({ path: join(shots, '3b-sign-folder.png'), fullPage: true });
    await page.locator('#sign-btn').click();
    const again = page.locator('#sign-result .verdict-card[data-kind=other]');
    await again.waitFor({ timeout: 30000 });
    await assertText(again, 'Every file is already signed by you.');
    await page.locator('label', { hasText: 'One file' }).click();
    assert.equal(await page.locator('#sign-btn').innerText(), 'Sign file');
  });

  await step('sign with a trusted timestamp (network; soft)', async () => {
    await page.locator('#sign-ts').check();
    await page.locator('#sign-file-input').setInputFiles(join(root, 'fixtures', 'embedded', 'sample.png'));
    await page.locator('#sign-btn').click();
    const result = page.locator('#sign-result .verdict-card[data-kind=verified]');
    await result.waitFor({ timeout: 90000 });
    const text = await result.innerText();
    if (/TIMESTAMP\s+Trusted/i.test(text)) {
      results.stamped = join(downloads, 'sample-signed.png');
      results.stampedBy = text.match(/by ([^\n]+)/)?.[1];
    } else {
      assert.match(text, /Not added/);
      console.log('(timestamp authority unreachable; signed without it) ');
    }
    await page.locator('#sign-ts').uncheck();
  });

  await step('verify the signed PDF (test domain: clear "could not confirm" result)', async () => {
    await page.getByRole('tab', { name: 'Verify' }).click();
    await page.locator('#verify-file-input').setInputFiles(results.pdf);
    await assertText(page.locator('#verify-drop'), 'signature inside');
    await page.locator('#verify-btn').click();
    const card = page.locator('#verify-result .verdict-card:not([data-kind=busy])');
    await card.first().waitFor({ timeout: 30000 });
    const kind = await card.first().getAttribute('data-kind');
    const text = await card.first().innerText();
    assert.ok(['other', 'invalid'].includes(kind), `unexpected verdict ${kind}`);
    assert.match(text, /example\.com/);
    if (kind === 'other') assert.match(text, /signature itself is intact/);
    assert.ok((await card.first().textContent()).includes(algLabel), 'algorithm named in the details');
    results.pdfVerdict = text.split('\n')[0];
    await page.screenshot({ path: join(shots, '4-verify-test-domain.png'), fullPage: true });
  });

  await step('verify shows the trusted timestamp', async () => {
    if (!results.stamped) return;
    await page.locator('#verify-file-input').setInputFiles(results.stamped);
    await page.locator('#verify-btn').click();
    const card = page.locator('#verify-result .verdict-card:not([data-kind=busy])');
    await card.first().waitFor({ timeout: 30000 });
    await assertText(card.first(), 'Trusted');
    await assertText(card.first(), 'by ');
    assert.doesNotMatch(await card.first().innerText(), /by [^\n]*(Common Name|Organization):/, 'authority shown by name');
    await page.screenshot({ path: join(shots, '4b-verify-timestamp.png'), fullPage: true });
  });

  await step('verify a tampered copy shows Invalid', async () => {
    const bad = Buffer.from(readFileSync(results.txtFile));
    bad[0] ^= 1;
    await page.locator('#verify-file-input').setInputFiles({ name: 'press-note.txt', mimeType: 'text/plain', buffer: bad });
    await page.locator('#verify-sidecar-input').setInputFiles(results.sidecar);
    await assertText(page.locator('#verify-sidecar-name'), 'press-note.txt.sdpp');
    await page.locator('#verify-btn').click();
    const card = page.locator('#verify-result .verdict-card[data-kind=invalid]');
    await card.waitFor({ timeout: 30000 });
    await assertText(card, 'Do not trust this signature');
    await page.locator('#verify-sidecar-clear').click();
  });

  await step('show the public record and turn off both automatic lookups', async () => {
    const url = results.url;
    await page.route('**/api/verify', async route => {
      const body = route.request().postDataJSON();
      assert.equal(body.confirmPublisher, false);
      const enabled = body.witnessIds.includes('ia');
      const status = enabled ? 'Verified (DNS + public record)' : 'Verified (DNS, 3 resolvers)';
      await route.fulfill({ json: {
        name: 'brochure-signed.pdf', signature: 'embedded', bindingLabel: 'PDF', summary: { states: ['Verified'] },
        records: [{ status, kind: 'verified', domain: 'example.com', displayDomain: 'example.com', selector: 'press1',
          reason: enabled ? 'Three resolvers agree and dated captures corroborate the key.' : 'Three independent resolvers agree on the key record.',
          timeStatus: 'absent', timeWarnings: [],
          threshold: 2592000, min_witnesses: 1, on_record_since: enabled ? 1795219200 : null, recent: enabled,
          witnesses: enabled ? [{ id: 'ia', observations: [{ at: 1795219200, match: true, url: `https://web.archive.org/web/20261121000000id_/${url}` }] }] : [] }],
      } });
    });
    await page.locator('#verify-file-input').setInputFiles(results.pdf);
    await assertText(page.locator('#verify-drop'), 'signature inside');
    await page.locator('#verify-btn').click();
    await assertText(page.locator('#verify-result'), 'On record since 2026-11-21');
    await assertText(page.locator('#verify-result .note.warn'), 'the oldest matching archive copy of this key record is less than 30 days old');
    await assertText(page.locator('#verify-result'), 'Internet Archive');
    await page.screenshot({ path: join(shots, 'verify-public-record.png'), fullPage: true });
    await page.locator('input[name=witness]').first().evaluate(el => { el.closest('details').open = true; });
    for (const input of await page.locator('input[name=witness]').all()) await input.uncheck();
    await page.locator('#verify-btn').click();
    await assertText(page.locator('#verify-result'), 'Verified (DNS, 3 resolvers)');
    assert.doesNotMatch(await page.locator('#verify-result').innerText(), /On record since|oldest matching archive copy/);
    for (const input of await page.locator('input[name=witness]').all()) await input.check();
    await page.unroute('**/api/verify');
  });

  await step('verify the live sample (sdpp.net dispatch.txt, key pq1; network; soft)', async () => {
    const live = join(root, 'examples');
    await page.locator('#verify-file-input').setInputFiles(join(live, 'dispatch.txt'));
    await page.locator('#verify-sidecar-input').setInputFiles(join(live, 'dispatch.txt.sdpp'));
    await page.locator('#verify-btn').click();
    const card = page.locator('#verify-result .verdict-card:not([data-kind=busy])');
    await card.first().waitFor({ timeout: 30000 });
    const kind = await card.first().getAttribute('data-kind');
    results.liveVerdict = (await card.first().innerText()).split('\n')[0];
    if (kind === 'verified') {
      await assertText(card.first(), 'sdpp.net');
      await page.screenshot({ path: join(shots, '5-verify-live.png'), fullPage: true });
    } else {
      console.log(`(live key not confirmed: got "${results.liveVerdict}") `);
    }
  });

  await step('keyboard: arrow keys move between tabs', async () => {
    await page.getByRole('tab', { name: 'Verify' }).focus();
    await page.keyboard.press('ArrowRight');
    assert.equal(await page.getByRole('tab', { name: 'Sign' }).getAttribute('aria-selected'), 'true');
    await page.keyboard.press('ArrowLeft');
  });

  await step('no console errors', async () => {
    assert.deepEqual(consoleErrors.filter(e => !/Failed to load resource/.test(e)), []);
  });

  await step('wording: no blanket "post-quantum verified", no Ed25519', async () => {
    const all = await page.locator('body').textContent();
    assert.doesNotMatch(all, /post-quantum verified/i);
    assert.doesNotMatch(all, /ed25519/i);
  });

  await step('Quit stops the app', async () => {
    await page.locator('#quit-btn').click();
    await assertText(page.locator('body'), 'SDPP Desktop has stopped');
    const code = await Promise.race([app.exited, new Promise(r => setTimeout(() => r('timeout'), 5000))]);
    assert.equal(code, 0);
  });
} catch (err) {
  await page.screenshot({ path: join(shots, 'failure.png'), fullPage: true }).catch(() => {});
  console.log('FAILED');
  console.error(err);
  console.error(app.output());
  process.exitCode = 1;
} finally {
  await browser.close();
  if (app.child.exitCode === null) app.child.kill();
}

writeFileSync(join(work, 'results.json'), JSON.stringify(results, null, 2));
console.log(`\nScreenshots: ${shots}\n${readdirSync(shots).join('\n')}`);

async function assertText(locator, text) {
  await locator.first().waitFor();
  const deadline = Date.now() + 10000;
  let got = '';
  while (Date.now() < deadline) {
    got = await locator.first().innerText();
    if (got.includes(text)) return;
    await new Promise(r => setTimeout(r, 100));
  }
  assert.fail(`expected "${text}" in:\n${got}`);
}
