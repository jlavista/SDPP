// End-to-end test of the SDPP desktop GUI: starts the real sdpp binary headlessly and drives it with Playwright.
//
//   node apps/sdpp-desktop/e2e/desktop.e2e.mjs [path-to-sdpp-binary]
//
// Environment: SDPP_E2E_WORK (scratch folder, default ./e2e-work next to this script),
// SDPP_E2E_SHOTS (screenshot folder, default <work>/shots), PLAYWRIGHT_BROWSERS_PATH as usual.
// The app runs with a throwaway home folder so keys and signed files never touch the real one.
import { spawn } from 'node:child_process';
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

  await step('generate a key', async () => {
    await page.getByRole('tab', { name: 'Keys' }).click();
    await page.locator('#kg-domain').fill('example.com');
    await page.locator('#kg-selector').fill('press1');
    await page.locator('#kg-pass').fill('correct horse battery');
    await page.locator('#kg-pass2').fill('correct horse battery');
    await page.locator('#keygen-btn').click();
    const result = page.locator('#keygen-result .verdict-card[data-kind=verified]');
    await result.waitFor();
    await assertText(result, 'Key created');
    await assertText(page.locator('#dns-record'), 'press1._sdpp.example.com');
    await assertText(page.locator('#dns-record'), 'v=SDPP1; k=ed25519; p=');
    const keyFile = join(home, 'sdpp-keys', 'press1-private.pem');
    assert.ok(existsSync(keyFile), 'key file saved');
    assert.match(readFileSync(keyFile, 'utf8'), /ENCRYPTED PRIVATE KEY/);
    results.txt = (await page.locator('#dns-record .code-row').nth(2).locator('code').textContent()).trim();
    results.key = keyFile;
    await page.screenshot({ path: join(shots, '1-keys.png'), fullPage: true });
  });

  await step('sign a PDF (embedded, 1 file)', async () => {
    await page.locator('#use-key-btn').click();
    assert.equal(await page.getByRole('tab', { name: 'Sign' }).getAttribute('aria-selected'), 'true');
    assert.equal(await page.locator('#sign-domain').inputValue(), 'example.com');
    assert.equal(await page.locator('#sign-selector').inputValue(), 'press1');
    assert.ok(await page.locator('#sign-pass').isVisible(), 'passphrase field shown for the encrypted key');
    await page.locator('#sign-pass').fill('correct horse battery');
    await page.locator('#sign-file-input').setInputFiles({ name: 'brochure.pdf', mimeType: 'application/pdf', buffer: pdf });
    await assertText(page.locator('#sign-drop'), 'signature goes inside the file');
    assert.ok(await page.locator('#sign-embed').isChecked());
    await page.locator('#sign-btn').click();
    const result = page.locator('#sign-result .verdict-card[data-kind=verified]');
    await result.waitFor();
    await assertText(result, 'Signed. Your file is ready (1 file).');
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
    assert.match(readFileSync(results.sidecar, 'utf8'), /^v=1; a=ed25519-sha256; d=example\.com; s=press1;/);
    await page.screenshot({ path: join(shots, '3-sign-detached.png'), fullPage: true });
  });

  await step('sign with a trusted timestamp (network; soft)', async () => {
    await page.locator('#sign-ts').check();
    assert.ok(await page.locator('#sign-tsa').isVisible());
    await page.locator('#sign-file-input').setInputFiles(join(root, 'fixtures', 'embedded', 'sample.png'));
    await page.locator('#sign-btn').click();
    const result = page.locator('#sign-result .verdict-card[data-kind=verified]');
    await result.waitFor({ timeout: 60000 });
    const text = await result.innerText();
    if (/TIMESTAMP\s+Trusted/i.test(text)) {
      results.stamped = join(downloads, 'sample-signed.png');
    } else {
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

  await step('verify the live sample (sdpp.net dispatch.txt)', async () => {
    const live = join(root, 'public', 'examples');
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
      console.log(`(network unavailable? got "${results.liveVerdict}") `);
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
