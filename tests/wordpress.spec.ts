import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { inflateRawSync } from 'node:zlib';
import { answerDns, AUTHENTIC_DATA, dnsResponse, dohQuery, RECURSION_AVAILABLE } from './helpers';

type Bundle = typeof import('../integrations/shared/sdpp-browser');

const version = '0.4.0-preview.10';
const SITE = 'https://wp.example';

/** The members of a ZIP written by scripts/build-integrations.mjs: stored or deflated, sizes in the central directory. */
function unzip(zip: Buffer): Map<string, Buffer> {
  const end = zip.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  const members = new Map<string, Buffer>();
  let at = zip.readUInt32LE(end + 16);
  for (let left = zip.readUInt16LE(end + 10); left > 0; left--) {
    expect(zip.readUInt32LE(at)).toBe(0x02014b50);
    const method = zip.readUInt16LE(at + 10), size = zip.readUInt32LE(at + 20), nameLength = zip.readUInt16LE(at + 28);
    const local = zip.readUInt32LE(at + 42);
    const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
    const data = zip.subarray(start, start + size);
    members.set(zip.toString('utf8', at + 46, at + 46 + nameLength), method === 8 ? inflateRawSync(data) : Buffer.from(data));
    at += 46 + nameLength + zip.readUInt16LE(at + 30) + zip.readUInt16LE(at + 32);
  }
  return members;
}

// Runs the packaged PHP with just enough of WordPress stubbed: `page` renders the settings page for the settings on
// standard input; `label` reads a private key label; `save` runs the publication REST handler.
const PHP_HOST = `<?php
define('ABSPATH', __DIR__ . '/');
$input = (string) file_get_contents('php://stdin');
$GLOBALS['settings'] = $argv[2] === 'page' ? json_decode($input, true) : [];
function get_option($n, $d = false) { return $n === 'sdpp_provenance_settings' ? $GLOBALS['settings'] : $d; }
function maybe_serialize($value) { return serialize($value); }
function wp_cache_delete($name, $group) {}
$wpdb = new class {
    public string $options = 'wp_options';
    public function prepare($query, ...$args) { return $args; }
    public function query($args) {
        if ($args[2] !== serialize($GLOBALS['settings'])) return 0;
        $GLOBALS['settings'] = unserialize($args[0], ['allowed_classes' => false]);
        return 1;
    }
};
class WP_REST_Request {
    public function get_json_params() { global $input; return json_decode($input, true); }
}
class WP_REST_Response {
    public function __construct(public array $data, public int $status) {}
}
class WP_Error {
    public function __construct(public string $code, public string $message, public array $data) {}
}
function wp_parse_url($u, $c = -1) { return parse_url($u, $c); }
function home_url($p = '') { return 'https://wp.example' . $p; }
function current_user_can(...$a) { return true; }
function esc_html($s) { return htmlspecialchars((string) $s, ENT_QUOTES); }
function esc_attr($s) { return htmlspecialchars((string) $s, ENT_QUOTES); }
function esc_url($s) { return htmlspecialchars((string) $s, ENT_QUOTES); }
function settings_errors(...$a) {}
function checked($c) { echo $c ? ' checked="checked"' : ''; }
function wp_nonce_field(...$a) { echo '<input type="hidden" name="_wpnonce" value="x">'; }
foreach (['validator', 'signer', 'admin', 'rest'] as $class) { require $argv[1] . "/includes/class-sdpp-$class.php"; }
if ($argv[2] === 'page') { SDPP_Admin::render_settings_page(); }
elseif ($argv[2] === 'save') { echo json_encode(SDPP_REST::save_selector(new WP_REST_Request())->data); }
else { echo json_encode(SDPP_Validator::parse_key_file_label($input)); }
`;

interface Traffic { hosts: Set<string>; rest: { path: string; body: string }[]; media: number; dns: string[] }

/** Opens the packaged settings page for a site whose active key is press1 at example.org with `record`. */
async function openSettings(context: BrowserContext, plugin: Map<string, Buffer>, php: (mode: string, input: string) => string,
                            record: string, dnsLine?: string) {
  const ph = record.split('ph=')[1].split(';')[0];
  // Upgraded site with a Preview 9 fingerprint-only selector: no JSON until the key is supplied.
  const txt = record.replace('SDPP1; ', 'SDPP1; d=example.org; s=press1; ');
  const settings = { domain: 'example.org', active_selector: 'press1', selectors: { press1: { d: 'example.org', s: 'press1', ph, txt, pub: '' } },
    embed: true, timestamp: false, auto_sign: false, cli_path: '' };
  const config = { restBase: `${SITE}/wp-json/sdpp/v1`, nonce: 'n', browserMod: `${SITE}/sdpp-browser.js`, siteUrl: `${SITE}/`,
    configured: true, selectedAttachmentId: 0,
    settings: { domain: settings.domain, active_selector: settings.active_selector, active_dns: record, selectors: settings.selectors, embed: true },
    media: [{ id: 11, title: 'Notes', filename: 'notes.txt', url: `${SITE}/wp-content/uploads/notes.txt`, signed: false, mode: '', selector: '' },
      { id: 12, title: 'Sample', filename: 'sample.png', url: `${SITE}/wp-content/uploads/sample.png`, signed: false, mode: '', selector: '' }],
    cliStatus: { ready: false, message: '' } };
  const html = '<!doctype html><html><head><meta charset="utf-8"><link rel="stylesheet" href="/admin.css"></head><body>' +
    php('page', JSON.stringify(settings)) + `<script>window.SDPP_ADMIN = ${JSON.stringify(config)};</script>` +
    '<script src="/admin.js"></script></body></html>';
  const asset = (name: string) => plugin.get(`sdpp-provenance/assets/${name}`)!;
  const files: Record<string, [string, Buffer]> = {
    '/wp-admin/options-general.php': ['text/html', Buffer.from(html)],
    '/admin.js': ['text/javascript', asset('admin.js')],
    '/admin.css': ['text/css', asset('admin.css')],
    '/sdpp-browser.js': ['text/javascript', asset('sdpp-browser.js')],
    '/wp-content/uploads/notes.txt': ['text/plain', Buffer.from('Signed notes\n')],
    '/wp-content/uploads/sample.png': ['image/png', readFileSync('examples/sample.png')],
  };
  const page = await context.newPage();
  const traffic: Traffic = { hosts: new Set(), rest: [], media: 0, dns: [] };
  await page.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    traffic.hosts.add(url.hostname);
    if (url.origin === SITE) {
      if (url.pathname.startsWith('/wp-content/uploads/')) traffic.media++;
      if (Object.hasOwn(files, url.pathname)) {
        const [contentType, body] = files[url.pathname];
        return route.fulfill({ contentType, body });
      }
      if (url.pathname.startsWith('/wp-json/sdpp/v1/')) {
        traffic.rest.push({ path: url.pathname, body: request.postDataBuffer()?.toString('latin1') ?? '' });
        const reply = url.pathname.endsWith('/selector') ? JSON.parse(php('save', request.postData()!))
          : { ok: true, verify_url: 'https://sdpp.net/verify-file.html' };
        return route.fulfill({ contentType: 'application/json', body: JSON.stringify(reply) });
      }
    }
    const query = dohQuery(url);
    if (query && dnsLine) {
      const { name, type } = query.questions![0];
      traffic.dns.push(`${type} ${name}`);
      const response = dnsResponse(query, RECURSION_AVAILABLE | AUTHENTIC_DATA);
      if (type === 'TXT' && name === 'press1._sdpp.example.org') response.answers = [{ name, type, class: 'IN', data: [dnsLine] }];
      return answerDns(route, response);
    }
    return route.abort();
  });
  await page.goto(`${SITE}/wp-admin/options-general.php?page=sdpp-provenance`);
  return { page, traffic };
}

async function status(page: Page, id: string) {
  const el = page.locator(`#${id}`);
  return { text: (await el.textContent()) ?? '', cls: (await el.getAttribute('class')) ?? '' };
}

async function chooseKey(page: Page, pem: string) {
  await page.locator('#sdpp-key-status').evaluate(el => { el.textContent = ''; });
  await page.setInputFiles('#sdpp-pem-file', { name: 'key1 (1).pem', mimeType: 'application/x-pem-file', buffer: Buffer.from(pem) });
  await expect(page.locator('#sdpp-key-status')).toHaveText(/\S/);
  return status(page, 'sdpp-key-status');
}

async function signMedia(page: Page, media = '11') {
  await page.selectOption('#sdpp-media-select', media);
  await page.locator('#sdpp-sign-status').evaluate(el => { el.removeAttribute('class'); el.textContent = ''; });
  await page.click('#sdpp-btn-sign-browser');
  await expect(page.locator('#sdpp-sign-status')).toHaveClass(/is-(ok|error)/, { timeout: 60_000 });
  return status(page, 'sdpp-sign-status');
}

test('the packaged WordPress plugin signs in the browser only as the published key its key file names', async ({ context }) => {
  test.setTimeout(240_000);
  const out = test.info().outputPath('wordpress');
  const plugin = unzip(readFileSync(resolve('dist', 'downloads', `sdpp-wordpress-${version}.zip`)));
  for (const [name, data] of plugin) {
    expect(name).toMatch(/^sdpp-provenance\/(?:[\w.-]+\/)*[\w.-]+$/);
    mkdirSync(dirname(join(out, name)), { recursive: true });
    writeFileSync(join(out, name), data);
  }
  writeFileSync(join(out, 'host.php'), PHP_HOST);
  const php = (mode: string, input: string) =>
    execFileSync('php', [join(out, 'host.php'), join(out, 'sdpp-provenance'), mode], { input }).toString();
  const sdpp: Bundle = await import(pathToFileURL(join(out, 'sdpp-provenance', 'assets', 'sdpp-browser.js')).href);

  const good = sdpp.generateKey('mldsa87');
  const goodTxt = sdpp.keyRecordLine('mldsa87', sdpp.publicKeyOf(good));
  const otherTxt = sdpp.keyRecordLine('mldsa87', sdpp.publicKeyOf(sdpp.generateKey('mldsa87')));
  const plain = await sdpp.exportPrivateKey(good, 'example.org', 'press1');
  const keys = {
    good: await sdpp.exportPrivateKey(good, 'example.org', 'press1', 'pass phrase'),
    otherDomain: await sdpp.exportPrivateKey(good, 'other.org', 'press1'),
    otherSelector: await sdpp.exportPrivateKey(good, 'example.org', 'press2'),
    impostor: await sdpp.exportPrivateKey(sdpp.generateKey('mldsa87'), 'example.org', 'press1'),
    unlabeled: plain.slice(plain.indexOf('-----BEGIN')),
  };
  const existing = sdpp.generateKey('mldsa65');
  const existingPem = await sdpp.exportPrivateKey(existing, 'example.org', 'press9');
  const existingTxt = sdpp.keyRecordLine('mldsa65', sdpp.publicKeyOf(existing));
  // The plugin's PHP reader accepts what the browser writes.
  expect(JSON.parse(php('label', keys.good))).toEqual({ domain: 'example.org', selector: 'press1', encrypted: true });

  let { page, traffic } = await openSettings(context, plugin, php, goodTxt);
  await expect(page.getByText('Supply the original key or matching publisher JSON', { exact: false })).toHaveCount(1);
  await expect(page.locator('#sdpp-key-help')).toContainText('press1._sdpp.example.org');
  for (const [pem, why] of [
    [keys.otherDomain, 'This key signs as press1._sdpp.other.org, but this site signs as press1._sdpp.example.org'],
    [keys.otherSelector, 'This key signs as press2._sdpp.example.org, but this site signs as press1._sdpp.example.org'],
    [keys.unlabeled, 'The key file must begin with the lines'],
  ]) {
    const chosen = await chooseKey(page, pem);
    expect(chosen.cls).toContain('is-error');
    expect(chosen.text).toContain(why);
    const signed = await signMedia(page);
    expect(signed.cls).toContain('is-error');
    expect(signed.text).toContain(why);
  }
  let chosen = await chooseKey(page, keys.impostor);
  expect(chosen.cls).toContain('is-info');
  expect(chosen.text).toContain('This key signs as press1._sdpp.example.org');
  let signed = await signMedia(page);
  expect(signed.cls).toContain('is-error');
  expect(signed.text).toContain('not the one published');
  expect(traffic.rest).toEqual([]);
  expect(traffic.media).toBe(0);

  chosen = await chooseKey(page, keys.good);
  expect(chosen.text).toContain('Enter its passphrase');
  signed = await signMedia(page);
  expect(signed.cls).toContain('is-error');
  expect(signed.text).toMatch(/passphrase/i);
  await page.fill('#sdpp-sign-pass', 'pass phrase');
  signed = await signMedia(page);
  expect(signed.cls).toContain('is-ok');
  expect(signed.text).toContain('as press1._sdpp.example.org');
  const detached = JSON.parse(traffic.rest.at(-1)!.body) as Record<string, string>;
  expect(detached).toMatchObject({ mode: 'detached', domain: 'example.org', selector: 'press1' });
  expect(detached.sidecar).toContain('; d=example.org; s=press1; ');
  signed = await signMedia(page, '12');
  const form = traffic.rest.at(-1)!.body;
  expect(signed.cls).toContain('is-ok');
  expect(form).toMatch(/name="mode"\r\n\r\nembedded\r\n/);
  expect(form).toMatch(/name="domain"\r\n\r\nexample\.org\r\n/);
  expect(form).toMatch(/name="selector"\r\n\r\npress1\r\n/);
  expect([...traffic.hosts]).toEqual(['wp.example']);

  // Step 1: an existing key file names its own domain and selector, and becomes the key Step 4 requires.
  await page.setInputFiles('#sdpp-existing-pem', { name: 'whatever.pem', mimeType: 'application/x-pem-file', buffer: Buffer.from(existingPem) });
  await expect(page.locator('#sdpp-existing-key-status')).toContainText('This key signs as press9._sdpp.example.org');
  await page.locator('#sdpp-btn-save-existing').evaluate(el => (el as HTMLButtonElement).click());
  await expect(page.locator('#sdpp-step1-status')).toHaveClass(/is-ok/);
  expect(traffic.rest.at(-1)!.path).toMatch(/\/selector$/);
  const uploaded = JSON.parse(traffic.rest.at(-1)!.body);
  expect(uploaded).toEqual({ domain: 'example.org', selector: 'press9', set_active: true,
    json: sdpp.httpsRecordLine('example.org', 'press9', existingTxt, sdpp.publicKeyOf(existing)) + '\n' });
  await expect(page.locator('#sdpp-live-wellknown-url')).toHaveText(sdpp.httpsKeyUrl('example.org', 'press9', existingTxt.split('ph=')[1]));
  await expect(page.locator('#sdpp-dns-value')).toHaveText(existingTxt);
  await expect(page.locator('#sdpp-step1-status')).toContainText('press9._sdpp.example.org');
  await expect(page.locator('#sdpp-key-help')).toContainText('press9._sdpp.example.org');
  chosen = await chooseKey(page, keys.good);
  expect(chosen.cls).toContain('is-error');
  expect(chosen.text).toContain('but this site signs as press9._sdpp.example.org');
  await page.close();

  ({ page, traffic } = await openSettings(context, plugin, php, `${goodTxt}; na=1700000000`));
  chosen = await chooseKey(page, keys.good);
  expect(chosen.cls).toContain('is-error');
  expect(chosen.text).toContain('no active key record');
  await page.fill('#sdpp-sign-pass', 'pass phrase');
  signed = await signMedia(page);
  expect(signed.cls).toContain('is-error');
  expect(traffic.rest).toEqual([]);
  expect(traffic.media).toBe(0);
  await page.close();

  // With signing evidence on, DNS is checked before anything is signed or sent to WordPress.
  ({ page, traffic } = await openSettings(context, plugin, php, goodTxt, otherTxt));
  await chooseKey(page, keys.good);
  await page.fill('#sdpp-sign-pass', 'pass phrase');
  await page.check('#sdpp-browser-evidence');
  signed = await signMedia(page);
  expect(signed.cls).toContain('is-error');
  expect(signed.text).toContain('DNS has a different key at press1._sdpp.example.org');
  expect(traffic.rest).toEqual([]);
  expect(traffic.dns).toContain('TXT press1._sdpp.example.org');
});
