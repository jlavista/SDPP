// The optional key history (the draft's "Optional Key History"): key-history.html, the check-domain history block, the
// file verifier opt-in and the signers' kh pointer. Every HTTPS request is mocked; nothing reaches a real domain.
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Locator, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { keyRecordLine } from '../web/core';
import { exportPrivateKey, generateKey, publicKeyOf } from '../web/keyfile';
import { historyAdd, historyPointer } from '../web/keyhistory';
import { signRecord } from '../web/sign-core';
import {
  ACAO, answerDns, AUTHENTIC_DATA, clickVerify, content, dnsResponse, dohQuery, downloadBytes, noOverflow, openAdvanced,
  outcome, python, RECURSION_AVAILABLE, ref, REVOKED_TXT, selectFiles,
} from './helpers';

/** The site's example: a valid five-entry history of example.org (add root, key1, key2; retire and revoke key1). */
const EXAMPLE = readFileSync('examples/key-history/entries.txt', 'utf8');
const DOMAIN = 'example.org';
const HISTORY_URL = 'https://example.org/.well-known/sdpp/history/entries.txt';
/** 2026-11-18 10:00:00 UTC, before the records signed below (2026-11-21). */
const T0 = 1794996000;

/** The key record that publishes the example's key for `selector`. */
function exampleKeyLine(selector: string): string {
  return `v=SDPP1; a=mldsa87; ph=${new RegExp(`; s=${selector}; a=mldsa87; ph=([^;]+);`).exec(EXAMPLE)![1]}`;
}

const entriesText = (lines: readonly string[]) => lines.map(line => `${line}\n`).join('');

/** A root key and `selector`, endorsed by it, in a new history of example.org. */
function newHistory(selector: string) {
  const root = generateKey('mldsa87');
  const key = generateKey('mldsa87');
  const lines = [historyAdd([], DOMAIN, 'root', root, { root: true, time: T0 })];
  lines.push(historyAdd(lines, DOMAIN, selector, key, { endorser: { selector: 'root', key: root }, time: T0 + 600 }));
  return { root, key, lines };
}

type Served = { body: string } | { status: number } | 'abort';

interface Site {
  /** DNSSEC-authenticated TXT strings by owner name; every other name has none. */
  txt: Record<string, string>;
  /** The response at HISTORY_URL; 'abort' is what a browser sees when the publisher sends no CORS header. */
  history: Served;
  /** Every HTTPS request other than DNS-over-HTTPS. */
  requests: string[];
}

/** Serves the DNS-over-HTTPS answers and the key history of `site`; any other HTTPS request is recorded and aborted. */
async function serve(page: Page, site: Site) {
  await page.route(/^https:\/\//, async route => {
    const url = new URL(route.request().url());
    const query = dohQuery(url);
    if (query) {
      const { name, type } = query.questions![0];
      const response = dnsResponse(query, RECURSION_AVAILABLE | AUTHENTIC_DATA);
      const txt = type === 'TXT' ? site.txt[name] : undefined;
      if (txt !== undefined) response.answers = [{ name, type: 'TXT', class: 'IN', data: [txt] }];
      return answerDns(route, response);
    }
    site.requests.push(url.href);
    const served = url.href === HISTORY_URL ? site.history : 'abort';
    if (served === 'abort') return route.abort();
    return 'body' in served
      ? route.fulfill({ status: 200, contentType: 'text/plain', headers: ACAO, body: served.body })
      : route.fulfill({ status: served.status, contentType: 'text/plain', headers: ACAO, body: 'Not found' });
  });
}

/** The text of each cell of each body row. */
const cells = (table: Locator) =>
  table.locator('tbody tr').evaluateAll(rows => rows.map(row => Array.from(row.children, cell => cell.textContent)));

/** The page as shown passes WCAG 2.2 AA (checked in Chromium, as in demo.spec.ts) and fits 320 px without overflow. */
async function accessibleAt320(page: Page, browserName: string) {
  if (browserName === 'chromium') {
    const { violations } = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map(v => `${v.id} (${v.impact}) x${v.nodes.length}: ${v.nodes[0]?.target.join(' ')}`)).toEqual([]);
  }
  const size = page.viewportSize();
  await page.setViewportSize({ width: 320, height: 800 });
  expect(await noOverflow(page)).toBe(true);
  if (size) await page.setViewportSize(size);
}

const EXAMPLE_ENTRIES = [
  ['#0', '2026-01-12 15:00:00', 'add (root key)', 'root', 'first key, trusted on first use'],
  ['#1', '2026-01-12 15:10:00', 'add', 'key1', 'endorsed by root'],
  ['#2', '2026-09-01 14:00:00', 'add', 'key2', 'endorsed by root'],
  ['#3', '2026-09-01 14:10:00', 'retire from 2026-10-01 00:00:00 UTC', 'key1', 'endorsed by root'],
  ['#4', '2026-11-02 16:00:00', 'revoke', 'key1', 'endorsed by root'],
];
const EXAMPLE_KEYS = [
  ['root', 'ML-DSA-87', 'yes', '#0, 2026-01-12', 'first key', 'not retired', 'no'],
  ['key1', 'ML-DSA-87', 'no', '#1, 2026-01-12', 'root', '2026-10-01 00:00:00 UTC', '#4, 2026-11-02'],
  ['key2', 'ML-DSA-87', 'no', '#2, 2026-09-01', 'root', 'not retired', 'no'],
];

test.describe('key-history.html', () => {
  test('the example history: 5 valid entries, its keys and its notes', async ({ page }) => {
    const site: Site = { txt: {}, history: 'abort', requests: [] };
    await serve(page, site);
    await page.goto('./key-history.html');
    await expect(page.getByRole('heading', { name: 'Key history', level: 1 })).toBeVisible();
    await page.getByRole('button', { name: 'Load the example' }).click();
    const result = page.locator('#kh-result');
    await expect(result.locator('strong').first()).toHaveText('Valid: 5 entries');
    await expect(result.locator('.result-scope')).toHaveText('Key history of example.org');
    expect(await cells(page.getByRole('table', { name: 'Entries' }))).toEqual(EXAMPLE_ENTRIES);
    expect(await cells(page.getByRole('table', { name: 'Keys' }))).toEqual(EXAMPLE_KEYS);
    await expect(result.getByRole('listitem')).toHaveText(['root is the first key, trusted on first use (genesis, entry #0)']);
    await expect(result).toContainText('Key history is informational: it never changes a verification result.');
    await expect(result).toContainText('Source: the example history, examples/key-history/entries.txt');
    // Only a fetched history can be compared with live DNS.
    await expect(page.locator('#kh-dns')).toBeHidden();
    expect(site.requests).toEqual([]);
  });

  test('a local entries.txt is checked in the browser; a tampered one is invalid', async ({ page }) => {
    const site: Site = { txt: {}, history: 'abort', requests: [] };
    await serve(page, site);
    await page.goto('./key-history.html');
    const result = page.locator('#kh-result');
    const badge = result.locator('strong').first();
    const file = page.getByLabel('Key history file (entries.txt)');
    const check = page.getByRole('button', { name: 'Check the file' });
    await check.click();
    await expect(result).toHaveText('Could not complete this action: Choose a key history file (entries.txt) first');

    await file.setInputFiles({ name: 'entries.txt', mimeType: 'text/plain', buffer: Buffer.from(EXAMPLE) });
    await page.getByLabel('Its domain').fill('Example.org.');
    await check.click();
    await expect(badge).toHaveText('Valid: 5 entries');
    await expect(page.getByLabel('Its domain')).toHaveValue('example.org');
    expect(await cells(page.getByRole('table', { name: 'Entries' }))).toEqual(EXAMPLE_ENTRIES);
    await expect(result).toContainText('Source: entries.txt (a local file)');

    // One changed digit in the time of entry #2 breaks its signatures.
    const tampered = EXAMPLE.replace('; t=1788271200;', '; t=1788271201;');
    expect(tampered).not.toBe(EXAMPLE);
    await file.setInputFiles({ name: 'entries.txt', mimeType: 'text/plain', buffer: Buffer.from(tampered) });
    await expect(result).toBeEmpty();
    await check.click();
    await expect(badge).toHaveText(/^INVALID at entry #2 \([a-z-]+\): /);
    await expect(badge).toHaveAttribute('data-kind', 'invalid');
    await expect(result).toContainText('Nothing in an invalid key history can be trusted, so its entries and keys are not listed.');
    await expect(result.locator('table')).toHaveCount(0);

    // A history is checked for one domain: the example is not a history of example.com.
    await file.setInputFiles({ name: 'entries.txt', mimeType: 'text/plain', buffer: Buffer.from(EXAMPLE) });
    await page.getByLabel('Its domain').fill('example.com');
    await check.click();
    await expect(badge).toHaveText(/^INVALID at entry #0 \(/);
    await expect(page.locator('#kh-dns')).toBeHidden();
    expect(site.requests).toEqual([]);
  });

  test('a fetched history, compared with live DNS on request', async ({ page }) => {
    const site: Site = {
      txt: { 'key1._sdpp.example.org': REVOKED_TXT, 'key2._sdpp.example.org': exampleKeyLine('key2') },
      history: { body: EXAMPLE }, requests: [],
    };
    await serve(page, site);
    await page.goto('./key-history.html?domain=example.org');
    await expect(page.getByLabel('Domain', { exact: true })).toHaveValue('example.org');
    // Nothing is fetched until the reader asks.
    expect(site.requests).toEqual([]);
    await page.getByRole('button', { name: 'Fetch the key history' }).click();
    const result = page.locator('#kh-result');
    await expect(result.locator('strong').first()).toHaveText('Valid: 5 entries');
    await expect(result).toContainText(`Source: ${HISTORY_URL}`);
    expect(site.requests).toEqual([HISTORY_URL]);

    const dns = page.locator('#kh-dns');
    const dnsResult = page.locator('#kh-dns-result');
    await expect(dns).toBeVisible();
    await expect(dnsResult).toBeEmpty();
    await page.getByRole('button', { name: 'Compare with live DNS' }).click();
    await expect(dnsResult.getByRole('listitem')).toHaveText([
      `key1: ${REVOKED_TXT}`, `key2: ${exampleKeyLine('key2')}`, 'root: no key record',
    ]);
    await expect(dnsResult).toContainText('No differences found');
    await expect(dnsResult).toContainText('Resolver: https://cloudflare-dns.com/dns-query.');

    // key1 is revoked in the history but its key is back in DNS; key2 has gone.
    site.txt = { 'key1._sdpp.example.org': exampleKeyLine('key1') };
    await page.getByRole('button', { name: 'Compare with live DNS' }).click();
    await expect(dnsResult).toContainText('Warnings');
    await expect(dnsResult).toContainText('key1 is revoked in the history but still published (revoked-key-in-dns)');
    await expect(dnsResult).toContainText('key2 is active in the history but has no key record (missing-from-dns)');
    await expect(result.locator('strong').first()).toHaveText('Valid: 5 entries');
    expect(site.requests).toEqual([HISTORY_URL]);

    // Editing the domain withdraws the comparison.
    await page.getByLabel('Domain', { exact: true }).fill('example.net');
    await expect(dns).toBeHidden();
    await expect(result).toBeEmpty();
  });

  test('a history the browser cannot read is unavailable, with the CORS requirement', async ({ page, browserName }) => {
    const site: Site = { txt: {}, history: 'abort', requests: [] };
    await serve(page, site);
    await page.goto('./key-history.html');
    await page.getByLabel('Domain', { exact: true }).fill('example.org');
    await page.getByRole('button', { name: 'Fetch the key history' }).click();
    const result = page.locator('#kh-result');
    await expect(result.locator('strong').first()).toHaveText('Unavailable');
    await expect(result).toContainText('Request to example.org failed or timed out');
    await expect(result).toContainText('Browsers can read a key history only when the publisher sends Access-Control-Allow-Origin: *.');
    await expect(result).toContainText('sdpp history-verify --domain example.org');
    await expect(page.locator('#kh-dns')).toBeHidden();
    await accessibleAt320(page, browserName);

    site.history = { status: 404 };
    await page.getByRole('button', { name: 'Fetch the key history' }).click();
    await expect(result).toContainText('Unexpected response from example.org (HTTP 404; expected text/plain)');
    await expect(result).not.toContainText('Access-Control-Allow-Origin');
    expect(site.requests).toEqual([HISTORY_URL, HISTORY_URL]);
  });

  test('passes WCAG 2.2 AA with every result shown and fits 320 px', async ({ page, browserName }) => {
    test.skip(browserName !== 'chromium', 'Page structure is browser-independent');
    const site: Site = {
      txt: { 'key1._sdpp.example.org': exampleKeyLine('key1') }, history: { body: EXAMPLE }, requests: [],
    };
    await serve(page, site);
    await page.goto('./key-history.html');
    await page.getByLabel('Domain', { exact: true }).fill('example.org');
    await page.getByRole('button', { name: 'Fetch the key history' }).click();
    await page.getByRole('button', { name: 'Compare with live DNS' }).click();
    await expect(page.locator('#kh-dns-result')).toContainText('revoked-key-in-dns');
    const { violations } = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map(v => `${v.id} (${v.impact}) x${v.nodes.length}: ${v.nodes[0]?.target.join(' ')}`)).toEqual([]);

    await page.setViewportSize({ width: 320, height: 800 });
    expect(await noOverflow(page)).toBe(true);
    // The wide tables scroll inside a focusable region instead of widening the page.
    const region = page.getByRole('region', { name: 'Keys' });
    await region.focus();
    await expect(region).toBeFocused();
    await page.getByRole('button', { name: 'Load the example' }).click();
    await expect(page.locator('#kh-result strong').first()).toHaveText('Valid: 5 entries');
    expect(await noOverflow(page)).toBe(true);
  });

  test('is reachable from the footer and the tools pages at 320 px', async ({ page }) => {
    await page.route(/^https:\/\//, route => route.abort());
    await page.setViewportSize({ width: 320, height: 700 });
    await page.goto('./check-domain.html');
    await page.getByRole('navigation', { name: 'Footer', exact: true }).getByRole('link', { name: 'Key history', exact: true }).click();
    await expect(page).toHaveURL(/\/key-history\.html$/);
    await expect(page.getByRole('heading', { name: 'Key history', level: 1 })).toBeVisible();
    expect(await noOverflow(page)).toBe(true);
    await page.getByRole('navigation', { name: 'On this page' }).getByRole('link', { name: 'Check a key history' }).click();
    await expect(page.getByRole('heading', { name: 'Check a key history' })).toBeInViewport();
    await page.goto('./verify-file.html');
    await openAdvanced(page);
    await page.locator('#history-opt-in-hint').getByRole('link', { name: 'key history' }).click();
    await expect(page).toHaveURL(/\/key-history\.html$/);
  });
});

test.describe('check-domain.html key history block', () => {
  const runCheck = async (page: Page) => {
    await page.goto('./check-domain.html');
    await expect(page.getByRole('checkbox')).toHaveCount(0);
    await page.fill('#domain', DOMAIN);
    await page.fill('#selector', 'key1');
    await page.click('#domain-form button[type="submit"]');
  };

  test('shows the served history after the result, without changing the verdict', async ({ page, browserName }) => {
    // DNS still publishes a key for key1, which the history revoked.
    const site: Site = { txt: { 'key1._sdpp.example.org': ref.dns_txt }, history: { body: EXAMPLE }, requests: [] };
    await serve(page, site);
    await runCheck(page);
    const result = page.locator('#domain-result');
    await expect(result.locator('strong').first()).toHaveText('Ready (DNSSEC)');
    const block = result.locator('section.history-block');
    await expect(block.locator('p')).toHaveText([
      'key1 added 2026-01-12, endorsed by root; retired from 2026-10-01; revoked 2026-11-02; 5 entries',
      'WARNING: key1 is revoked in the history but still published',
      'Key history is informational: it never changes the verdict above.',
    ]);
    await expect(block.locator('strong')).toHaveText('Key history');
    await accessibleAt320(page, browserName);
    // The block follows the three checks, before the resolver line.
    await expect(result.locator(':scope > *').last()).toHaveText('Resolver: https://cloudflare-dns.com/dns-query.');
    await expect(result.locator(':scope > *').nth(-2)).toHaveClass('history-block');
    await expect(block.locator('[data-kind]')).toHaveCount(0);
    await expect(page.getByRole('checkbox')).toHaveCount(0);
    expect(site.requests.filter(url => url === HISTORY_URL)).toEqual([HISTORY_URL]);

    // A selector the history lacks.
    site.txt = { 'key9._sdpp.example.org': ref.dns_txt };
    await page.fill('#selector', 'key9');
    await page.click('#domain-form button[type="submit"]');
    await expect(result.locator('strong').first()).toHaveText('Ready (DNSSEC)');
    await expect(block.locator('p')).toHaveText([
      'WARNING, key9 is not in the key history of example.org',
      'WARNING: DNS publishes a key for key9, which the history lacks',
      'Key history is informational: it never changes the verdict above.',
    ]);
  });

  test('says when the history is unavailable', async ({ page, browserName }) => {
    const site: Site = { txt: { 'key1._sdpp.example.org': ref.dns_txt }, history: 'abort', requests: [] };
    await serve(page, site);
    await runCheck(page);
    const result = page.locator('#domain-result');
    await expect(result.locator('strong').first()).toHaveText('Ready (DNSSEC)');
    const block = result.locator('section.history-block');
    await expect(block.locator('p')).toHaveText([
      'unavailable (Request to example.org failed or timed out; no fallback)',
      'Browsers can read it only when the publisher sends Access-Control-Allow-Origin: *.',
      'Key history is informational: it never changes the verdict above.',
    ]);
    await accessibleAt320(page, browserName);

    site.history = { status: 404 };
    await page.click('#domain-form button[type="submit"]');
    await expect(block.locator('p')).toHaveText([
      'unavailable (Unexpected response from example.org (HTTP 404; expected text/plain))',
      'Key history is informational: it never changes the verdict above.',
    ]);
    await expect(result.locator('strong').first()).toHaveText('Ready (DNSSEC)');
  });
});

test('the verifier checks the key history only when the reader opts in', async ({ page, browserName }) => {
  const { key, lines } = newHistory('key1');
  const data = Buffer.from('A file signed while key1 was in the key history\n');
  const record = await signRecord(data, key, DOMAIN, 'key1', { time: 1795284000, historyPointer: historyPointer(lines) });
  const site: Site = {
    txt: { 'key1._sdpp.example.org': keyRecordLine('mldsa87', publicKeyOf(key)) },
    history: { body: entriesText(lines) }, requests: [],
  };
  await serve(page, site);
  await page.goto('./verify-file.html');
  const options = page.locator('#advanced-options');
  const optIn = page.getByLabel("Also check the publisher's key history");
  await expect(options).toHaveJSProperty('open', false);
  await expect(optIn).toBeHidden();
  await expect(optIn).not.toBeChecked();

  await selectFiles(page, data, `${record}\n`);
  await clickVerify(page);
  await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNSSEC)']);
  await expect(outcome(page)).not.toContainText('Key history');
  expect(site.requests).toEqual([]);
  const terms = () => outcome(page).locator('dt').allTextContents();
  const plain = await terms();

  await openAdvanced(page);
  await optIn.check();
  await expect(page.locator('#history-label')).toHaveText(' · Key history');
  await expect(outcome(page)).toBeEmpty();
  await clickVerify(page);
  await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNSSEC)']);
  const row = outcome(page).locator('.verdict-fact', { has: page.locator('dt', { hasText: 'Key history' }) });
  await expect(row.locator('dd')).toContainText('key1 added 2026-11-18, endorsed by root; 2 entries');
  await expect(row.locator('dd')).toContainText('The record claims to have been signed when the history had 2 entries');
  await expect(outcome(page).locator('.history-note')).toHaveText('Key history is informational: it never changes the results above.');
  expect(site.requests).toEqual([HISTORY_URL]);
  // The opt-in adds the key history row and note; every other row is the one shown without it.
  const withHistory = await terms();
  expect(withHistory.filter(term => term !== 'Key history')).toEqual(plain);
  expect(withHistory).toContain('Key history');
  await accessibleAt320(page, browserName);

  // A key the history does not record for key1.
  const other = generateKey('mldsa87');
  const stranger = await signRecord(data, other, DOMAIN, 'key1', { time: 1795284000 });
  site.txt = { 'key1._sdpp.example.org': keyRecordLine('mldsa87', publicKeyOf(other)) };
  await selectFiles(page, data, `${stranger}\n`);
  await clickVerify(page);
  await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNSSEC)']);
  await expect(row.locator('dd')).toHaveText('WARNING, this is not the key the history records for key1');

  // A history the browser cannot read.
  site.history = 'abort';
  await clickVerify(page);
  await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNSSEC)']);
  await expect(row.locator('dd')).toHaveText('unavailable (Request to example.org failed or timed out; no fallback)');
});

test.describe('signers with a key history', () => {
  test('the simple signer checks entries.txt like sdpp sign --history and adds kh', async ({ page, browserName }) => {
    const calls: string[] = [];
    await page.route(/^https:\/\//, route => { calls.push(route.request().url()); return route.abort(); });
    const { key, lines } = newHistory('press1');
    const history = (body: string) => ({ name: 'entries.txt', mimeType: 'text/plain', buffer: Buffer.from(body) });
    await page.goto('./sign-file.html');
    const options = page.locator('#sign-options');
    await expect(options).toHaveJSProperty('open', false);
    await page.getByLabel('Choose or drop a file').setInputFiles({ name: 'notes.txt', mimeType: 'text/plain', buffer: content });
    await page.getByLabel(/Key file/).setInputFiles({
      name: 'press1.pem', mimeType: 'application/x-pem-file', buffer: Buffer.from(await exportPrivateKey(key)),
    });
    await expect(page.getByLabel('Key selector')).toHaveValue('press1');
    await page.getByLabel('Domain', { exact: true }).fill(DOMAIN);
    await options.locator('summary').click();
    const historyInput = page.getByLabel(/^Key history \(entries\.txt\)/);
    await historyInput.setInputFiles(history(entriesText(lines)));
    const result = page.locator('#simple-sign-result');
    const signButton = page.getByRole('button', { name: 'Sign file' });
    await signButton.click();
    await expect(result.locator('strong').first()).toHaveText('Signed. Keep these 2 files together.');
    const fact = result.locator('.verdict-fact', { has: page.locator('dt', { hasText: 'Key history' }) });
    await expect(fact.locator('dd')).toHaveText('points to entry #1 of entries.txt (kh)');
    await expect(result).not.toContainText('Warning:');
    const sidecar = (await downloadBytes(page, page.locator('#download-sidecar'), 'notes.txt.sdpp')).toString();
    expect(sidecar).toContain(`; kh=${historyPointer(lines)}`);
    expect(python(`
import json, sys
import sdpp
from sdpp.core import parse
from sdpp.keyhistory import check_history_pointer, read_history
x = json.load(sys.stdin)
results = sdpp.verify_offline(bytes.fromhex(x["content"]), sidecar=x["sidecar"].encode())
assert [(r.domain, r.selector, r.valid) for r in results] == [("example.org", "press1", True)], results
found = check_history_pointer(read_history(x["history"].encode(), "example.org"), parse(x["sidecar"].splitlines()[0]))
assert [(f.code, f.index) for f in found] == [("pointer-found", 1)], found
print("ok")
`, { content: content.toString('hex'), sidecar, history: entriesText(lines) }).trim()).toBe('ok');

    // Signing with a key the history lacks warns, as the command-line tool does, and still points to the newest entry.
    await historyInput.setInputFiles(history(entriesText(lines.slice(0, 1))));
    await signButton.click();
    await expect(result.locator('strong').first()).toHaveText('Signed. Keep these 2 files together.');
    await expect(fact.locator('dd')).toHaveText('points to entry #0 of entries.txt (kh)');
    await expect(result.locator('p.verdict-reason', { hasText: 'Warning:' })).toHaveText(
      'Warning: press1 is not in the key history entries.txt; add it (sdpp history-add) before publishing its key record');
    await accessibleAt320(page, browserName);

    // Refusals: a root key, and an invalid history.
    await historyInput.setInputFiles(history(entriesText(lines)));
    await page.getByLabel('Key selector').fill('root');
    await signButton.click();
    await expect(result.locator('strong').first()).toHaveText('Not signed');
    await expect(result).toContainText('root is a root key in the key history entries.txt: root keys must not sign content');
    await page.getByLabel('Key selector').fill('press1');
    await historyInput.setInputFiles(history(entriesText([lines[1], lines[0]])));
    await signButton.click();
    await expect(result.locator('strong').first()).toHaveText('Not signed');
    await expect(result).toContainText(/entries\.txt: the key history is invalid at entry #0 \(/);
    expect(calls).toEqual([]);
  });

  test('Key & DNS setup adds the kh pointer from its options', async ({ page, browserName }) => {
    const calls: string[] = [];
    await page.route(/^https:\/\//, route => { calls.push(route.request().url()); return route.abort(); });
    const { key, lines } = newHistory('press1');
    await page.goto('./sign.html');
    await page.locator('#import-key').setInputFiles({
      name: 'press1.pem', mimeType: 'application/x-pem-file', buffer: Buffer.from(await exportPrivateKey(key)),
    });
    await expect(page.locator('#key-status strong')).toHaveText('Private key loaded (press1.pem)');
    await page.getByLabel('Signing domain').fill(DOMAIN);
    await page.getByLabel('Key selector').fill('press1');
    await page.getByLabel(/File to sign/).setInputFiles({ name: 'report.txt', mimeType: 'text/plain', buffer: content });
    const options = page.locator('#sign-advanced');
    await expect(options).toHaveJSProperty('open', false);
    await options.locator('summary').click();
    await page.getByLabel(/^Key history \(entries\.txt\)/).setInputFiles({
      name: 'entries.txt', mimeType: 'text/plain', buffer: Buffer.from(entriesText(lines)),
    });
    await page.getByRole('button', { name: 'Sign file', exact: true }).click();
    const result = page.locator('#sign-result');
    await expect(result.locator('strong').first()).toHaveText('Signed successfully offline');
    await expect(result).toContainText('Key history: points to entry #1 of entries.txt (kh).');
    await expect(result).not.toContainText('Warning:');
    await expect(page.locator('#generated-record')).toContainText(`; kh=${historyPointer(lines)}`);
    await accessibleAt320(page, browserName);
    expect(calls).toEqual([]);
  });
});
