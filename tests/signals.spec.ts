// Domain age and key history are independent informational checks. All network requests are mocked.
import { expect, test, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { keyRecordLine, parse } from '../web/core';
import {
  registrationTexts, signalNote, signalRows, unavailableRegistration, type HistoryLookup, type Signal,
} from '../web/history-ui';
import { generateKey, publicKeyOf } from '../web/keyfile';
import { historyPointer, readHistory } from '../web/keyhistory';
import {
  ageText, BOOTSTRAP_URL, checkRegistration, findings, MAX_BOOTSTRAP, MAX_RESPONSE, parseRfc3339,
  parseSuffixList, rdapBase, RECENT_FINDING, registrableDomain, registrationTime, type Registration,
} from '../web/rdap';
import { signRecord } from '../web/sign-core';
import {
  ACAO, accessibleAt320, answerDns, AUTHENTIC_DATA, clickVerify, dnsResponse, dohQuery, entriesText, newHistory,
  openAdvanced, outcome, python, RECURSION_AVAILABLE, ref, selectFiles,
} from './helpers';

const DAY = 86400;
/** 2026-11-21 18:00:00 UTC (TIME of python/tests/support.py), when the records here are signed. */
const TIME = 1795284000;
/** 2026-11-24 18:00:00 UTC: the clock of the pages and of the presentation tests. */
const NOW = TIME + 3 * DAY;
const utc = (year: number, month: number, day: number, hour = 0, minute = 0, second = 0) =>
  Date.UTC(year, month - 1, day, hour, minute, second) / 1000;

/** The error that `fn` throws, as `<name>: <message>`, or `no error`. */
function failure(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    return error instanceof Error ? `${error.name}: ${error.message}` : String(error);
  }
  return 'no error';
}

/** The test list of python/tests/test_rdap.py. */
const SUFFIXES = parseSuffixList([
  '// VERSION: 2026-01-01_00-00-00_UTC',
  '// ===BEGIN ICANN DOMAINS===',
  'com', 'io', 'uk', 'co.uk  this rule ends at the first whitespace', '*.ck', '!www.ck', 'рф',
  '// ===END ICANN DOMAINS===',
  'example.org',
  '// ===BEGIN PRIVATE DOMAINS===',
  'github.io', '*.cloud.example.com',
  '// ===END PRIVATE DOMAINS===', '',
].join('\n'));
const PSL_FILE = 'python/sdpp/public_suffix_list.dat';
const BUNDLED = parseSuffixList(readFileSync(PSL_FILE));

/** The bootstrap registry of python/tests/test_rdap.py. */
const TEST_BOOTSTRAP = Buffer.from(JSON.stringify({ version: '1.0', services: [
  [['org', 'net'], ['https://rdap.example.org/rdap/']],
  [['uk'], ['http://insecure.example/', 'https://rdap.example.uk/uk']],
  [['co.uk'], ['https://rdap.example.co.uk/']],
  [['com'], ['http://insecure.example/']],
  'not a service', [['xn--p1ai']],
] }));

/** An RDAP domain object for example.org, registered 1995-08-14 (then again in 2001), with `fields` replaced. */
const domainObject = (fields: Record<string, unknown> = {}) => Buffer.from(JSON.stringify({
  objectClassName: 'domain', ldhName: 'EXAMPLE.org', events: [
    { eventAction: 'last changed', eventDate: '2024-01-01T00:00:00Z' },
    { eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' },
    { eventAction: 'registration', eventDate: '2001-01-01T00:00:00Z' },
  ],
  ...fields,
}));
const registeredOn = (eventDate: string) => ({ events: [{ eventAction: 'registration', eventDate }] });

/** A fetch of `responses` by URL that records each call. */
function fake(responses: Record<string, Uint8Array | Error>) {
  const calls: [string, number][] = [];
  const fetch = async (url: string, limit: number) => {
    calls.push([url, limit]);
    const response = responses[url];
    if (response === undefined) throw new Error(`Unexpected request for ${url}`);
    if (response instanceof Error) throw response;
    return response;
  };
  return { fetch, calls };
}

const found = (registered: number, domain = 'example.org'): Registration => ({
  domain, status: 'found', registrable: 'example.org', registered, source: 'https://rdap.example/domain/example.org',
  reason: null,
});

test.describe('RDAP and domain age presentation (web modules)', () => {
  test.beforeEach(({}, testInfo) => {
    test.skip(testInfo.project.name !== 'chromium', 'Pure tests run once');
  });

  test('the registrable domain is the ICANN suffix plus one label', () => {
    const cases: [string, string | null, string | null][] = [
      ['example.com', 'example.com', null],
      ['WWW.Example.COM.', 'example.com', null],
      ['a.b.example.co.uk', 'example.co.uk', null],
      ['co.uk', null, 'co.uk is a public suffix'],
      ['x.ck', null, 'x.ck is a public suffix'],
      ['a.x.ck', 'a.x.ck', null],
      ['www.ck', 'www.ck', null],
      ['user.github.io', null, 'user.github.io is under the shared suffix github.io'],
      ['github.io', 'github.io', null],
      ['a.cloud.example.com', null, 'a.cloud.example.com is under the shared suffix cloud.example.com'],
      ['b.a.cloud.example.com', null, 'b.a.cloud.example.com is under the shared suffix a.cloud.example.com'],
      ['cloud.example.com', 'example.com', null],
      ['пример.рф', 'xn--e1afmkfd.xn--p1ai', null],
      // The rule example.org is outside both sections, so it is no rule.
      ['example.org', 'example.org', null],
      ['localhost', null, 'localhost is a public suffix'],
    ];
    for (const [domain, registrable, reason] of cases) {
      expect(registrableDomain(domain, SUFFIXES), domain).toEqual({ registrable, reason });
    }
    expect(SUFFIXES.version).toBe('2026-01-01_00-00-00_UTC');
    expect(parseSuffixList('').version).toBeNull();

    expect(BUNDLED.version).toMatch(/^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}_UTC$/);
    const bundled: [string, string | null, string | null][] = [
      ['verysimpleprovenance.org', 'verysimpleprovenance.org', null],
      ['a.b.example.co.uk', 'example.co.uk', null],
      ['bücher.de', 'xn--bcher-kva.de', null],
      ['jlavista.github.io', null, 'jlavista.github.io is under the shared suffix github.io'],
      ['city.kawasaki.jp', 'city.kawasaki.jp', null],
    ];
    for (const [domain, registrable, reason] of bundled) {
      expect(registrableDomain(domain, BUNDLED), domain).toEqual({ registrable, reason });
    }
    expect(registrableDomain('org', BUNDLED).registrable).toBeNull();
  });

  test('registrable domains match python/sdpp/rdap.py under every rule of the bundled list', () => {
    const rules = readFileSync(PSL_FILE, 'utf8').split('\n').map(line => line.split(/\s/)[0])
      .filter(rule => rule && !rule.startsWith('//'));
    expect(rules.length).toBeGreaterThan(5000);
    const names = [...rules.flatMap(rule => {
      const name = rule.replace(/^!|^\*\./, '');
      return [name, `a.${name}`, `B.a.${name}.`];
    }), 'ÄÖÜ.de', 'i❤️.ws', 'xn--bcher-kva.de', 'a..example.com', '.', ''];
    const expected = JSON.parse(python(`
import json, sys
from sdpp import rdap
suffixes = rdap.public_suffix_list()
print(json.dumps([list(rdap.registrable_domain(name, suffixes)) for name in json.load(sys.stdin)]))
`, names)) as [string | null, string | null][];
    expect(expected).toHaveLength(names.length);
    const differ = names.filter((name, i) => {
      const { registrable, reason } = registrableDomain(name, BUNDLED);
      return registrable !== expected[i][0] || reason !== expected[i][1];
    });
    expect(differ).toEqual([]);
  });

  test('the RDAP base URL is the HTTPS URL of the longest matching entry', () => {
    expect(rdapBase(TEST_BOOTSTRAP, 'example.org')).toBe('https://rdap.example.org/rdap/');
    expect(rdapBase(TEST_BOOTSTRAP, 'example.uk')).toBe('https://rdap.example.uk/uk/');
    expect(rdapBase(TEST_BOOTSTRAP, 'example.co.uk')).toBe('https://rdap.example.co.uk/');
    const errors: [Uint8Array, string, string][] = [
      [TEST_BOOTSTRAP, 'example.com', 'No RDAP service for .com'],
      [TEST_BOOTSTRAP, 'xn--e1afmkfd.xn--p1ai', 'No RDAP service for .xn--p1ai'],
      [Buffer.from('{"services": NaN}'), 'example.org', 'The RDAP bootstrap registry is not JSON'],
      [Uint8Array.of(0xff), 'example.org', 'The RDAP bootstrap registry is not JSON'],
      [Buffer.from('[]'), 'example.org', 'The RDAP bootstrap registry has no services'],
    ];
    for (const [data, domain, message] of errors) {
      expect(failure(() => rdapBase(data, domain)), message).toBe(`RdapError: ${message}`);
    }
  });

  test('RFC 3339 dates', () => {
    const cases: [unknown, number | null][] = [
      ['1995-08-14T04:00:00Z', utc(1995, 8, 14, 4)],
      ['1995-08-14t04:00:00.999z', utc(1995, 8, 14, 4)],
      ['1995-08-14T06:30:00+02:30', utc(1995, 8, 14, 4)],
      ['1995-08-13T23:00:00-05:00', utc(1995, 8, 14, 4)],
      ['2016-12-31T23:59:60Z', utc(2016, 12, 31, 23, 59, 59)],
      ['2024-02-29T00:00:00Z', utc(2024, 2, 29)],
      ['2023-02-29T00:00:00Z', null], ['2100-02-29T00:00:00Z', null], ['1995-13-01T00:00:00Z', null],
      ['1995-08-14T24:00:00Z', null], ['1995-08-14T04:00:00+24:00', null], ['1995-08-14T04:00:00', null],
      ['1995-08-14', null], [' 1995-08-14T04:00:00Z', null], [809409600, null], [null, null],
    ];
    for (const [value, expected] of cases) expect(parseRfc3339(value), String(value)).toBe(expected);
  });

  test('the registration time is the first registration event of the domain', () => {
    expect(registrationTime(domainObject(), 'example.org', TIME)).toBe(utc(1995, 8, 14, 4));
    // Within a day of the verifier's clock.
    expect(registrationTime(domainObject(registeredOn('2026-11-22T17:00:00Z')), 'example.org', TIME)).toBe(TIME + 23 * 3600);
    const errors: [Uint8Array, string][] = [
      [domainObject({ objectClassName: 'entity' }), 'The RDAP response is not a domain object'],
      [Buffer.from('[]'), 'The RDAP response is not a domain object'],
      [domainObject({ ldhName: 'example.net' }), 'The RDAP response is for another domain'],
      [domainObject({ events: [{ eventAction: 'expiration', eventDate: '2030-01-01T00:00:00Z' }] }),
        'The RDAP response has no registration date'],
      [domainObject({ events: {} }), 'The RDAP response has no registration date'],
      [domainObject(registeredOn('14 Aug 1995')), 'The RDAP registration date is not an RFC 3339 date-time'],
      [domainObject(registeredOn('1984-12-31T23:59:59Z')), 'The RDAP registration date is implausible'],
      [domainObject(registeredOn('2026-11-22T18:00:01Z')), 'The RDAP registration date is implausible'],
    ];
    for (const [response, message] of errors) {
      expect(failure(() => registrationTime(response, 'example.org', TIME)), message).toBe(`RdapError: ${message}`);
    }
  });

  test('checkRegistration asks the registry found through the bootstrap registry', async () => {
    const url = 'https://rdap.example.org/rdap/domain/example.org';
    let site = fake({ [BOOTSTRAP_URL]: TEST_BOOTSTRAP, [url]: domainObject() });
    expect(await checkRegistration('www.Example.org', site.fetch, TIME, BUNDLED)).toEqual({
      domain: 'www.Example.org', status: 'found', registrable: 'example.org', registered: utc(1995, 8, 14, 4), source: url,
      reason: null,
    });
    expect(site.calls).toEqual([[BOOTSTRAP_URL, MAX_BOOTSTRAP], [url, MAX_RESPONSE]]);

    site = fake({});
    expect(await checkRegistration('user.github.io', site.fetch, TIME, BUNDLED)).toEqual({
      domain: 'user.github.io', status: 'not-applicable', registrable: null, registered: null, source: null,
      reason: 'user.github.io is under the shared suffix github.io',
    });
    expect(site.calls).toEqual([]);
    expect(await checkRegistration('example.org', fake({ [BOOTSTRAP_URL]: new Error('timed out') }).fetch, TIME, BUNDLED))
      .toEqual({ ...unavailableRegistration('example.org', 'timed out'), registrable: 'example.org' });
    site = fake({ [BOOTSTRAP_URL]: TEST_BOOTSTRAP, [url]: domainObject({ ldhName: 'example.net' }) });
    expect(await checkRegistration('example.org', site.fetch, TIME, BUNDLED)).toEqual({
      domain: 'example.org', status: 'unavailable', registrable: 'example.org', registered: null, source: url,
      reason: 'The RDAP response is for another domain',
    });
    expect((await checkRegistration('example.com', fake({ [BOOTSTRAP_URL]: TEST_BOOTSTRAP }).fetch, TIME, BUNDLED)).reason)
      .toBe('No RDAP service for .com');
  });

  test('ages and the warning for a recent registration', () => {
    const ages: [number, string | null][] = [
      [-1, null], [0, 'less than a day ago'], [DAY - 1, 'less than a day ago'], [DAY, '1 day ago'], [2 * DAY, '2 days ago'],
      [730 * DAY, '730 days ago'], [731 * DAY, '2 years ago'], [3653 * DAY, '10 years ago'],
    ];
    for (const [seconds, text] of ages) expect(ageText(seconds), String(seconds)).toBe(text);

    expect(findings(found(TIME - 30 * DAY), TIME)).toEqual([]);
    expect(findings(found(TIME - 30 * DAY + 1), TIME)).toEqual([RECENT_FINDING]);
    expect(findings(unavailableRegistration('example.org', 'timed out'), TIME)).toEqual([]);
  });

  const R = 'the reason';

  test('the domain age rows', () => {
    const recent = utc(2026, 11, 22);
    expect(registrationTexts(found(recent), NOW))
      .toEqual(['example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)', `WARNING: ${RECENT_FINDING}`]);
    expect(registrationTexts(found(recent, 'www.example.org'), NOW)).toEqual([
      'example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)', `WARNING: ${RECENT_FINDING}`,
    ]);
    expect(registrationTexts(found(utc(1995, 4, 30)), NOW))
      .toEqual(['example.org registered 1995-04-30, 31 years ago (RDAP: rdap.example)']);
    expect(registrationTexts(unavailableRegistration('example.org', R), NOW)).toEqual([`unavailable (${R})`]);
    expect(registrationTexts({
      domain: 'user.github.io', status: 'not-applicable', registrable: null, registered: null, source: null,
      reason: 'user.github.io is under the shared suffix github.io',
    }, NOW)).toEqual(['not applicable: user.github.io is under the shared suffix github.io']);
  });

  test('the signals of each verified record, and their note', async () => {
    const { key, lines } = newHistory('key1');
    const data = Buffer.from('A file signed by example.org\n');
    const record = parse(await signRecord(data, key, 'example.org', 'key1', { time: TIME, historyPointer: historyPointer(lines) }));
    const elsewhere = parse(await signRecord(data, key, 'example.net', 'key1', { time: TIME }));
    const histories = new Map<string, HistoryLookup>([
      ['example.org', { report: readHistory(entriesText(lines), 'example.org') }],
      ['example.net', { unavailable: 'Request to example.net failed or timed out; no fallback' }],
    ]);

    const old = new Map([['example.org', found(utc(1995, 4, 30))]]);
    const signals = signalRows(record, histories, old, NOW);
    expect(signals.map(signal => signal.label)).toEqual(['Key history', 'Domain age']);
    expect(signals[0].rows[0]).toBe('key1 added 2026-11-18, endorsed by root; 2 entries');
    expect(signals.slice(1)).toEqual([
      { label: 'Domain age', rows: ['example.org registered 1995-04-30, 31 years ago (RDAP: rdap.example)'] },
    ]);
    const recent = new Map([['example.org', found(utc(2026, 11, 22))]]);
    expect(signalRows(record, histories, recent, NOW).slice(1)).toEqual([
      { label: 'Domain age', rows: [
        'example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)', `WARNING: ${RECENT_FINDING}`,
      ] },
    ]);
    // Only what was checked is shown.
    expect(signalRows(record, histories, new Map(), NOW).map(signal => signal.label)).toEqual(['Key history']);
    expect(signalRows(record, new Map(), old, NOW).map(signal => signal.label)).toEqual(['Domain age']);
    expect(signalRows(elsewhere, histories, old, NOW))
      .toEqual([{ label: 'Key history', rows: ['unavailable (Request to example.net failed or timed out; no fallback)'] }]);
    expect(signalRows(null, histories, old, NOW)).toEqual([]);

    const history: Signal = { label: 'Key history', rows: ['h'] };
    const age: Signal = { label: 'Domain age', rows: ['a'] };
    const note = (signals: Signal[][]) => signalNote(signals, 'the results above');
    expect(note([[history, age]])).toBe('Key history and domain age are informational: they never change the results above.');
    expect(note([[history], [age]])).toBe('Key history and domain age are informational: they never change the results above.');
    expect(note([[history]])).toBe('Key history is informational: it never changes the results above.');
    expect(note([[], [age]])).toBe('Domain age is informational: it never changes the results above.');
    expect(note([[], []])).toBeNull();
  });
});

// --- The pages ---------------------------------------------------------------------------------------------------

const DOMAIN = 'example.org';
const HISTORY_DIR = 'https://example.org/.well-known/sdpp/history/';
const HISTORY_URL = `${HISTORY_DIR}entries.txt`;
/** IANA's bootstrap registry as served here: .org at https://rdap.example/, after an http: URL that is not used. */
const BOOTSTRAP = JSON.stringify({ version: '1.0', services: [
  [['com'], ['https://rdap.example.com/']],
  [['org'], ['http://rdap.example/', 'https://rdap.example/']],
] });
const RDAP_URL = 'https://rdap.example/domain/example.org';
/** The registry's answer for example.org, registered at `eventDate`. */
const rdap = (eventDate: string): Served => ({
  body: JSON.stringify({ objectClassName: 'domain', ldhName: 'EXAMPLE.ORG', events: [{ eventAction: 'registration', eventDate }] }),
  type: 'application/rdap+json',
});
const OLD = '1995-04-30T00:00:00Z';
/** Two days and 18 hours before NOW. */
const RECENT = '2026-11-22T00:00:00Z';

type Served = { body: string; type?: string } | { status: number } | 'abort';

interface Site {
  /** DNSSEC-authenticated TXT strings by owner name; every other name has none. */
  txt: Record<string, string>;
  /** The responses by URL; any other request is aborted, which is what a browser sees from a server without CORS. */
  files: Record<string, Served>;
  /** Every HTTPS request other than DNS-over-HTTPS. */
  requests: string[];
  /** The Accept header of the latest request for each URL. */
  accept: Record<string, string | undefined>;
}

const newSite = (txt: Record<string, string>, files: Record<string, Served> = {}): Site =>
  ({ txt, files, requests: [], accept: {} });

const registry = (eventDate = OLD): Record<string, Served> =>
  ({ [BOOTSTRAP_URL]: { body: BOOTSTRAP, type: 'application/json' }, [RDAP_URL]: rdap(eventDate) });

async function serve(page: Page, site: Site) {
  await page.route(/^https:\/\//, async route => {
    const request = route.request();
    const url = new URL(request.url());
    const query = dohQuery(url);
    if (query) {
      const { name, type } = query.questions![0];
      const response = dnsResponse(query, RECURSION_AVAILABLE | AUTHENTIC_DATA);
      const txt = type === 'TXT' ? site.txt[name] : undefined;
      if (txt !== undefined) response.answers = [{ name, type: 'TXT', class: 'IN', data: [txt] }];
      return answerDns(route, response);
    }
    site.requests.push(url.href);
    site.accept[url.href] = (await request.allHeaders())['accept'];
    const served = Object.hasOwn(site.files, url.href) ? site.files[url.href] : 'abort';
    if (served === 'abort') return route.abort();
    return 'body' in served
      ? route.fulfill({ status: 200, contentType: served.type ?? 'text/plain', headers: ACAO, body: served.body })
      : route.fulfill({ status: served.status, contentType: 'text/plain', headers: ACAO, body: 'Not found' });
  });
}

/** The verification fact labeled `term`. */
const fact = (page: Page, term: string) =>
  outcome(page).locator('.verdict-fact', { has: page.locator('dt', { hasText: new RegExp(`^${term}$`) }) });

test.describe('the file verifier', () => {
  test('checks the domain age only when the reader opts in', async ({ page, browserName }) => {
    const key = generateKey('mldsa87');
    const data = Buffer.from('A file signed by example.org\n');
    const record = await signRecord(data, key, DOMAIN, 'key1', { time: TIME });
    const site = newSite({ 'key1._sdpp.example.org': keyRecordLine('mldsa87', publicKeyOf(key)) }, registry());
    await page.clock.setFixedTime(NOW * 1000);
    await serve(page, site);
    await page.goto('./verify-file.html');
    const optIn = page.getByLabel('Also check when the domain was registered');
    await expect(optIn).toBeHidden();
    await expect(optIn).not.toBeChecked();

    await selectFiles(page, data, `${record}\n`);
    await clickVerify(page);
    await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNSSEC)']);
    await expect(outcome(page)).not.toContainText('Domain age');
    expect(site.requests).toEqual([]);
    const terms = () => outcome(page).locator('dt').allTextContents();
    const plain = await terms();

    await openAdvanced(page);
    await optIn.check();
    await expect(page.locator('#registration-label')).toHaveText(' · Domain age');
    await expect(outcome(page)).toBeEmpty();
    await clickVerify(page);
    await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNSSEC)']);
    const age = fact(page, 'Domain age');
    await expect(age.locator('dd')).toHaveText('example.org registered 1995-04-30, 31 years ago (RDAP: rdap.example)');
    await expect(outcome(page).locator('.history-note')).toHaveText('Domain age is informational: it never changes the results above.');
    expect(site.requests).toEqual([BOOTSTRAP_URL, RDAP_URL]);
    expect(site.accept).toEqual({ [BOOTSTRAP_URL]: 'application/json', [RDAP_URL]: 'application/rdap+json' });
    // The opt-in adds the domain age row and the note; every other row is the one shown without it.
    expect((await terms()).filter(term => term !== 'Domain age')).toEqual(plain);
    await accessibleAt320(page, browserName);

    site.files[RDAP_URL] = rdap(RECENT);
    await clickVerify(page);
    await expect(age.locator('dd > span')).toHaveText('example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)');
    await expect(age.locator('dd > p.ts-sub')).toHaveText([`WARNING: ${RECENT_FINDING}`]);
    await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNSSEC)']);

    // A registry the browser cannot read.
    site.files[RDAP_URL] = 'abort';
    await clickVerify(page);
    await expect(age.locator('dd')).toHaveText('unavailable (Request to rdap.example failed or timed out)');
    await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNSSEC)']);
  });

  test('with both opt-ins, requests only the history and domain registration', async ({ page, browserName }) => {
    const { key, lines } = newHistory('key1');
    const data = Buffer.from('A file signed while key1 was in the key history\n');
    const record = await signRecord(data, key, DOMAIN, 'key1', { time: TIME, historyPointer: historyPointer(lines) });
    const site = newSite({ 'key1._sdpp.example.org': keyRecordLine('mldsa87', publicKeyOf(key)) },
      { [HISTORY_URL]: { body: entriesText(lines) }, ...registry() });
    await page.clock.setFixedTime(NOW * 1000);
    await serve(page, site);
    await page.goto('./verify-file.html');
    await openAdvanced(page);
    await page.getByLabel("Also check the publisher's key history").check();
    await page.getByLabel('Also check when the domain was registered').check();
    await selectFiles(page, data, `${record}\n`);
    await clickVerify(page);
    await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNSSEC)']);
    await expect(fact(page, 'Key history').locator('dd > span')).toHaveText('key1 added 2026-11-18, endorsed by root; 2 entries');
    await expect(fact(page, 'Domain age').locator('dd')).toHaveText('example.org registered 1995-04-30, 31 years ago (RDAP: rdap.example)');
    await expect(outcome(page).locator('.history-note'))
      .toHaveText('Key history and domain age are informational: they never change the results above.');
    const terms = await outcome(page).locator('dt').allTextContents();
    const first = terms.indexOf('Key history');
    expect(terms.slice(first, first + 2)).toEqual(['Key history', 'Domain age']);
    expect([...site.requests].sort()).toEqual([BOOTSTRAP_URL, RDAP_URL, HISTORY_URL].sort());
    await accessibleAt320(page, browserName);
  });
});

test.describe('check-domain.html domain age block', () => {
  const NOTE = 'Domain age is informational: it never changes the verdict above.';
  const runCheck = async (page: Page, domain = DOMAIN) => {
    await page.goto('./check-domain.html');
    await page.fill('#domain', domain);
    await page.fill('#selector', 'key1');
    await page.click('#domain-form button[type="submit"]');
  };
  const ageBlock = (page: Page) => page.locator('#domain-result section.history-block')
    .filter({ has: page.locator('strong', { hasText: /^Domain age$/ }) });

  test('shows when the domain was registered, without changing the verdict', async ({ page, browserName }) => {
    const site = newSite({ 'key1._sdpp.example.org': ref.dns_txt }, registry());
    await page.clock.setFixedTime(NOW * 1000);
    await serve(page, site);
    await runCheck(page);
    const badge = page.locator('#domain-result strong').first();
    const rows = ageBlock(page).locator('p');
    await expect(badge).toHaveText('Ready (DNSSEC)');
    await expect(rows).toHaveText(['example.org registered 1995-04-30, 31 years ago (RDAP: rdap.example)', NOTE]);
    await expect(ageBlock(page).locator('[data-kind]')).toHaveCount(0);
    expect(site.requests).toEqual(expect.arrayContaining([BOOTSTRAP_URL, RDAP_URL]));
    expect([site.accept[BOOTSTRAP_URL], site.accept[RDAP_URL]]).toEqual(['application/json', 'application/rdap+json']);
    await accessibleAt320(page, browserName);

    site.files[RDAP_URL] = rdap(RECENT);
    await page.click('#domain-form button[type="submit"]');
    await expect(rows).toHaveText([
      'example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)', `WARNING: ${RECENT_FINDING}`, NOTE,
    ]);
    await expect(badge).toHaveText('Ready (DNSSEC)');

    site.files[RDAP_URL] = 'abort';
    await page.click('#domain-form button[type="submit"]');
    await expect(rows).toHaveText([
      'unavailable (Request to rdap.example failed or timed out)',
      "Browsers can read it only when the registry's RDAP server sends Access-Control-Allow-Origin. The command-line " +
        'tool has no such limit: sdpp check-domain example.org key1.',
      NOTE,
    ]);
    await expect(badge).toHaveText('Ready (DNSSEC)');
    await accessibleAt320(page, browserName);
  });

  test('has no domain age, and asks no registry, under a shared suffix', async ({ page }) => {
    const site = newSite({ 'key1._sdpp.user.github.io': ref.dns_txt }, registry());
    await serve(page, site);
    await runCheck(page, 'user.github.io');
    await expect(page.locator('#domain-result strong').first()).toHaveText('Ready (DNSSEC)');
    await expect(ageBlock(page).locator('p'))
      .toHaveText(['not applicable: user.github.io is under the shared suffix github.io', NOTE]);
    // Only the publisher's own files (its key history and .pub file) are requested.
    expect(site.requests.filter(url => !url.startsWith('https://user.github.io/.well-known/sdpp/'))).toEqual([]);
  });
});
