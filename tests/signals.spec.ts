// The public log and the domain age (the draft's "Transparency logging" and "Lookalike Domains"): web/sigsum.ts and
// web/rdap.ts against the vectors and cases of python/tests/test_sigsum.py and test_rdap.py, their presentation
// (web/history-ui.ts), and the rows they add to the file verifier, check-domain.html and key-history.html. Every HTTPS
// request is mocked; nothing reaches a real log, registry or domain.
import { expect, test, type Locator, type Page } from '@playwright/test';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { keyRecordLine, parse } from '../web/core';
import {
  findingWithCode, firstLogged, logEntryText, logFindings, logIndexes, logTexts, registrationTexts, signalNote,
  signalRows, unavailableRegistration, type HistoryLookup, type Signal,
} from '../web/history-ui';
import { generateKey, publicKeyOf } from '../web/keyfile';
import { historyLogMessage, historyPointer, readHistory, type HistoryKey } from '../web/keyhistory';
import {
  ageText, BOOTSTRAP_URL, checkRegistration, EARLIER_FINDING, findings, MAX_BOOTSTRAP, MAX_RESPONSE, parseRfc3339,
  parseSuffixList, rdapBase, RECENT_FINDING, registrableDomain, registrationTime, type Registration,
} from '../web/rdap';
import { signRecord } from '../web/sign-core';
import {
  checkLog, DEFAULT_POLICY, namedPolicy, parsePolicy, parseSubmitterKeys, SigsumError, verifyProof, type LogCheck,
  type LogEntry, type SigsumCode, type Witness,
} from '../web/sigsum';
import {
  ACAO, accessibleAt320, answerDns, AUTHENTIC_DATA, clickVerify, dnsResponse, dohQuery, entriesText, newHistory,
  openAdvanced, outcome, python, RECURSION_AVAILABLE, ref, selectFiles,
} from './helpers';

interface ProofCase {
  name: string;
  proof: string;
  message_hex: string;
  submitter: string;
  policy: string;
  expect: { valid: true; time: number | null; witnesses: Witness[] } | { valid: false; error: SigsumCode };
}

/** fixtures/sdpp-sigsum-vectors-00.json, written by python/tools/sigsum_vectors.py (checked with sigsum-verify). */
interface SigsumVectors {
  policies: Record<string, string>;
  submitters: Record<string, string>;
  history: { path: string; domain: string; log_messages_hex: string[] };
  cases: ProofCase[];
  submitter_cases: { name: string; text: string; expect: { valid: boolean; key_hashes_hex?: string[]; policy?: string | null } }[];
  policy_cases: { name: string; text: string; expect: { valid: boolean } }[];
  builtin_policies: Record<string, { sha256_hex: string; log_key_hashes_hex: string[]; witnesses: [string, string][] }>;
}

const VECTORS = JSON.parse(readFileSync('fixtures/sdpp-sigsum-vectors-00.json', 'utf8')) as SigsumVectors;
const SUBMITTER = VECTORS.submitters.submitter;
const TEST_POLICIES = new Map(Object.entries(VECTORS.policies));
const CASES = new Map(VECTORS.cases.map(c => [c.name, c]));
const proofOf = (name: string) => CASES.get(name)!.proof;
/** The time and witnesses of a valid proof case. */
const loggedAs = (name: string) => CASES.get(name)!.expect as { time: number; witnesses: Witness[] };
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
const MESSAGES = VECTORS.history.log_messages_hex.map(text => new Uint8Array(Buffer.from(text, 'hex')));

/** The built-in policies, as web/public-log.ts bundles them: the files of python/sdpp/sigsum_policies/ by name. */
const POLICY_DIR = 'python/sdpp/sigsum_policies';
const BUILTIN = new Map(readdirSync(POLICY_DIR).filter(file => file.endsWith('.builtin-policy')).sort()
  .map(file => [file.slice(0, -'.builtin-policy'.length), readFileSync(`${POLICY_DIR}/${file}`)]));

/** The site's example history of example.org: root (#0), key1 (#1) and key2 (#2) added, then key1 retired and revoked. */
const EXAMPLE_TEXT = readFileSync('examples/key-history/entries.txt', 'utf8');
const EXAMPLE = readHistory(EXAMPLE_TEXT, 'example.org');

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

/** What a proof case gives: its time and witnesses, or the code of the SigsumError that it fails with. */
function proofOutcome(c: ProofCase): unknown {
  const keys = parseSubmitterKeys(VECTORS.submitters[c.submitter]).keys;
  const policy = parsePolicy(VECTORS.policies[c.policy]);
  try {
    const { time, witnesses } = verifyProof(c.proof, new Uint8Array(Buffer.from(c.message_hex, 'hex')), keys, policy);
    return { time, witnesses: witnesses.map(witness => [...witness]) };
  } catch (error) {
    return error instanceof SigsumError ? error.code : String(error);
  }
}

/** A history folder holding `files`; any other file is not found. Records each name fetched. */
function folder(files: Record<string, string>) {
  const fetched: string[] = [];
  const fetch = async (name: string) => {
    fetched.push(name);
    if (!Object.hasOwn(files, name)) throw new Error(`${name} not found`);
    return files[name];
  };
  return { fetch, fetched };
}

const verified = (index: number, time: number | null, witnesses: readonly Witness[] = []): LogEntry =>
  ({ index, status: 'verified', time, witnesses, reason: null });
const missing = (index: number, reason: string): LogEntry =>
  ({ index, status: 'missing', time: null, witnesses: [], reason });
const invalid = (index: number, reason: string): LogEntry =>
  ({ index, status: 'invalid', time: null, witnesses: [], reason });
const checked = (policy: string, ...entries: LogEntry[]): LogCheck =>
  ({ status: 'checked', policy, entries: new Map(entries.map(entry => [entry.index, entry])), reason: null });
const notChecked = (status: 'unavailable' | 'invalid' | 'unknown-policy', reason: string, policy: string | null = null): LogCheck =>
  ({ status, policy, entries: new Map(), reason });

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

test.describe('Sigsum proofs, RDAP and their presentation (web modules)', () => {
  test.beforeEach(({}, testInfo) => {
    test.skip(testInfo.project.name !== 'chromium', 'Pure tests run once');
  });

  test('the Sigsum proof vectors', () => {
    expect(VECTORS.cases.length).toBeGreaterThan(0);
    expect(VECTORS.cases.map(c => [c.name, proofOutcome(c)])).toEqual(VECTORS.cases.map(c =>
      [c.name, c.expect.valid ? { time: c.expect.time, witnesses: c.expect.witnesses } : c.expect.error]));
  });

  test('the submitter.pub and policy vectors', () => {
    const submitter = (text: string) => {
      try {
        const parsed = parseSubmitterKeys(text);
        return { valid: true, key_hashes_hex: [...parsed.keys.keys()], policy: parsed.policy };
      } catch (error) {
        return error instanceof SigsumError ? { valid: false } : String(error);
      }
    };
    const policy = (text: string) => {
      try {
        parsePolicy(text);
        return { valid: true };
      } catch (error) {
        return error instanceof SigsumError ? { valid: false } : String(error);
      }
    };
    expect(VECTORS.submitter_cases.map(c => [c.name, submitter(c.text)]))
      .toEqual(VECTORS.submitter_cases.map(c => [c.name, c.expect]));
    expect(VECTORS.policy_cases.map(c => [c.name, policy(c.text)])).toEqual(VECTORS.policy_cases.map(c => [c.name, c.expect]));
  });

  test('the built-in policies are the files of sigsum-go', () => {
    expect([...BUILTIN.keys()]).toEqual(Object.keys(VECTORS.builtin_policies));
    expect(BUILTIN.has(DEFAULT_POLICY)).toBe(true);
    for (const [name, want] of Object.entries(VECTORS.builtin_policies)) {
      const policy = namedPolicy(name, BUILTIN)!;
      expect(createHash('sha256').update(BUILTIN.get(name)!).digest('hex'), name).toBe(want.sha256_hex);
      expect([...policy.logs.keys()], name).toEqual(want.log_key_hashes_hex);
      expect([...policy.witnesses].map(([keyHash, witness]) => [witness.name, keyHash]), name).toEqual(want.witnesses);
    }
    // A name is checked before it is looked up.
    expect(namedPolicy('Sigsum-Generic-2025-1', BUILTIN)).toBeNull();
    expect(namedPolicy('../sdpp-test', new Map([['../sdpp-test', VECTORS.policies['sdpp-test']]]))).toBeNull();
    expect(namedPolicy('sdpp-nope', TEST_POLICIES)).toBeNull();
  });

  test('log messages are the SHA-256 of each entry line', () => {
    const lines = readFileSync(VECTORS.history.path, 'ascii').split('\n').slice(0, -1);
    expect(lines.map(line => hex(historyLogMessage(line)))).toEqual(VECTORS.history.log_messages_hex);
    const report = readHistory(readFileSync(VECTORS.history.path), VECTORS.history.domain);
    expect(report.valid).toBe(true);
    expect(report.entries.map(entry => hex(historyLogMessage(entry.line)))).toEqual(VECTORS.history.log_messages_hex);
  });

  test('checkLog reports each entry or why none was checked', async () => {
    const messages = new Map(MESSAGES.slice(0, 3).map((message, i) => [i, message]));
    const pub = `sigsum-policy="sdpp-test" ${SUBMITTER}`;
    let site = folder({ 'submitter.pub': pub, '0.proof': proofOf('entry-0'), '1.proof': proofOf('entry-2') });
    expect(await checkLog(messages, site.fetch, TEST_POLICIES)).toEqual(checked('sdpp-test',
      verified(0, loggedAs('entry-0').time, loggedAs('entry-0').witnesses),
      invalid(1, 'The leaf signature does not verify for this entry'),
      missing(2, '2.proof not found')));
    expect(site.fetched).toEqual(['submitter.pub', '0.proof', '1.proof', '2.proof']);

    expect(await checkLog(messages, folder({}).fetch, BUILTIN)).toEqual(notChecked('unavailable', 'submitter.pub not found'));
    const rsa = await checkLog(messages, folder({ 'submitter.pub': 'ssh-rsa AAAA\n' }).fetch, BUILTIN);
    expect([rsa.status, rsa.policy, rsa.entries.size]).toEqual(['invalid', null, 0]);
    expect(rsa.reason).toBeTruthy();
    site = folder({ 'submitter.pub': `sigsum-policy="sdpp-nope" ${SUBMITTER}` });
    expect(await checkLog(messages, site.fetch, TEST_POLICIES))
      .toEqual(notChecked('unknown-policy', "unknown Sigsum policy 'sdpp-nope'", 'sdpp-nope'));
    expect(site.fetched).toEqual(['submitter.pub']);
    const broken = await checkLog(messages, folder({ 'submitter.pub': pub }).fetch, new Map([['sdpp-test', 'log zz\n']]));
    expect([broken.status, broken.policy]).toEqual(['unknown-policy', 'sdpp-test']);
    expect(broken.reason).toMatch(/^the Sigsum policy sdpp-test is invalid: ./);

    // Without a sigsum-policy option, submitter.pub means sigsum-generic-2025-1, which does not trust the test log.
    site = folder({ 'submitter.pub': SUBMITTER, '0.proof': proofOf('entry-0') });
    expect(await checkLog(new Map([[0, MESSAGES[0]]]), site.fetch, BUILTIN))
      .toEqual(checked(DEFAULT_POLICY, invalid(0, 'The proof is from a log that the policy does not trust')));
  });

  test('checkLog verifies every entry of the example history, fetching at most four proofs at a time', async () => {
    const pub = `sigsum-policy="sdpp-test" ${SUBMITTER}`;
    const files: Record<string, string> = { 'submitter.pub': pub };
    MESSAGES.forEach((_, i) => { files[`${i}.proof`] = proofOf(`entry-${i}`); });
    expect(await checkLog(new Map(MESSAGES.map((message, i) => [i, message])), folder(files).fetch, TEST_POLICIES))
      .toEqual(checked('sdpp-test', ...MESSAGES.map((_, i) => verified(i, loggedAs(`entry-${i}`).time, loggedAs(`entry-${i}`).witnesses))));

    let active = 0, peak = 0;
    const fetched: string[] = [];
    const slow = async (name: string) => {
      fetched.push(name);
      if (name === 'submitter.pub') return pub;
      peak = Math.max(peak, ++active);
      await new Promise(resolve => setTimeout(resolve, 5));
      active--;
      throw new Error(`${name} not found`);
    };
    const indexes = Array.from({ length: 10 }, (_, i) => i);
    const check = await checkLog(new Map(indexes.map(i => [i, MESSAGES[i % MESSAGES.length]])), slow, TEST_POLICIES);
    expect(peak).toBe(4);
    expect(fetched).toEqual(['submitter.pub', ...indexes.map(i => `${i}.proof`)]);
    expect(check).toEqual(checked('sdpp-test', ...indexes.map(i => missing(i, `${i}.proof not found`))));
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

  test('ages and the warnings of a recent registration or of a history logged before it', () => {
    const ages: [number, string | null][] = [
      [-1, null], [0, 'less than a day ago'], [DAY - 1, 'less than a day ago'], [DAY, '1 day ago'], [2 * DAY, '2 days ago'],
      [730 * DAY, '730 days ago'], [731 * DAY, '2 years ago'], [3653 * DAY, '10 years ago'],
    ];
    for (const [seconds, text] of ages) expect(ageText(seconds), String(seconds)).toBe(text);

    expect(findings(found(TIME - 30 * DAY), TIME)).toEqual([]);
    expect(findings(found(TIME - 30 * DAY + 1), TIME)).toEqual([RECENT_FINDING]);
    expect(findings(found(TIME - 400 * DAY), TIME, TIME - 400 * DAY)).toEqual([]);
    expect(findings(found(TIME - 400 * DAY), TIME, TIME - 401 * DAY)).toEqual([EARLIER_FINDING]);
    expect(findings(found(TIME - DAY), TIME, TIME - 2 * DAY)).toEqual([RECENT_FINDING, EARLIER_FINDING]);
    expect(findings(unavailableRegistration('example.org', 'timed out'), TIME)).toEqual([]);
  });

  /** 2026-11-21 18:01:30 UTC, 2 days and 23:58:30 before NOW. */
  const AT = TIME + 90;
  const SINCE = 'on public record since 2026-11-21 18:01:30 UTC, 2 days ago';
  const R = 'the reason';

  test('the public log rows of a key, and of each entry', () => {
    const key = (selector: string) => EXAMPLE.keys.get(selector)!;
    const cases: [string, LogCheck, string, HistoryKey | null, string[]][] = [
      ['both verified', checked('sdpp-test', verified(0, AT), verified(1, AT)), 'key1', key('key1'),
        [`key history ${SINCE} (Sigsum policy sdpp-test)`, `key1 ${SINCE} (entry #1)`]],
      ['the first key', checked('sdpp-test', verified(0, AT)), 'root', key('root'), [`key history ${SINCE} (Sigsum policy sdpp-test)`]],
      ['a key the history lacks', checked('sdpp-test', verified(0, AT)), 'key9', null, [`key history ${SINCE} (Sigsum policy sdpp-test)`]],
      ['invalid, then missing', checked('sdpp-test', invalid(0, R), missing(1, R)), 'key1', key('key1'),
        [`WARNING: the Sigsum proof for entry #0 does not verify: ${R}`, `no Sigsum proof for entry #1, which added key1: ${R}`]],
      ['no first proof', checked(DEFAULT_POLICY, missing(0, R), verified(1, AT)), 'key1', key('key1'),
        [`public record unknown: no Sigsum proof for entry #0: ${R}`, `key1 ${SINCE} (entry #1)`]],
      ['no witnesses', checked('sdpp-test-none', verified(0, null)), 'root', key('root'),
        ['key history logged without a time: the Sigsum policy sdpp-test-none requires no witnesses']],
      ['a witness clock ahead of ours', checked('sdpp-test', verified(0, NOW + 10)), 'root', key('root'),
        ['key history on public record since 2026-11-24 18:00:10 UTC (Sigsum policy sdpp-test)']],
      ['an unknown policy', notChecked('unknown-policy', "unknown Sigsum policy 'x'", 'x'), 'key1', key('key1'),
        ["not checked: unknown Sigsum policy 'x'"]],
      ['an invalid submitter.pub', notChecked('invalid', R), 'key1', key('key1'), [`WARNING: submitter.pub is invalid: ${R}`]],
      ['no submitter.pub', notChecked('unavailable', R), 'key1', key('key1'), [`not checked: submitter.pub is unavailable: ${R}`]],
    ];
    for (const [name, check, selector, historyKey, rows] of cases) {
      expect(logTexts(check, selector, historyKey, NOW), name).toEqual(rows);
    }

    expect(logEntryText(verified(0, AT, [['witness-a', AT - 5], ['witness-b', AT]]), 'sdpp-test', NOW))
      .toBe(`${SINCE}, cosigned by witness-a, witness-b`);
    expect(logEntryText(verified(0, AT), 'sdpp-test', NOW)).toBe(SINCE);
    expect(logEntryText(verified(0, null), 'sdpp-test-none', NOW))
      .toBe('logged without a time: the Sigsum policy sdpp-test-none requires no witnesses');
    expect(logEntryText(missing(1, R), 'sdpp-test', NOW)).toBe('no proof');
    expect(logEntryText(invalid(1, R), 'sdpp-test', NOW)).toBe('the proof does not verify');

    const warnings = (check: LogCheck) => logFindings(check).map(findingWithCode);
    expect(warnings(checked('sdpp-test', verified(0, AT), missing(1, R), invalid(2, R)))).toEqual([
      `Entry #1 has no Sigsum proof: ${R} (log-missing, entry #1)`,
      `The Sigsum proof of entry #2 does not verify: ${R} (log-invalid, entry #2)`,
    ]);
    expect(warnings(notChecked('unavailable', R)))
      .toEqual([`The log submitter key file submitter.pub is unavailable, so no Sigsum proof was checked: ${R} (log-unavailable)`]);
    expect(warnings(notChecked('invalid', R)))
      .toEqual([`The log submitter key file submitter.pub is invalid: ${R} (log-submitter-invalid)`]);
    expect(warnings(notChecked('unknown-policy', "unknown Sigsum policy 'x'", 'x')))
      .toEqual(["No Sigsum proof was checked: unknown Sigsum policy 'x' (log-unknown-policy)"]);
    expect(logFindings(checked('sdpp-test', verified(0, AT), verified(1, AT)))).toEqual([]);
    expect(logFindings(checked('sdpp-test', missing(0, R))).every(finding => finding.level === 'warning')).toBe(true);

    const logs = new Map([
      ['example.org', checked('sdpp-test', verified(0, AT))], ['example.net', checked('sdpp-test', missing(0, R))],
      ['example.com', checked('sdpp-test-none', verified(0, null))],
    ]);
    expect(['example.org', 'example.net', 'example.com', 'example.edu'].map(domain => firstLogged(logs, domain)))
      .toEqual([AT, null, null, null]);
  });

  test('the domain age rows', () => {
    const recent = utc(2026, 11, 22);
    expect(registrationTexts(found(recent), null, NOW))
      .toEqual(['example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)', `WARNING: ${RECENT_FINDING}`]);
    // The registrable domain is shown, and a history on public record before the registration warns.
    expect(registrationTexts(found(recent, 'www.example.org'), AT, NOW)).toEqual([
      'example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)', `WARNING: ${RECENT_FINDING}`,
      `WARNING: ${EARLIER_FINDING}`,
    ]);
    expect(registrationTexts(found(utc(1995, 4, 30)), AT, NOW))
      .toEqual(['example.org registered 1995-04-30, 31 years ago (RDAP: rdap.example)']);
    expect(registrationTexts(unavailableRegistration('example.org', R), null, NOW)).toEqual([`unavailable (${R})`]);
    expect(registrationTexts({
      domain: 'user.github.io', status: 'not-applicable', registrable: null, registered: null, source: null,
      reason: 'user.github.io is under the shared suffix github.io',
    }, null, NOW)).toEqual(['not applicable: user.github.io is under the shared suffix github.io']);
  });

  test('the signals of each verified record, and their note', async () => {
    const { key, lines } = newHistory('key1');
    const data = Buffer.from('A file signed by example.org\n');
    const record = parse(await signRecord(data, key, 'example.org', 'key1', { time: TIME, historyPointer: historyPointer(lines) }));
    const stranger = parse(await signRecord(data, generateKey('mldsa87'), 'example.org', 'key1', { time: TIME }));
    const elsewhere = parse(await signRecord(data, key, 'example.net', 'key1', { time: TIME }));
    const broken = readHistory(entriesText(lines.slice(1)), 'example.org');
    expect(broken.valid).toBe(false);
    const histories = new Map<string, HistoryLookup>([
      ['example.org', { report: readHistory(entriesText(lines), 'example.org') }],
      ['example.net', { unavailable: 'Request to example.net failed or timed out; no fallback' }],
    ]);

    // The proofs checked: the history's first entry and the entry that added the key that signed, if it is the history's.
    expect(logIndexes([record], histories)).toEqual(new Map([['example.org', new Set([0, 1])]]));
    expect(logIndexes([stranger, null], histories)).toEqual(new Map([['example.org', new Set([0])]]));
    expect(logIndexes([stranger, record], histories)).toEqual(new Map([['example.org', new Set([0, 1])]]));
    expect(logIndexes([elsewhere], histories)).toEqual(new Map());
    expect(logIndexes([record], new Map([['example.org', { report: broken }]]))).toEqual(new Map());

    const unlogged = new Map([['example.org', notChecked('unavailable', 'Request to example.org failed or timed out; no fallback')]]);
    const old = new Map([['example.org', found(utc(1995, 4, 30))]]);
    const signals = signalRows(record, histories, unlogged, old, NOW);
    expect(signals.map(signal => signal.label)).toEqual(['Key history', 'Public log', 'Domain age']);
    expect(signals[0].rows[0]).toBe('key1 added 2026-11-18, endorsed by root; 2 entries');
    expect(signals.slice(1)).toEqual([
      { label: 'Public log', rows: ['not checked: submitter.pub is unavailable: Request to example.org failed or timed out; no fallback'] },
      { label: 'Domain age', rows: ['example.org registered 1995-04-30, 31 years ago (RDAP: rdap.example)'] },
    ]);
    // A domain registered after its history was on public record.
    const logged = new Map([['example.org', checked('sdpp-test', verified(0, AT), verified(1, AT))]]);
    const recent = new Map([['example.org', found(utc(2026, 11, 22))]]);
    expect(signalRows(record, histories, logged, recent, NOW).slice(1)).toEqual([
      { label: 'Public log', rows: [`key history ${SINCE} (Sigsum policy sdpp-test)`, `key1 ${SINCE} (entry #1)`] },
      { label: 'Domain age', rows: [
        'example.org registered 2026-11-22, 2 days ago (RDAP: rdap.example)', `WARNING: ${RECENT_FINDING}`,
        `WARNING: ${EARLIER_FINDING}`,
      ] },
    ]);
    expect(signalRows(stranger, histories, logged, new Map(), NOW)[1])
      .toEqual({ label: 'Public log', rows: [`key history ${SINCE} (Sigsum policy sdpp-test)`] });
    // Only what was checked is shown.
    expect(signalRows(record, histories, new Map(), new Map(), NOW).map(signal => signal.label)).toEqual(['Key history']);
    expect(signalRows(record, new Map(), new Map(), old, NOW).map(signal => signal.label)).toEqual(['Domain age']);
    expect(signalRows(elsewhere, histories, unlogged, old, NOW))
      .toEqual([{ label: 'Key history', rows: ['unavailable (Request to example.net failed or timed out; no fallback)'] }]);
    expect(signalRows(null, histories, unlogged, old, NOW)).toEqual([]);

    const history: Signal = { label: 'Key history', rows: ['h'] };
    const log: Signal = { label: 'Public log', rows: ['l'] };
    const age: Signal = { label: 'Domain age', rows: ['a'] };
    const note = (signals: Signal[][]) => signalNote(signals, 'the results above');
    expect(note([[history, log, age]])).toBe('Key history and domain age are informational: they never change the results above.');
    expect(note([[history, log], [age]])).toBe('Key history and domain age are informational: they never change the results above.');
    expect(note([[history, log]])).toBe('Key history is informational: it never changes the results above.');
    expect(note([[], [age]])).toBe('Domain age is informational: it never changes the results above.');
    expect(note([[], []])).toBeNull();
  });
});

// --- The pages ---------------------------------------------------------------------------------------------------

const DOMAIN = 'example.org';
const HISTORY_DIR = 'https://example.org/.well-known/sdpp/history/';
const HISTORY_URL = `${HISTORY_DIR}entries.txt`;
const SUBMITTER_URL = `${HISTORY_DIR}submitter.pub`;
const proofUrl = (index: number) => `${HISTORY_DIR}${index}.proof`;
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

/** The text of each cell of each body row. */
const cells = (table: Locator) =>
  table.locator('tbody tr').evaluateAll(rows => rows.map(row => Array.from(row.children, cell => cell.textContent)));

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

  test('with both opt-ins, shows the key history, its public log and the domain age', async ({ page, browserName }) => {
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
    const log = fact(page, 'Public log');
    await expect(log.locator('dd')).toHaveText(
      'not checked: submitter.pub is unavailable: Request to example.org failed or timed out; no fallback');
    await expect(fact(page, 'Domain age').locator('dd')).toHaveText('example.org registered 1995-04-30, 31 years ago (RDAP: rdap.example)');
    await expect(outcome(page).locator('.history-note'))
      .toHaveText('Key history and domain age are informational: they never change the results above.');
    const terms = await outcome(page).locator('dt').allTextContents();
    const first = terms.indexOf('Key history');
    expect(terms.slice(first, first + 3)).toEqual(['Key history', 'Public log', 'Domain age']);
    expect([...site.requests].sort()).toEqual([BOOTSTRAP_URL, RDAP_URL, HISTORY_URL, SUBMITTER_URL].sort());
    await accessibleAt320(page, browserName);

    // The proof of another history's first entry (from the Sigsum vectors) and none for entry #1, which added key1.
    site.files[SUBMITTER_URL] = { body: SUBMITTER };
    site.files[proofUrl(0)] = { body: proofOf('entry-0') };
    site.files[proofUrl(1)] = { status: 404 };
    await clickVerify(page);
    await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNSSEC)']);
    await expect(log.locator('dd > span'))
      .toHaveText('WARNING: the Sigsum proof for entry #0 does not verify: The leaf signature does not verify for this entry');
    await expect(log.locator('dd > p.ts-sub'))
      .toHaveText(['no Sigsum proof for entry #1, which added key1: Unexpected response from example.org (HTTP 404)']);
    expect(site.requests).toEqual(expect.arrayContaining([proofUrl(0), proofUrl(1)]));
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

test.describe('key-history.html public log', () => {
  test('checks the Sigsum proof of every entry of a fetched history on request', async ({ page, browserName }) => {
    const site = newSite({}, { [HISTORY_URL]: { body: EXAMPLE_TEXT } });
    await serve(page, site);
    await page.goto('./key-history.html');
    const block = page.locator('#kh-log');
    const result = page.locator('#kh-log-result');
    const check = page.getByRole('button', { name: 'Check the public log' });
    await expect(block).toBeHidden();
    // Only a fetched history has a public log beside it.
    await page.getByRole('button', { name: 'Load the example' }).click();
    await expect(page.locator('#kh-result strong').first()).toHaveText('Valid: 5 entries');
    await expect(block).toBeHidden();

    await page.getByLabel('Domain', { exact: true }).fill(DOMAIN);
    await page.getByRole('button', { name: 'Fetch the key history' }).click();
    await expect(page.locator('#kh-result strong').first()).toHaveText('Valid: 5 entries');
    await expect(block).toBeVisible();
    await expect(result).toBeEmpty();
    expect(site.requests).toEqual([HISTORY_URL]);

    const head = result.locator('strong').first();
    const warnings = result.getByRole('listitem');
    await check.click();
    await expect(head).toHaveText('Not checked');
    await expect(head).toHaveAttribute('data-kind', 'warn');
    await expect(warnings).toHaveText(['The log submitter key file submitter.pub is unavailable, so no Sigsum proof was ' +
      'checked: Request to example.org failed or timed out; no fallback (log-unavailable)']);
    await expect(result.locator('table')).toHaveCount(0);
    await expect(result).toContainText('Key history is informational: it never changes a verification result.');
    await expect(result).toContainText(`Source: ${HISTORY_DIR}`);
    expect(site.requests).toEqual([HISTORY_URL, SUBMITTER_URL]);

    // Only the built-in policies are bundled.
    site.files[SUBMITTER_URL] = { body: `sigsum-policy="sdpp-test" ${SUBMITTER}` };
    await check.click();
    await expect(warnings).toHaveText(["No Sigsum proof was checked: unknown Sigsum policy 'sdpp-test' (log-unknown-policy)"]);
    await expect(head).toHaveText('Not checked');

    site.files[SUBMITTER_URL] = { body: 'ssh-rsa AAAA\n' };
    await check.click();
    await expect(warnings).toHaveText([/^The log submitter key file submitter\.pub is invalid: .+ \(log-submitter-invalid\)$/]);

    // The example is the history of the Sigsum vectors, whose test log the default policy does not trust.
    site.files[SUBMITTER_URL] = { body: SUBMITTER };
    site.files[proofUrl(0)] = { body: proofOf('entry-0') };
    for (const i of [1, 2, 3, 4]) site.files[proofUrl(i)] = { status: 404 };
    await check.click();
    await expect(head).toHaveText('On public record: 0 of 5 entries');
    await expect(head).toHaveAttribute('data-kind', 'warn');
    const none = (i: number) =>
      `Entry #${i} has no Sigsum proof: Unexpected response from example.org (HTTP 404) (log-missing, entry #${i})`;
    await expect(warnings).toHaveText([
      'The Sigsum proof of entry #0 does not verify: The proof is from a log that the policy does not trust ' +
        '(log-invalid, entry #0)',
      none(1), none(2), none(3), none(4),
    ]);
    expect(await cells(page.getByRole('table', { name: `Sigsum proofs (policy ${DEFAULT_POLICY})` }))).toEqual([
      ['#0', 'root', 'the proof does not verify'], ['#1', 'key1', 'no proof'], ['#2', 'key2', 'no proof'],
      ['#3', 'key1', 'no proof'], ['#4', 'key1', 'no proof'],
    ]);
    expect(site.requests.slice(-6).sort()).toEqual([SUBMITTER_URL, ...[0, 1, 2, 3, 4].map(proofUrl)].sort());
    await accessibleAt320(page, browserName);

    // Editing the domain withdraws the check.
    await page.getByLabel('Domain', { exact: true }).fill('example.net');
    await expect(block).toBeHidden();
    await expect(result).toBeEmpty();
  });
});
