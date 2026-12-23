// Publisher diagnostics: DNS authorization and the publication requirements for each path.
import { expect, test } from '@playwright/test';
import { loadPrivateKey } from '../web/keyfile';
import { historyAdd } from '../web/keyhistory';
import {
  ACAO, answerDns, AUTHENTIC_DATA, dnsResponse, dohQuery, noOverflow, other, ref, REVOKED_TXT, routeHttps, sdppNetInsecure, soa,
} from './helpers';

/** A 2,592-octet ML-DSA-87 public key whose SHA-512 is not the reference key's `ph`. */
const wrongPub = (() => {
  const key = Buffer.from(ref.public_key_base64, 'base64');
  key[0] ^= 1;
  return key.toString('base64');
})();

test('the domain checker reports DNSSEC, resolver agreement, revocation and optional file problems', async ({ page, browserName }) => {
  test.setTimeout(120_000);
  const requests: string[] = [];
  const problems: string[] = [];
  const state = { mode: 'secure', pub: 'missing', history: '' };
  const stopRouting = await routeHttps(page, async route => {
    const url = new URL(route.request().url());
    const { mode } = state;
    if (url.href === ref.https_url) {
      requests.push('publisher');
      if (mode === 'https-error') return route.abort();
      if (mode.startsWith('redirect-')) {
        const host = mode === 'redirect-www' ? 'www.example.org' : 'other.example';
        return route.fulfill({ status: 302, headers: { ...ACAO, Location: `https://${host}/.well-known/sdpp/key1.txt` } });
      }
      const body = mode === 'crlf' ? ref.dns_txt + '\r\n' : mode === 'wrong-key' ? other.https_body : mode === 'oversize' ? ref.https_body + 'x'.repeat(300)
        : mode === 'revoked-confirmed' ? REVOKED_TXT + '\n' : ref.https_body;
      return route.fulfill({ status: mode === 'missing-https' ? 404 : 200,
        contentType: mode === 'wrong-type' ? 'text/html' : 'text/plain', headers: ACAO, body });
    }
    if (url.href === ref.pub_url) {
      requests.push('pub');
      if (state.pub === 'missing') return route.fulfill({ status: 404, contentType: 'text/plain', headers: ACAO, body: 'Not found' });
      const pub = state.pub === 'ok' || state.pub === 'mspublisher' ? ref.public_key_base64 : state.pub === 'wrong' ? wrongPub : other.public_key_base64;
      const contentType = state.pub === 'mspublisher' ? 'application/x-mspublisher' : 'text/plain';
      return route.fulfill({ status: 200, contentType, headers: ACAO, body: pub + '\n' });
    }
    if (url.pathname === '/.well-known/sdpp/key1.txt') {
      requests.push(`redirected ${url.hostname}`);
      return route.fulfill({ status: 200, contentType: 'text/plain', headers: ACAO, body: ref.https_body });
    }
    if (url.href === 'https://example.org/.well-known/sdpp/history/entries.txt') {
      return route.fulfill({ status: state.history ? 200 : 404, contentType: 'text/plain', headers: ACAO, body: state.history });
    }
    if (url.href === 'https://data.iana.org/rdap/dns.json') {
      return route.fulfill({ status: 404, contentType: 'text/plain', headers: ACAO, body: 'Not found' });
    }
    if (url.hostname === 'archive.org') return route.fulfill({ headers: ACAO, body: '{}' });
    if (url.hostname === 'arquivo.pt' && url.pathname === '/wayback/cdx') {
      return route.fulfill({ headers: ACAO, body: JSON.stringify({ timestamp: '20250101000000', url: ref.https_url, status: '200' }) });
    }
    if (url.href === `https://arquivo.pt/noFrame/replay/20250101000000id_/${ref.https_url}`) {
      return route.fulfill({ headers: ACAO, body: ref.https_body });
    }
    const query = dohQuery(url);
    if (!query) {
      problems.push(`${mode}: unexpected request ${url.href}`);
      return route.abort();
    }
    const { name, type } = query.questions![0];
    requests.push(`${type} ${name}`);
    const response = dnsResponse(query);
    if (type === 'TXT' && name === ref.dns_owner) {
      if (mode === 'nxdomain') {
        response.flags! |= 3;
        response.authorities = [soa('example.org')];
      } else {
        if (mode.startsWith('secure')) response.flags! |= AUTHENTIC_DATA;
        response.answers = [{ name, type, class: 'IN', data: [/revoked/.test(mode) ? REVOKED_TXT :
          mode === 'disagree' && url.hostname === 'dns.quad9.net' ? other.dns_txt : ref.dns_txt] }];
      }
    } else if (type === 'SOA' && name === ref.dns_owner) {
      if (mode === 'nxdomain') response.flags! |= 3;
      response.authorities = [soa('example.org')];
    } else if (type === 'DS' && name === 'example.org') {
      // Without AD or a denial, the resolver cannot prove the delegation unsigned: the state stays indeterminate.
      if (!mode.startsWith('indeterminate')) {
        response.flags! |= AUTHENTIC_DATA;
        response.authorities = [soa('org')];
      }
    } else if (type === 'SOA' && name === 'example.org') {
      response.answers = [soa('example.org')];
    } else {
      problems.push(`${mode}: unexpected DNS query ${type} ${name}`);
      return route.abort();
    }
    await answerDns(route, response);
  });

  await page.goto('./publishers.html');
  await page.getByRole('link', { name: /live DNS and HTTPS setup/ }).click();
  await expect(page).toHaveURL(/\/check-domain\.html$/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText("Check your domain's SDPP setup.");
  await expect(page.getByRole('checkbox')).toHaveCount(0);

  const result = page.locator('#domain-result');
  const badge = result.locator('strong').first();
  const checkButton = page.getByRole('button', { name: 'Check domain setup' });
  await page.getByLabel('Signing domain').fill('localhost');
  await page.getByLabel('Key selector').fill('demo1');
  await checkButton.click();
  await expect(result).toContainText('Invalid signing domain or selector');
  await page.getByLabel('Signing domain').fill('printer.local');
  await checkButton.click();
  await expect(result).toContainText('Domain check requires a public DNS domain name');
  expect(requests).toEqual([]);

  await page.getByLabel('Signing domain').fill('Example.ORG.');
  await page.getByLabel('Key selector').fill('key1');
  const run = async (mode: string, pub: string, expected: string, ...texts: string[]) => {
    state.mode = mode;
    state.pub = pub;
    requests.length = 0;
    await checkButton.click();
    await expect(result.getByText(/^Resolver: /), mode).toBeVisible();
    await expect(badge, `${mode} / ${pub}`).toHaveText(expected);
    for (const text of texts) await expect(result, `${mode} / ${pub}`).toContainText(text);
  };

  await run('secure', 'missing', 'Ready (DNSSEC)', 'DNSSEC authenticated (AD=1).',
    'One well-formed key record for ML-DSA-87 (post-quantum).', 'Not required: DNSSEC already authenticates the key record.',
    'Optional .pub key file not available: Server returned HTTP 404 (expected HTTP 200).', 'Verifiers never use .pub',
    'How to retire or revoke this selector later');
  await expect(result).not.toContainText('Verifiers cannot confirm');
  await expect(page.getByLabel('Signing domain')).toHaveValue('example.org');
  expect(requests).toEqual(['TXT key1._sdpp.example.org', 'pub']);
  await run('secure', 'ok', 'Ready (DNSSEC)', 'Present; its SHA-512 equals ph (ML-DSA-87 public key).');
  await run('secure', 'mspublisher', 'Ready (DNSSEC)', 'Present; its SHA-512 equals ph (ML-DSA-87 public key).');
  await expect(result.locator('section strong[data-kind="warn"]')).toHaveCount(0);
  await expect(result).not.toContainText('Consider serving it as text/plain');
  await run('secure', 'wrong', 'Ready (DNSSEC)',
    'Optional .pub key file does not match ph in the DNS record (its SHA-512 differs): it is a different key. Verifiers never use .pub.');
  await expect(result).not.toContainText('Verifiers cannot confirm');
  await run('secure', 'short', 'Ready (DNSSEC)',
    'Optional .pub key file has 1952 octets; ML-DSA-87 public keys have 2592. Verifiers never use .pub.');
  await expect(result).not.toContainText('Verifiers cannot confirm');
  expect(requests).toEqual(['TXT key1._sdpp.example.org', 'pub']);
  await run('disagree', 'ok', 'Not ready', 'Resolvers disagree on the key record');
  expect(requests.filter(r => r === 'publisher' || r === 'pub')).toEqual([]);
  await run('unsigned', 'wrong', 'Setup incomplete',
    'Optional .pub key file does not match ph in the DNS record (its SHA-512 differs): it is a different key. Verifiers never use .pub.');
  await expect(result).not.toContainText('Verifiers cannot confirm');

  await run('unsigned', 'ok', 'Setup incomplete', 'Confirmed unsigned delegation (no DNSSEC).',
    'HTTP 200, text/plain, CORS-readable. The line is byte-identical to the DNS key record.',
    'Present; its SHA-512 equals ph (ML-DSA-87 public key).', 'Publish a valid signed key history');
  expect(requests.filter(r => r === 'publisher' || r === 'pub').sort()).toEqual(['pub', 'publisher']);
  const checkRecord = async (expected: string) => {
    await result.getByRole('button', { name: 'Check public record' }).click();
    await expect(result).toContainText('On record since 2025-01-01');
    await expect(badge).toHaveText(expected);
  };
  await checkRecord('Setup incomplete');
  state.history = 'broken history\n';
  await run('unsigned', 'ok', 'Setup incomplete', 'INVALID');
  await checkRecord('Setup incomplete');
  state.history = historyAdd([], 'example.org', 'key1', await loadPrivateKey(Buffer.from(other.private_key_pem))) + '\n';
  await run('unsigned', 'ok', 'Setup incomplete', 'DNS publishes a different key for key1');
  await checkRecord('Setup incomplete');
  state.history = historyAdd([], 'example.org', 'key1', await loadPrivateKey(Buffer.from(ref.private_key_pem))) + '\n';
  await run('unsigned', 'missing', 'Setup incomplete', 'Confirm a matching witness capture.');
  await checkRecord('Ready (DNS + public record)');
  await run('crlf', 'ok', 'Setup incomplete', 'For witnesses, avoid redirects and use only an optional final LF.');
  await checkRecord('Setup incomplete');
  const failures: [string, string][] = [
    ['missing-https', 'Server returned HTTP 404 (expected HTTP 200).'],
    ['wrong-type', 'Content-Type was text/html (expected text/plain).'],
    ['oversize', 'Response exceeds the 256-octet limit for the key record line.'],
    ['wrong-key', 'But the body is not the DNS line byte for byte'],
    ['https-error', 'Browser request to example.org failed or was blocked.'],
  ];
  for (const [mode, reason] of failures) {
    await run(mode, 'ok', 'Setup incomplete', 'For witnesses, serve the same line at ' +
      'https://example.org/.well-known/sdpp/key1.txt without redirects.', reason);
  }

  await run('nxdomain', 'ok', 'Not ready', 'No DNS TXT record exists at key1._sdpp.example.org.',
    'No record exists at key1._sdpp.example.org (NXDOMAIN).');
  expect(requests.filter(r => r === 'publisher' || r === 'pub')).toEqual([]);
  await run('revoked', 'ok', 'Revoked (DNS)', 'The key record revokes the selector (empty ph=).',
    'Captures cannot undo revocation.');
  expect(requests.filter(r => r === 'publisher' || r === 'pub')).toEqual(['publisher']);
  await run('revoked-confirmed', 'ok', 'Revoked (DNS)', 'The website copy agrees.');
  await run('secure-revoked', 'ok', 'Revoked (DNSSEC)', 'is revoked, authenticated by DNSSEC');
  expect(requests).toEqual(['TXT key1._sdpp.example.org']);
  for (const mode of ['indeterminate', 'indeterminate-revoked']) {
    await run(mode, 'ok', 'Not ready', 'The DNSSEC state of key1._sdpp.example.org could not be established.',
      'Not checked: verifiers never contact the publisher while the DNSSEC state is indeterminate.');
    await expect(result, mode).not.toContainText('Revoked');
    expect(requests.filter(r => r === 'publisher' || r === 'pub'), mode).toEqual([]);
  }

  // Only Chromium (through routeHttps) can also intercept the request that follows a redirect.
  if (browserName === 'chromium') {
    await run('redirect-www', 'ok', 'Setup incomplete',
      'For witnesses, avoid redirects and use only an optional final LF.',
      'after an allowed redirect to https://www.example.org/.well-known/sdpp/key1.txt');
    expect(requests).toContain('redirected www.example.org');
    await checkRecord('Setup incomplete');
    await run('redirect-other', 'ok', 'Setup incomplete', 'Redirected to https://other.example/.well-known/sdpp/key1.txt; ' +
      'only one redirect to the same path on www.example.org is allowed.');
  }
  expect(problems).toEqual([]);

  await page.goto('./check-domain.html?domain=example.org&selector=key1');
  await expect(page.getByLabel('Signing domain')).toHaveValue('example.org');
  await expect(page.getByLabel('Key selector')).toHaveValue('key1');
  await run('secure', 'ok', 'Ready (DNSSEC)');

  await stopRouting();
  const unexpected: string[] = [];
  await sdppNetInsecure(page, { pq1: ref.dns_txt }, unexpected, { pq1: ref.public_key_base64 });
  await page.getByRole('button', { name: 'Try sdpp.net (pq1)' }).click();
  await expect(page.getByLabel('Signing domain')).toHaveValue('sdpp.net');
  await expect(page.getByLabel('Key selector')).toHaveValue('pq1');
  await expect(badge).toHaveText('Setup incomplete');
  await expect(result).toContainText('Present; its SHA-512 equals ph (ML-DSA-87 public key).');
  expect(unexpected).toEqual([]);

  await page.setViewportSize({ width: 320, height: 800 });
  expect(await noOverflow(page)).toBe(true);
  expect(problems).toEqual([]);
});
