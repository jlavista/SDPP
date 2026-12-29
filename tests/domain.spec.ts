// Publisher diagnostics: DNS authorization and the publication requirements for each path.
import { expect, test } from '@playwright/test';
import { httpsRecordLine } from '../web/core';
import {
  ACAO, answerDns, AUTHENTIC_DATA, dnsResponse, dohQuery, noOverflow, other, permaReply, ref, relayRequest, REVOKED_TXT, routeHttps, sdppNetInsecure, soa,
} from './helpers';

/** A 2,592-octet ML-DSA-87 public key whose SHA-512 is not the reference key's `ph`. */
const wrongPub = (() => {
  const key = Buffer.from(ref.public_key_base64, 'base64');
  key[0] ^= 1;
  return key.toString('base64');
})();

test('the domain checker reports DNSSEC, resolver agreement, revocation and JSON publication problems', async ({ page, browserName }) => {
  test.setTimeout(120_000);
  const requests: string[] = [];
  const problems: string[] = [];
  const state = { mode: 'secure' };
  const stopRouting = await routeHttps(page, async route => {
    const url = new URL(route.request().url());
    const { mode } = state;
    const txt = mode === 'retired' ? `${ref.dns_txt}; na=1` : ref.dns_txt;
    if (url.href === ref.https_url) {
      requests.push('publisher');
      if (mode === 'https-error') return route.abort();
      if (mode.startsWith('redirect-')) {
        const host = mode === 'redirect-www' ? 'www.example.org' : 'other.example';
        return route.fulfill({ status: 302, headers: { ...ACAO, Location: ref.https_url.replace('example.org', host) } });
      }
      const body = mode === 'crlf' ? ref.https_body.replace('\n', '\r\n') : mode === 'wrong-key' ? other.https_body
        : mode === 'invalid-hash' ? ref.https_body.replace(ref.public_key_base64, wrongPub)
        : mode === 'oversize' ? ref.https_body + 'x'.repeat(4096)
        : `${httpsRecordLine(ref.domain, ref.selector, txt, Buffer.from(ref.public_key_base64, 'base64'))}\n`;
      return route.fulfill({ status: mode === 'missing-https' ? 404 : mode === 'partial' ? 206 : 200,
        contentType: mode === 'wrong-type' ? 'text/plain' : 'application/json; charset=utf-8', headers: ACAO, body });
    }
    if (url.pathname === new URL(ref.https_url).pathname) {
      requests.push(`redirected ${url.hostname}`);
      return route.fulfill({ status: 200, contentType: 'text/plain', headers: ACAO, body: ref.https_body });
    }
    if (url.href === 'https://data.iana.org/rdap/dns.json') {
      return route.fulfill({ status: 404, contentType: 'text/plain', headers: ACAO, body: 'Not found' });
    }
    if (url.href === relayRequest('example.org', 'key1', ref.key_fingerprint_base64)) {
      requests.push('relay');
      return route.fulfill({ headers: ACAO, contentType: 'application/json',
        body: JSON.stringify(permaReply('example.org', 'key1', txt, '2025-01-01T00:00:00.000Z')) });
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
          mode === 'disagree' && url.hostname === 'dns.quad9.net' ? other.dns_txt : txt] }];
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
  await page.waitForLoadState('load');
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
  const run = async (mode: string, expected: string, ...texts: string[]) => {
    state.mode = mode;
    requests.length = 0;
    await checkButton.click();
    await expect(result.getByText(/^Resolver: /), mode).toBeVisible();
    await expect(badge, mode).toHaveText(expected);
    for (const text of texts) await expect(result, mode).toContainText(text);
  };

  await run('secure', 'Ready (DNSSEC)', 'DNSSEC authenticated (AD=1).',
    'One well-formed key record for ML-DSA-87 (post-quantum).', 'Not required: DNSSEC already authenticates the key record.',
    'How to retire or revoke this selector later');
  await expect(result).not.toContainText('Verifiers cannot confirm');
  await expect(page.getByLabel('Signing domain')).toHaveValue('example.org');
  expect(requests).toEqual(['TXT key1._sdpp.example.org']);
  await expect(result.locator('section strong[data-kind="warn"]')).toHaveCount(0);
  await run('disagree', 'Not ready', 'Resolvers disagree on the key record');
  expect(requests).not.toContain('publisher');
  await run('unsigned', 'Setup incomplete', 'Confirmed unsigned delegation (no DNSSEC).',
    'HTTP 200, application/json, CORS-readable. The JSON record matches the DNS key and identity.',
    'Confirm a matching witness capture.');
  expect(requests.filter(r => r === 'publisher')).toHaveLength(1);
  const checkRecord = async (expected: string) => {
    expect(requests).not.toContain('relay');
    await result.getByRole('button', { name: 'Check public record' }).click();
    await expect(result).toContainText('On record since 2025-01-01');
    await expect(result).toContainText('via the SDPP relay');
    await expect(result.getByRole('link', { name: /Perma.cc AB12-CD34 - captured 2025-01-01.*matches DNS/ })).toHaveAttribute('href', 'https://perma.cc/AB12-CD34');
    await expect(result.getByRole('link', { name: /TimeGate/ })).toHaveAttribute('href', `https://perma.cc/timegate/${ref.https_url}`);
    await expect(badge).toHaveText(expected);
  };
  await checkRecord('Ready (DNS + public record)');
  await run('retired', 'Retired', '1970-01-01T00:00:01Z', 'trusted timestamp');
  await checkRecord('Retired');
  await run('crlf', 'Setup incomplete', 'Malformed public record.');
  await checkRecord('Setup incomplete');
  const failures: [string, string][] = [
    ['missing-https', 'Server returned HTTP 404 (expected HTTP 200).'],
    ['partial', 'Server returned HTTP 206 (expected HTTP 200).'],
    ['wrong-type', 'Content-Type was text/plain (expected application/json).'],
    ['oversize', 'Response exceeds the 4096-octet limit for the JSON record.'],
    ['invalid-hash', 'Malformed public record.'],
    ['wrong-key', 'Selector mismatch.'],
    ['https-error', 'Browser request to example.org failed or was blocked.'],
  ];
  for (const [mode, reason] of failures) {
    await run(mode, 'Setup incomplete', `For witnesses, serve the JSON record at ${ref.https_url} without redirects.`, reason);
  }

  await run('nxdomain', 'Not ready', 'No DNS TXT record exists at key1._sdpp.example.org.',
    'No record exists at key1._sdpp.example.org (NXDOMAIN).');
  expect(requests).not.toContain('publisher');
  await run('revoked', 'Revoked (DNS)', 'The key record revokes the selector (empty ph=).',
    'Captures cannot undo revocation.');
  expect(requests).not.toContain('publisher');
  await expect(result).toContainText('an empty ph cannot identify the prior filename');
  await run('secure-revoked', 'Revoked (DNSSEC)', 'is revoked, authenticated by DNSSEC');
  expect(requests).toEqual(['TXT key1._sdpp.example.org']);
  for (const mode of ['indeterminate', 'indeterminate-revoked']) {
    await run(mode, 'Not ready', 'The DNSSEC state of key1._sdpp.example.org could not be established.',
      'Not checked: verifiers never contact the publisher while the DNSSEC state is indeterminate.');
    await expect(result, mode).not.toContainText('Revoked');
    expect(requests, mode).not.toContain('publisher');
  }

  // Playwright's WebKit backend cannot fulfill an intercepted request with a 302.
  if (browserName !== 'webkit') {
    for (const mode of ['redirect-www', 'redirect-other']) {
      await run(mode, 'Setup incomplete', 'without redirects');
      expect(requests.some(r => r.startsWith('redirected'))).toBe(false);
      await checkRecord('Setup incomplete');
    }
  }
  expect(problems).toEqual([]);

  await page.goto('./check-domain.html?domain=example.org&selector=key1');
  await expect(page.getByLabel('Signing domain')).toHaveValue('example.org');
  await expect(page.getByLabel('Key selector')).toHaveValue('key1');
  await run('secure', 'Ready (DNSSEC)');

  await stopRouting();
  const unexpected: string[] = [];
  await sdppNetInsecure(page, { pq1: ref.dns_txt }, unexpected, { pq1: ref.public_key_base64 });
  await page.getByRole('button', { name: 'Try sdpp.net (pq1)' }).click();
  await expect(page.getByLabel('Signing domain')).toHaveValue('sdpp.net');
  await expect(page.getByLabel('Key selector')).toHaveValue('pq1');
  await expect(badge).toHaveText('Setup incomplete');
  await expect(result).toContainText('The JSON record matches the DNS key and identity.');
  expect(unexpected).toEqual([]);

  await page.setViewportSize({ width: 320, height: 800 });
  expect(await noOverflow(page)).toBe(true);
  expect(problems).toEqual([]);
});

test('offline public file inspection ignores the download name; separate HTTPS inspection does not authorize', async ({ page }) => {
  const requests: string[] = [];
  let response = ref.https_body;
  await page.route(/^https:\/\//, route => {
    requests.push(route.request().url());
    return route.fulfill({ headers: ACAO, contentType: 'application/json', body: response });
  });
  await page.goto('./check-domain.html');
  await page.getByText('Inspect a public file offline', { exact: true }).click();
  const input = page.locator('#inspect-public-file');
  const output = page.locator('#inspect-result');
  for (const { https_body: body, https_url: url, selector } of [ref, other]) {
    await input.setInputFiles({ name: 'download.txt', mimeType: 'text/plain', buffer: Buffer.from(body) });
    await expect(output).toContainText(`example.org, selector ${selector}`);
    await expect(output).toContainText(url);
    await expect(output).toContainText('Authorization and ownership not verified');
  }
  await input.setInputFiles({ name: ref.https_url.split('/').pop()!, mimeType: 'text/plain', buffer: Buffer.from(ref.dns_txt) });
  await expect(output).toContainText('Malformed');
  const revoked = httpsRecordLine('example.org', 'key1', REVOKED_TXT) + '\n';
  await input.setInputFiles({ name: 'download.txt', mimeType: 'text/plain', buffer: Buffer.from(revoked) });
  await expect(output).toContainText('Revocation: the original fingerprint is needed');
  expect(requests).toEqual([]);
  await page.getByLabel('Signing domain').fill('example.org');
  await page.getByLabel('Key selector').fill('key1');
  await page.getByText('Look up a record by its original fingerprint', { exact: true }).click();
  await page.locator('#original-ph').fill(ref.key_fingerprint_base64);
  await page.locator('#inspect-https').click();
  await expect(page.locator('#historical-result')).toContainText('No DNS authorization or historical ownership verified');
  response = ref.https_body.replace('\n', '\r\n');
  await page.locator('#inspect-https').click();
  await expect(page.locator('#historical-result')).toContainText('Malformed');
  response = revoked;
  await page.locator('#inspect-https').click();
  await expect(page.locator('#historical-result')).toContainText('Revocation marker found; live revocation was not checked');
  await expect(page.locator('#historical-result')).toContainText('No DNS authorization');
  await page.getByLabel('Signing domain').fill('Press.bücher.example.');
  response = ref.https_body.replace('example.org', 'press.xn--bcher-kva.example');
  await page.locator('#inspect-https').click();
  const idnUrl = ref.https_url.replace('example.org', 'press.xn--bcher-kva.example');
  await expect(page.locator('#historical-result')).toContainText(idnUrl);
  expect(requests).toEqual([ref.https_url, ref.https_url, ref.https_url, idnUrl]);
});
