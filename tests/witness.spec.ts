import { expect, test, type Page } from '@playwright/test';
import cases from '../fixtures/sdpp-witness-cases-03.json' with { type: 'json' };
import { assess, type Witness } from '../web/witness';
import { httpsRecordLine, parseHttpsBody } from '../web/core';
import { signFile } from '../web/sign-core';
import { ACAO, AUTHENTIC_DATA, answerDns, archiveReply, clickVerify, content, dnsResponse, dohQuery, downloadBytes, openAdvanced, outcome,
  other, permaReply, RECURSION_AVAILABLE, ref, relayRequest, relayUrl, REVOKED_TXT, routeHttps, selectFiles, soa, type HttpsRoute } from './helpers';

test('merge witness evidence without crossing a conflicting date or counting a link twice', () => {
  const captures = new Map(Object.entries(cases.captures));
  for (const c of cases.cases) {
    const rows: Witness[] = [];
    for (const name of c.captures) {
      const { id, url, body, status, at } = captures.get(name)!;
      const record = parseHttpsBody(body);
      if ((id !== 'ia' && id !== 'arquivo' && id !== 'perma') || url !== cases.url || status !== 200 || !record) continue;
      rows.push({ id, observations: [{ at, match: record.line === cases.https_record, url }], links: [], note: '' });
    }
    const result = assess(rows, cases.now, c.minWitnesses, cases.threshold);
    expect(result.onRecordSince, c.id).toBe(c.onRecordSince);
    expect(result.recent, c.id).toBe(c.recent);
    expect(result.conflict !== null, c.id).toBe(c.expected === 'Unable to verify');
    if (c.firstSeen) expect(result.firstSeen).toBe(c.firstSeen);
  }
});

test('a signed JSON copy identifies the witness, not authorization for the publisher', async ({ page }) => {
  const sample = await signFile(Buffer.from(ref.https_body), 'record.json',
    { algorithm: 'mldsa65', seed: Buffer.from(other.seed_hex, 'hex') }, 'sdpp.net', 'witness1',
    { requireEmbed: true, source: ref.https_url });
  const queries: string[] = [];
  await routeHttps(page, route => {
    const query = dohQuery(new URL(route.request().url()));
    if (!query) return route.abort();
    const { name, type } = query.questions![0];
    queries.push(name);
    if (type !== 'TXT') return route.abort();
    const answer = dnsResponse(query, RECURSION_AVAILABLE | AUTHENTIC_DATA);
    answer.answers = [{ name, type, class: 'IN', data: [other.dns_txt] }];
    return answerDns(route, answer);
  });
  await page.goto('./verify-file.html');
  await selectFiles(page, Buffer.from(sample.file), undefined, sample.fileName);
  await clickVerify(page);
  await expect(outcome(page)).toContainText('Verified (DNSSEC)');
  await expect(outcome(page)).toContainText('This result concerns the witness signature only.');
  await expect(outcome(page)).toContainText('does not verify current publisher authorization');
  expect(queries).toEqual(['witness1._sdpp.sdpp.net']);
});

async function unsigned(page: Page, relay: (route: HttpsRoute) => Promise<void>) {
  const requests: string[] = [];
  const state = { txt: ref.dns_txt, requests };
  await page.clock.setFixedTime(new Date(cases.now * 1000));
  await routeHttps(page, route => {
    const url = new URL(route.request().url());
    requests.push(url.hostname);
    const query = dohQuery(url);
    if (query) {
      const reply = dnsResponse(query);
      const { name, type } = query.questions![0];
      if (type === 'TXT') reply.answers = [{ name, type, class: 'IN', data: [state.txt] }];
      else if (type === 'DS') { reply.flags! |= AUTHENTIC_DATA; reply.authorities = [soa('org')]; }
      else if (name === 'example.org') reply.answers = [soa('example.org')];
      else reply.authorities = [soa('example.org')];
      return answerDns(route, reply);
    }
    if (url.href === relayRequest('example.org', 'key1', ref.key_fingerprint_base64)) return relay(route);
    return route.abort();
  });
  await page.goto('./verify-file.html');
  return state;
}

test('only the public identity goes to the relay after DNS agreement; Wayback records count, Perma links do not', async ({ page }) => {
  const reply = archiveReply('example.org', 'key1', ref.dns_txt, '2026-11-22T00:00:00.000Z');
  const calls: ReturnType<HttpsRoute['request']>[] = [];
  const { requests } = await unsigned(page, route => {
    calls.push(route.request());
    return route.fulfill({ contentType: 'application/json', headers: ACAO, body: JSON.stringify(reply) });
  });
  await selectFiles(page, content, `${ref.record}; wit=perma:AB12-CD34\n${ref.record}\n`);
  await clickVerify(page);
  const result = outcome(page);
  await expect(result.locator('strong')).toHaveText(['Verified (DNS + public record)', 'Verified (DNS + public record)']);
  await expect(result).toContainText('On record since 2026-11-22');
  await expect(result).not.toContainText('Warning: the oldest public copy');
  await expect(result).toContainText('Public record via SDPP relay');
  await expect(result.locator('a[href="https://perma.cc/AB12-CD34"]')).toHaveCount(2);
  await expect(result.locator('a[href="https://perma.cc/AB12-CD34"]').first()).toContainText('listed 2026-11-22T00:00:00Z');
  await expect(result.locator(`a[href="https://perma.cc/timegate/${ref.https_url}"]`)).toHaveCount(2);
  await expect(result.locator('a[href^="https://web.archive.org/web/20261122000000id_/"]')).toHaveCount(2);
  expect(calls).toHaveLength(1);
  expect(calls[0].method()).toBe('GET');
  expect(calls[0].postData()).toBeNull();
  expect(calls[0].headers().referer).toBeUndefined();
  expect(calls[0].headers().cookie).toBeUndefined();
  expect([...new Set(requests.slice(0, -1))].sort()).toEqual(['cloudflare-dns.com', 'dns.google', 'dns.quad9.net']);
  expect(requests.at(-1)).toBe(new URL(relayUrl).host);
  // One second earlier the same copy is less than 30 days old: same result, with a new-key warning.
  await page.clock.setFixedTime(new Date((cases.now - 1) * 1000));
  await selectFiles(page, content, `${ref.record}\n`);
  await clickVerify(page);
  await expect(result.locator('.verdict-warning')).toHaveText('Warning: the oldest public copy found of this key is less than 30 days old. ' +
    'If you didn\'t expect a new key, check with the publisher.');
  await expect(result).toContainText('Verified (DNS + public record)');
  await expect(result).toContainText('On record since 2026-11-22');
  await openAdvanced(page);
  await page.locator('#witness-check').uncheck();
  requests.length = 0;
  await clickVerify(page);
  await expect(result).toContainText('Verified (DNS, 3 resolvers)');
  expect([...new Set(requests)].sort()).toEqual(['cloudflare-dns.com', 'dns.google', 'dns.quad9.net']);
});

test('Perma alone corroborates the key at capture time; a newer conflict overrides a Wayback match', async ({ page }) => {
  const reply = permaReply('example.org', 'key1', ref.dns_txt, '2026-12-20T13:01:55.203Z', '2026-12-20T13:01:49.688Z');
  const { requests } = await unsigned(page, route => route.fulfill({
    headers: ACAO, contentType: 'application/json', body: JSON.stringify(reply),
  }));
  await selectFiles(page, content, `${ref.record}\n`);
  const result = outcome(page);
  await clickVerify(page);
  await expect(result.locator('strong')).toHaveText('Verified (DNS + public record)');
  await expect(result).toContainText('On record since 2026-12-20T13:01:55Z');
  await expect(result.locator('.verdict-warning')).toContainText('less than 30 days');
  await result.locator('details summary').click();
  const link = result.locator('a[href="https://perma.cc/AB12-CD34"]');
  await expect(link).toHaveText('Perma.cc AB12-CD34 - captured 2026-12-20T13:01:55Z - matches DNS');
  await expect(result).not.toContainText('Links only');

  Object.assign(reply.witnesses[0], archiveReply('example.org', 'key1', ref.dns_txt).witnesses[0]);
  reply.records.push(httpsRecordLine('example.org', 'key1', REVOKED_TXT) + '\n');
  reply.witnesses[2].captures[0].recordIndex = 1;
  reply.witnesses[2].status = 'partial';
  await openAdvanced(page);
  await page.locator('#publisher-opt-in').check();
  await clickVerify(page);
  await expect(result.locator('strong')).toHaveText('Unable to verify');
  await expect(result).toContainText('Conflicting capture at 2026-12-20T13:01:55Z');
  await expect(link).toContainText('differs from DNS');
  expect(requests).not.toContain('example.org');
  expect(requests).not.toContain('perma.cc');
});

test('Perma requires a listed, non-uploaded WARC response for the exact key URL', async ({ page }) => {
  const reply = permaReply('example.org', 'key1', ref.dns_txt, '2026-12-20T13:01:55.203Z');
  const perma = reply.witnesses[2], valid = perma.captures[0];
  perma.captures = [
    { ...valid, userUpload: true }, { ...valid, source: 'listing' }, { ...valid, originalUrl: cases.url + '/' },
    { ...valid, originalStatus: 302 }, { ...valid, replayUrl: 'https://perma.cc/XXXX-YYYY' },
    { ...valid, capturedAt: '2025-01-01T00:00:00Z' }, { ...valid, originalStatus: 206 },
    { ...valid, capturedAt: '2099-01-01T00:00:00Z' },
  ];
  await unsigned(page, route => route.fulfill({ headers: ACAO, contentType: 'application/json', body: JSON.stringify(reply) }));
  await selectFiles(page, content, `${ref.record}; wit=perma:XXXX-YYYY\n`);
  await clickVerify(page);
  await expect(outcome(page).locator('strong')).toHaveText('Verified (DNS, 3 resolvers)');
  await expect(outcome(page)).toContainText('Invalid relay response');
  await expect(outcome(page)).not.toContainText('matches DNS');
});

test('Perma links without records preserve fractional dates and distinguish an HTTP 403 from a missing listing', async ({ page }) => {
  const reply = archiveReply('example.org', 'key1');
  const metadata = { id: 'perma', status: 'metadata_only', captures: [], links: [
    { url: 'https://perma.cc/F7G3-KNKJ', createdAt: '2026-11-25T13:01:49.688Z' },
    { url: 'https://perma.cc/AB12-CD34', createdAt: '2099-01-01T00:00:00.000Z' },
    { url: 'https://other.example/AB12-CD34', createdAt: '2026-01-01T00:00:00.000Z' },
  ] };
  const blocked = { ...metadata, status: 'unavailable', links: [], errors: [{ httpStatus: 403 }] };
  const missing = { ...metadata, status: 'not_found', links: [] };
  let perma = metadata;
  const { requests } = await unsigned(page, route => route.fulfill({
    headers: ACAO, contentType: 'application/json',
    body: JSON.stringify({ ...reply, witnesses: [...reply.witnesses.slice(0, 2), perma] }),
  }));
  await selectFiles(page, content, `${ref.record}\n`);
  const result = outcome(page);
  const gate = result.locator('a[href^="https://perma.cc/timegate/"]');
  const check = async (message: string) => {
    await clickVerify(page);
    await expect(result.locator('strong')).toHaveText('Verified (DNS, 3 resolvers)');
    await result.locator('details summary').click();
    await expect(result).toContainText(message);
  };
  await check('Perma.cc lists the URL, but no archived key text was available');
  await expect(gate).toHaveAttribute('href', `https://perma.cc/timegate/${ref.https_url}`);
  await expect(gate).toHaveAttribute('rel', 'noopener noreferrer');
  const capture = result.locator('a[href="https://perma.cc/F7G3-KNKJ"]');
  await expect(capture).toHaveText('Perma.cc F7G3-KNKJ - listed 2026-11-25T13:01:49.688Z');
  await expect(result).not.toContainText('2099');
  await expect(result.locator('a[href^="https://other.example/"]')).toHaveCount(0);
  perma = blocked;
  await check('Perma.cc blocked the relay (HTTP 403)');
  await expect(gate).toBeVisible();
  await expect(capture).toHaveCount(0);
  perma = missing;
  await check('Perma.cc: No capture found.');
  await expect(gate).toHaveCount(0);
  expect(requests).not.toContain('perma.cc');
});

test('a relayed conflict stops verification, and a revoked or mismatched live key skips the relay', async ({ page }) => {
  const reply = archiveReply('example.org', 'key1', ref.dns_txt);
  const ia = reply.witnesses[0].captures[0];
  reply.records.push(ref.https_body.replace('mldsa87', 'future-alg'));
  reply.witnesses[1] = { id: 'arquivo', status: 'partial', links: [], captures: [{
    ...ia, recordIndex: 1, replayUrl: `https://arquivo.pt/noFrame/replay/20260101000000id_/${ref.https_url}`,
  }] };
  const state = await unsigned(page, route => route.fulfill({ headers: ACAO, contentType: 'application/json', body: JSON.stringify(reply) }));
  await selectFiles(page, content, `${ref.record}\n`);
  await openAdvanced(page);
  await page.locator('#publisher-opt-in').check();
  await clickVerify(page);
  const result = outcome(page);
  await expect(result).toContainText('Unable to verify');
  await expect(result).toContainText('Conflicting capture at 2026-01-01');
  expect(state.requests).not.toContain('example.org');
  state.requests.length = 0;
  state.txt = REVOKED_TXT;
  await clickVerify(page);
  await expect(result.locator('strong')).toHaveText('Revoked');
  state.txt = other.dns_txt;
  await clickVerify(page);
  await expect(result.locator('strong')).toHaveText('Unable to verify');
  expect(state.requests).not.toContain(new URL(relayUrl).host);
});

test('all 24 distinct relay records fit and the final Perma conflict overrides a match', async ({ page }) => {
  const reply = archiveReply(ref.domain, ref.selector, ref.dns_txt);
  const records = Array.from({ length: 24 }, (_, i) => i === 22 ? ref.https_body :
    ref.https_body.replace('key1', `other${i}`));
  const witnesses = reply.witnesses.map(({ id }, group) => {
    const captures = Array.from({ length: 8 }, (_, n) => {
      const recordIndex = group * 8 + n;
      const capturedAt = new Date(Date.UTC(2026, 0, 1, 0, 0, recordIndex)).toISOString();
      const stamp = capturedAt.slice(0, 19).replace(/\D/g, '');
      const base = { recordIndex, originalUrl: ref.https_url, originalStatus: 200, capturedAt };
      return id === 'perma'
        ? { ...base, source: 'perma-warc', userUpload: false, replayUrl: `https://perma.cc/AB12-CD3${n}` }
        : { ...base, replayUrl: `${id === 'ia' ? 'https://web.archive.org/web/' : 'https://arquivo.pt/noFrame/replay/'}${stamp}id_/${ref.https_url}` };
    });
    const links = id === 'perma' ? captures.map(c => ({ url: c.replayUrl, createdAt: c.capturedAt })) : [];
    return { id, status: 'ok', captures, links };
  });
  const body = JSON.stringify({ ...reply, records, witnesses });
  expect(Buffer.byteLength(body)).toBeGreaterThan(65536);
  await unsigned(page, route => route.fulfill({ headers: ACAO, contentType: 'application/json', body }));
  await selectFiles(page, content, `${ref.record}\n`);
  await clickVerify(page);
  await expect(outcome(page).locator('strong')).toHaveText('Unable to verify');
  await expect(outcome(page)).toContainText('Conflicting capture at 2026-01-01T00:00:23Z');
  const bytes = await downloadBytes(page, outcome(page).getByRole('button', { name: 'Download JSON evidence' }));
  const receipt = JSON.parse(bytes.toString());
  expect(receipt.verdict).toBe('Unable to verify');
  expect(receipt.archives.captures).toHaveLength(24);
  expect(receipt.archives.captures[23]).toMatchObject({
    originalUrl: ref.https_url, provider: 'perma', replayUrl: 'https://perma.cc/AB12-CD37', record: records[23],
  });
  expect(receipt.records[0].witnesses[2].observations[7].match).toBe(false);
});

test('relay failure, unbound data and Perma metadata retain DNS agreement without direct archive or publisher requests', async ({ page }) => {
  const reply = archiveReply('example.org', 'key1', ref.dns_txt);
  const row = reply.witnesses[0].captures[0];
  const replies = [
    { ...reply, selector: 'wrong' }, { ...reply, relayed: false }, { ...reply, ph: other.key_fingerprint_base64 },
    { ...reply, witnesses: [{ ...reply.witnesses[0], captures: [
      { ...row, replayUrl: 'https://other.example/' }, { ...row, originalUrl: cases.url + '/' },
      { ...row, originalStatus: 302 }, { ...row, originalStatus: 206 },
      { ...row, capturedAt: '2099-01-01T00:00:00.000Z', replayUrl: `https://web.archive.org/web/20990101000000id_/${ref.https_url}` },
    ] }, reply.witnesses[1], { ...reply.witnesses[2], links: [{ url: 'https://other.example/' }], captures: [row] }] },
    ...[[], [ref.https_body, ref.https_body], [ref.https_body, other.https_body], [ref.https_body.trimEnd()],
      [ref.https_body.replace('\n', '\r\n')], [ref.https_body.replace(ref.public_key_base64, other.public_key_base64)]]
      .map(records => ({ ...reply, records })),
    ...[-1, 1, 0.5, '0', null, undefined].map(recordIndex => ({ ...reply, witnesses: [
      { ...reply.witnesses[0], captures: [row, { ...row, recordIndex }] }, ...reply.witnesses.slice(1),
    ] })),
    archiveReply('example.org', 'key1'),
  ];
  const { requests } = await unsigned(page, route => replies.length
    ? route.fulfill({ headers: ACAO, contentType: 'application/json', body: JSON.stringify(replies.shift()) })
    : route.fulfill({ headers: ACAO, status: 429 }));
  await selectFiles(page, content, `${ref.record}\n`);
  const result = outcome(page);
  for (const text of [...Array(replies.length - 1).fill('Invalid relay response'), 'Links only', 'HTTP 429']) {
    await clickVerify(page);
    await expect(result.locator('strong')).toHaveText('Verified (DNS, 3 resolvers)');
    await expect(result).toContainText(text);
    await expect(result.locator('a[href^="https://other.example/"]')).toHaveCount(0);
  }
  const receipt = JSON.parse((await downloadBytes(page, result.getByRole('button', { name: 'Download JSON evidence' }))).toString());
  expect(receipt.archives.status).toBe('unavailable');
  expect(receipt.records[0].archiveLookup).toBe('unavailable');
  expect([...new Set(requests)].sort()).toEqual(['cloudflare-dns.com', 'dns.google', 'dns.quad9.net', new URL(relayUrl).host]);
});
