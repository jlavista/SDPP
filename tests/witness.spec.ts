import { expect, test } from '@playwright/test';
import cases from '../fixtures/sdpp-witness-cases-01.json' with { type: 'json' };
import { assess, type Witness } from '../web/witness';
import { parseKeyRecord } from '../web/core';
import { ACAO, AUTHENTIC_DATA, answerDns, clickVerify, content, dnsResponse, dohQuery, openAdvanced, outcome,
  ref, routeHttps, selectFiles, soa } from './helpers';

test('merge witness evidence without crossing a conflicting date or counting a link twice', () => {
  const captures = new Map(Object.entries(cases.captures));
  for (const c of cases.cases) {
    const rows: Witness[] = [];
    for (const name of c.captures) {
      const { id, url, body, status, at } = captures.get(name)!;
      const line = body.replace(/\n$/, '');
      if ((id !== 'ia' && id !== 'arquivo' && id !== 'perma') || url !== cases.url || status !== 200 || !parseKeyRecord(line)) continue;
      rows.push({ id, observations: [{ at, match: line === cases.record, url }], links: [], note: '' });
    }
    const result = assess(rows, cases.now, c.minWitnesses, cases.threshold);
    expect(result.onRecordSince, c.id).toBe(c.onRecordSince);
    expect(result.recent, c.id).toBe(c.recent);
    expect(result.conflict !== null, c.id).toBe(c.expected === 'Unable to verify');
    if (c.firstSeen) expect(result.firstSeen).toBe(c.firstSeen);
  }
});

test('web checker reads only Arquivo bytes; Wayback date and Perma link cannot confer trust', async ({ page }) => {
  const requests: string[] = [];
  await page.clock.setFixedTime(new Date(cases.now * 1000));
  await routeHttps(page, route => {
    const url = new URL(route.request().url());
    requests.push(url.hostname);
    const query = dohQuery(url);
    if (query) {
      const reply = dnsResponse(query);
      const { name, type } = query.questions![0];
      if (type === 'TXT') reply.answers = [{ name, type, class: 'IN', data: [ref.dns_txt] }];
      else if (type === 'DS') { reply.flags! |= AUTHENTIC_DATA; reply.authorities = [soa('org')]; }
      else if (name === 'example.org') reply.answers = [soa('example.org')];
      else reply.authorities = [soa('example.org')];
      return answerDns(route, reply);
    }
    if (url.hostname === 'archive.org') return route.fulfill({ headers: ACAO, body: JSON.stringify({
      archived_snapshots: { closest: { available: true, timestamp: '20260102000000', status: '200',
        url: 'https://web.archive.org/web/20260102000000/' + cases.url } },
    }) });
    if (url.hostname === 'arquivo.pt' && url.pathname === '/wayback/cdx') {
      return route.fulfill({ headers: ACAO, body: cases.indexes.arquivo });
    }
    if (url.href === `https://arquivo.pt/noFrame/replay/20261122000000id_/${cases.url}`) {
      return route.fulfill({ headers: ACAO, body: ref.dns_txt + '\n' });
    }
    return route.abort();
  });
  await page.goto('./verify-file.html');
  await selectFiles(page, content, `${ref.record}; wit=perma:AB12-CD34\n`);
  await clickVerify(page);
  const result = outcome(page);
  await expect(result).toContainText('Verified (DNS + public record)');
  await expect(result).toContainText('On record since 2026-11-22');
  await expect(result).not.toContainText('Warning: the oldest public copy');
  await expect(result).toContainText('Wayback is link only');
  await expect(result.locator('a[href="https://perma.cc/AB12-CD34"]')).toHaveCount(1);
  expect([...new Set(requests)].sort()).toEqual(['archive.org', 'arquivo.pt', 'cloudflare-dns.com', 'dns.google', 'dns.quad9.net']);
  // One second earlier the same copy is less than 30 days old: same result, with a new-key warning.
  await page.clock.setFixedTime(new Date((cases.now - 1) * 1000));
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
