// Conformance item 7: the live example on sdpp.net (DNS-over-HTTPS and the publisher HTTPS line). Run with SDPP_LIVE=1.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as sdpp from '../dist/index.js';

const live = process.env.SDPP_LIVE === '1' ? false : 'set SDPP_LIVE=1 to run the live DNS/HTTPS check';

test('https://sdpp.net/examples/dispatch.txt verifies as Verified (DNS + HTTPS)', { skip: live, timeout: 60_000 }, async () => {
  const get = async url => {
    const res = await fetch(url);
    assert.equal(res.status, 200, url);
    return new Uint8Array(await res.arrayBuffer());
  };
  const content = await get('https://sdpp.net/examples/dispatch.txt');
  const sidecar = await get('https://sdpp.net/examples/dispatch.txt.sdpp');
  const report = await sdpp.verify(content, { sidecar, tsaRoots: 'public' });
  assert.deepEqual(report.records.map(r => [r.status, r.domain, r.selector, r.algorithm]),
    [['Verified (DNS + HTTPS)', 'sdpp.net', 'pq1', 'mldsa87']]);
  assert.equal(report.records[0].timeEvidence.status, 'trusted');
  assert.ok(sdpp.isVerified(report));
  assert.equal((await sdpp.verify(content, { sidecar, resolver: 'quad9' })).records[0].status, 'Verified (DNS + HTTPS)');
  const answer = await sdpp.lookupKey('sdpp.net', 'pq1', { resolver: 'google' });
  assert.equal(answer.state, 'insecure');
  const line = Buffer.from(await sdpp.fetchHttpsKey('sdpp.net', 'pq1')).toString('latin1');
  assert.match(line, /^v=SDPP1; a=mldsa87; ph=[A-Za-z0-9+/]{86}==\r?\n?$/);
  assert.ok(answer.txt.includes(line.replace(/\r?\n$/, '')), JSON.stringify(answer.txt));
  await assert.rejects(sdpp.fetchHttpsKey('printer.local', 'pq1'), sdpp.DiscoveryError);
});
