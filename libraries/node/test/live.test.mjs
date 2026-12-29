// Conformance item 8: the live example on sdpp.net (DNS-over-HTTPS and the publisher JSON record). Run with SDPP_LIVE=1.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import * as sdpp from '../dist/index.js';

const live = process.env.SDPP_LIVE === '1' ? false : 'set SDPP_LIVE=1 to run the live DNS/HTTPS check';

test('https://sdpp.net/examples/dispatch.txt verifies as Verified (DNSSEC)', { skip: live, timeout: 60_000 }, async () => {
  const get = async url => {
    const res = await fetch(url);
    assert.equal(res.status, 200, url);
    return new Uint8Array(await res.arrayBuffer());
  };
  const content = await get('https://sdpp.net/examples/dispatch.txt');
  const sidecar = await get('https://sdpp.net/examples/dispatch.txt.sdpp');
  const report = await sdpp.verify(content, { sidecar, tsaRoots: 'public' });
  assert.deepEqual(report.records.map(r => [r.status, r.domain, r.selector, r.algorithm]),
    [['Verified (DNSSEC)', 'sdpp.net', 'pq1', 'mldsa87']]);
  assert.equal(report.records[0].timeEvidence.status, 'trusted');
  assert.ok(sdpp.isVerified(report));
  assert.equal((await sdpp.verify(content, { sidecar, resolver: 'quad9' })).records[0].status, 'Verified (DNSSEC)');
  const answer = await sdpp.lookupKey('sdpp.net', 'pq1', { resolver: 'google' });
  assert.equal(answer.state, 'secure');
  const pub = sdpp.parseRecord(Buffer.from(sidecar).toString('ascii').trimEnd()).publicKey;
  const ph = sdpp.keyFingerprint(pub);
  const line = Buffer.from(await sdpp.fetchHttpsKey('sdpp.net', 'pq1', ph)).toString('latin1');
  assert.equal(line, sdpp.httpsKeyFile(pub, 'sdpp.net', 'pq1'));
  assert.ok(answer.txt.includes(sdpp.dnsTxtRecord(pub)));
  await assert.rejects(sdpp.fetchHttpsKey('printer.local', 'pq1', ph), sdpp.DiscoveryError);
});
