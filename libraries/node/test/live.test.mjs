// Conformance item 7: the live example on sdpp.net (DNS-over-HTTPS and publisher HTTPS). Run with SDPP_LIVE=1.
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
  const report = await sdpp.verify(content, { sidecar });
  assert.deepEqual(report.records.map(r => [r.status, r.domain, r.selector]), [['Verified (DNS + HTTPS)', 'sdpp.net', 'demo1']]);
  assert.ok(sdpp.isVerified(report));
  assert.equal((await sdpp.verify(content, { sidecar, resolver: 'quad9' })).records[0].status, 'Verified (DNS + HTTPS)');
  assert.equal((await sdpp.lookupKey('sdpp.net', 'demo1', { resolver: 'google' })).state, 'insecure');
  assert.equal((await sdpp.fetchHttpsKey('sdpp.net', 'demo1')).length, 32);
  await assert.rejects(sdpp.fetchHttpsKey('printer.local', 'demo1'), sdpp.DiscoveryError);
});
