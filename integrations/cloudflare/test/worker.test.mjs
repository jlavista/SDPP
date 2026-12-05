import assert from 'node:assert/strict';
import test from 'node:test';
import { handleSdppRequest, isValidKeyRecord, isValidPublicKey, isValidSelector, parseKeysConfig } from '../src/worker.js';
import { buildDnsTxtPayload, upsertSdppOnCloudflare } from '../setup-cloudflare.mjs';

const VALID_TXT = 'v=SDPP1; a=mldsa87; ph=t9kt2pa9nphQostmw+04Ov6poXYYlvz0ze2pmSlKy50whzg7rzLG1dPmGQQz7743SLgzrMB31kVyKCidgjfB7Q==';
const REVOKED_TXT = 'v=SDPP1; a=mldsa87; ph=';
const VALID_PUB = 'A'.repeat(3456); // 2592-byte ML-DSA-87 public key in Base64

const ENV = {
  SDPP_KEYS: JSON.stringify({
    pq1: { txt: VALID_TXT, pub: VALID_PUB },
    old1: { txt: REVOKED_TXT, pub: '' },
  }),
};

test('selector, key record, and public key validators follow SDPP ABNF', () => {
  assert.equal(isValidSelector('pq1'), true);
  assert.equal(isValidSelector('press-2026'), true);
  assert.equal(isValidSelector('a'), true);
  assert.equal(isValidSelector('-bad'), false);
  assert.equal(isValidSelector('bad-'), false);
  assert.equal(isValidSelector('UPPER'), false);
  assert.equal(isValidSelector('../etc'), false);
  assert.equal(isValidSelector('a'.repeat(64)), false);

  assert.equal(isValidKeyRecord(VALID_TXT), true);
  assert.equal(isValidKeyRecord(REVOKED_TXT), true);
  assert.equal(isValidKeyRecord('v=SDPP1; a=ed25519; ph='), false);
  assert.equal(isValidKeyRecord('not a record'), false);

  assert.equal(isValidPublicKey(VALID_PUB), true);
  assert.equal(isValidPublicKey('too-short'), false);
});

test('Worker serves .txt and .pub with exact SDPP headers and CORS', async () => {
  const txtRes = await handleSdppRequest(new Request('https://example.org/.well-known/sdpp/pq1.txt'), ENV);
  assert.equal(txtRes.status, 200);
  assert.equal(txtRes.headers.get('Content-Type'), 'text/plain; charset=utf-8');
  assert.equal(txtRes.headers.get('Access-Control-Allow-Origin'), '*');
  assert.equal(txtRes.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(await txtRes.text(), `${VALID_TXT}\n`);

  const pubRes = await handleSdppRequest(new Request('https://example.org/.well-known/sdpp/pq1.pub'), ENV);
  assert.equal(pubRes.status, 200);
  assert.equal(pubRes.headers.get('Content-Type'), 'text/plain; charset=utf-8');
  assert.equal(pubRes.headers.get('Access-Control-Allow-Origin'), '*');
  assert.equal(await pubRes.text(), `${VALID_PUB}\n`);
});

test('Worker supports HEAD, OPTIONS, and revocation records', async () => {
  const headRes = await handleSdppRequest(
    new Request('https://example.org/.well-known/sdpp/pq1.txt', { method: 'HEAD' }),
    ENV,
  );
  assert.equal(headRes.status, 200);
  assert.equal(await headRes.text(), '');

  const optRes = await handleSdppRequest(
    new Request('https://example.org/.well-known/sdpp/pq1.txt', { method: 'OPTIONS' }),
    ENV,
  );
  assert.equal(optRes.status, 204);
  assert.equal(optRes.headers.get('Access-Control-Allow-Origin'), '*');

  const revTxt = await handleSdppRequest(new Request('https://example.org/.well-known/sdpp/old1.txt'), ENV);
  assert.equal(revTxt.status, 200);
  assert.equal(await revTxt.text(), `${REVOKED_TXT}\n`);

  const revPub = await handleSdppRequest(new Request('https://example.org/.well-known/sdpp/old1.pub'), ENV);
  assert.equal(revPub.status, 404);
});

test('Worker rejects malformed paths, unknown selectors, and non-GET methods', async () => {
  for (const path of [
    '/.well-known/sdpp/',
    '/.well-known/sdpp/unknown.txt',
    '/.well-known/sdpp/PQ1.txt',
    '/.well-known/sdpp/pq1.pem',
    '/.well-known/sdpp/sub/pq1.txt',
    '/.well-known/sdpp/%2e%2e/pq1.txt',
  ]) {
    const res = await handleSdppRequest(new Request(`https://example.org${path}`), ENV);
    assert.equal(res.status, 404, `expected 404 for ${path}`);
  }

  const postRes = await handleSdppRequest(
    new Request('https://example.org/.well-known/sdpp/pq1.txt', { method: 'POST' }),
    ENV,
  );
  assert.equal(postRes.status, 405);
});

test('Worker passes non-SDPP traffic straight through to origin', async () => {
  let calledWith = null;
  const mockOrigin = async req => {
    calledWith = req.url;
    return new Response('origin ok', { status: 200 });
  };
  const res = await handleSdppRequest(new Request('https://example.org/blog/post-1'), ENV, mockOrigin);
  assert.equal(calledWith, 'https://example.org/blog/post-1');
  assert.equal(await res.text(), 'origin ok');
});

test('parseKeysConfig ignores invalid entries and broken JSON safely', () => {
  assert.deepEqual(parseKeysConfig({ SDPP_KEYS: '{broken' }), {});
  const parsed = parseKeysConfig({
    SDPP_KEYS: JSON.stringify({
      good: { txt: VALID_TXT, pub: 'short' },
      BAD: { txt: VALID_TXT },
      badtxt: { txt: 'invalid' },
    }),
  });
  assert.deepEqual(Object.keys(parsed), ['good']);
  assert.equal(parsed.good.txt, VALID_TXT);
  assert.equal(parsed.good.pub, '');
});

test('setup-cloudflare builds DNS payload and orchestrates Cloudflare API calls cleanly', async () => {
  const payload = buildDnsTxtPayload('https://news.example.org/', 'press1', VALID_TXT);
  assert.equal(payload.name, 'press1._sdpp.news.example.org');
  assert.equal(payload.content, `"${VALID_TXT}"`);

  const calls = [];
  const mockFetch = async (url, init = {}) => {
    calls.push({ method: init.method || 'GET', url });
    const u = String(url);
    if (u.includes('/zones?name=news.example.org')) {
      return new Response(JSON.stringify({ success: true, result: [] }));
    }
    if (u.includes('/zones?name=example.org')) {
      return new Response(JSON.stringify({
        success: true,
        result: [{ id: 'zone-1', name: 'example.org', account: { id: 'acct-1' } }],
      }));
    }
    if (u.includes('/dns_records?type=TXT')) {
      return new Response(JSON.stringify({ success: true, result: [] }));
    }
    if (u.endsWith('/dns_records') && init.method === 'POST') {
      return new Response(JSON.stringify({ success: true, result: { id: 'rec-1' } }));
    }
    if (u.includes('/workers/scripts/sdpp-well-known') && init.method === 'PUT') {
      return new Response(JSON.stringify({ success: true, result: { id: 'sdpp-well-known' } }));
    }
    if (u.endsWith('/workers/routes') && (!init.method || init.method === 'GET')) {
      return new Response(JSON.stringify({ success: true, result: [] }));
    }
    if (u.endsWith('/workers/routes') && init.method === 'POST') {
      return new Response(JSON.stringify({ success: true, result: { id: 'route-1' } }));
    }
    throw new Error(`Unexpected API call: ${init.method || 'GET'} ${u}`);
  };

  const result = await upsertSdppOnCloudflare({
    token: 'test-token',
    domain: 'news.example.org',
    selector: 'press1',
    txt: VALID_TXT,
    pub: VALID_PUB,
    workerSource: 'export default { fetch() { return new Response("ok"); } };',
    fetchImpl: mockFetch,
  });

  assert.equal(result.zoneId, 'zone-1');
  assert.equal(result.dnsAction, 'created');
  assert.equal(result.routeAction, 'created');
  assert.equal(result.routePattern, 'news.example.org/.well-known/sdpp/*');
  assert.equal(result.httpsTxtUrl, 'https://news.example.org/.well-known/sdpp/press1.txt');
  assert.equal(calls.length, 7);
});
