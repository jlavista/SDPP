import assert from 'node:assert/strict';
import test from 'node:test';
import worker, { handleSdppRequest, isValidKeyRecord, isValidPublicKey, isValidSelector, parseKeysConfig } from '../src/worker.js';
import { buildDnsTxtPayload, defaultScriptName, mergeKeysMap, upsertSdppOnCloudflare } from '../setup-cloudflare.mjs';

const VALID_TXT = 'v=SDPP1; a=mldsa87; ph=t9kt2pa9nphQostmw+04Ov6poXYYlvz0ze2pmSlKy50whzg7rzLG1dPmGQQz7743SLgzrMB31kVyKCidgjfB7Q==';
const REVOKED_TXT = 'v=SDPP1; a=mldsa87; ph=';
const VALID_PUB = 'A'.repeat(3456); // 2592-byte ML-DSA-87 public key in Base64

const ENV = {
  SDPP_KEYS: JSON.stringify({
    pq1: { txt: VALID_TXT, pub: VALID_PUB },
    old1: { txt: REVOKED_TXT, pub: '' },
  }),
};

test('retirement preserves a key and cannot be undone or extended', () => {
  const keys = JSON.parse(ENV.SDPP_KEYS);
  const retired = mergeKeysMap(keys, 'pq1', `${VALID_TXT}; na=100`);
  assert.equal(retired.pq1.pub, VALID_PUB);
  assert.throws(() => mergeKeysMap(retired, 'pq1', VALID_TXT));
  assert.throws(() => mergeKeysMap(retired, 'pq1', `${VALID_TXT}; na=200`));
  assert.throws(() => mergeKeysMap(keys, 'old1', VALID_TXT));
  assert.ok(buildDnsTxtPayload('xn--e1afmkfd.xn--p1ai', 'pq1', VALID_TXT));
  assert.throws(() => buildDnsTxtPayload('xn--ls8h.example', 'pq1', VALID_TXT));
  assert.throws(() => buildDnsTxtPayload('xn--abc.example', 'pq1', VALID_TXT));
});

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
  assert.equal(isValidKeyRecord(`${VALID_TXT}; na=1800000000`), true);
  assert.equal(isValidKeyRecord(`${VALID_TXT}; na=0`), true);
  assert.equal(isValidKeyRecord(`${VALID_TXT}; na=253402300799`), true);
  assert.equal(isValidKeyRecord(`${VALID_TXT}; na=253402300800`), false);
  assert.equal(isValidKeyRecord(`${VALID_TXT}; na=01`), false);
  assert.equal(isValidKeyRecord(`${REVOKED_TXT}; na=1800000000`), false);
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

function stubGlobalFetch(t) {
  const realFetch = globalThis.fetch;
  const origin = {
    calls: [],
    respond: () => {
      throw new Error('the origin must not be contacted');
    },
  };
  globalThis.fetch = async request => {
    origin.calls.push({ url: request.url, method: request.method });
    return origin.respond(request);
  };
  t.after(() => {
    globalThis.fetch = realFetch;
  });
  return origin;
}

test('Worker passes the key history files through to the origin, adding only CORS', async t => {
  const origin = stubGlobalFetch(t);
  origin.respond = request => {
    const missing = request.url.endsWith('/history/9.proof');
    return new Response(request.method === 'HEAD' ? null : `origin ${new URL(request.url).pathname}\n`, {
      status: missing ? 404 : 200,
      statusText: missing ? 'Not Found' : 'OK',
      headers: { 'Content-Type': 'text/plain', 'Cache-Control': 'max-age=60', ETag: '"v1"' },
    });
  };

  const paths = ['entries.txt', '0.proof', '1.proof', '9.proof', '2047.proof', 'submitter.pub'];
  for (const method of ['GET', 'HEAD']) {
    for (const name of paths) {
      const url = `https://example.org/.well-known/sdpp/history/${name}`;
      origin.calls.length = 0;
      const res = await handleSdppRequest(new Request(url, { method }), ENV);
      const expected = name === '9.proof' ? [404, 'Not Found'] : [200, 'OK'];
      assert.deepEqual(origin.calls, [{ url, method }], `${method} ${name} reaches the origin once`);
      assert.deepEqual([res.status, res.statusText], expected, `${method} ${name} keeps the origin status`);
      assert.deepEqual(
        [...res.headers],
        [
          ['access-control-allow-origin', '*'],
          ['cache-control', 'max-age=60'],
          ['content-type', 'text/plain'],
          ['etag', '"v1"'],
        ],
        `${method} ${name} keeps the origin headers and adds only CORS`,
      );
      assert.equal(await res.text(), method === 'HEAD' ? '' : `origin /.well-known/sdpp/history/${name}\n`);
    }
  }

  // The deployed entry point uses the global fetch, and an origin CORS header becomes exactly "*".
  origin.respond = () => new Response('x\n', { headers: { 'Access-Control-Allow-Origin': 'https://a.example' } });
  const res = await worker.fetch(new Request('https://example.org/.well-known/sdpp/history/entries.txt'), ENV);
  assert.equal(res.headers.get('Access-Control-Allow-Origin'), '*');
  assert.equal(await res.text(), 'x\n');
});

test('Worker keeps 404 for every other history path and never asks the origin', async t => {
  const origin = stubGlobalFetch(t);
  for (const path of [
    'history',
    'history/',
    'history/2048.proof',
    'history/10000.proof',
    'history/01.proof',
    'history/00.proof',
    'history/-1.proof',
    'history/1.5.proof',
    'history/.proof',
    'history/1.proof.bak',
    'history/proof',
    'history/other.txt',
    'history/ENTRIES.txt',
    'history/entries.txt/x',
    'history/entries.txt.sdpp',
    'history//entries.txt',
    'history/sub/entries.txt',
    'history/submitter.pub.txt',
    'history/%65ntries.txt',
    'history/entries%2Etxt',
    'history%2Fentries.txt',
    'history/%2e%2e/entries.txt',
    'history/%2e%2e/0.proof',
    'history/..%2Fentries.txt',
    'History/entries.txt',
  ]) {
    const res = await handleSdppRequest(new Request(`https://example.org/.well-known/sdpp/${path}`), ENV);
    assert.equal(res.status, 404, `expected 404 for ${path}`);
    assert.equal(res.headers.get('Access-Control-Allow-Origin'), '*');
  }
  assert.deepEqual(origin.calls, []);

  const options = await handleSdppRequest(
    new Request('https://example.org/.well-known/sdpp/history/entries.txt', { method: 'OPTIONS' }),
    ENV,
  );
  assert.equal(options.status, 204);
  assert.equal(options.headers.get('Access-Control-Allow-Origin'), '*');
  const post = await handleSdppRequest(
    new Request('https://example.org/.well-known/sdpp/history/entries.txt', { method: 'POST', body: 'x' }),
    ENV,
  );
  assert.equal(post.status, 405);
  assert.deepEqual(origin.calls, []);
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

test('setup-cloudflare scopes Workers per domain, merges selectors on rotation, blocks overwrite, and warns on grey cloud', async () => {
  const payload = buildDnsTxtPayload('https://news.example.org/', 'press1', VALID_TXT);
  assert.equal(payload.name, 'press1._sdpp.news.example.org');
  assert.equal(payload.content, `"${VALID_TXT}"`);
  assert.equal(defaultScriptName('news.example.org'), 'sdpp-news-example-org');
  assert.notEqual(defaultScriptName('site-a.example.org'), defaultScriptName('site-b.example.org'));

  const VALID_TXT_2 = 'v=SDPP1; a=mldsa87; ph=' + 'B'.repeat(86) + '==';
  const storedWorkers = new Map();
  const routes = [];

  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    const method = init.method || 'GET';
    if (u.includes('/zones?name=news.example.org')) {
      return new Response(JSON.stringify({ success: true, result: [] }));
    }
    if (u.includes('/zones?name=example.org')) {
      return new Response(JSON.stringify({
        success: true,
        result: [{ id: 'zone-1', name: 'example.org', account: { id: 'acct-1' } }],
      }));
    }
    if (u.includes('/dns_records?name=news.example.org')) {
      return new Response(JSON.stringify({
        success: true,
        result: [{ id: 'a-1', type: 'A', name: 'news.example.org', proxied: false }],
      }));
    }
    if (u.includes('/dns_records?type=TXT')) {
      return new Response(JSON.stringify({ success: true, result: [] }));
    }
    if (u.endsWith('/dns_records') && method === 'POST') {
      return new Response(JSON.stringify({ success: true, result: { id: 'rec-1' } }));
    }
    const settingsMatch = u.match(/\/workers\/scripts\/([^/]+)\/settings$/);
    if (settingsMatch && method === 'GET') {
      const name = decodeURIComponent(settingsMatch[1]);
      if (!storedWorkers.has(name)) {
        return new Response(JSON.stringify({ success: false, errors: [{ message: 'Not found' }] }), { status: 404 });
      }
      return new Response(JSON.stringify({
        success: true,
        result: { bindings: [{ type: 'plain_text', name: 'SDPP_KEYS', text: storedWorkers.get(name) }] },
      }));
    }
    const uploadMatch = u.match(/\/workers\/scripts\/([^/]+)$/);
    if (uploadMatch && method === 'PUT') {
      const name = decodeURIComponent(uploadMatch[1]);
      const metaRaw = await init.body.get('metadata').text();
      const meta = JSON.parse(metaRaw);
      const binding = meta.bindings.find(b => b.name === 'SDPP_KEYS');
      storedWorkers.set(name, binding.text);
      return new Response(JSON.stringify({ success: true, result: { id: name } }));
    }
    if (u.endsWith('/workers/routes') && method === 'GET') {
      return new Response(JSON.stringify({ success: true, result: routes }));
    }
    if (u.endsWith('/workers/routes') && method === 'POST') {
      const body = JSON.parse(init.body);
      routes.push({ id: `route-${routes.length + 1}`, ...body });
      return new Response(JSON.stringify({ success: true, result: routes[routes.length - 1] }));
    }
    throw new Error(`Unexpected API call: ${method} ${u}`);
  };

  for (const failure of ['upload', 'route']) {
    const writes = [];
    await assert.rejects(upsertSdppOnCloudflare({
      token: 'test-token', domain: 'news.example.org', selector: 'press1', txt: VALID_TXT, pub: VALID_PUB,
      workerSource: 'export default {}',
      fetchImpl: async (url, init = {}) => {
        if (init.method === 'POST' || init.method === 'PUT') {
          const action = url.includes('/dns_records') ? 'dns' : url.endsWith('/workers/routes') ? 'route' : 'upload';
          writes.push(action);
          if (action === failure) throw new Error('deployment failed');
        }
        return mockFetch(url, init);
      },
    }), /deployment failed/);
    assert.deepEqual(writes, failure === 'upload' ? ['upload'] : ['upload', 'route']);
    storedWorkers.clear();
  }

  // First deployment: press1
  const r1 = await upsertSdppOnCloudflare({
    token: 'test-token',
    domain: 'news.example.org',
    selector: 'press1',
    txt: VALID_TXT,
    pub: VALID_PUB,
    workerSource: 'export default { fetch() { return new Response("ok"); } };',
    fetchImpl: mockFetch,
  });
  assert.equal(r1.scriptName, 'sdpp-news-example-org');
  assert.deepEqual(r1.selectors, ['press1']);
  assert.equal(r1.warnings.length, 1);
  assert.match(r1.warnings[0], /grey cloud|DNS-only/i);

  // Rotate to press2: press1 MUST be preserved in SDPP_KEYS!
  const r2 = await upsertSdppOnCloudflare({
    token: 'test-token',
    domain: 'news.example.org',
    selector: 'press2',
    txt: VALID_TXT_2,
    pub: VALID_PUB,
    workerSource: 'export default { fetch() { return new Response("ok"); } };',
    fetchImpl: mockFetch,
  });
  assert.deepEqual(r2.selectors.sort(), ['press1', 'press2']);
  const workerEnv = { SDPP_KEYS: storedWorkers.get('sdpp-news-example-org') };
  assert.equal((await handleSdppRequest(new Request('https://news.example.org/.well-known/sdpp/press1.txt'), workerEnv)).status, 200);
  assert.equal((await handleSdppRequest(new Request('https://news.example.org/.well-known/sdpp/press2.txt'), workerEnv)).status, 200);

  // Attempting to overwrite active press1 with different key material MUST fail.
  await assert.rejects(
    () => upsertSdppOnCloudflare({
      token: 'test-token',
      domain: 'news.example.org',
      selector: 'press1',
      txt: VALID_TXT_2,
      workerSource: 'export default { fetch() { return new Response("ok"); } };',
      fetchImpl: mockFetch,
    }),
    /already published with a different key/i,
  );

  // Revoking press1 succeeds and clears its .pub entry while keeping press2 intact.
  const failingFetch = (url, init) => String(url).endsWith('/settings')
    ? new Response('{}', { status: 503 }) : mockFetch(url, init);
  const before = [...storedWorkers];
  await assert.rejects(upsertSdppOnCloudflare({
    token: 'test', domain: 'news.example.org', selector: 'press3', txt: VALID_TXT, fetchImpl: failingFetch,
  }), /Cannot read existing Worker settings/);
  assert.deepEqual([...storedWorkers], before);

  const rev = mergeKeysMap(JSON.parse(storedWorkers.get('sdpp-news-example-org')), 'press1', REVOKED_TXT, VALID_PUB);
  assert.equal(rev.press1.txt, REVOKED_TXT);
  assert.equal(rev.press1.pub, '');
  assert.equal(rev.press2.txt, VALID_TXT_2);
});
