import assert from 'node:assert/strict';
import test from 'node:test';
import { fingerprint, handleSdppRequest, inspectPublicFile, isValidKeyRecord, isValidSelector, keyFileStem, parseKeysConfig, readRecord } from '../src/worker.js';
import { buildDnsTxtPayload, defaultScriptName, mergeKeysMap, upsertSdppOnCloudflare } from '../setup-cloudflare.mjs';
import vectors from '../../../fixtures/sdpp-test-vectors-01.json' with { type: 'json' };

const [one, two] = vectors.vectors;
const VALID_TXT = one.dns_txt;
const REVOKED_TXT = 'v=SDPP1; a=mldsa87; ph=';
const D = one.domain;
const S = one.selector;
const PH = one.key_fingerprint_base64;
const TXT = one.https_body.trimEnd();
const PUB = one.pub_body.trimEnd();
const REVOKED = TXT.replace(PH, '');
const KEYS = await mergeKeysMap({}, D, S, one.https_body, one.pub_body);
const ENV = { SDPP_KEYS: JSON.stringify(KEYS) };
const get = (url, env = ENV, method = 'GET') => handleSdppRequest(new Request(url, { method }), env);

test('retirement preserves a key and cannot be undone or extended', async () => {
  const retired = await mergeKeysMap(KEYS, D, S, `${TXT}; na=100`);
  assert.equal(retired[S].pub, PUB);
  assert.equal(await (await get(one.https_url, { SDPP_KEYS: retired })).text(), `${TXT}; na=100\n`);
  await assert.rejects(mergeKeysMap(retired, D, S, TXT));
  await assert.rejects(mergeKeysMap(retired, D, S, `${TXT}; na=200`));
  await assert.rejects(mergeKeysMap(KEYS, D, S, REVOKED.replace('87', '65')));
  const revoked = await mergeKeysMap(retired, D, S, REVOKED);
  assert.deepEqual(revoked[S], { d: D, s: S, ph: PH, txt: REVOKED, pub: '' });
  await assert.rejects(mergeKeysMap(revoked, D, S, `${TXT}; na=200`));
  await assert.rejects(mergeKeysMap({}, D, S, REVOKED), /previous/);
  await assert.rejects(mergeKeysMap(revoked, D, 'new', TXT.replace('s=key1', 's=new')), /Conflicting/);
  assert.ok(buildDnsTxtPayload('xn--e1afmkfd.xn--p1ai', 'pq1', VALID_TXT));
  assert.throws(() => buildDnsTxtPayload('xn--ls8h.example', 'pq1', VALID_TXT));
  assert.throws(() => buildDnsTxtPayload('xn--abc.example', 'pq1', VALID_TXT));
  const idn = 'xn--e1afmkfd.xn--p1ai';
  const planned = await upsertSdppOnCloudflare({ domain: 'пример.рф', selector: S, txt: TXT.replace(D, idn), dryRun: true });
  assert.equal(planned.httpsTxtUrl, one.https_url.replace(D, idn));
  assert.equal((await get(planned.httpsTxtUrl, { SDPP_KEYS: planned.keysMap })).status, 200);
  assert.throws(() => readRecord(TXT.replace(D, 'xn--ls8h.example'), 'xn--ls8h.example', S));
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

  for (const domain of ['https://example.org/', '*.example.org', 'example.org:80', 'example.org/a', 'aa--b.org']) {
    assert.throws(() => buildDnsTxtPayload(domain, S, VALID_TXT));
  }
});

test('stem uses just the original first 100 bits but binding checks all 512', async () => {
  const abc = await fingerprint(new TextEncoder().encode('abc'));
  assert.equal(abc, '3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==');
  assert.equal(keyFileStem(abc), '3wxt-limt-mf5l-vtcb-one2');
  for (const ph of [abc.slice(0, -2), abc.slice(0, -3) + 'x==', Buffer.alloc(63).toString('base64'), Buffer.alloc(65).toString('base64')]) {
    assert.throws(() => keyFileStem(ph));
    assert.equal(isValidKeyRecord(VALID_TXT.replace(PH, ph)), false);
  }
  const changed = Buffer.from(PH, 'base64');
  changed[12] ^= 8;
  const collision = changed.toString('base64');
  assert.equal(keyFileStem(collision), keyFileStem(PH));
  await assert.rejects(mergeKeysMap({}, D, S, TXT.replace(PH, collision), PUB), /hash mismatch/i);
  await assert.rejects(mergeKeysMap(KEYS, D, S, TXT.replace(PH, collision)), /already published/i);
  await assert.rejects(mergeKeysMap(KEYS, D, 'new', TXT.replace('s=key1', 's=new').replace(PH, collision)), /Conflicting/);
  changed[12] ^= 16;
  assert.notEqual(keyFileStem(changed.toString('base64')), keyFileStem(PH));
});

test('only labeled, unambiguous, algorithm- and identity-bound files are publishable', async () => {
  for (const text of [VALID_TXT, TXT + '\n\n', TXT + ' ', ' ' + TXT, TXT + '; na=00', TXT.replace('a=mldsa87', 'a=bad'),
    TXT.replace('s=key1', 's=Bad'), TXT.replace(D, '*.example.org'), TXT.replace(D, 'http://example.org')]) {
    await assert.rejects(mergeKeysMap({}, D, S, text));
  }
  for (const [tag, value] of [['d', D], ['s', S]]) {
    const field = `${tag}=${value}; `;
    for (const replacement of ['', `${tag}=; `, field.repeat(2)]) {
      await assert.rejects(mergeKeysMap({}, D, S, TXT.replace(field, replacement)));
      await assert.rejects(mergeKeysMap({}, D, S, TXT, PUB.replace(field, replacement)));
    }
  }
  await assert.rejects(mergeKeysMap({}, D, S, TXT.replace(D, 'news.example.org')), /Domain mismatch/);
  await assert.rejects(mergeKeysMap({}, D, S, TXT, PUB.replace('s=key1', 's=key2')), /Selector mismatch/);
  await assert.rejects(mergeKeysMap({}, D, S, TXT, PUB.replace('mldsa87', 'mldsa65')), /length/);
  await assert.rejects(mergeKeysMap({}, D, S, TXT, two.pub_body.replace('s=key2', 's=key1')), /algorithm mismatch/);
  await assert.rejects(mergeKeysMap({}, D, S, TXT, one.public_key_base64));
  await assert.rejects(mergeKeysMap({}, D, S, TXT, PUB + '\n\n'));
  await assert.rejects(mergeKeysMap(KEYS, 'news.example.org', S, TXT.replace(D, 'news.example.org')), /Domain mismatch/);
  const second = await mergeKeysMap({}, 'news.example.org', S, TXT.replace(D, 'news.example.org'), PUB.replace(D, 'news.example.org'));
  const otherUrl = one.https_url.replace(D, 'news.example.org');
  assert.equal((await get(otherUrl)).status, 404);
  assert.equal((await get(otherUrl, { SDPP_KEYS: second })).status, 200);
  assert.equal((await get(one.https_url, { SDPP_KEYS: second })).status, 404);
});

test('renamed files recover the identity, full digest and URL offline, never authorization', async () => {
  for (const v of [one, two]) {
    for (const [body, expected] of [[v.https_body, v.https_url], [v.pub_body, v.pub_url]]) {
      const downloaded = await inspectPublicFile(body);
      assert.equal(downloaded.d, v.domain);
      assert.equal(downloaded.s, v.selector);
      assert.equal(downloaded.ph, v.key_fingerprint_base64);
      assert.equal(downloaded.url, expected);
      assert.equal(downloaded.authorized, false);
      for (const ending of ['\r\n', '\r', '\n\n']) {
        await assert.rejects(inspectPublicFile(body.trimEnd() + ending));
      }
      for (const tag of ['d', 's']) {
        assert.equal(body.split(`; ${tag}=`).length, 2);
        await assert.rejects(inspectPublicFile(body.replace(new RegExp(`; ${tag}=[^;]+`), '')));
      }
    }
  }
  assert.equal((await inspectPublicFile(REVOKED)).url, null);
});

test('Worker serves .txt and .pub with exact SDPP headers and CORS', async () => {
  assert.equal(one.https_url, 'https://example.org/.well-known/sdpp/gh7q-lenc-mzts-7hep-z4d3.txt');
  const txtRes = await get(one.https_url);
  assert.equal(txtRes.status, 200);
  assert.equal(txtRes.headers.get('Content-Type'), 'text/plain; charset=utf-8');
  assert.equal(txtRes.headers.get('Access-Control-Allow-Origin'), '*');
  assert.equal(txtRes.headers.get('X-Content-Type-Options'), 'nosniff');
  const download = await txtRes.text();
  assert.equal(download, `${TXT}\n`);
  const { ph, dns } = readRecord(download, D, S);
  assert.equal(dns, one.dns_txt);
  assert.equal(`https://${D}/.well-known/sdpp/${keyFileStem(ph)}.txt`, one.https_url);

  const pubRes = await get(one.pub_url);
  assert.equal(pubRes.status, 200);
  assert.equal(pubRes.headers.get('Content-Type'), 'text/plain; charset=utf-8');
  assert.equal(pubRes.headers.get('Access-Control-Allow-Origin'), '*');
  assert.equal(await pubRes.text(), `${PUB}\n`);
  const both = { SDPP_KEYS: await mergeKeysMap(KEYS, D, two.selector, two.https_body, two.pub_body) };
  assert.equal(await (await get(two.pub_url, both)).text(), two.pub_body);
  assert.equal(await (await get(one.https_url, both)).text(), one.https_body);
  assert.equal((await get(two.https_url)).status, 404);
  assert.equal((await get('https://example.org/.well-known/sdpp/key1.txt')).status, 404);
  assert.equal((await get('https://example.org/.well-known/sdpp/key1.pub')).status, 404);
});

test('Worker supports HEAD, OPTIONS, and revocation records', async () => {
  const headRes = await get(one.https_url, ENV, 'HEAD');
  assert.equal(headRes.status, 200);
  assert.equal(await headRes.text(), '');

  const optRes = await get(one.https_url, ENV, 'OPTIONS');
  assert.equal(optRes.status, 204);
  assert.equal(optRes.headers.get('Access-Control-Allow-Origin'), '*');

  const revoked = { SDPP_KEYS: await mergeKeysMap(KEYS, D, S, REVOKED) };
  const revTxt = await get(one.https_url, revoked);
  assert.equal(revTxt.status, 200);
  assert.equal(await revTxt.text(), `${REVOKED}\n`);

  const revPub = await get(one.pub_url, revoked);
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

test('unknown selector subpaths never contact the origin', async () => {
  const origin = () => assert.fail('unexpected origin request');
  for (const tail of ['history/entries.txt', 'sub/other.txt', 'sub/key1.txt.sdpp', 'sub%2Fkey1.txt']) {
    for (const method of ['GET', 'HEAD']) {
      const request = new Request(`https://example.org/.well-known/sdpp/${tail}`, { method });
      const res = await handleSdppRequest(request, ENV, origin);
      assert.equal(res.status, 404);
      assert.equal(res.headers.get('Access-Control-Allow-Origin'), '*');
    }
  }
});

test('reject ambiguous or malformed maps rather than dropping unrecognized records', async () => {
  for (const SDPP_KEYS of ['{broken', `{"key1":{},${ENV.SDPP_KEYS.slice(1)}`, ENV.SDPP_KEYS.replace('"ph":', '"ph":"broken","ph":'),
    { [S]: { txt: TXT, pub: PUB } }, { [S]: { ...KEYS[S], pub: 'short' } },
    { [S]: { ...KEYS[S], ph: two.key_fingerprint_base64 } },
    { ...KEYS, new: { ...KEYS[S], s: 'new', txt: TXT.replace('s=key1', 's=new'), pub: '' } }]) {
    await assert.rejects(parseKeysConfig({ SDPP_KEYS }, D));
    assert.equal((await get(one.https_url, { SDPP_KEYS })).status, 404);
  }
});

test('setup-cloudflare scopes Workers per domain, merges selectors on rotation, blocks overwrite, and warns on grey cloud', async () => {
  const payload = buildDnsTxtPayload('NEWS.example.org.', 'press1', VALID_TXT);
  assert.equal(payload.name, 'press1._sdpp.news.example.org');
  assert.equal(payload.content, `"${VALID_TXT}"`);
  assert.equal(defaultScriptName('news.example.org'), 'sdpp-news-example-org');
  assert.notEqual(defaultScriptName('site-a.example.org'), defaultScriptName('site-b.example.org'));

  const label = (body, selector) => body.trimEnd().replace('d=example.org', 'd=news.example.org').replace(/s=key\d/, `s=${selector}`);
  const press1 = label(one.https_body, 'press1');
  const pub1 = label(one.pub_body, 'press1');
  const press2 = label(two.https_body, 'press2');
  const pub2 = label(two.pub_body, 'press2');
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
      token: 'test-token', domain: 'news.example.org', selector: 'press1', txt: press1, pub: pub1,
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

  // A pre-existing DNS binding also protects a selector not yet in the Worker.
  for (const content of [`"${REVOKED_TXT}"`, two.dns_txt, `"${VALID_TXT}; na=100"`]) {
    await assert.rejects(upsertSdppOnCloudflare({
      token: 'test', domain: 'news.example.org', selector: 'press1', txt: press1,
      fetchImpl: (url, init) => String(url).includes('/dns_records?type=TXT')
        ? Response.json({ success: true, result: [{ id: 'old', content }] }) : mockFetch(url, init),
    }), /already published/);
    assert.equal(storedWorkers.size, 0);
    assert.deepEqual(routes, []);
  }

  // First deployment: press1
  const r1 = await upsertSdppOnCloudflare({
    token: 'test-token',
    domain: 'news.example.org',
    selector: 'press1',
    txt: press1,
    pub: pub1,
    workerSource: 'export default { fetch() { return new Response("ok"); } };',
    fetchImpl: mockFetch,
  });
  assert.equal(r1.scriptName, 'sdpp-news-example-org');
  assert.equal(r1.httpsTxtUrl, one.https_url.replace(D, 'news.example.org'));
  assert.equal(r1.httpsPubUrl, one.pub_url.replace(D, 'news.example.org'));
  assert.deepEqual(r1.selectors, ['press1']);
  assert.equal(r1.warnings.length, 1);
  assert.match(r1.warnings[0], /grey cloud|DNS-only/i);

  // Rotate to press2: press1 MUST be preserved in SDPP_KEYS!
  const r2 = await upsertSdppOnCloudflare({
    token: 'test-token',
    domain: 'news.example.org',
    selector: 'press2',
    txt: press2,
    pub: pub2,
    workerSource: 'export default { fetch() { return new Response("ok"); } };',
    fetchImpl: mockFetch,
  });
  assert.deepEqual(r2.selectors.sort(), ['press1', 'press2']);
  const workerEnv = { SDPP_KEYS: storedWorkers.get('sdpp-news-example-org') };
  assert.equal(await (await get(r1.httpsTxtUrl, workerEnv)).text(), press1 + '\n');
  assert.equal(await (await get(r2.httpsTxtUrl, workerEnv)).text(), press2 + '\n');

  // Attempting to overwrite active press1 with different key material MUST fail.
  await assert.rejects(
    () => upsertSdppOnCloudflare({
      token: 'test-token',
      domain: 'news.example.org',
      selector: 'press1',
      txt: label(two.https_body, 'press1'),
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
    token: 'test', domain: 'news.example.org', selector: 'press3', txt: label(one.https_body, 'press3'), fetchImpl: failingFetch,
  }), /Cannot read existing Worker settings/);
  assert.deepEqual([...storedWorkers], before);

  const revoked = await upsertSdppOnCloudflare({
    token: 'test', domain: 'news.example.org', selector: 'press1', txt: press1.replace(PH, ''), fetchImpl: mockFetch,
  });
  assert.equal(revoked.httpsTxtUrl, r1.httpsTxtUrl);
  assert.equal(revoked.httpsPubUrl, null);
  const rev = JSON.parse(storedWorkers.get('sdpp-news-example-org'));
  assert.equal(rev.press1.txt, press1.replace(PH, ''));
  assert.equal(rev.press1.pub, '');
  assert.equal(rev.press2.txt, press2);
});
