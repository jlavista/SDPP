// The browser verifier (verify-file.html): offline preflight, the DoH wire protocol with publisher HTTPS confirmation,
// embedded signatures in all 16 formats, embedded timestamps and the dropzone.
import { answer, dnskey, rrsig, type DNSKeyData, type NSec3Answer } from '@leichtgewicht/dns-packet';
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { httpsKeyUrl, parseKeyRecord } from '../web/core';
import {
  ACAO, AUTHENTIC_DATA, clickVerify, content, decode, dnsResponse, dohQuery, downloadBytes, embeddedNegatives, embeddedPositives, encode,
  FORMAT_LABEL, openAdvanced, other, outcome, python, RECURSION_AVAILABLE, ref, REVOKED_TXT, routeHttps, secureDns, selectFiles, singleFormatCases, soa,
  wireFixture, type Packet,
} from './helpers';

function makeOptOutProof(kind: 'rsa-big-exp' | 'ed25519'): [Buffer, Buffer] {
  const owner = `${'0'.repeat(32)}.org`;
  const rr: NSec3Answer = {
    name: owner, type: 'NSEC3', class: 'IN', ttl: 300,
    data: { algorithm: 1, flags: 1, iterations: 0, salt: Buffer.alloc(0), nextDomain: Buffer.alloc(20, 0xff), rrtypes: ['NS', 'SOA', 'RRSIG', 'DNSKEY'] },
  };
  let algorithm: number, pubKey: Buffer, signBytes: (data: Buffer) => Buffer;
  if (kind === 'ed25519') {
    const pair = generateKeyPairSync('ed25519');
    algorithm = 15;
    pubKey = Buffer.from(pair.publicKey.export({ format: 'jwk' }).x!, 'base64url');
    signBytes = data => cryptoSign(null, data, pair.privateKey);
  } else {
    const b2i = (buf: Uint8Array) => BigInt('0x' + Buffer.from(buf).toString('hex'));
    const i2b = (n: bigint, len?: number) => {
      let h = n.toString(16);
      if (h.length % 2) h = '0' + h;
      let b = Buffer.from(h, 'hex');
      if (len && b.length < len) b = Buffer.concat([Buffer.alloc(len - b.length), b]);
      return b;
    };
    const egcd = (a: bigint, b: bigint): [bigint, bigint, bigint] => {
      if (b === 0n) return [a, 1n, 0n];
      const [g, x, y] = egcd(b, a % b);
      return [g, y, x - (a / b) * y];
    };
    const modPow = (base: bigint, exp: bigint, mod: bigint) => {
      let res = 1n;
      for (let b = base % mod, e = exp; e > 0n; e >>= 1n, b = (b * b) % mod) if (e & 1n) res = (res * b) % mod;
      return res;
    };
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 1024 });
    const jwk = privateKey.export({ format: 'jwk' });
    const p = b2i(Buffer.from(jwk.p!, 'base64url')), q = b2i(Buffer.from(jwk.q!, 'base64url'));
    const n = p * q, phi = (p - 1n) * (q - 1n);
    // 5-byte (33-bit) public exponent > 4 bytes: exercises RFC 3110 multi-byte exponent handling across all engines.
    let e = 0x0100000001n;
    while (egcd(e, phi)[0] !== 1n) e += 2n;
    const d = ((egcd(e, phi)[1] % phi) + phi) % phi;
    const eBuf = i2b(e), nBuf = i2b(n, 128);
    algorithm = 8;
    pubKey = Buffer.concat([Buffer.of(eBuf.length), eBuf, nBuf]);
    const digestInfoPrefix = Buffer.from('3031300d060960864801650304020105000420', 'hex');
    signBytes = data => {
      const t = Buffer.concat([digestInfoPrefix, createHash('sha256').update(data).digest()]);
      const em = Buffer.concat([Buffer.of(0x00, 0x01), Buffer.alloc(128 - t.length - 3, 0xff), Buffer.of(0x00), t]);
      return i2b(modPow(b2i(em), d, n), 128);
    };
  }
  const keyData: DNSKeyData = { flags: 256, algorithm, key: pubKey as unknown as string };
  const rdata = dnskey.encode(keyData).subarray(2);
  let tag = 0;
  for (let i = 0; i < rdata.length; i++) tag += rdata[i] << (i % 2 ? 0 : 8);
  const keyTag = (tag + (tag >>> 16)) & 0xffff;
  const now = Math.floor(Date.now() / 1000);
  const sigBase = {
    typeCovered: 'NSEC3', algorithm, labels: 2, originalTTL: 300,
    expiration: now + 3600, inception: now - 3600, keyTag, signersName: 'org', signature: Buffer.alloc(0),
  };
  const tbs = Buffer.concat([rrsig.encode(sigBase).subarray(2), answer.encode(rr)]);
  const signature = signBytes(tbs);
  const denial: Packet = {
    id: 0, type: 'response', flags: RECURSION_AVAILABLE,
    questions: [{ name: 'example.org', type: 'DS', class: 'IN' }],
    authorities: [soa('org'), rr, { name: owner, type: 'RRSIG', class: 'IN', ttl: 300, data: { ...sigBase, signature } }],
  };
  const keys: Packet = {
    id: 0, type: 'response', flags: RECURSION_AVAILABLE | AUTHENTIC_DATA,
    questions: [{ name: 'org', type: 'DNSKEY', class: 'IN' }],
    answers: [{ name: 'org', type: 'DNSKEY', class: 'IN', ttl: 300, data: keyData }],
  };
  return [Buffer.from(encode(denial)), Buffer.from(encode(keys))];
}

test('expected domains come from the reader, not the URL, and a lookalike never satisfies the expectation', async ({ page }) => {
  const calls: string[] = [];
  await secureDns(page, calls);
  await page.goto('./verify-file.html?expected-domain=example.org&domain=example.org');
  await openAdvanced(page);
  const expected = page.locator('#expected-domain');
  await expect(expected).toHaveValue('');
  await selectFiles(page, content, ref.record + '\n');
  await expected.fill('examp1e.org');
  await clickVerify(page);
  await expect(outcome(page)).toContainText('No record from the expected domain: examp1e.org');
  await expect(outcome(page)).toContainText('example.org resembles examp1e.org');
  await expect(outcome(page)).toContainText('Signed by example.org');
  expect(await page.evaluate(() => localStorage.getItem('sdpp-saved-domains'))).toBeNull();
  await page.locator('#remember-domains').check();
  await expected.fill('FA\u00df.example');
  await page.locator('#save-domain').click();
  await expect(page.locator('#domain-list')).toContainText('xn--fa-hia.example');
  await page.locator('#clear-domains').click();
  expect(await page.evaluate(() => localStorage.getItem('sdpp-saved-domains'))).toBeNull();
  await expected.fill('EXAMPLE.ORG.');
  await clickVerify(page);
  await expect(outcome(page)).toContainText('All signatures verified for the expected domain: example.org');
  await page.locator('#publisher-opt-in').check();
  await page.locator('#sidecar').setInputFiles([]);
  await expect(page.locator('#publisher-opt-in')).not.toBeChecked();
  await clickVerify(page);
  await expect(outcome(page)).toContainText('No record from the expected domain: example.org');
  await expect(outcome(page)).toContainText('No signature');
  expect(calls).toEqual(['TXT key1._sdpp.example.org', 'TXT key1._sdpp.example.org']);
});

test('local mode never treats a resolver AD bit without a chain as proof', async ({ page }) => {
  const calls: string[] = [];
  await secureDns(page, calls);
  await page.goto('./verify-file.html');
  await openAdvanced(page);
  await selectFiles(page, content, ref.record + '\n');
  await page.locator('#verify-mode').selectOption('local');
  await page.locator('#publisher-opt-in').check();
  await clickVerify(page);
  await expect(outcome(page)).toContainText('Could not check');
  await expect(outcome(page)).toContainText('DNSSEC validation: on this device');
  await expect(outcome(page)).toContainText('0 publisher HTTPS lookup(s)');
  expect(calls).toEqual(['TXT key1._sdpp.example.org', 'SOA key1._sdpp.example.org']);
});

test('preflight failures never reach a resolver; malformed is not unsigned', async ({ page }) => {
  const calls: string[] = [];
  await page.route(/^https:\/\//, route => { calls.push(route.request().url()); return route.abort(); });
  await page.goto('./verify-file.html');
  await selectFiles(page);
  await clickVerify(page);
  await expect(outcome(page).locator('strong')).toHaveText(['Unsigned']);
  const line = ref.record;
  const cases: [Buffer, string, string][] = [
    [content, '', 'Invalid detached framing: every record line must end in LF'],
    [content, line + '\r\n', 'Invalid detached framing: empty line or byte outside printable ASCII'],
    [Buffer.from('different'), line + '\n', 'Content digest mismatch'],
    [content, 'v=2; a=unknown\n', 'Unsupported SDPP version'],
    [content, line.replace('; a=mldsa87;', '; a=future-alg;') + '\n', 'Unsupported signature algorithm future-alg'],
    [content, line.replace('; d=example.org;', '; d=xn--a.org;') + '\n', 'Invalid IDNA domain'],
    [content, line.replace(`; p=${ref.public_key_base64}`, '') + '\n', 'Malformed SDPP record'],
    [content, line.replace(ref.public_key_base64, other.public_key_base64) + '\n', 'Wrong public key length for mldsa87'],
    [content, line.replace(`; t=${ref.time};`, `; t=${ref.time + 1};`) + '\n', 'Signature does not match the enclosed key'],
    [content, line + '; tst=AAAA'.repeat(5) + '\n', 'More than 4 tst fields'],
    [content, 'v=1; '.padEnd(65537, 'x') + '\n', 'Signed part exceeds 65536 octets'],
    [content, 'v=1; '.padEnd(131073, 'x') + '\n', 'Invalid detached framing: record line exceeds 131072 octets'],
    [content, (line + '\n').repeat(17), 'Invalid detached framing: more than 16 records'],
  ];
  for (const [data, sidecar, expected] of cases) {
    await selectFiles(page, data, sidecar);
    await clickVerify(page);
    await expect(outcome(page), expected).toContainText(expected);
    await expect(outcome(page), expected).not.toContainText('Signed by');
    await expect(outcome(page), expected).toContainText('0 DNS key lookup(s); 0 publisher HTTPS lookup(s).');
    if (expected === 'Content digest mismatch') {
      await expect(outcome(page).locator('strong')).toHaveText(['Invalid']);
      await expect(outcome(page)).toContainText('Claimed domain: example.org (not verified).');
      await expect(outcome(page)).toContainText('No network lookup performed.');
    }
  }
  expect(calls).toEqual([]);
});

test('the DoH wire protocol: authenticated TXT, or a proven unsigned delegation plus one publisher JSON record', async ({ page, browserName }) => {
  test.setTimeout(120_000);
  const sample = wireFixture();
  const target = new URL(httpsKeyUrl('example.org', 'key1', parseKeyRecord(sample.txt)!.fingerprint));
  const extraProofs = {
    'optout-rsa-big-exp': makeOptOutProof('rsa-big-exp'),
    'optout-ed25519': makeOptOutProof('ed25519'),
  };
  const requests: string[] = [];
  const problems: string[] = [];
  let mode = 'secure';
  const ede = { type: 'OPT', name: '.', udpPayloadSize: 1232, options: [{ code: 15, data: new Uint8Array(2) }] } as unknown as
    NonNullable<Packet['additionals']>[number];
  await routeHttps(page, async route => {
    const request = route.request(), url = new URL(request.url());
    const headers = request.headers();
    if (request.method() !== 'GET' || request.postData() !== null || headers.referer || headers.cookie) {
      problems.push(`${mode}: ${request.method()} ${url.href} sent a body, a referrer or a cookie`);
    }
    if (url.href === target.href) {
      requests.push('publisher');
      if (mode === 'https-error') return route.abort();
      if (mode.startsWith('redirect-')) {
        const host = mode === 'redirect-www' ? 'www.example.org' : 'other.example';
        return route.fulfill({ status: 302, headers: { ...ACAO, Location: `https://${host}${target.pathname}` } });
      }
      const body = mode === 'wrong-key' ? ref.https_body : mode === 'oversize' ? sample.body + 'x'.repeat(4096)
        : mode === 'bare-cr' ? sample.body.trimEnd() + '\r'
        : mode === 'missing-lf' ? sample.body.trimEnd() : mode === 'crlf' ? sample.body.trimEnd() + '\r\n'
        : mode === 'revoked-confirmed' ? REVOKED_TXT + '\n' : sample.body;
      return route.fulfill({ status: mode === 'missing-https' ? 404 : mode === 'partial' ? 206 : 200,
        contentType: mode === 'wrong-type' ? 'text/plain' : 'application/json; charset=utf-8', headers: ACAO, body });
    }
    if (url.pathname === target.pathname) {
      requests.push(`redirected ${url.hostname}`);
      return route.fulfill({ status: 200, contentType: 'application/json', headers: ACAO, body: sample.body });
    }
    const query = dohQuery(url);
    if (!query || !['dns.google', 'cloudflare-dns.com', 'dns.quad9.net', 'doh.dns.sb'].includes(url.hostname) ||
        url.pathname !== '/dns-query' || [...url.searchParams.keys()].join() !== 'dns') {
      problems.push(`${mode}: unexpected request ${url.href}`);
      return route.abort();
    }
    const opt = query.additionals?.[0] as { type?: string; flag_do?: boolean; options?: {code: number; sourcePrefixLength: number}[] } | undefined;
    if (!opt?.options?.some(o => o.code === 8 && o.sourcePrefixLength === 0)) problems.push('Missing ECS opt-out');
    if (query.questions?.length !== 1 || query.flag_cd || opt?.type !== 'OPT' || !opt.flag_do) {
      problems.push(`${mode}: the query must have one question, CD clear and an OPT record with DO set`);
    }
    const { name, type } = query.questions![0];
    requests.push(`${type} ${name}`);
    let response: Packet = dnsResponse(query);
    if (type === 'TXT') {
      if (name !== ref.dns_owner) problems.push(`${mode}: TXT query for ${name}`);
      if (mode === 'dns-error') return route.abort();
      if (mode === 'bogus') response.flags! |= 2; // SERVFAIL, as validating resolvers answer for bogus data.
      if (mode === 'secure') {
        response.flags! |= AUTHENTIC_DATA;
        response.answers = [{ name, type: 'CNAME', class: 'IN', data: 'key.example.org' },
          { name: 'key.example.org', type, class: 'IN', data: [sample.txt.slice(0, 7), sample.txt.slice(7)] }];
      } else {
        if (mode === 'secure-revoked') response.flags! |= AUTHENTIC_DATA;
        const txt = /revoked/.test(mode) ? REVOKED_TXT : mode === 'dns-mismatch' ? ref.dns_txt : sample.txt;
        response.answers = [{ name: mode === 'unrelated' ? 'other.example.org' : name, type, class: 'IN', data: [txt] }];
      }
    } else if (type === 'SOA' && name === ref.dns_owner) {
      response.authorities = [soa('example.org')];
    } else if (mode.startsWith('optout') && ((type === 'DS' && name === 'example.org') || (type === 'DNSKEY' && name === 'org'))) {
      if (mode === 'optout-rsa-big-exp' || mode === 'optout-ed25519') {
        response = decode(extraProofs[mode][type === 'DS' ? 0 : 1]);
      } else {
        const proof = sample.proofs[mode === 'optout-rsa' ? '8' : '13'];
        response = decode(Buffer.from(proof[type === 'DS' ? 0 : 1], 'base64'));
      }
      if (mode === 'optout-no-ad' && type === 'DNSKEY') response.flags! &= ~AUTHENTIC_DATA;
      if (mode === 'optout-bad-signature') {
        for (const rr of response.authorities ?? []) if (rr.type === 'RRSIG') rr.data.signature.fill(0);
      }
    } else if (type === 'DS' && name === 'example.org') {
      if (mode !== 'unknown') {
        response.flags! |= AUTHENTIC_DATA;
        response.authorities = [soa('org')];
      }
    } else if (type === 'SOA' && name === 'example.org') {
      response.answers = [soa('example.org')];
    } else {
      problems.push(`${mode}: unexpected DNS query ${type} ${name}`);
      return route.abort();
    }
    // Quad9 marks a cached DS denial with the informational EDE 29; a stale answer (EDE 3) must still fail.
    const edeCode = mode === 'synthesized' && type === 'DS' ? 29 : mode === 'stale' && type === 'TXT' ? 3 : 0;
    if (edeCode) response.additionals = [ede];
    const body = Buffer.from(encode(response));
    // dns-packet encodes generic option data as zeros, so write the EDE INFO-CODE: the message's last two octets.
    if (edeCode) body.writeUInt16BE(edeCode, body.length - 2);
    await route.fulfill({ contentType: 'application/dns-message', headers: ACAO, body });
  });

  await page.goto('./verify-file.html');
  await openAdvanced(page);
  await page.getByLabel('Trusted DNS-over-HTTPS resolver').selectOption('Google');
  await page.locator('#witness-check').uncheck();
  await selectFiles(page, Buffer.from(sample.content, 'base64'), `v=2; ignored\n${sample.record}\n${sample.record}\n`);
  expect(requests).toEqual([]);
  mode = 'unsigned';
  await clickVerify(page);
  await expect(outcome(page)).toContainText('Verified (DNS, 3 resolvers)');
  await expect(outcome(page)).toContainText('100-bit key fingerprint prefix');
  await expect(page.locator('#publisher-hint')).toContainText('100-bit key fingerprint prefix');
  expect(requests).not.toContain('publisher');
  await page.getByRole('button', { name: 'Confirm with example.org' }).click();
  await expect(outcome(page)).toContainText('Verified (DNS + HTTPS)');
  await expect(outcome(page)).toContainText('Mixed results - example.org: Verified (DNS + HTTPS)');
  await expect(outcome(page)).toContainText('Unidentified: Unable to verify');
  expect(requests.filter(r => r === 'publisher')).toHaveLength(1);
  await page.locator('#publisher-opt-in').check();
  const scenarios: [string, string, number][] = [
    ['secure', 'Verified (DNSSEC)', 0],
    ['unsigned', 'Verified (DNS + HTTPS)', 1],
    ['synthesized', 'Verified (DNS + HTTPS)', 1],
    ['optout-ecdsa', 'Verified (DNS + HTTPS)', 1],
    ['optout-rsa', 'Verified (DNS + HTTPS)', 1],
    ['optout-rsa-big-exp', 'Verified (DNS + HTTPS)', 1],
    ['optout-ed25519', 'Verified (DNS + HTTPS)', 1],
    ['bare-cr', 'Unable to verify', 1],
    ['missing-lf', 'Unable to verify', 1],
    ['crlf', 'Unable to verify', 1],
    ['partial', 'Unable to verify', 1],
    ['stale', 'Unable to verify', 0],
    ['optout-bad-signature', 'Unable to verify', 0],
    ['optout-no-ad', 'Unable to verify', 0],
    ['unknown', 'Unable to verify', 0],
    ['bogus', 'Unable to verify', 0],
    ['unrelated', 'Unable to verify', 0],
    ['dns-mismatch', 'Unable to verify', 0],
    ['dns-error', 'Unable to verify', 0],
    ['revoked', 'Revoked', 0],
    ['revoked-confirmed', 'Revoked', 0],
    ['secure-revoked', 'Revoked', 0],
    ['missing-https', 'Unable to verify', 1],
    ['wrong-key', 'Unable to verify', 1],
    ['wrong-type', 'Unable to verify', 1],
    ['oversize', 'Unable to verify', 1],
    ['https-error', 'Unable to verify', 1],
  ];
  // Only Chromium (through routeHttps) can also intercept the request that follows a redirect.
  if (browserName === 'chromium') {
    scenarios.push(['redirect-other', 'Unable to verify', 1], ['redirect-www', 'Verified (DNS + HTTPS)', 1]);
  }
  const result = outcome(page);
  for (const [scenario, expected, publisher] of scenarios) {
    mode = scenario;
    requests.length = 0;
    await clickVerify(page);
    await expect(result.locator('strong'), mode).toHaveText(['Unable to verify', expected, expected]);
    if (expected.startsWith('Verified')) {
      await expect(result, mode).toContainText('Signed by example.org.');
    } else if (expected === 'Revoked') {
      await expect(result, mode).toContainText('Revoked key for example.org.');
      await expect(result, mode).not.toContainText('Signed by');
    } else {
      await expect(result, mode).toContainText('Claimed domain: example.org (not verified).');
      await expect(result, mode).not.toContainText('Signed by');
    }
    if (mode === 'redirect-other') await expect(result, mode).toContainText('Redirect from example.org to https://other.example/');
    await expect(result, mode).toContainText(`1 DNS key lookup(s); ${publisher} publisher HTTPS lookup(s).`);
    const single = mode.startsWith('secure') || ['bogus', 'unknown', 'unrelated', 'stale', 'optout-bad-signature', 'optout-no-ad'].includes(mode);
    expect(requests.filter(r => r.startsWith('TXT ')), mode).toEqual(Array(single ? 1 : 3).fill('TXT key1._sdpp.example.org'));
    expect(requests.filter(r => r === 'publisher'), mode).toHaveLength(publisher);
    if (mode.startsWith('secure')) expect(requests, mode).toEqual(['TXT key1._sdpp.example.org']);
    if (publisher) {
      expect(requests.slice(requests.indexOf('publisher')).every(r => r === 'publisher' || r.startsWith('redirected ')), mode).toBe(true);
    }
  }
  expect(problems).toEqual([]);
});

test('embedded signatures in all 16 formats verify without a sidecar; edits and malformed blocks fail offline', async ({ page }) => {
  test.setTimeout(180_000);
  const lookups: string[] = [];
  await secureDns(page, lookups);
  await page.goto('./verify-file.html');
  const choose = (name: string, data: Buffer) => page.getByLabel('Content file', { exact: true })
    .setInputFiles({ name, mimeType: 'application/octet-stream', buffer: data });
  const result = outcome(page);
  expect(singleFormatCases.map(c => c.binding).sort()).toEqual(Object.keys(FORMAT_LABEL).sort());
  for (const c of embeddedPositives) {
    const signed = Buffer.from(c.signed_base64, 'base64');
    // Signed files identify themselves even when renamed without a meaningful extension.
    await choose('downloaded.bin', signed);
    await clickVerify(page);
    await expect(result.locator('strong'), c.id).toHaveText(c.records.map(() => 'Verified (DNSSEC)'));
    await expect(result, c.id).toContainText(`embedded in the ${FORMAT_LABEL[c.binding]} file`);
    await expect(result, c.id).toContainText('ML-DSA-87 (post-quantum)');
    if (c.binding === 'pdf') {
      const bytes = await downloadBytes(page, result.locator('#save-original'), 'authenticated-original.pdf');
      expect(bytes).toEqual(Buffer.from(c.unsigned_base64, 'base64'));
    }

    lookups.length = 0;
    const tampered = Buffer.from(signed);
    tampered[Math.max(0, signed.length - 48)] ^= 1;
    await choose(c.filename, tampered);
    await clickVerify(page);
    await expect(result.locator('strong').first(), c.id).toHaveText('Invalid');
    await expect(result.locator('#save-original')).toHaveCount(0);
    expect(lookups, c.id).toEqual([]);

    if (c.id === c.binding) {
      await choose(c.filename, Buffer.from(c.unsigned_base64, 'base64'));
      await clickVerify(page);
      await expect(result.locator('strong'), c.id).toHaveText(['Unsigned']);
    }
  }
  for (const c of embeddedNegatives) {
    lookups.length = 0;
    await choose(c.filename, Buffer.from(c.signed_base64, 'base64'));
    await clickVerify(page);
    await expect(result.locator('strong').first(), c.id).toHaveText(c.expect);
    await expect(result, c.id).toContainText('0 DNS key lookup(s); 0 publisher HTTPS lookup(s).');
    expect(lookups, c.id).toEqual([]);
  }
  const pdfCase = singleFormatCases.find(c => c.binding === 'pdf')!;
  const pdfSigned = Buffer.from(pdfCase.signed_base64, 'base64');
  const firstBegin = pdfSigned.indexOf(Buffer.from('%SDPP-BEGIN\n'));
  const dupPdf = Buffer.concat([pdfSigned, pdfSigned.subarray(firstBegin)]);
  lookups.length = 0;
  await choose('duplicate.pdf', dupPdf);
  await clickVerify(page);
  await expect(result.locator('strong').first(), 'pdf-duplicate-sdpp').toHaveText('Invalid');
  await expect(result, 'pdf-duplicate-sdpp').toContainText('multiple SDPP blocks');
  expect(lookups, 'pdf-duplicate-sdpp').toEqual([]);
});

test('embedded PNG, PDF, DOCX and JSON signatures carry RFC 3161 timestamps checked in the browser', async ({ page }) => {
  test.setTimeout(120_000);
  const cases = singleFormatCases.filter(c => ['png', 'pdf', 'docx', 'json'].includes(c.binding));
  const built: { root: string; files: Record<string, string> } = JSON.parse(python(`
import base64, json, sys
import sdpp
from tsa_helper import issue_chain
root, reply = issue_chain()
files = {}
for case in json.load(sys.stdin):
    data = base64.b64decode(case["signed_base64"])
    request = sdpp.timestamp_request(data, filename=case["filename"])
    stamped = sdpp.timestamp_attach(data, request, reply(request), root, filename=case["filename"])
    files[case["binding"]] = base64.b64encode(stamped).decode()
print(json.dumps({"root": root.decode(), "files": files}))
`, cases.map(({ binding, filename, signed_base64 }) => ({ binding, filename, signed_base64 }))));
  const lookups: string[] = [];
  await secureDns(page, lookups);
  await page.goto('./verify-file.html');
  const result = outcome(page);
  const choose = (name: string, b64: string) => page.getByLabel('Content file', { exact: true })
    .setInputFiles({ name, mimeType: 'application/octet-stream', buffer: Buffer.from(b64, 'base64') });
  for (const c of cases) {
    await choose(c.filename, built.files[c.binding]);
    await expect(page.locator('#content-meta'), c.binding).toContainText(`Embedded ${FORMAT_LABEL[c.binding]} signature + timestamp found`);
    await clickVerify(page);
    await expect(result.locator('strong'), c.binding).toHaveText(['Verified (DNSSEC)']);
    await expect(result, c.binding).toContainText('No trusted timestamp');
  }
  await openAdvanced(page);
  await page.locator('#tsa-mode').selectOption('off');
  await clickVerify(page);
  await expect(result).toContainText('Timestamp present, not checked');
  await page.locator('#tsa-ca').setInputFiles({ name: 'tsa-roots.pem', mimeType: 'text/plain', buffer: Buffer.from(built.root) });
  await expect(page.locator('#tsa-mode')).toHaveValue('custom');
  for (const c of cases) {
    await choose(c.filename, built.files[c.binding]);
    await clickVerify(page);
    await expect(result.locator('strong'), c.binding).toHaveText(['Verified (DNSSEC)']);
    await expect(result, c.binding).toContainText('Signature existed by 2026-11-21T18:01:00Z');
  }
  await page.locator('#content-clear').click();
  await expect(page.locator('#content-chip')).toBeHidden();
  await expect(result).toBeEmpty();
  expect(lookups.every(l => l === 'TXT key1._sdpp.example.org')).toBe(true);
});

test('dropping a file and its .sdpp sidecar together onto the dropzone pairs them', async ({ page }) => {
  const lookups: string[] = [];
  await secureDns(page, lookups);
  await page.goto('./verify-file.html');
  await page.evaluate(({ contentB64, record }) => {
    const raw = Uint8Array.from(atob(contentB64), c => c.charCodeAt(0));
    const dt = new DataTransfer();
    dt.items.add(new File([raw], 'report.txt', { type: 'text/plain' }));
    dt.items.add(new File([record + '\n'], 'report.txt.sdpp', { type: 'text/plain' }));
    document.getElementById('dropzone')!.dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: dt }));
  }, { contentB64: content.toString('base64'), record: ref.record });
  await expect(page.locator('#content-name')).toHaveText('report.txt');
  await expect(page.locator('#content-meta')).toContainText('With report.txt.sdpp');
  await clickVerify(page);
  await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNSSEC)']);
  await expect(outcome(page)).toContainText('Signed by example.org.');
  await expect(outcome(page)).toContainText('No independent timestamp supplied.');
  expect(lookups).toEqual(['TXT key1._sdpp.example.org']);
});
