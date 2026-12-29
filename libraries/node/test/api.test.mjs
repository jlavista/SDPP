// Conformance items 1–5 of libraries/API.md and self-contained library tests.
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, getHashes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, test } from 'node:test';
import * as sdpp from '../dist/index.js';
import {
  answers, b64, DNS, EMBEDDED, hex, KEY65, KEY87, KEY_FILES, NEGATIVE, noNetwork, PENDING, REF, same, SAMPLES, STAMP, str, T, text, toB64,
  unsignedPart, V, WITNESS,
} from './helpers.mjs';

const sha512 = data => createHash('sha512').update(data).digest();
const utf8 = value => new TextEncoder().encode(value);
const CONTENT = text('hello, post-quantum world\n');
const D = 'example.org', S = 'key1';
const LINE87 = sdpp.dnsTxtRecord(KEY87);
const PH87 = sdpp.keyFingerprint(KEY87);
const HTTPS87 = sdpp.httpsKeyFile(KEY87, D, S).slice(0, -1);

test('an unavailable primary is not a disagreement or permission to switch DNSSEC trust', async () => {
  const sidecar = await sdpp.signDetached(CONTENT, D, S, KEY87);
  for (const [google, problem] of [
    [{ state: 'secure', txt: [LINE87] }, /cloudflare is unavailable/i],
    [{ state: 'secure', txt: [LINE87 + '; na=1'] }, /disagree on the key record/],
    [{ state: 'insecure', txt: [LINE87] }, /disagree about DNSSEC/],
  ]) {
    const report = await sdpp.verify(CONTENT, { sidecar, resolver: 'cloudflare',
      lookupProvider: (_, id) => id === 'cloudflare' ? null : id === 'google' ? google : { state: 'secure', txt: [LINE87] },
      witnessGet: noNetwork, fetchHttpsKey: noNetwork });
    assert.equal(report.records[0].status, 'Unable to verify');
    assert.match(report.records[0].reason, problem);
    assert.equal(report.httpsLookups, 0);
  }
});

test('a bounded archive window checks the newest conflict and reports truncation', async () => {
  const sidecar = await sdpp.signDetached(CONTENT, D, S, KEY87);
  const target = sdpp.httpsKeyUrl(D, S, PH87);
  for (const id of ['ia', 'arquivo']) {
    const stamps = Array.from({ length: 601 }, (_, i) => new Date(Date.UTC(2025, 0, 1, 0, 0, i))
      .toISOString().replace(/\D/g, '').slice(0, 14));
    const seen = [];
    const report = await sdpp.verify(CONTENT, { sidecar, witnesses: [id],
      lookupProvider: () => ({ state: 'insecure', txt: [LINE87] }),
      witnessGet: async (url, limit, signal, at) => {
        if (at === undefined) {
          const q = new URL(url).searchParams;
          assert.equal(q.get('url'), target);
          assert.equal(limit, 65536);
          assert.equal(q.get('limit'), id === 'ia' ? '-9' : '9');
          if (id === 'ia') return utf8(JSON.stringify([['timestamp', 'original', 'statuscode', 'digest'],
            ...stamps.slice(-9).map(t => [t, target, '200', '-'])]));
          assert.equal(q.get('sort'), 'reverse');
          return utf8(stamps.slice(-9).reverse().map(timestamp => JSON.stringify({ timestamp, url: target, status: 200 })).join('\n'));
        }
        seen.push(at);
        assert.equal(limit, 4096);
        return utf8(url.includes(stamps.at(-1)) ? sdpp.revocationKeyFile(D, S) : HTTPS87 + '\n');
      } });
    assert.equal(seen.length, 8);
    assert.equal(report.records[0].conflict, seen[0]);
    assert.equal(report.records[0].status, 'Unable to verify');
    assert.match(report.records[0].witnesses[0].note, /truncated/);
  }
});

test('only complete and internally consistent JSON replays count, including unknown-algorithm conflicts', async () => {
  const sidecar = await sdpp.signDetached(CONTENT, D, S, KEY87);
  const target = sdpp.httpsKeyUrl(D, S, PH87);
  const unknownKey = Buffer.from([255, 254]);
  const unknown = JSON.stringify({ v: 'SDPP1', d: D, s: S, a: 'future', p: toB64(unknownKey), ph: toB64(sha512(unknownKey)) }) + '\n';
  for (const [body, expected] of [
    [HTTPS87, sdpp.VERIFIED_DNS], [HTTPS87 + '\r\n', sdpp.VERIFIED_DNS], [HTTPS87 + '\n\n', sdpp.VERIFIED_DNS],
    [unknown.replace('//4=', '//5='), sdpp.VERIFIED_DNS],
    [unknown.replace('//4=', 'AAE='), sdpp.VERIFIED_DNS],
    [unknown, sdpp.UNABLE_TO_VERIFY], [sdpp.httpsKeyFile(KEY87, D, S, 0), sdpp.UNABLE_TO_VERIFY],
    [sdpp.httpsKeyFile(KEY87, 'different.example', S), sdpp.UNABLE_TO_VERIFY],
    [HTTPS87 + '\n', sdpp.VERIFIED_PUBLIC_RECORD],
  ]) {
    const report = await sdpp.verify(CONTENT, { sidecar, witnesses: ['arquivo'],
      lookupProvider: () => ({ state: 'insecure', txt: [LINE87] }),
      witnessGet: async (_url, _limit, _signal, at) => utf8(at === undefined ?
        JSON.stringify({ timestamp: '20250101000000', url: target, status: '200' }) : body) });
    assert.equal(report.records[0].status, expected);
    assert.equal(report.records[0].conflict != null, expected === sdpp.UNABLE_TO_VERIFY);
  }
});

test('Wayback accepts Fetch-decoded gzip, bounding both visible wire length and decoded bytes', async t => {
  const body = HTTPS87 + '\n';
  const headers = { 'content-type': 'application/json; charset=utf-8', 'content-encoding': 'gzip' };
  let reply;
  t.mock.method(globalThis, 'fetch', async url => {
    if (url.includes('/cdx/')) {
      const target = new URL(url).searchParams.get('url');
      return Response.json([['timestamp', 'original', 'statuscode', 'digest'], ['20260101000000', target, '200', '-']]);
    }
    return reply;
  });
  for (const [i, [content, extra, status, expected]] of [
    [body, { 'content-length': '8192' }, 200, sdpp.VERIFIED_PUBLIC_RECORD],
    [body, {}, 200, sdpp.VERIFIED_PUBLIC_RECORD],
    [body, { 'content-length': '8193' }, 200, sdpp.VERIFIED_DNS],
    [body + 'x'.repeat(4096), { 'content-length': '2500' }, 200, sdpp.VERIFIED_DNS],
    [body, { 'content-type': 'text/plain' }, 200, sdpp.VERIFIED_DNS],
    [body, {}, 206, sdpp.VERIFIED_DNS],
  ].entries()) {
    const selector = `gzip${i}`;
    const sidecar = await sdpp.signDetached(CONTENT, D, selector, KEY87);
    reply = new Response(content.replace('"key1"', `"${selector}"`), { status, headers: { ...headers, ...extra } });
    const report = await sdpp.verify(CONTENT, { sidecar, witnesses: ['ia'],
      lookupProvider: () => ({ state: 'insecure', txt: [LINE87] }) });
    assert.equal(report.records[0].status, expected, `gzip case ${i}`);
    if (content.length > 4096) assert.match(report.records[0].witnesses[0].note, /Oversized witness response/);
  }
});

test('witness pointer grammar, three independent answers, failure isolation and byte replay', async () => {
  for (const c of WITNESS.pointers) {
    const sign = () => sdpp.signDetached(CONTENT, D, S, KEY87, { witnessPointers: c.values });
    if (!c.valid) await assert.rejects(sign());
    else assert.deepEqual(sdpp.parseRecord(str(await sign()).trimEnd()).evidence.map(([, v]) => v), c.values);
  }
  const sidecar = await sdpp.signDetached(CONTENT, D, S, KEY87);
  for (const c of WITNESS.dns) {
    const calls = [];
    const result = await sdpp.verify(CONTENT, { sidecar, lookupProvider: (name, id) => {
      const r = c.answers[Object.keys(sdpp.RESOLVERS).indexOf(id)];
      if (r === 'timeout') return null;
      return { state: ['secure', 'indeterminate'].includes(r) ? r : 'insecure',
        txt: [r === 'revoked' ? sdpp.revocationTxtRecord() : r === 'changed' ? WITNESS.record : LINE87] };
    }, witnessGet: async url => { calls.push(url); throw new TypeError('offline'); } });
    assert.equal(result.records[0].status, c.expected);
    assert.equal(!!calls.length, c.witness);
    assert.equal(result.httpsLookups, 0);
  }
  const report = await sdpp.verify(CONTENT, { sidecar, threshold: 0, minWitnesses: 2,
    lookupProvider: () => ({ state: 'insecure', txt: [LINE87] }),
    witnessGet: async url => {
      const target = sdpp.httpsKeyUrl(D, S, PH87);
      if (url.includes('cdx?')) {
        assert.equal(new URL(url).searchParams.get('url'), target);
        const rows = url.includes('arquivo.pt') ? WITNESS.indexes.arquivo : JSON.stringify(WITNESS.indexes.ia);
        return utf8(rows.replaceAll(WITNESS.url, target));
      }
      assert.ok(url.endsWith('id_/' + target));
      return utf8(HTTPS87 + '\n');
    } });
  assert.equal(report.records[0].status, sdpp.VERIFIED_PUBLIC_RECORD);
  assert.equal(report.records[0].onRecordSince, WITNESS.captures.old.at);
  assert.equal(report.records[0].recent, false);
  assert.ok(sdpp.isVerified(report));
});
const LINE65 = sdpp.dnsTxtRecord(KEY65);
const secure87 = answers({ [`${S}._sdpp.${D}`]: [LINE87] });
// Offsets of one byte of C per format (as in python/tests/test_embedded.py).
const FLIP = {
  png: () => 40, jpeg: (u, s) => s.length - 40, webp: () => 24, gif: () => 24, pdf: () => 200,
  mov: u => u.length - 40, mp4: u => u.length - 40, webm: () => 80, mp3: () => 600,
  docx: () => 100, xlsx: () => 100, pptx: () => 100, html: (u, s) => s.length - 40, js: () => 20, css: () => 15, json: () => 12,
};
const statuses = report => report.records.map(r => r.status);
/** A lookupTxt table for records whose keys are known: owner name → the key record of the record's own key. */
const ownKeys = lines => answers(Object.fromEntries(lines.map(line => {
  const r = sdpp.parseRecord(line);
  return [sdpp.dnsName(r.domain, r.selector), [sdpp.dnsTxtRecord(r.publicKey)]];
})));

describe('constants', () => {
  test('versions, algorithms, formats, resolvers, TSAs, statuses', () => {
    assert.equal(sdpp.VERSION, '0.4.0-preview.10');
    assert.deepEqual([...sdpp.ALGORITHMS], ['mldsa87', 'mldsa65']);
    assert.equal(sdpp.DEFAULT_ALGORITHM, 'mldsa87');
    assert.deepEqual([...sdpp.SUPPORTED_FORMATS],
      ['png', 'jpeg', 'webp', 'gif', 'pdf', 'mov', 'mp4', 'webm', 'mp3', 'docx', 'xlsx', 'pptx', 'html', 'js', 'css', 'json']);
    assert.deepEqual({ ...sdpp.RESOLVERS }, {
      cloudflare: 'https://cloudflare-dns.com/dns-query', google: 'https://dns.google/dns-query', quad9: 'https://dns.quad9.net/dns-query',
      dnssb: 'https://doh.dns.sb/dns-query',
    });
    assert.deepEqual([...sdpp.DEFAULT_TSA_URLS], ['http://timestamp.digicert.com', 'https://timestamp.sectigo.com']);
    assert.deepEqual([...sdpp.STATUSES], ['Verified (DNSSEC)', 'Verified (DNS + HTTPS)', 'Verified (DNS, 3 resolvers)',
      'Verified (DNS + public record)', 'Invalid', 'Revoked', 'Unable to verify', 'Unsigned']);
    assert.ok(sdpp.loadTsaRoots(sdpp.PUBLIC_TSA_ROOTS_PEM).count >= 2);
    assert.throws(() => sdpp.loadTsaRoots(''), sdpp.EvidenceError);
    assert.equal(new sdpp.FormatError('x').name, 'FormatError');
  });
});

describe('keys', () => {
  test('generateKey, publicKey, keyAlgorithm and the key records', () => {
    for (const [algorithm, length] of [['mldsa87', 2592], ['mldsa65', 1952]]) {
      const key = sdpp.generateKey(algorithm);
      assert.deepEqual([key.algorithm, key.seed.length], [algorithm, 32]);
      const pub = sdpp.publicKey(key);
      assert.equal(pub.length, length);
      assert.equal(sdpp.keyAlgorithm(key), algorithm);
      assert.equal(sdpp.keyAlgorithm(pub), algorithm);
      const ph = sha512(pub).toString('base64');
      assert.equal(ph.length, 88);
      assert.equal(sdpp.keyFingerprint(pub), ph);
      assert.equal(sdpp.keyFingerprint(key), ph);
      assert.equal(sdpp.dnsTxtRecord(pub), `v=SDPP1; a=${algorithm}; ph=${ph}`);
      assert.equal(sdpp.dnsTxtRecord(key), sdpp.dnsTxtRecord(pub));
      const prefix = `{"v":"SDPP1","d":"${D}","s":"${S}","a":"${algorithm}",`;
      assert.equal(sdpp.httpsKeyFile(key, D, S), `${prefix}"p":"${toB64(pub)}","ph":"${ph}"}\n`);
      assert.equal(sdpp.revocationKeyFile(D, S, algorithm), `${prefix}"ph":""}\n`);
      assert.equal(sdpp.revocationTxtRecord(algorithm), `v=SDPP1; a=${algorithm}; ph=`);
    }
    assert.equal(sdpp.generateKey().algorithm, 'mldsa87');
    assert.equal(sdpp.revocationTxtRecord(), 'v=SDPP1; a=mldsa87; ph=');
    for (const name of ['mldsa44', 'MLDSA87', 'slhdsa128s']) {
      assert.throws(() => sdpp.generateKey(name));
      assert.throws(() => sdpp.revocationTxtRecord(name));
    }
    assert.throws(() => sdpp.keyAlgorithm(new Uint8Array(32)), TypeError);
    assert.throws(() => sdpp.publicKey({ algorithm: 'mldsa87', seed: new Uint8Array(31) }), TypeError);
    same(sdpp.publicKey(KEY87), sdpp.publicKey({ algorithm: 'mldsa87', seed: new Uint8Array(32).fill(7) }));
  });

  test('DNS names and URLs', () => {
    assert.equal(sdpp.dnsName('example.org', 'key1'), 'key1._sdpp.example.org');
    assert.equal(sdpp.httpsKeyUrl(D, S, PH87), 'https://example.org/.well-known/sdpp/5aqw-yhgo-3mvm-eswf-ktje.json');
    for (const [domain, selector] of [['example', 'key1'], ['Example.org', 'key1'], ['example.123', 'k'], ['example.org', '_k'], ['example.org.', 'k']]) {
      assert.throws(() => sdpp.dnsName(domain, selector), sdpp.FormatError, `${domain}/${selector}`);
      assert.throws(() => sdpp.httpsKeyUrl(domain, selector, PH87), sdpp.FormatError, `${domain}/${selector}`);
    }
  });

  test('public files bind the entire digest, not their local name or only the first 100 bits', () => {
    const digest = sha512(text('abc'));
    const ph = digest.toString('base64');
    assert.equal(sdpp.keyFileStem(ph), '3wxt-limt-mf5l-vtcb-one2');
    for (const invalid of ['', ph.slice(0, -2), ph.slice(0, -3) + 'x==', digest.subarray(1).toString('base64')]) {
      assert.throws(() => sdpp.keyFileStem(invalid), sdpp.FormatError);
    }
    const after = Buffer.from(PH87, 'base64');
    after[12] ^= 0x08;
    const altered = after.toString('base64');
    assert.equal(sdpp.keyFileStem(altered), sdpp.keyFileStem(PH87));
    after[12] ^= 0x18;
    assert.notEqual(sdpp.keyFileStem(after.toString('base64')), sdpp.keyFileStem(PH87));
    const expected = { domain: D, selector: S, algorithm: 'mldsa87', fingerprint: PH87 };
    const inspect = (line, context = expected) => sdpp.inspectPublicFile(utf8(line + '\n'), context);
    assert.throws(() => inspect(HTTPS87.replace(PH87, altered)), /Malformed public record/);
    assert.throws(() => inspect(HTTPS87, { ...expected, fingerprint: altered }), /key hash mismatch/);
    assert.throws(() => inspect(HTTPS87, { ...expected, filename: 'wrong.json' }), /filename mismatch/);
    assert.throws(() => inspect(HTTPS87, { ...expected, domain: 'sub.example.org' }), /domain mismatch/);
    assert.throws(() => inspect(HTTPS87, { ...expected, selector: 'key2' }), /selector mismatch/);
    assert.throws(() => inspect(HTTPS87, { ...expected, algorithm: 'mldsa65' }), /algorithm mismatch/);
    assert.throws(() => inspect(HTTPS87, { ...expected, fingerprint: sdpp.keyFingerprint(KEY65) }), /key hash mismatch/);
    for (const file of [sdpp.httpsKeyFile(KEY87, D, S), sdpp.httpsKeyFile(KEY87, D, S, 0)]) {
      const info = sdpp.inspectPublicFile(utf8(file));
      assert.deepEqual([info.domain, info.selector, info.fingerprint, info.authorized], [D, S, PH87, false]);
      same(info.publicKey, sdpp.publicKey(KEY87));
      assert.ok(info.url.endsWith('/' + info.filename));
      for (const label of ['"d":"example.org",', '"s":"key1",']) {
        assert.throws(() => inspect(file.trimEnd().replace(label, '')), sdpp.FormatError);
        assert.throws(() => inspect(file.trimEnd().replace(label, label.repeat(2))), sdpp.FormatError);
        assert.throws(() => inspect(file.trimEnd().replace(label, label.slice(0, 5) + '",')), sdpp.FormatError);
      }
    }
    const revoked = sdpp.inspectPublicFile(utf8(sdpp.revocationKeyFile(D, S)));
    assert.equal(revoked.url, null);
    assert.equal(revoked.revoked, true);
    assert.throws(() => inspect(sdpp.revocationKeyFile(D, S).trimEnd()), sdpp.FormatError);
    for (const line of [HTTPS87, sdpp.revocationKeyFile(D, S).trimEnd()]) {
      for (const ending of ['', '\r\n', '\n\n']) assert.throws(() => sdpp.inspectPublicFile(utf8(line + ending)), sdpp.FormatError);
    }
    assert.notEqual(sdpp.httpsKeyUrl(D, S, PH87), sdpp.httpsKeyUrl(D, S, sdpp.keyFingerprint(KEY65)));
  });

  test('preflight checks publication filenames, owners and full fingerprints together', () => {
    const existing = utf8(HTTPS87 + '\n');
    const check = body => sdpp.checkKeyPublications([existing, utf8(body)]);
    check(sdpp.httpsKeyFile(KEY87, 'sub.example.org', S));
    check(sdpp.httpsKeyFile(KEY87, D, S));
    assert.throws(() => check(sdpp.httpsKeyFile(KEY87, D, 'key2')), /filename/);
    assert.throws(() => check(sdpp.httpsKeyFile(KEY65, D, S)), /selector/);
    assert.throws(() => check(sdpp.httpsKeyFile(KEY87, D, S, 123)), /cutoff/);
    assert.throws(() => check(sdpp.revocationKeyFile(D, S)), /original fingerprint/);
    const collision = Buffer.from(PH87, 'base64');
    collision[63] ^= 1;
    assert.throws(() => check(HTTPS87.replace(PH87, collision.toString('base64')) + '\n'), /Malformed public record/);
  });

  test('a signature supplies an independent lookup path, not authorization, without DNS', async () => {
    const sidecar = await sdpp.signDetached(CONTENT, D, S, KEY87);
    const report = await sdpp.verify(CONTENT, {
      sidecar, lookupTxt: () => { throw new Error('offline'); }, fetchHttpsKey: noNetwork,
    });
    const [record] = report.records;
    assert.equal(record.status, 'Unable to verify');
    assert.equal(record.keyFingerprint, PH87);
    const url = sdpp.httpsKeyUrl(record.domain, record.selector, record.keyFingerprint);
    assert.equal(url, sdpp.inspectPublicFile(utf8(HTTPS87 + '\n')).url);
    assert.equal(report.httpsLookups, 0);
    const wrong = await sdpp.verify(text('changed'), { sidecar, lookupTxt: noNetwork });
    assert.equal(wrong.records[0].keyFingerprint, undefined);
  });

  test('private key files: seed-only PKCS#8, encrypted PBES2 export, passphrases', async () => {
    const plainFile = await sdpp.exportPrivateKey(KEY87, D, S);
    assert.match(plainFile, /^SDPP-Domain: example\.org\nSDPP-Selector: key1\n\n-----BEGIN PRIVATE KEY-----\n/);
    const der = Buffer.from(plainFile.split('\n\n')[1].replace(/-----[^-]+-----|\s/g, ''), 'base64');
    assert.equal(der.toString('hex'), `3034020100300b060960864801650304031304228020${'07'.repeat(32)}`);
    const loaded = await sdpp.loadKeyFile(plainFile);
    assert.deepEqual([loaded.domain, loaded.selector, loaded.key.algorithm, toB64(loaded.key.seed)], [D, S, 'mldsa87', toB64(KEY87.seed)]);
    const locked = await sdpp.exportPrivateKey(KEY65, D, S, 'correct horse');
    assert.deepEqual(sdpp.keyFileLabel(locked), { domain: D, selector: S, encrypted: true });
    for (const passphrase of ['correct horse', utf8('correct horse')]) {
      const { key } = await sdpp.loadKeyFile(text(locked), passphrase);
      assert.deepEqual([key.algorithm, toB64(key.seed)], ['mldsa65', toB64(KEY65.seed)]);
    }
    await assert.rejects(sdpp.loadKeyFile(locked), e => e instanceof sdpp.PassphraseError && e.needed === true);
    await assert.rejects(sdpp.loadKeyFile(locked, 'wrong'), e => e instanceof sdpp.PassphraseError && e.needed === false);
    await assert.rejects(sdpp.exportPrivateKey(KEY87, D, S, ''), sdpp.KeyFileError);
    for (const [domain, selector] of [['', S], [D, ''], ['Example.org', S], [`${D}\nX`, S]]) {
      await assert.rejects(sdpp.exportPrivateKey(KEY87, domain, selector), sdpp.FormatError);
    }
    const params = Buffer.from(locked.split('\n\n')[1].replace(/-----[^-]+-----|\s/g, ''), 'base64').toString('hex');
    // PBES2, PBKDF2, INTEGER 600000, HMAC-SHA256, AES-256-CBC
    for (const oid of ['06092a864886f70d01050d', '06092a864886f70d01050c', '02030927c0', '06082a864886f70d0209', '060960864801650304012a']) {
      assert.ok(params.includes(oid), oid);
    }
    const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' });
    await assert.rejects(sdpp.loadPrivateKey(ec), sdpp.KeyFileError);
    await assert.rejects(sdpp.loadPrivateKey('not a key'), sdpp.KeyFileError);
  });

  const opensslMlDsa = (() => {
    try { generateKeyPairSync('ml-dsa-65'); return false; } catch { return 'node:crypto has no ML-DSA (OpenSSL 3.5)'; }
  })();
  test('OpenSSL (node:crypto) reads exported keys, and its ML-DSA keys load', { skip: opensslMlDsa }, async () => {
    const theirs = generateKeyPairSync('ml-dsa-87');
    const raw = jwk => Buffer.from(jwk.pub, 'base64url');
    for (const pem of [
      theirs.privateKey.export({ type: 'pkcs8', format: 'pem' }),
      theirs.privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'pw' }),
    ]) {
      const key = await sdpp.loadPrivateKey(pem, 'pw');
      same(sdpp.publicKey(key), raw(theirs.publicKey.export({ format: 'jwk' })));
    }
    const mine = createPrivateKey({ key: await sdpp.exportPrivateKey(KEY65, D, S, 'pw'), format: 'pem', passphrase: 'pw' });
    assert.equal(mine.asymmetricKeyType, 'ml-dsa-65');
    same(raw(createPublicKey(mine).export({ format: 'jwk' })), sdpp.publicKey(KEY65));
  });
});

describe('signing and verification', () => {
  test('signDetached: deterministic and hedged records, parseRecord, verifyOffline', async () => {
    const sidecar = await sdpp.signDetached(CONTENT, D, S, KEY87, { time: T, deterministic: true });
    same(sidecar, await sdpp.signDetached(CONTENT, D, S, KEY87, { time: T, deterministic: true }));
    const hedged = await sdpp.signDetached(CONTENT, D, S, KEY87, { time: T });
    assert.notEqual(str(hedged), str(sidecar));
    assert.equal(unsignedPart(str(hedged)), unsignedPart(str(sidecar)));
    const [line] = sdpp.parseSidecar(sidecar);
    assert.equal(str(sidecar), `${line}\n`);
    assert.ok(line.startsWith(`v=1; a=mldsa87; d=${D}; s=${S}; p=`), line.slice(0, 60));
    const r = sdpp.parseRecord(line);
    assert.deepEqual([r.algorithm, r.domain, r.selector, r.time, r.source, r.timestampTokens], ['mldsa87', D, S, T, null, []]);
    same(r.publicKey, sdpp.publicKey(KEY87));
    same(r.digest, sha512(CONTENT));
    assert.equal(r.signature.length, 4627);
    assert.equal(r.unsigned, unsignedPart(line));
    same(sdpp.parseRecord(text(line)).signature, r.signature);
    assert.deepEqual(await sdpp.verifyOffline(CONTENT, { sidecar }), [
      { domain: D, selector: S, time: T, algorithm: 'mldsa87', valid: true, reason: 'Signature verifies with the enclosed mldsa87 key' },
    ]);
    assert.deepEqual((await sdpp.verifyOffline(text('other'), { sidecar })).map(o => [o.valid, o.reason]), [[false, 'Content digest mismatch']]);
    assert.deepEqual(await sdpp.verifyOffline(CONTENT), []);
    await assert.rejects(sdpp.verifyOffline(CONTENT, { sidecar: text(`${line}\r\n`) }), sdpp.FormatError);
    assert.throws(() => sdpp.parseSidecar(text(line)), sdpp.FormatError);

    const withSource = await sdpp.signDetached(CONTENT, 'example.com', 'k65', KEY65, { time: T, source: 'https://example.com/hello.txt' });
    const r65 = sdpp.parseRecord(sdpp.parseSidecar(withSource)[0]);
    assert.deepEqual([r65.algorithm, r65.source, r65.signature.length, r65.publicKey.length], ['mldsa65', 'https://example.com/hello.txt', 3309, 1952]);
    assert.equal((await sdpp.verifyOffline(CONTENT, { sidecar: withSource }))[0].reason, 'Signature verifies with the enclosed mldsa65 key');
    await assert.rejects(sdpp.signDetached(CONTENT, D, S, KEY87, { source: 'ftp://example.org/x' }), sdpp.FormatError);
    await assert.rejects(sdpp.signDetached(CONTENT, 'Example.org', S, KEY87), sdpp.FormatError);
    await assert.rejects(sdpp.signDetached(CONTENT, D, S, KEY87, { time: -1 }), TypeError);
  });

  test('co-signing keeps existing lines; at most 16 records', async () => {
    let sidecar = await sdpp.signDetached(CONTENT, D, S, KEY87, { time: T });
    for (let i = 1; i < 16; i++) sidecar = await sdpp.signDetached(CONTENT, 'example.com', `k${i}`, KEY65, { time: T, existingSidecar: sidecar });
    const lines = sdpp.parseSidecar(sidecar);
    assert.equal(lines.length, 16);
    assert.equal(sdpp.parseRecord(lines[0]).algorithm, 'mldsa87');
    await assert.rejects(sdpp.signDetached(CONTENT, D, 'k16', KEY65, { time: T, existingSidecar: sidecar }), sdpp.FormatError);
    const report = await sdpp.verify(CONTENT, { sidecar, lookupTxt: ownKeys(lines), fetchHttpsKey: noNetwork });
    assert.deepEqual(statuses(report), lines.map(() => 'Verified (DNSSEC)'));
    assert.equal(report.keyLookups, 16);
  });

  test('key record outcomes (the table of API.md section 4)', async () => {
    const sidecar = await sdpp.signDetached(CONTENT, D, S, KEY87, { time: T });
    const owner = `${S}._sdpp.${D}`;
    const revoked = sdpp.revocationTxtRecord();
    const otherKey = sdpp.dnsTxtRecord(sdpp.generateKey());
    const otherAlgorithm = LINE87.replace('a=mldsa87', 'a=mldsa65');
    const cases = [
      // DNS state, TXT strings, HTTPS body (null = fails), status, HTTPS contacted, reason substring
      ['secure', [LINE87], null, 'Verified (DNSSEC)', 0],
      ['secure', ['v=spf1 -all', LINE87, 'v=SDPP10; a=mldsa87; ph=', 'v=SDPP1x'], null, 'Verified (DNSSEC)', 0],
      // Anything beginning with `v=SDPP1` and then `;` or the end is a candidate, even when malformed.
      ['secure', [`${LINE87}x`, LINE87], null, 'Unable to verify', 0, 'ambiguous'],
      ['secure', ['v=SDPP1', LINE87], null, 'Unable to verify', 0, 'ambiguous'],
      ['secure', [`${LINE87}x`], null, 'Unable to verify', 0],
      ['insecure', [LINE87], `${HTTPS87}\n`, 'Verified (DNS + HTTPS)', 1],
      ['insecure', [LINE87], `${HTTPS87}\r\n`, 'Unable to verify', 1],
      ['insecure', [LINE87], HTTPS87, 'Unable to verify', 1],
      ['insecure', [LINE87], utf8(`${HTTPS87}\n`), 'Verified (DNS + HTTPS)', 1],
      ['insecure', [LINE87], `${HTTPS87}\n\n`, 'Unable to verify', 1],
      ['insecure', [LINE87], `${HTTPS87} \n`, 'Unable to verify', 1],
      ['insecure', [LINE87], LINE87, 'Unable to verify', 1, 'malformed'],
      ['insecure', [LINE87], HTTPS87.replace('example.org', 'sub.example.org') + '\n', 'Unable to verify', 1, 'domain mismatch'],
      ['insecure', [LINE87], HTTPS87.replace('key1', 'other') + '\n', 'Unable to verify', 1, 'selector mismatch'],
      ['insecure', [LINE87], `${otherKey}\n`, 'Unable to verify', 1],
      ['insecure', [LINE87], null, 'Unable to verify', 1],
      ['secure', [revoked], null, 'Revoked', 0],
      ['secure', [sdpp.revocationTxtRecord('mldsa65')], null, 'Revoked', 0],
      ['insecure', [revoked], `${revoked}\n`, 'Revoked', 0],
      ['insecure', [revoked], `${LINE87}\n`, 'Revoked', 0],
      ['insecure', [revoked], null, 'Revoked', 0],
      ['secure', [otherAlgorithm], null, 'Unable to verify', 0],
      ['secure', [otherKey], null, 'Unable to verify', 0],
      ['insecure', [otherKey], `${otherKey}\n`, 'Unable to verify', 0],
      ['secure', [], null, 'Unable to verify', 0],
      ['secure', [LINE87, LINE87], null, 'Unable to verify', 0],
      ['secure', [`${LINE87} `], null, 'Unable to verify', 0],
      ['indeterminate', [LINE87], `${LINE87}\n`, 'Unable to verify', 0],
      ['error', [LINE87], `${LINE87}\n`, 'Unable to verify', 0, 'DNS'],
    ];
    for (const [state, txt, body, status, contacted, reason] of cases) {
      const label = `${state} ${JSON.stringify(txt).slice(0, 50)} ${typeof body === 'string' ? JSON.stringify(body.slice(0, 30)) : body}`;
      let https = 0;
      const report = await sdpp.verify(CONTENT, {
        sidecar,
        witnesses: [],
        lookupProvider: name => {
          assert.equal(name, owner);
          if (state === 'error') throw new Error('resolver down');
          return { txt, state };
        },
        fetchHttpsKey: (domain, selector, ph) => {
          https++;
          assert.deepEqual([domain, selector, ph], [D, S, PH87]);
          if (body === null) throw new Error('unavailable');
          return body;
        },
      });
      const [r] = report.records;
      assert.equal(r.status, status, `${label}: ${r.reason}`);
      assert.deepEqual([report.keyLookups, report.httpsLookups, https], [1, contacted, contacted], label);
      if (reason) assert.ok(r.reason.includes(reason), `${label}: ${r.reason}`);
      assert.deepEqual([r.domain, r.selector, r.algorithm, r.time], [D, S, 'mldsa87', T]);
      assert.deepEqual(r.timeEvidence, {
        status: 'absent', tokens: 0, proofs: [], trustedTime: null, authority: null, renewedTime: null, renewedAuthority: null, renewBefore: null, warnings: [],
      });
    }
  });

  test('several records: results per record, deduplicated lookups', async () => {
    let sidecar = await sdpp.signDetached(CONTENT, D, S, KEY87, { time: T });
    sidecar = await sdpp.signDetached(CONTENT, D, S, KEY87, { time: T + 1, existingSidecar: sidecar });
    sidecar = await sdpp.signDetached(CONTENT, 'example.com', 'k65', KEY65, { time: T, existingSidecar: sidecar });
    const lines = sdpp.parseSidecar(sidecar);
    const flipped = lines[0].replace(/; b=(.)/, (_, c) => `; b=${c === 'A' ? 'B' : 'A'}`);
    const all = text([...lines, flipped].map(line => `${line}\n`).join(''));
    const report = await sdpp.verify(CONTENT, {
      sidecar: all,
      witnesses: [],
      lookupProvider: name => name === 'k65._sdpp.example.com' ? { txt: [LINE65], state: 'insecure' } : { txt: [LINE87], state: 'secure' },
      fetchHttpsKey: () => sdpp.httpsKeyFile(KEY65, 'example.com', 'k65'),
    });
    assert.deepEqual(report.records.map(r => [r.status, r.algorithm]), [
      ['Verified (DNSSEC)', 'mldsa87'], ['Verified (DNSSEC)', 'mldsa87'], ['Verified (DNS + HTTPS)', 'mldsa65'], ['Invalid', 'mldsa87'],
    ]);
    assert.deepEqual([report.binding, report.keyLookups, report.httpsLookups], ['detached', 2, 1]);
    assert.equal(sdpp.isVerified(report), false);
    report.records.pop();
    assert.equal(sdpp.isVerified(report), true);
  });

  test('local policy, unknown algorithms, future versions, unsigned files', async () => {
    const sidecar = await sdpp.signDetached(CONTENT, D, S, KEY87, { time: T });
    const refused = await sdpp.verify(CONTENT, { sidecar, algorithms: ['mldsa65'], lookupTxt: noNetwork, fetchHttpsKey: noNetwork });
    assert.equal(refused.records[0].status, 'Unable to verify');
    assert.match(refused.records[0].reason, /policy/);
    assert.equal(refused.keyLookups, 0);
    for (const algorithms of [['mldsa87'], ['mldsa65', 'mldsa87'], [], null]) {
      assert.equal((await sdpp.verify(CONTENT, { sidecar, algorithms, lookupTxt: secure87 })).records[0].status, 'Verified (DNSSEC)');
    }
    await assert.rejects(sdpp.verify(CONTENT, { sidecar, algorithms: ['mldsa44'], lookupTxt: noNetwork }));
    await assert.rejects(sdpp.verify(CONTENT, { sidecar, resolver: 'opendns', lookupTxt: noNetwork }));

    const [line] = sdpp.parseSidecar(sidecar);
    const unknown = line.replace('; a=mldsa87; ', '; a=slhdsa256s; ');
    assert.throws(() => sdpp.parseRecord(unknown),
      e => e instanceof sdpp.Unsupported && !(e instanceof sdpp.FormatError) && e.fields?.algorithm === 'slhdsa256s' && e.fields.domain === D);
    // A well-formed record with an algorithm this library does not implement (including the retired Ed25519 design)
    // is Unable to verify, without any lookup.
    for (const name of ['slhdsa256s', 'ed25519']) {
      const report = await sdpp.verify(CONTENT, { sidecar: text(`${line.replace('; a=mldsa87; ', `; a=${name}; `)}\n`), lookupTxt: noNetwork, fetchHttpsKey: noNetwork });
      const [r] = report.records;
      assert.deepEqual([r.status, r.algorithm, r.domain, r.selector, r.time, report.keyLookups], ['Unable to verify', name, D, S, T, 0]);
      const [offline] = await sdpp.verifyOffline(CONTENT, { sidecar: text(`${line.replace('; a=mldsa87; ', `; a=${name}; `)}\n`) });
      assert.deepEqual([offline.valid, offline.algorithm, offline.domain], [false, name, D]);
    }
    const future = await sdpp.verify(CONTENT, { sidecar: text('v=2; whatever comes next\n'), lookupTxt: noNetwork });
    assert.deepEqual([statuses(future), future.keyLookups], [['Unable to verify'], 0]);
    assert.throws(() => sdpp.parseRecord('v=2; whatever comes next'), sdpp.Unsupported);

    const unsigned = await sdpp.verify(CONTENT, { lookupTxt: noNetwork });
    assert.deepEqual([unsigned.binding, statuses(unsigned)], ['detached', ['Unsigned']]);
    assert.equal(sdpp.isVerified(unsigned), false);
    const malformed = await sdpp.verify(CONTENT, { sidecar: text('not a record\n'), lookupTxt: noNetwork });
    assert.deepEqual(malformed.records.map(r => [r.status, r.domain, r.algorithm]), [['Invalid', null, null]]);
  });

  test('redirectAllowed', () => {
    const url = (host, stem = sdpp.keyFileStem(PH87)) => `https://${host}/.well-known/sdpp/${stem}.json`;
    for (const status of [301, 302, 307, 308]) assert.equal(sdpp.redirectAllowed(D, 'key1', PH87, status, url('www.example.org')), true, String(status));
    assert.equal(sdpp.redirectAllowed('www.example.org', 'key1', PH87, 301, url('example.org')), true);
    assert.equal(sdpp.redirectAllowed(D, 'key1', PH87, 301, url('www.example.org:443')), true);
    assert.equal(sdpp.redirectAllowed(D, 'key1', PH87, 301, url('www.example.org').slice(6)), true);
    for (const [status, location] of [
      [303, url('www.example.org')], [300, url('www.example.org')], [200, url('www.example.org')],
      [301, url('www.example.org').replace('https:', 'http:')], [301, url('www.example.org', 'key2')], [301, url('cdn.example.org')],
      [301, url('www.example.org:8443')], [301, url('user@www.example.org')], [301, `${url('www.example.org')}?x=1`],
      [301, `${url('www.example.org')}#f`], [301, '/.well-known/sdpp/key1.txt'], [301, url('example.org')], [301, 'not a url'],
    ]) assert.equal(sdpp.redirectAllowed(D, 'key1', PH87, status, location), false, `${status} ${location}`);
    assert.equal(sdpp.redirectAllowed('www.example', 'key1', PH87, 301, url('example')), false);
  });

  test('fetchHttpsKey refuses names that are not public DNS hostnames', async () => {
    await assert.rejects(sdpp.fetchHttpsKey('printer.local', 'key1', PH87), sdpp.DiscoveryError);
    await assert.rejects(sdpp.fetchHttpsKey('Example.org', 'key1', PH87), sdpp.FormatError);
  });
});

describe('embedding', () => {
  test('all 16 formats: sign, detect, extract, strip, verify, co-sign, tamper', async () => {
    assert.deepEqual([...SAMPLES.keys()].sort(), [...sdpp.SUPPORTED_FORMATS].sort());
    const both = answers({ [`${S}._sdpp.${D}`]: [LINE87], 'k65._sdpp.example.com': [LINE65] });
    for (const [binding, { filename, data }] of SAMPLES) {
      const copy = new Uint8Array(data);
      assert.equal(sdpp.detectFormat(data, filename), binding);
      const unsignedFound = await sdpp.extractEmbedded(data, filename);
      assert.deepEqual([unsignedFound.format, unsignedFound.payload], [binding, null], binding);
      await assert.rejects(sdpp.stripEmbedded(data, filename), sdpp.FormatError, binding);
      const signed = await sdpp.signEmbedded(data, D, S, KEY87, { time: T, filename });
      same(data, copy, `${binding}: input unchanged`);
      assert.equal(sdpp.detectFormat(signed, filename), binding);
      const found = await sdpp.extractEmbedded(signed, filename);
      assert.equal(found.format, binding);
      same(found.content, unsignedFound.content, binding);
      same(await sdpp.stripEmbedded(signed, filename), unsignedFound.content, binding);
      assert.equal(sdpp.parseSidecar(found.payload).length, 1);
      const report = await sdpp.verify(signed, { filename, lookupTxt: secure87, fetchHttpsKey: noNetwork });
      assert.deepEqual([report.binding, statuses(report)], [binding, ['Verified (DNSSEC)']], binding);
      assert.equal((await sdpp.verifyOffline(signed, { filename }))[0].valid, true, binding);
      // The record is bound to the format: as a detached sidecar over C it does not verify.
      const asSidecar = await sdpp.verifyOffline(found.content, { sidecar: found.payload });
      assert.deepEqual(asSidecar.map(o => [o.valid, o.reason]), [[false, 'Signature does not match the enclosed key']], binding);
      const deterministic = await sdpp.signEmbedded(data, D, S, KEY87, { time: T, filename, deterministic: true });
      same(deterministic, await sdpp.signEmbedded(data, D, S, KEY87, { time: T, filename, deterministic: true }), binding);
      assert.equal(deterministic.length, signed.length, binding);

      const cosigned = await sdpp.signEmbedded(signed, 'example.com', 'k65', KEY65, { time: T, filename });
      const cosignedReport = await sdpp.verify(cosigned, { filename, lookupTxt: both, fetchHttpsKey: noNetwork });
      assert.deepEqual(cosignedReport.records.map(r => [r.status, r.algorithm]),
        [['Verified (DNSSEC)', 'mldsa87'], ['Verified (DNSSEC)', 'mldsa65']], binding);
      same(await sdpp.stripEmbedded(cosigned, filename), unsignedFound.content, binding);

      const flipped = new Uint8Array(signed);
      flipped[FLIP[binding](data, signed)] ^= 1;
      assert.deepEqual(statuses(await sdpp.verify(flipped, { filename, lookupTxt: secure87, fetchHttpsKey: noNetwork })), ['Invalid'], binding);
    }
  });

  test('JPEG payloads larger than one APP15 segment span consecutive segments', async () => {
    const { filename, data } = SAMPLES.get('jpeg');
    let file = data;
    for (let i = 1; i <= 7; i++) file = await sdpp.signEmbedded(file, D, `k${i}`, KEY87, { time: T, filename });
    const buffer = Buffer.from(file);
    const segments = [];
    for (let at = buffer.indexOf(Buffer.from([0xff, 0xef])); at !== -1; at = buffer.indexOf(Buffer.from([0xff, 0xef]), at + 2)) {
      if (buffer.subarray(at + 4, at + 9).equals(Buffer.from('SDPP\0', 'latin1'))) {
        segments.push({ at, length: buffer.readUInt16BE(at + 2), sequence: buffer[at + 9], count: buffer[at + 10] });
      }
    }
    assert.deepEqual(segments.map(s => [s.sequence, s.count]), [[1, 2], [2, 2]]);
    assert.equal(segments[0].length, 0xffff);
    assert.equal(segments[1].at, segments[0].at + 2 + segments[0].length);
    const found = await sdpp.extractEmbedded(file, filename);
    const lines = sdpp.parseSidecar(found.payload);
    assert.equal(lines.length, 7);
    assert.ok(found.payload.length > 65526);
    same(found.content, data);
    const report = await sdpp.verify(file, { filename, lookupTxt: ownKeys(lines), fetchHttpsKey: noNetwork });
    assert.deepEqual(statuses(report), lines.map(() => 'Verified (DNSSEC)'));
    // Removing the second segment leaves a count mismatch: Invalid.
    const truncated = Buffer.concat([buffer.subarray(0, segments[1].at), buffer.subarray(segments[1].at + 2 + segments[1].length)]);
    assert.deepEqual(statuses(await sdpp.verify(truncated, { filename, lookupTxt: noNetwork })), ['Invalid']);
  });

  test('Office: a ZIP comment over 65,535 octets is an error and signFile falls back to a sidecar', async () => {
    const { filename, data } = SAMPLES.get('docx');
    let file = data, error;
    for (let i = 1; i <= 16 && !error; i++) {
      try { file = await sdpp.signEmbedded(file, D, `k${i}`, KEY87, { time: T, filename }); } catch (e) { error = e; }
    }
    assert.ok(error instanceof sdpp.UnsupportedContainer, String(error));
    const embedded = sdpp.parseSidecar((await sdpp.extractEmbedded(file, filename)).payload);
    assert.equal(embedded.length, 6);
    const result = await sdpp.signFile(file, D, 'k7', KEY87, { time: T, filename });
    assert.deepEqual([result.mode, result.format], ['detached', null]);
    same(result.file, file);
    const report = await sdpp.verify(file, { sidecar: result.sidecar, lookupTxt: answers({ [`k7._sdpp.${D}`]: [LINE87] }) });
    assert.deepEqual(statuses(report), ['Verified (DNSSEC)']);
  });

  test('signFile: embedded when possible, otherwise detached; malformed blocks are Invalid', async () => {
    const plainText = text('plain text');
    assert.equal(await sdpp.extractEmbedded(plainText, 'notes.txt'), null);
    assert.equal(sdpp.detectFormat(plainText, 'notes.txt'), null);
    await assert.rejects(sdpp.stripEmbedded(plainText), sdpp.FormatError);
    await assert.rejects(sdpp.signEmbedded(plainText, D, S, KEY87), sdpp.UnsupportedContainer);
    const detached = await sdpp.signFile(plainText, D, S, KEY87, { time: T, filename: 'notes.txt' });
    assert.deepEqual([detached.mode, detached.format, str(detached.file)], ['detached', null, 'plain text']);
    assert.ok(sdpp.isVerified(await sdpp.verify(plainText, { sidecar: detached.sidecar, lookupTxt: secure87 })));
    const { filename, data } = SAMPLES.get('png');
    const embedded = await sdpp.signFile(data, D, S, KEY87, { time: T, filename });
    assert.deepEqual([embedded.mode, embedded.format, embedded.sidecar], ['embedded', 'png', null]);
    const forced = await sdpp.signFile(data, D, S, KEY87, { time: T, embed: false });
    assert.equal(forced.mode, 'detached');
    same(forced.file, data);
    const html = SAMPLES.get('html');
    const signedHtml = await sdpp.signEmbedded(html.data, D, S, KEY87, { time: T, filename: html.filename });
    const broken = Buffer.concat([Buffer.from(' '), signedHtml]);
    const report = await sdpp.verify(broken, { filename: html.filename, lookupTxt: noNetwork });
    assert.deepEqual([report.binding, report.records.map(r => [r.status, r.domain])], ['html', [['Invalid', null]]]);
  });

  test('signFolder', async () => {
    const png = SAMPLES.get('png').data;
    const root = mkdtempSync(join(dirname(fileURLToPath(import.meta.url)), '..', '.test-'));
    const warnings = [];
    const options = { time: T, warn: message => warnings.push(message) };
    try {
      mkdirSync(join(root, 'sub'));
      writeFileSync(join(root, 'sub', 'image.png'), png);
      writeFileSync(join(root, 'notes.txt'), 'hello');
      writeFileSync(join(root, '.hidden'), 'skip');
      const written = await sdpp.signFolder(root, D, S, KEY87, options);
      assert.deepEqual(written.map(p => basename(p)), ['notes.txt.sdpp', 'image.png']);
      assert.equal(statSync(join(root, 'notes.txt.sdpp')).mode, statSync(join(root, 'notes.txt')).mode);
      assert.deepEqual(await sdpp.signFolder(root, D, S, KEY87, options), []);
      assert.ok(sdpp.isVerified(await sdpp.verify(readFileSync(join(root, 'sub', 'image.png')), { lookupTxt: secure87 })));
      assert.ok(sdpp.isVerified(await sdpp.verify(text('hello'), { sidecar: readFileSync(join(root, 'notes.txt.sdpp')), lookupTxt: secure87 })));
      // A co-signer appends; a changed file is re-signed and its stale records dropped.
      assert.deepEqual((await sdpp.signFolder(root, 'example.com', 'k65', KEY65, options)).map(p => basename(p)), ['notes.txt.sdpp', 'image.png']);
      assert.equal(sdpp.parseSidecar(readFileSync(join(root, 'notes.txt.sdpp'))).length, 2);
      writeFileSync(join(root, 'notes.txt'), 'hello again');
      assert.deepEqual((await sdpp.signFolder(root, D, S, KEY87, options)).map(p => basename(p)), ['notes.txt.sdpp']);
      assert.equal(sdpp.parseSidecar(readFileSync(join(root, 'notes.txt.sdpp'))).length, 1);
      // embed: false signs supported formats with a sidecar too, but not files already carrying this signer's record.
      writeFileSync(join(root, 'second.png'), png);
      assert.deepEqual((await sdpp.signFolder(root, D, S, KEY87, { ...options, embed: false })).map(p => basename(p)),
        ['second.png.sdpp']);
      assert.deepEqual(warnings, []);
      await assert.rejects(sdpp.signFolder(join(root, 'missing'), D, S, KEY87, options));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('signFolder with co-signers (the mldsa87 vector key)', { skip: PENDING.vectors || PENDING.embedded }, () => {
  const key = () => ({ algorithm: 'mldsa87', seed: hex(REF.seed_hex) });
  const both = () => answers({ [REF.dns_owner]: [REF.dns_txt], 'k._sdpp.other.example': [REF.dns_txt] });
  const noWarning = message => assert.fail(`unexpected warning: ${message}`);
  const withFolder = async run => {
    const root = mkdtempSync(join(dirname(fileURLToPath(import.meta.url)), '..', '.test-'));
    try { await run(root); } finally { rmSync(root, { recursive: true, force: true }); }
  };

  test('T1 co-signer and T2 second run: another signer\'s sidecar keeps the PNG unchanged', () => withFolder(async root => {
    const png = SAMPLES.get('png').data;
    const image = join(root, 'image.png'), sidecar = `${image}.sdpp`;
    writeFileSync(image, png);
    writeFileSync(sidecar, await sdpp.signDetached(png, 'other.example', 'k', key(), { time: T }));
    const warnings = [];
    const options = { time: T, warn: message => warnings.push(message) };
    assert.deepEqual(await sdpp.signFolder(root, D, S, key(), options), [sidecar]);
    same(readFileSync(image), png, 'PNG unchanged');
    const lines = sdpp.parseSidecar(readFileSync(sidecar));
    assert.deepEqual(lines.map(line => sdpp.parseRecord(line).domain), ['other.example', D]);
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /image\.png\.sdpp holds other signers' signatures, which embedding would invalidate by changing the file; signing in image\.png\.sdpp instead$/);
    const report = await sdpp.verify(png, { sidecar: readFileSync(sidecar), lookupTxt: both() });
    assert.deepEqual(statuses(report), ['Verified (DNSSEC)', 'Verified (DNSSEC)']);
    assert.deepEqual(await sdpp.signFolder(root, D, S, key(), options), []);
    assert.equal(warnings.length, 1, 'the second run is silent');
  }));

  test('T3 embed=false: a PNG already carrying this signer\'s embedded record gets no sidecar', () => withFolder(async root => {
    const { filename, data } = SAMPLES.get('png');
    const image = join(root, 'image.png');
    writeFileSync(image, await sdpp.signEmbedded(data, D, S, key(), { time: T, filename }));
    assert.deepEqual(await sdpp.signFolder(root, D, S, key(), { time: T, embed: false, warn: noWarning }), []);
    assert.equal(existsSync(`${image}.sdpp`), false);
  }));

  test('T4 move: a sidecar holding only this signer\'s record is replaced by an embedded record', () => withFolder(async root => {
    const png = SAMPLES.get('png').data;
    const image = join(root, 'image.png'), sidecar = `${image}.sdpp`;
    writeFileSync(image, png);
    writeFileSync(sidecar, await sdpp.signDetached(png, D, S, key(), { time: T }));
    assert.deepEqual(await sdpp.signFolder(root, D, S, key(), { time: T, warn: noWarning }), [image]);
    assert.equal(existsSync(sidecar), false);
    const report = await sdpp.verify(readFileSync(image), { filename: 'image.png', lookupTxt: both() });
    assert.deepEqual([report.binding, statuses(report)], ['png', ['Verified (DNSSEC)']]);
  }));
});

describe('timestamp requests', () => {
  test('timestampRequest: v1, SHA-512 imprint, nonce, certReq; record selection and renewals', async () => {
    const first = await sdpp.signDetached(CONTENT, D, S, KEY87, { time: T });
    const sidecar = await sdpp.signDetached(CONTENT, 'example.com', 'k65', KEY65, { time: T, existingSidecar: first });
    const [line1, line2] = sdpp.parseSidecar(sidecar);
    const imprint = data => Buffer.concat([Buffer.from('304f300b06096086480165030402030440', 'hex'), sha512(data)]);
    const query = Buffer.from(await sdpp.timestampRequest(sidecar, { record: 'last' }));
    assert.equal(query[0], 0x30);
    assert.equal(query.subarray(2, 5).toString('hex'), '020101');
    assert.ok(query.includes(imprint(sdpp.parseRecord(line2).signature)));
    assert.equal(query.subarray(-3).toString('hex'), '0101ff');
    const nonce = query.subarray(2 + 3 + 81);
    assert.equal(nonce[0], 0x02);
    assert.ok(nonce[1] === 16 || (nonce[1] === 17 && nonce[2] === 0 && nonce[3] >= 0x80));
    const again = Buffer.from(await sdpp.timestampRequest(sidecar, { record: '1' }));
    assert.ok(again.includes(imprint(sdpp.parseRecord(line1).signature)));
    assert.notDeepEqual(again, Buffer.from(await sdpp.timestampRequest(sidecar)));
    await assert.rejects(sdpp.timestampRequest(sidecar, { record: 3 }));
    await assert.rejects(sdpp.timestampRequest(sidecar, { record: 0 }));
    await assert.rejects(sdpp.timestampRequest(sidecar, { renew: true }), /no timestamp to renew/);
    await assert.rejects(sdpp.timestampRequest(text(str(first).replace(`t=${T}`, `t=${T + 1}`))), /invalid signature/);
    const renewal = Buffer.from(await sdpp.timestampRequest(text(`${line1}; tst=AAECAw==\n`), { renew: true }));
    assert.ok(renewal.includes(imprint(Buffer.from([0, 1, 2, 3]))));
    await assert.rejects(sdpp.timestampRequest(text(`${line1}${'; tst=AAECAw=='.repeat(4)}\n`)), /already has 4 timestamps/);
    if (SAMPLES.has('png')) {
      const { filename, data } = SAMPLES.get('png');
      const signed = await sdpp.signEmbedded(data, D, S, KEY87, { time: T, filename });
      const embedded = Buffer.from(await sdpp.timestampRequest(signed, { filename }));
      const signature = sdpp.parseRecord(sdpp.parseSidecar((await sdpp.extractEmbedded(signed, filename)).payload)[0]).signature;
      assert.ok(embedded.includes(imprint(signature)));
      await assert.rejects(sdpp.timestampRequest(data, { filename }), sdpp.FormatError);
    }
  });

  test('fetchTimestamp and timestampAttach reject bad input before any exchange', async () => {
    await assert.rejects(sdpp.fetchTimestamp('ftp://example.org/tsa', new Uint8Array(1)), TypeError);
    const sidecar = await sdpp.signDetached(CONTENT, D, S, KEY87, { time: T });
    const request = await sdpp.timestampRequest(sidecar);
    await assert.rejects(sdpp.timestampAttach(sidecar, request, text('not a response'), 'public'), sdpp.EvidenceError);
    await assert.rejects(sdpp.timestampAttach(sidecar, text('not a request'), text('not a response'), 'public'), sdpp.EvidenceError);
    assert.ok(getHashes().includes('sha512'));
  });
});

// --- Fixture conformance (libraries/API.md "Conformance" 1–5) ----------------------------------------------------

describe('conformance 1: test vectors', { skip: PENDING.vectors }, () => {
  test('vectors: keys, key records, signing input, records', async () => {
    for (const v of V.vectors) {
      const key = { algorithm: v.algorithm, seed: hex(v.seed_hex) };
      const pub = b64(v.public_key_base64);
      same(sdpp.publicKey(key), pub, `${v.id}: public key from the seed`);
      const fromPem = await sdpp.loadPrivateKey(v.private_key_pem);
      assert.deepEqual([fromPem.algorithm, Buffer.from(fromPem.seed).toString('hex')], [v.algorithm, v.seed_hex], v.id);
      assert.equal(await sdpp.exportPrivateKey(key, v.domain, v.selector),
        `SDPP-Domain: ${v.domain}\nSDPP-Selector: ${v.selector}\n\n${v.private_key_pem}`, `${v.id}: seed-only PKCS#8`);
      assert.equal(sdpp.keyAlgorithm(pub), v.algorithm);
      assert.equal(sdpp.keyFingerprint(pub), v.key_fingerprint_base64, v.id);
      assert.equal(sdpp.dnsName(v.domain, v.selector), v.dns_owner.replace(/\.$/, ''), v.id);
      assert.equal(sdpp.dnsTxtRecord(pub), v.dns_txt, v.id);
      assert.equal(sdpp.httpsKeyUrl(v.domain, v.selector, v.key_fingerprint_base64), v.https_url, v.id);
      assert.equal(sdpp.httpsKeyFile(pub, v.domain, v.selector), v.https_body, v.id);
      assert.equal(sdpp.httpsKeyFile(pub, v.domain, v.selector, 1800000000), v.https_body.replace('}', ',"na":1800000000}'), v.id);
    assert.ok(Array.isArray(sdpp.DEFAULT_ROOT_ANCHORS) && sdpp.DEFAULT_ROOT_ANCHORS.length >= 2);
    assert.equal(typeof sdpp.archivalImprintInput, 'function');
      assert.equal(sdpp.inspectPublicFile(utf8(v.https_body)).url, v.https_url, v.id);
      const content = hex(v.content_hex);
      assert.equal(toB64(sha512(content)), v.content_hash_base64, v.id);
      const record = sdpp.parseRecord(v.record);
      assert.equal(Buffer.from(`SDPP1\0${v.binding}\0${record.unsigned}`, 'latin1').toString('hex'), v.signing_input_hex, v.id);
      assert.equal(toB64(record.signature), v.signature_base64, v.id);
      assert.deepEqual([record.algorithm, record.domain, record.selector, record.time, record.source],
        [v.algorithm, v.domain, v.selector, v.time, v.source], v.id);
      same(record.publicKey, pub, v.id);
      assert.equal(v.binding, 'detached', `${v.id}: only detached vectors are signed here`);
      const options = { time: v.time, source: v.source };
      assert.equal(unsignedPart(str(await sdpp.signDetached(content, v.domain, v.selector, key, options))), unsignedPart(v.record), v.id);
      assert.equal(str(await sdpp.signDetached(content, v.domain, v.selector, key, { ...options, deterministic: true })), `${v.record}\n`,
        `${v.id}: deterministic record`);
      const sidecar = text(`${v.record}\n`);
      assert.equal((await sdpp.verifyOffline(content, { sidecar }))[0].valid, true, v.id);
      const report = await sdpp.verify(content, { sidecar, lookupTxt: answers({ [sdpp.dnsName(v.domain, v.selector)]: [v.dns_txt] }), fetchHttpsKey: noNetwork });
      assert.deepEqual(report.records.map(r => [r.status, r.algorithm]), [['Verified (DNSSEC)', v.algorithm]], v.id);
    }
  });

  test('key files', async () => {
    for (const k of V.key_files) {
      const work = sdpp.loadPrivateKey(k.pem, k.passphrase ?? undefined);
      if (k.expect === 'load') {
        const key = await work;
        assert.deepEqual([key.algorithm, Buffer.from(key.seed).toString('hex')], [k.algorithm, k.seed_hex], `${k.id}: ${k.description}`);
      } else {
        await assert.rejects(work, e => e instanceof sdpp.KeyFileError || e instanceof sdpp.PassphraseError, `${k.id}: ${k.description}`);
      }
    }
  });

  test('labeled key files', async () => {
    assert.deepEqual([...new Set(KEY_FILES.cases.map(c => c.expect))], ['load', 'reject']);
    for (const c of KEY_FILES.cases) {
      const data = utf8(c.file), name = `${c.id}: ${c.description}`;
      if (c.expect === 'load') {
        assert.deepEqual(sdpp.keyFileLabel(data), { domain: c.domain, selector: c.selector, encrypted: c.encrypted }, name);
        const { domain, selector, key } = await sdpp.loadKeyFile(data, c.passphrase);
        assert.deepEqual([domain, selector, key.algorithm, Buffer.from(key.seed).toString('hex')],
          [c.domain, c.selector, c.algorithm, c.seed_hex], name);
      } else {
        const refused = e => e instanceof sdpp.KeyFileError && !(e instanceof sdpp.PassphraseError) && e.message.includes(c.error_contains);
        assert.throws(() => sdpp.keyFileLabel(data), refused, name);
        await assert.rejects(sdpp.loadKeyFile(data), refused, name);
      }
    }
  });

  test('version envelopes', async () => {
    const content = hex(REF.content_hex);
    for (const e of V.version_envelopes) {
      const report = await sdpp.verify(content, { sidecar: text(`${e.record}\n`), lookupTxt: noNetwork, fetchHttpsKey: noNetwork });
      assert.deepEqual(statuses(report), [e.expect], JSON.stringify(e.record));
      assert.throws(() => sdpp.parseRecord(e.record), e.expect === 'Unable to verify' ? sdpp.Unsupported : sdpp.FormatError, JSON.stringify(e.record));
    }
  });
});

describe('conformance 2: negative vectors', { skip: PENDING.negative }, () => {
  test('every case with the hooks', async () => {
    for (const c of NEGATIVE.cases) {
      const lookupTxt = name => {
        const answer = c.dns?.[name] ?? c.dns?.[`${name}.`];
        if (!answer) return { state: 'secure', txt: [] };
        if (answer.state === 'error') throw new Error('Simulated DNS failure');
        return { state: answer.state, txt: answer.txt };
      };
      const fetchHttpsKey = (domain, selector) => {
        const body = c.https?.[`${domain}/${selector}`];
        if (body == null) throw new Error('Simulated HTTPS failure');
        return utf8(body);
      };
      const g = c.generate;
      const sidecar = g ? text(`${g.tst_fill ? `${g.base_record}; tst=${'A'.repeat(g.tst_fill)}` : g.base_record}\n`.repeat(g.lines))
        : c.sidecar_base64 == null ? undefined : b64(c.sidecar_base64);
      const report = await sdpp.verify(b64(c.content_base64), {
        sidecar, filename: c.filename, lookupTxt, fetchHttpsKey, algorithms: c.algorithms, tsaRoots: null,
      });
      const label = `${c.id}: ${c.description} (${report.records[0]?.reason})`;
      assert.deepEqual(statuses(report), c.expect, label);
      if (c.expect_reason_contains !== undefined) assert.ok(report.records[0].reason.includes(c.expect_reason_contains), label);
      if (c.expect_key_lookups !== undefined) assert.equal(report.keyLookups, c.expect_key_lookups, label);
    }
  });
});

describe('conformance 3: DNS and HTTPS assurance', { skip: PENDING.dns }, () => {
  test('assurance cases', async () => {
    const vector = V.vectors.find(v => v.id === (typeof DNS.vector === 'string' ? DNS.vector : 'mldsa87-detached')) ?? REF;
    const owner = sdpp.dnsName(vector.domain, vector.selector);
    for (const c of DNS.cases) {
      const report = await sdpp.verify(c.content_hex === undefined ? hex(vector.content_hex) : hex(c.content_hex), {
        sidecar: text(`${vector.record}\n`),
        witnesses: [],
        lookupProvider: name => {
          assert.equal(name, owner);
          if (c.dns_state === 'error') throw new Error('Simulated DNS failure');
          return { state: c.dns_state, txt: c.dns_txt };
        },
        fetchHttpsKey: () => {
          if (c.https_body === null) throw new Error('Simulated HTTPS failure');
          return utf8(c.https_body);
        },
      });
      const [r] = report.records;
      const label = `${c.id}: ${c.description} (${r.reason})`;
      assert.equal(r.status, c.expect, label);
      if (c.expect_reason_contains !== undefined) assert.ok(r.reason.includes(c.expect_reason_contains), label);
      if (c.expect_key_lookups !== undefined) assert.equal(report.keyLookups, c.expect_key_lookups, label);
      if (c.expect_https_lookups !== undefined) assert.equal(report.httpsLookups, c.expect_https_lookups, label);
    }
  });

  test('redirect cases', () => {
    for (const r of DNS.redirect_cases) {
      assert.equal(sdpp.redirectAllowed(r.domain, r.selector, r.ph, r.status, r.location) ? 'follow' : 'reject', r.expect,
        `${r.domain}/${r.selector}: HTTP ${r.status} to ${r.location}`);
    }
  });
});

describe('conformance 4: timestamp example', { skip: PENDING.timestamp }, () => {
  const proof = p => ({
    time: p.time, authority: p.authority, token: p.token, renewal: p.renewal,
    anchorSha256: p.anchor_sha256, trustSource: p.trust_source, trustVersion: p.trust_version,
  });
  const evidence = e => ({
    proofs: e.proofs.map(proof),
    status: e.status, tokens: e.tokens, trustedTime: e.trusted_time, authority: e.authority, renewedTime: e.renewed_time,
    accuracyMs: e.accuracy_ms, renewedAuthority: e.renewed_authority, renewBefore: e.renew_before, warnings: e.warnings,
  });

  test('built-in and user-supplied trust of the same public token', async () => {
    const f = JSON.parse(readFileSync(new URL('../../../fixtures/sdpp-timestamp-trust-00.json', import.meta.url), 'utf8'));
    const run = async tsaRoots => (await sdpp.verify(hex(f.content_hex), {
      sidecar: text(f.record + '\n'), lookupTxt: ownKeys([f.record]), tsaRoots,
    })).records[0];
    const empty = await run(null);
    assert.equal(empty.status, 'Verified (DNSSEC)');
    assert.deepEqual(empty.timeEvidence.proofs, f.expected_without_anchors.proofs);
    assert.equal(empty.timeEvidence.trustedTime, null);
    assert.deepEqual((await run('public')).timeEvidence.proofs, [proof(f.expected_public)]);
    assert.deepEqual((await run(sdpp.PUBLIC_TSA_ROOTS_PEM)).timeEvidence.proofs, [proof(f.expected_custom)]);
  });

  test('verifyTimestamp: direct token, renewal, backdated renewal', async () => {
    const signature = sdpp.parseRecord(REF.record).signature;
    const direct = b64(STAMP.direct_token_base64);
    const validated = await sdpp.verifyTimestamp(direct, signature, STAMP.tsa_root_pem);
    assert.equal(validated.time, STAMP.direct_time);
    assert.equal(validated.anchorSha256, STAMP.expected_time_evidence.proofs[0].anchor_sha256);
    assert.equal(validated.trustSource, 'user-supplied');
    assert.equal(validated.trustVersion, null);
    assert.equal((await sdpp.verifyTimestamp(direct, signature, sdpp.loadTsaRoots(text(STAMP.tsa_root_pem)))).time, STAMP.direct_time);
    await assert.rejects(sdpp.verifyTimestamp(direct, signature, 'public'), sdpp.EvidenceError);
    assert.equal((await sdpp.verifyTimestamp(b64(STAMP.renewal_token_base64), direct, STAMP.tsa_root_pem)).time, STAMP.renewal_time);
    assert.equal((await sdpp.verifyTimestamp(b64(STAMP.backdated_renewal_token_base64), direct, STAMP.tsa_root_pem)).time,
      STAMP.backdated_renewal_time);
    await assert.rejects(sdpp.verifyTimestamp(b64(STAMP.renewal_token_base64), signature, STAMP.tsa_root_pem), sdpp.EvidenceError);
  });

  test('verify reports the expected time evidence', async () => {
    const content = hex(REF.content_hex);
    const lookupTxt = answers({ [sdpp.dnsName(REF.domain, REF.selector)]: [REF.dns_txt] });
    const run = async (record, tsaRoots) => (await sdpp.verify(content, { sidecar: text(`${record}\n`), tsaRoots, lookupTxt })).records[0];
    const main = await run(STAMP.record_with_tokens, text(STAMP.tsa_root_pem));
    assert.equal((await run(STAMP.record_with_joint_token, STAMP.tsa_root_pem)).timeEvidence.imprint, 'joint');
    assert.equal((await run(STAMP.record_with_tampered_token, STAMP.tsa_root_pem)).timeEvidence.status, 'untrusted');
    assert.equal(main.status, 'Verified (DNSSEC)');
    assert.deepEqual(main.timeEvidence, { ...evidence(STAMP.expected_time_evidence), imprint: 'bare' });
    const branched = (await run(`${STAMP.record_with_tokens}; tst=${STAMP.direct_token_base64}`, STAMP.tsa_root_pem)).timeEvidence;
    assert.deepEqual(branched.chains.map(c => [c.direct, c.renewed]), [
      [STAMP.direct_time, STAMP.renewal_time], [STAMP.direct_time, null],
    ]);
    const backdated = (await run(STAMP.record_with_backdated_renewal, STAMP.tsa_root_pem)).timeEvidence;
    const expected = evidence(STAMP.expected_backdated_time_evidence);
    assert.deepEqual(
      { ...backdated, warnings: backdated.warnings.length },
      { ...expected, imprint: 'bare', warnings: expected.warnings.length },
    );
    assert.equal((await run(STAMP.record_with_tokens, null)).timeEvidence.status, 'not checked');
    assert.equal((await run(STAMP.record_with_tokens, 'public')).timeEvidence.status, 'untrusted');
    if (STAMP.pq) {
      const pq = await run(STAMP.pq.record_with_token, STAMP.pq.tsa_root_pem);
      assert.equal(pq.timeEvidence.trustedTime, null);
      assert.notEqual(pq.timeEvidence.status, 'trusted');
      assert.ok(pq.timeEvidence.warnings.some(w => w.includes('unsupported token algorithm')), JSON.stringify(pq.timeEvidence.warnings));
      await assert.rejects(sdpp.verifyTimestamp(b64(STAMP.pq.token_base64), sdpp.parseRecord(STAMP.pq.record_with_token).signature,
        STAMP.pq.tsa_root_pem), /unsupported token algorithm/);
    }
  });
});

describe('conformance 5: embedded vectors', { skip: PENDING.embedded }, () => {
  test('default signing and embedded detection profiles', async () => {
    assert.ok(EMBEDDED.profiles.length);
    for (const c of EMBEDDED.profiles) {
      const data = b64(c.input_base64);
      assert.equal(sdpp.detectFormat(data, c.filename) ?? '', c.detect, c.id);
      const result = await sdpp.signFile(data, D, S, KEY87, { filename: c.filename });
      assert.equal(result.mode, c.mode, c.id);
      same(result.sidecar ? result.file : await sdpp.stripEmbedded(result.file, c.filename), data, c.id);
    }
  });

  test('every case', async () => {
    const keys = new Map(V.vectors.map(v => [v.public_key_base64, { algorithm: v.algorithm, seed: hex(v.seed_hex) }]));
    for (const c of EMBEDDED.cases) {
      const signed = b64(c.signed_base64);
      if (c.expect) {
        const report = await sdpp.verify(signed, { filename: c.filename, lookupTxt: noNetwork, fetchHttpsKey: noNetwork });
        assert.deepEqual([report.binding, statuses(report)], [c.binding, [c.expect]], `${c.id} (${report.records[0].reason})`);
        continue;
      }
      const unsigned = b64(c.unsigned_base64);
      const found = await sdpp.extractEmbedded(signed, c.filename);
      assert.equal(found.format, c.binding, c.id);
      same(found.content, unsigned, c.id);
      assert.equal(toB64(sha512(found.content)), c.content_sha512_base64, c.id);
      assert.deepEqual(sdpp.parseSidecar(found.payload), c.records, c.id);
      same(await sdpp.stripEmbedded(signed, c.filename), unsigned, c.id);
      assert.equal(sdpp.detectFormat(signed, c.filename), c.binding, c.id);
      assert.deepEqual((await sdpp.verifyOffline(signed, { filename: c.filename })).map(o => o.valid), c.records.map(() => true), c.id);
      const lookupTxt = EMBEDDED.dns_owner && EMBEDDED.dns_txt
        ? answers({ [EMBEDDED.dns_owner.replace(/\.$/, '')]: [EMBEDDED.dns_txt] })
        : ownKeys(c.records);
      const report = await sdpp.verify(signed, { filename: c.filename, lookupTxt, fetchHttpsKey: noNetwork });
      assert.deepEqual([report.binding, statuses(report)], [c.binding, c.records.map(() => 'Verified (DNSSEC)')], c.id);
      let file = unsigned;
      for (const line of c.records) {
        const r = sdpp.parseRecord(line);
        const key = keys.get(toB64(r.publicKey));
        assert.ok(key, `${c.id}: record key is a vector key`);
        file = await sdpp.signEmbedded(file, r.domain, r.selector, key, { time: r.time, source: r.source, filename: c.filename, deterministic: true });
      }
      same(file, signed, `${c.id}: deterministic re-signing`);
      const flipped = new Uint8Array(signed);
      flipped[FLIP[c.binding](unsigned, signed)] ^= 1;
      const tampered = await sdpp.verify(flipped, { filename: c.filename, lookupTxt, fetchHttpsKey: noNetwork });
      assert.ok(tampered.records.every(r => r.status === 'Invalid'), `${c.id}: ${statuses(tampered)}`);
    }
  });
});
