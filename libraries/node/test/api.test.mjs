// Conformance items 1–5 of libraries/API.md plus keys, signing, inspection and sign-folder behavior.
import assert from 'node:assert/strict';
import { createPrivateKey, generateKeyPairSync } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, test } from 'node:test';
import * as sdpp from '../dist/index.js';
import {
  b64, BOUNDARIES, CONTENT, DNS_CASES, EMBEDDED, FLIP, hex, KEY, NAMES, noNetwork, P, SECURE, secure, SIDECAR, STAMP, str, T, text, V,
} from './helpers.mjs';

const same = (a, b) => assert.equal(Buffer.compare(Buffer.from(a), Buffer.from(b)), 0);

describe('constants', () => {
  test('formats, resolvers, statuses, roots', () => {
    assert.equal(sdpp.VERSION, '0.1.0');
    assert.deepEqual([...sdpp.SUPPORTED_FORMATS], EMBEDDED.map(c => c.binding));
    assert.deepEqual({ ...sdpp.RESOLVERS }, {
      cloudflare: 'https://cloudflare-dns.com/dns-query', google: 'https://dns.google/dns-query', quad9: 'https://dns.quad9.net/dns-query',
    });
    assert.deepEqual([...sdpp.STATUSES], ['Verified (DNSSEC)', 'Verified (DNS + HTTPS)', 'Invalid', 'Revoked', 'Unable to verify', 'Unsigned']);
    assert.equal(sdpp.loadTsaRoots(sdpp.PUBLIC_TSA_ROOTS_PEM).count, 16);
  });
});

describe('keys', () => {
  test('key formats and DNS helpers', () => {
    const pub = sdpp.publicKey(KEY);
    assert.equal(Buffer.from(pub).toString('base64'), P.public_key_base64);
    assert.equal(sdpp.dnsName('example.org', 'key1') + '.', P.dns_owner);
    assert.equal(sdpp.dnsTxtRecord(pub), P.dns_txt);
    assert.equal(sdpp.revocationTxtRecord(), 'v=SDPP1; k=ed25519; p=');
    assert.equal(sdpp.httpsKeyUrl('example.org', 'key1'), P.https_url);
    assert.equal(sdpp.httpsKeyFile(pub), P.https_body);
    for (const [domain, selector] of [['example', 'key1'], ['Example.org', 'key1'], ['example.123', 'k'], ['example.org', '_k']]) {
      assert.throws(() => sdpp.dnsName(domain, selector), sdpp.FormatError);
    }
    const plain = sdpp.exportPrivateKey(KEY);
    assert.match(plain, /^-----BEGIN PRIVATE KEY-----/);
    same(sdpp.publicKey(sdpp.loadPrivateKey(plain)), pub);
    const locked = sdpp.exportPrivateKey(KEY, 'correct horse');
    assert.match(locked, /^-----BEGIN ENCRYPTED PRIVATE KEY-----\n/);
    same(sdpp.publicKey(sdpp.loadPrivateKey(text(locked), 'correct horse')), pub);
    // OpenSSL (node:crypto) reads it too.
    const reread = createPrivateKey({ key: locked, format: 'pem', passphrase: 'correct horse' });
    same(sdpp.publicKey(reread), pub);
    for (const passphrase of [undefined, 'wrong']) assert.throws(() => sdpp.loadPrivateKey(locked, passphrase));
    // Older/other PBES2 profiles (OpenSSL default AES-256-CBC with HMAC-SHA256) load as well.
    const openssl = KEY.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-128-cbc', passphrase: 'pw' });
    same(sdpp.publicKey(sdpp.loadPrivateKey(openssl, 'pw')), pub);
    const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' });
    assert.throws(() => sdpp.loadPrivateKey(ec));
    assert.equal(sdpp.publicKey(sdpp.generateKey()).length, 32);
  });

  test('encrypted export uses PBKDF2-HMAC-SHA256 with 600,000 iterations and AES-256-CBC', () => {
    const der = Buffer.from(sdpp.exportPrivateKey(KEY, 'pw').replace(/-----[^-]+-----|\s/g, ''), 'base64');
    const hexText = der.toString('hex');
    assert.ok(hexText.includes('06092a864886f70d01050d')); // PBES2
    assert.ok(hexText.includes('06092a864886f70d01050c')); // PBKDF2
    assert.ok(hexText.includes('02030927c0')); // INTEGER 600000
    assert.ok(hexText.includes('06082a864886f70d0209')); // HMAC-SHA256
    assert.ok(hexText.includes('060960864801650304012a')); // AES-256-CBC
  });
});

describe('conformance 1–2: test vectors and strict Ed25519', () => {
  test('positive vector and strict Ed25519 negatives', async () => {
    same(sdpp.signDetached(CONTENT, 'example.org', 'key1', KEY, { time: T }), SIDECAR);
    const record = sdpp.parseRecord(P.record);
    assert.deepEqual([record.domain, record.selector, record.time, record.source, record.timestampTokens],
      ['example.org', 'key1', T, null, []]);
    assert.equal(Buffer.from(record.signature).toString('base64'), P.signature_base64);
    assert.equal(Buffer.from(record.unsigned).toString('hex'),
      P.signature_input_hex.slice(Buffer.from('SDPP1\0detached\0').toString('hex').length));
    assert.equal((await sdpp.verifyOffline(CONTENT, { sidecar: SIDECAR }))[0].valid, true);
    for (const t of V.strict_ed25519_negative_tests) {
      assert.equal(sdpp.strictVerify(b64(t.public_key_base64), b64(t.signature_base64), hex(t.message_hex)), false, t.id);
    }
  });

  test('ed25519-boundaries.json', () => {
    for (const t of BOUNDARIES) {
      assert.equal(sdpp.strictVerify(hex(t.key), hex(t.sig), text(t.msg)), t.accept, t.name);
    }
  });

  test('version envelopes', async () => {
    for (const c of V.version_envelopes) {
      assert.throws(() => sdpp.parseRecord(c.record), c.expected === 'Unable to verify' ? sdpp.Unsupported : sdpp.FormatError, c.record);
      const report = await sdpp.verify(CONTENT, { sidecar: text(c.record + '\n'), lookupTxt: noNetwork, fetchHttpsKey: noNetwork });
      assert.equal(report.records[0].status, c.expected, c.record);
    }
  });

  test('protocol negative cases', async () => {
    const status = async (content, sidecar, resolve = secure, extra = {}) =>
      (await sdpp.verify(content, { sidecar, lookupTxt: resolve, fetchHttpsKey: noNetwork, ...extra })).records[0];
    assert.equal((await status(text(str(CONTENT) + 'x'), SIDECAR, noNetwork)).status, 'Invalid');
    const moved = text(str(SIDECAR).replace('t=1795284000', 't=1795284001'));
    assert.equal((await status(CONTENT, moved, noNetwork)).reason, 'Signature does not match the enclosed key');
    const noncanonical = text(str(SIDECAR).replace('p=A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=', 'p=A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbh='));
    assert.equal((await status(CONTENT, noncanonical, noNetwork)).status, 'Invalid');
    assert.equal((await status(CONTENT, SIDECAR, () => ({ txt: [], state: 'secure' }))).status, 'Unable to verify');
    assert.equal((await status(CONTENT, SIDECAR, () => ({ txt: [sdpp.revocationTxtRecord()], state: 'insecure' }))).status, 'Revoked');
    const stamped = text(`${P.record}; tst=${STAMP.token_base64}\n`);
    const result = await status(CONTENT, stamped, secure, { tsaRoots: 'public' });
    assert.deepEqual([result.status, result.timeEvidence.status], ['Verified (DNSSEC)', 'untrusted']);
    assert.equal((await sdpp.verify(CONTENT)).records[0].status, 'Unsigned');
    assert.equal(sdpp.isVerified(await sdpp.verify(CONTENT)), false);
    // A detached record moved into a PDF block does not verify with the pdf binding.
    const pdf = EMBEDDED.find(c => c.binding === 'pdf');
    const detached = str(sdpp.signDetached(b64(pdf.unsigned_base64), 'example.org', 'key1', KEY, { time: T })).slice(0, -1);
    const forged = text(str(b64(pdf.signed_base64)).replace(pdf.record, detached));
    assert.notEqual(str(forged), str(b64(pdf.signed_base64)));
    assert.equal((await status(forged, undefined, noNetwork)).reason, 'Signature does not match the enclosed key');
    // A misplaced block is Invalid, not Unsigned.
    const html = EMBEDDED.find(c => c.binding === 'html');
    const broken = text(str(b64(html.signed_base64)) + '<p>after</p>\n');
    assert.equal((await status(broken, undefined, noNetwork, { filename: 'page.html' })).status, 'Invalid');
  });
});

describe('conformance 3: DNS assurance cases', () => {
  test('every case with the hooks', async () => {
    const other = sdpp.publicKey(sdpp.loadPrivateKey(new Uint8Array(32).fill(1)));
    for (const c of DNS_CASES) {
      const lookupTxt = () => {
        if (c.resolver_trusted === false || c.transport === 'https-authentication-failed' ||
            ['bogus', 'resolver-error'].includes(c.dnssec_status)) throw new sdpp.DiscoveryError('Simulated discovery failure');
        const txt = {
          different: [sdpp.dnsTxtRecord(other)], 'p=': [sdpp.revocationTxtRecord()], 'invalid-base64': ['v=SDPP1; k=ed25519; p=!'],
          missing: [], 'two-sdpp-candidates': [...SECURE.txt, ...SECURE.txt],
        }[c.key_record] ?? SECURE.txt;
        return { txt, state: ['secure', 'insecure'].includes(c.dnssec_status) ? c.dnssec_status : 'indeterminate' };
      };
      const fetchHttpsKey = async () => {
        assert.ok('https_key' in c, `${c.id}: unexpected publisher contact`);
        if (c.https_key === 'unavailable') throw new sdpp.DiscoveryError('Simulated HTTPS failure');
        return c.https_key === 'match' ? sdpp.publicKey(KEY) : other;
      };
      const content = c.digest === 'mismatch' ? text(str(CONTENT) + '!') : CONTENT;
      const report = await sdpp.verify(content, { sidecar: SIDECAR, lookupTxt, fetchHttpsKey });
      assert.equal(report.records[0].status, c.expect.split(';')[0], c.id);
      if (c.digest === 'mismatch') assert.equal(report.keyLookups, 0, c.id);
    }
  });
});

describe('conformance 4: timestamp example', () => {
  test('verifyTimestamp with and without the test root', async () => {
    const token = b64(STAMP.token_base64), signature = b64(P.signature_base64);
    const proof = await sdpp.verifyTimestamp(token, signature, STAMP.tsa_root_pem);
    assert.equal(proof.time, STAMP.trusted_time);
    assert.match(proof.authority, /SDPP TEST ONLY/);
    await assert.rejects(sdpp.verifyTimestamp(token, signature, 'public'), sdpp.EvidenceError);
    assert.throws(() => sdpp.loadTsaRoots(''));
    const stamped = text(`${P.record}; tst=${STAMP.token_base64}\n`);
    const report = await sdpp.verify(CONTENT, { sidecar: stamped, tsaRoots: text(STAMP.tsa_root_pem), lookupTxt: secure });
    const evidence = report.records[0].timeEvidence;
    assert.deepEqual([evidence.status, evidence.trustedTime], ['trusted', STAMP.trusted_time]);
    assert.deepEqual(sdpp.parseRecord(stamped.subarray(0, -1)).timestampTokens, [STAMP.token_base64]);
  });

  test('timestampRequest checks the selected record and encodes a v1 request', async () => {
    const query = Buffer.from(await sdpp.timestampRequest(SIDECAR, { record: 'last' }));
    assert.equal(query[0], 0x30);
    assert.ok(query.includes(Buffer.from('0609608648016503040201', 'hex'))); // SHA-256 imprint
    assert.ok(query.subarray(-3).equals(Buffer.from('0101ff', 'hex'))); // certReq TRUE
    await assert.rejects(sdpp.timestampRequest(text(str(SIDECAR).replace('t=1795284000', 't=1795284001'))));
    await assert.rejects(sdpp.timestampRequest(SIDECAR, { record: 2 }));
  });
});

describe('conformance 5: embedded vectors', () => {
  test('all 16 formats', async () => {
    for (const c of EMBEDDED) {
      const unsigned = b64(c.unsigned_base64), signed = b64(c.signed_base64), filename = NAMES[c.binding];
      const found = await sdpp.extractEmbedded(signed);
      assert.equal(found.format, c.binding);
      same(found.content, unsigned);
      same(found.payload, text(c.record + '\n'));
      assert.equal(sdpp.detectFormat(signed), c.binding);
      same(await sdpp.stripEmbedded(signed), unsigned);
      const report = await sdpp.verify(signed, { lookupTxt: secure });
      assert.deepEqual([report.binding, report.records[0].status], [c.binding, 'Verified (DNSSEC)'], c.binding);
      assert.equal((await sdpp.verifyOffline(signed))[0].valid, true, c.binding);
      same(await sdpp.signEmbedded(unsigned, 'example.org', 'key1', KEY, { time: T, filename }), signed);
      const result = await sdpp.signFile(unsigned, 'example.org', 'key1', KEY, { time: T, filename });
      assert.deepEqual([result.mode, result.format, result.sidecar], ['embedded', c.binding, null], c.binding);
      same(result.file, signed);
      const flipped = new Uint8Array(signed);
      flipped[FLIP[c.binding](unsigned, signed)] ^= 0x01;
      assert.equal((await sdpp.verify(flipped, { lookupTxt: secure })).records[0].status, 'Invalid', c.binding);
    }
  });

  test('signFile falls back to a sidecar; co-signing and source', async () => {
    const plainText = text('plain text');
    assert.equal(await sdpp.extractEmbedded(plainText), null);
    assert.equal(sdpp.detectFormat(plainText, 'notes.txt'), null);
    await assert.rejects(sdpp.stripEmbedded(plainText), sdpp.FormatError);
    const result = await sdpp.signFile(plainText, 'example.org', 'key1', KEY, { time: T });
    assert.deepEqual([result.mode, result.format, str(result.file)], ['detached', null, 'plain text']);
    assert.equal((await sdpp.verifyOffline(result.file, { sidecar: result.sidecar }))[0].valid, true);
    const cosigned = sdpp.signDetached(plainText, 'example.com', 'k2', sdpp.generateKey(),
      { existingSidecar: result.sidecar, source: 'https://example.com/notes.txt' });
    const lines = sdpp.parseSidecar(cosigned);
    assert.equal(lines.length, 2);
    assert.equal(sdpp.parseRecord(lines[1]).source, 'https://example.com/notes.txt');
    assert.throws(() => sdpp.signDetached(plainText, 'example.org', 'key1', KEY, { source: 'ftp://example.org/x' }), sdpp.FormatError);
    assert.throws(() => sdpp.parseSidecar(text('no final newline')), sdpp.FormatError);
    const png = b64(EMBEDDED.find(c => c.binding === 'png').unsigned_base64);
    assert.equal((await sdpp.signFile(png, 'example.org', 'key1', KEY, { embed: false, time: T })).mode, 'detached');
    await assert.rejects(sdpp.signEmbedded(plainText, 'example.org', 'key1', KEY), sdpp.UnsupportedContainer);
  });

  test('signFolder', async () => {
    const png = b64(EMBEDDED.find(c => c.binding === 'png').unsigned_base64);
    const root = mkdtempSync(join(dirname(fileURLToPath(import.meta.url)), '..', '.test-'));
    try {
      mkdirSync(join(root, 'sub'));
      writeFileSync(join(root, 'sub', 'image.png'), png);
      writeFileSync(join(root, 'notes.txt'), 'hello');
      writeFileSync(join(root, '.hidden'), 'skip');
      const written = await sdpp.signFolder(root, 'example.org', 'key1', KEY);
      assert.deepEqual(written.map(p => basename(p)).sort(), ['image.png', 'notes.txt.sdpp']);
      assert.deepEqual(await sdpp.signFolder(root, 'example.org', 'key1', KEY), []);
      assert.ok(sdpp.isVerified(await sdpp.verify(readFileSync(join(root, 'sub', 'image.png')), { lookupTxt: secure })));
      assert.ok(sdpp.isVerified(await sdpp.verify(text('hello'), { sidecar: readFileSync(join(root, 'notes.txt.sdpp')), lookupTxt: secure })));
      // A changed file is re-signed and its stale record dropped.
      writeFileSync(join(root, 'notes.txt'), 'hello again');
      assert.deepEqual((await sdpp.signFolder(root, 'example.org', 'key1', KEY)).map(p => basename(p)), ['notes.txt.sdpp']);
      assert.equal(sdpp.parseSidecar(readFileSync(join(root, 'notes.txt.sdpp'))).length, 1);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
