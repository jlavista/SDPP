// Conformance item 7: interoperability with the Python implementation (python/sdpp 0.4.0-preview.10 and its CLI), both
// directions. Skipped until python/sdpp declares version 0.4.0-preview.10 (set SDPP_PYTHON to an interpreter with pyhanko).
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import * as sdpp from '../dist/index.js';
import { KEY65, KEY87, PYTHON_SKIP, python, same, SAMPLES, str, T, text, toB64, unsignedPart } from './helpers.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const HELPER = join(HERE, 'python_helper.py');
const CLI = ['-c', "import sys; from sdpp.cli import main; sys.argv[0] = 'sdpp'; raise SystemExit(main())"];
const SKIP = PYTHON_SKIP;
/** The test TSA's genTime (python/tests/tsa_helper.py GEN_TIME) and its signer certificate's notAfter. */
const GEN_TIME = 1795284060;
const LEAF_NOT_AFTER = Date.UTC(2026, 11, 15) / 1000;

describe('conformance 7: Python interoperability', { skip: SKIP }, () => {
  let dir;
  before(() => { dir = mkdtempSync(join(HERE, '..', '.test-interop-')); });
  after(() => rmSync(dir, { recursive: true, force: true }));

  const pyVerify = (files, dns, tsaRoot) => {
    const manifest = join(dir, `manifest-${Math.random().toString(36).slice(2)}.json`);
    writeFileSync(manifest, JSON.stringify({ files, dns, tsa_root: tsaRoot }));
    return JSON.parse(python([HELPER, 'verify', manifest]));
  };
  const table = dns => name => ({ txt: dns[name] ?? [], state: 'secure' });
  const NODE_DNS = { 'n87._sdpp.example.net': [sdpp.dnsTxtRecord(KEY87)], 'n65._sdpp.example.net': [sdpp.dnsTxtRecord(KEY65)] };

  test('Node keys and files work in Python', async () => {
    for (const [key, selector] of [[KEY87, 'n87'], [KEY65, 'n65']]) {
      const path = join(dir, `node-${key.algorithm}.pem`);
      writeFileSync(path, await sdpp.exportPrivateKey(key, 'example.net', selector, 'node pass'));
      assert.deepEqual(JSON.parse(python([HELPER, 'key', path, 'node pass'])),
        { domain: 'example.net', selector, algorithm: key.algorithm, public_key: toB64(sdpp.publicKey(key)) });
    }
    const files = [];
    const notes = join(dir, 'notes.txt');
    writeFileSync(notes, 'signed by node');
    let sidecar = await sdpp.signDetached(text('signed by node'), 'example.net', 'n87', KEY87, { source: 'https://example.net/notes.txt' });
    sidecar = await sdpp.signDetached(text('signed by node'), 'example.net', 'n65', KEY65, { existingSidecar: sidecar, deterministic: true });
    writeFileSync(`${notes}.sdpp`, sidecar);
    files.push({ path: notes, sidecar: `${notes}.sdpp` });
    for (const [binding, { filename, data }] of SAMPLES) {
      let signed = await sdpp.signEmbedded(data, 'example.net', 'n87', KEY87, { filename });
      signed = await sdpp.signEmbedded(signed, 'example.net', 'n65', KEY65, { filename, deterministic: true });
      const path = join(dir, `node-${filename}`);
      writeFileSync(path, signed);
      files.push({ path, filename, binding });
    }
    const reports = pyVerify(files, NODE_DNS);
    assert.equal(reports.length, files.length);
    for (const [i, report] of reports.entries()) {
      assert.equal(report.binding, files[i].binding ?? 'detached');
      assert.deepEqual(report.records.map(r => [r.status, r.algorithm, r.selector, r.time !== null]),
        [['Verified (DNSSEC)', 'mldsa87', 'n87', true], ['Verified (DNSSEC)', 'mldsa65', 'n65', true]], files[i].binding);
    }
    // `sdpp strip` (Python CLI) recovers exactly C from a Node-signed PDF.
    const pdf = SAMPLES.get('pdf');
    const stripped = join(dir, 'stripped.pdf');
    python([...CLI, 'strip', join(dir, `node-${pdf.filename}`), '--out', stripped]);
    same(readFileSync(stripped), pdf.data);
    // `sdpp sign` (Python CLI) with the Node-exported encrypted key; Node verifies the result.
    const target = join(dir, 'cli.txt');
    writeFileSync(target, 'signed by the python cli');
    python([...CLI, 'sign', target, '--key', join(dir, 'node-mldsa87.pem'), '--passphrase-env', 'SDPP_PW', '--no-timestamp'],
      { env: { SDPP_PW: 'node pass' } });
    const report = await sdpp.verify(readFileSync(target), { sidecar: readFileSync(`${target}.sdpp`), lookupTxt: table(NODE_DNS) });
    assert.ok(sdpp.isVerified(report), JSON.stringify(report.records));
  });

  test('Python keys and files work in Node; Node re-signs them identically up to b=', async () => {
    const out = JSON.parse(python([HELPER, 'sign', dir]));
    const files = await Promise.all(['py87', 'py65'].map(name => sdpp.loadKeyFile(readFileSync(join(dir, `${name}.pem`)), 'py pass')));
    assert.deepEqual(files.map(f => [f.domain, f.selector, f.key.algorithm]),
      [['example.com', 'py87', 'mldsa87'], ['example.com', 'py65', 'mldsa65']]);
    const [key87, key65] = files.map(f => f.key);
    assert.deepEqual([[sdpp.dnsTxtRecord(key87)], [sdpp.dnsTxtRecord(key65)]],
      [out.dns['py87._sdpp.example.com'], out.dns['py65._sdpp.example.com']]);
    const lookupTxt = table(out.dns);
    const [detached, ...embedded] = out.files;
    const content = readFileSync(detached.path);
    const sidecar = readFileSync(detached.sidecar);
    const report = await sdpp.verify(content, { sidecar, lookupTxt });
    assert.deepEqual(report.records.map(r => [r.status, r.algorithm]), [['Verified (DNSSEC)', 'mldsa87'], ['Verified (DNSSEC)', 'mldsa65']]);
    const lines = sdpp.parseSidecar(sidecar);
    assert.equal(sdpp.parseRecord(lines[0]).source, 'https://example.com/py.txt');
    // Python signs hedged only, so Node's records match up to b=.
    let again = await sdpp.signDetached(content, 'example.com', 'py87', key87, { time: T, source: 'https://example.com/py.txt' });
    again = await sdpp.signDetached(content, 'example.com', 'py65', key65, { time: T, existingSidecar: again });
    assert.deepEqual(sdpp.parseSidecar(again).map(unsignedPart), lines.map(unsignedPart));
    assert.equal(again.length, sidecar.length);
    assert.equal(embedded.length, 16);
    for (const f of embedded) {
      const signed = readFileSync(f.path);
      const unsigned = readFileSync(f.unsigned);
      const result = await sdpp.verify(signed, { lookupTxt, filename: f.filename });
      assert.deepEqual([result.binding, result.records.map(r => r.status)], [f.format, ['Verified (DNSSEC)']], f.format);
      const mine = await sdpp.signEmbedded(unsigned, 'example.com', 'py87', key87, { time: T, filename: f.filename });
      assert.equal(mine.length, signed.length, f.format);
      const [a, b] = [await sdpp.extractEmbedded(mine, f.filename), await sdpp.extractEmbedded(signed, f.filename)];
      same(a.content, b.content, f.format);
      assert.deepEqual(sdpp.parseSidecar(a.payload).map(unsignedPart), sdpp.parseSidecar(b.payload).map(unsignedPart), f.format);
      same(await sdpp.stripEmbedded(signed, f.filename), unsigned, f.format);
    }
  });

  test('timestamps: Node requests, attaches and renews; Python test TSAs answer; both report the same evidence', async () => {
    const tsa = (label, epoch, requests) => {
      const manifest = join(dir, `tsa-${label}.json`);
      writeFileSync(manifest, JSON.stringify({
        label: `SDPP TEST ONLY ${label}`, requests: requests.map(path => ({ request: path, response: `${path}.tsr`, epoch })),
      }));
      return python([HELPER, 'tsa', manifest]);
    };
    const content = text('timestamped by node');
    const png = SAMPLES.get('png');
    let signedPng = await sdpp.signEmbedded(png.data, 'example.net', 'n65', KEY65, { time: T, filename: png.filename });
    signedPng = await sdpp.signEmbedded(signedPng, 'example.net', 'n87', KEY87, { time: T, filename: png.filename });
    const targets = [
      { name: 'notes', data: await sdpp.signDetached(content, 'example.net', 'n87', KEY87, { time: T }), options: { record: 'last' } },
      { name: 'image', data: signedPng, options: { record: 'last', filename: png.filename } },
    ];
    // 1. Direct tokens from one test TSA.
    for (const t of targets) {
      t.request = join(dir, `${t.name}.tsq`);
      writeFileSync(t.request, await sdpp.timestampRequest(t.data, t.options));
    }
    const root1 = tsa('A', GEN_TIME, targets.map(t => t.request));
    await assert.rejects(sdpp.timestampAttach(targets[0].data, readFileSync(targets[0].request), readFileSync(`${targets[0].request}.tsr`),
      'public', targets[0].options), sdpp.EvidenceError);
    for (const t of targets) {
      t.stamped = await sdpp.timestampAttach(t.data, readFileSync(t.request), readFileSync(`${t.request}.tsr`), root1, t.options);
    }
    // 2. Renewals over those tokens from a second test TSA, an hour later.
    for (const t of targets) {
      t.renewal = join(dir, `${t.name}-renewal.tsq`);
      writeFileSync(t.renewal, await sdpp.timestampRequest(t.stamped, { ...t.options, renew: true }));
    }
    const root2 = tsa('B', GEN_TIME + 3600, targets.map(t => t.renewal));
    for (const t of targets) {
      t.renewed = await sdpp.timestampAttach(t.stamped, readFileSync(t.renewal), readFileSync(`${t.renewal}.tsr`), root2, t.options);
      writeFileSync(join(dir, `renewed-${t.name}`), t.renewed);
    }
    const [notes, image] = targets;
    assert.equal(str(notes.renewed).split('; tst=').length, 3);
    same(await sdpp.stripEmbedded(image.renewed, png.filename), png.data);
    const roots = `${root1}${root2}`;
    const lookupTxt = table(NODE_DNS);
    const nodeNotes = await sdpp.verify(content, { sidecar: notes.renewed, tsaRoots: roots, lookupTxt });
    const nodeImage = await sdpp.verify(image.renewed, { filename: png.filename, tsaRoots: roots, lookupTxt });
    const evidence = nodeNotes.records[0].timeEvidence;
    const { proofs, ...summary } = evidence;
    assert.deepEqual(proofs.map(p => p.anchorSha256),
      [root1, root2].map(pem => new X509Certificate(pem).fingerprint256.replaceAll(':', '').toLowerCase()));
    assert.deepEqual({ ...summary, authority: typeof evidence.authority, renewedAuthority: typeof evidence.renewedAuthority }, {
      status: 'trusted', tokens: 2, trustedTime: GEN_TIME, authority: 'string', renewedTime: GEN_TIME + 3600,
      renewedAuthority: 'string', renewBefore: LEAF_NOT_AFTER, accuracyMs: null, imprint: 'bare', warnings: [],
    });
    assert.match(evidence.authority, /SDPP TEST ONLY A/);
    assert.match(evidence.renewedAuthority, /SDPP TEST ONLY B/);
    assert.deepEqual(nodeImage.records.map(r => [r.status, r.timeEvidence.tokens]), [['Verified (DNSSEC)', 0], ['Verified (DNSSEC)', 2]]);
    assert.deepEqual(nodeImage.records[1].timeEvidence, evidence);
    // Without the second root the renewal does not pass; the direct token still does.
    const partial = (await sdpp.verify(content, { sidecar: notes.renewed, tsaRoots: root1, lookupTxt })).records[0].timeEvidence;
    assert.deepEqual([partial.status, partial.trustedTime, partial.renewedTime], ['trusted', GEN_TIME, null]);
    const reports = pyVerify([
      { path: join(dir, 'content.txt'), sidecar: join(dir, 'renewed-notes') },
      { path: join(dir, 'renewed-image'), filename: png.filename },
    ].map((f, i) => (i === 0 && writeFileSync(f.path, content), f)), NODE_DNS, roots);
    const snake = e => ({
      proofs: e.proofs.map(p => ({ token: p.token, renewal: p.renewal, time: p.time, authority: p.authority,
        anchor_sha256: p.anchorSha256, trust_source: p.trustSource, trust_version: p.trustVersion })),
      status: e.status, tokens: e.tokens, trusted_time: e.trustedTime, authority: e.authority, renewed_time: e.renewedTime,
      renewed_authority: e.renewedAuthority, renew_before: e.renewBefore, warnings: e.warnings,
    });
    assert.deepEqual(reports[0].records.map(r => r.status), ['Verified (DNSSEC)']);
    assert.deepEqual(reports[0].records[0].time_evidence, snake(evidence));
    assert.deepEqual(reports[1].records.map(r => r.time_evidence), nodeImage.records.map(r => snake(r.timeEvidence)));
  });
});
