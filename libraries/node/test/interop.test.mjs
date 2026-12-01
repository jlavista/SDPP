// Conformance item 6: interoperability with the Python reference (python/sdpp and its CLI), both directions.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import * as sdpp from '../dist/index.js';
import { b64, EMBEDDED, KEY, NAMES, P, PYTHON, python, str, T, text } from './helpers.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const HELPER = join(HERE, 'python_helper.py');
const CLI = ['-c', "import sys; from sdpp.cli import main; sys.argv[0] = 'sdpp'; raise SystemExit(main())"];
const same = (a, b, message) => assert.equal(Buffer.compare(Buffer.from(a), Buffer.from(b)), 0, message);

describe('conformance 6: Python interoperability', { skip: PYTHON ? false : 'Python with python/sdpp not found (set SDPP_PYTHON)' }, () => {
  let dir;
  before(() => { dir = mkdtempSync(join(HERE, '..', '.test-interop-')); });
  after(() => rmSync(dir, { recursive: true, force: true }));

  const pyVerify = (files, dns, tsaRoot) => {
    const manifest = join(dir, `manifest-${Math.random().toString(36).slice(2)}.json`);
    writeFileSync(manifest, JSON.stringify({ files, dns, tsa_root: tsaRoot }));
    return JSON.parse(python([HELPER, 'verify', manifest]));
  };

  test('files signed by Node verify with Python; Python reads Node keys and strips Node files', () => {
    const key = sdpp.generateKey();
    const pem = join(dir, 'node.pem');
    writeFileSync(pem, sdpp.exportPrivateKey(key, 'node pass'));
    assert.equal(python([HELPER, 'key', pem, 'node pass']).trim(), Buffer.from(sdpp.publicKey(key)).toString('base64'));
    const dns = { 'n1._sdpp.example.net': sdpp.dnsTxtRecord(sdpp.publicKey(key)), 'key1._sdpp.example.org': P.dns_txt };
    return (async () => {
      const files = [];
      const notes = join(dir, 'notes.txt');
      writeFileSync(notes, 'signed by node');
      writeFileSync(`${notes}.sdpp`, sdpp.signDetached(text('signed by node'), 'example.net', 'n1', key, { source: 'https://example.net/notes.txt' }));
      files.push({ path: notes, sidecar: `${notes}.sdpp` });
      for (const c of EMBEDDED) {
        const filename = NAMES[c.binding] ?? `vector.${c.binding}`;
        const path = join(dir, `node-${filename}`);
        // Co-sign the published vector (example.org) with the Node key (example.net).
        writeFileSync(path, await sdpp.signEmbedded(b64(c.signed_base64), 'example.net', 'n1', key, { filename }));
        files.push({ path, filename });
      }
      const reports = pyVerify(files, dns);
      assert.equal(reports.length, files.length);
      assert.deepEqual(reports[0].records.map(r => r.status), ['Verified (DNSSEC)']);
      for (const [i, report] of reports.slice(1).entries()) {
        assert.equal(report.binding, EMBEDDED[i].binding);
        assert.deepEqual(report.records.map(r => [r.status, r.domain]),
          [['Verified (DNSSEC)', 'example.org'], ['Verified (DNSSEC)', 'example.net']], EMBEDDED[i].binding);
      }
      // `sdpp strip` (Python CLI) recovers exactly C from a Node-signed PDF.
      const pdf = EMBEDDED.find(c => c.binding === 'pdf');
      const stripped = join(dir, 'stripped.pdf');
      python([...CLI, 'strip', join(dir, 'node-vector.pdf'), '--out', stripped]);
      same(readFileSync(stripped), b64(pdf.unsigned_base64));
      // `sdpp sign` (Python CLI) with the Node-exported encrypted key; Node verifies the result.
      const target = join(dir, 'cli.txt');
      writeFileSync(target, 'signed by the python cli');
      python([...CLI, 'sign', target, '--key', pem, '--domain', 'example.net', '--selector', 'n1', '--passphrase-env', 'SDPP_PW',
        '--out', `${target}.sdpp`], { env: { SDPP_PW: 'node pass' } });
      const report = await sdpp.verify(readFileSync(target), {
        sidecar: readFileSync(`${target}.sdpp`), lookupTxt: name => ({ txt: [dns[name]], state: 'secure' }),
      });
      assert.ok(sdpp.isVerified(report));
    })();
  });

  test('files and keys from Python verify and re-sign byte-identically in Node', async () => {
    const out = JSON.parse(python([HELPER, 'sign', dir]));
    const key = sdpp.loadPrivateKey(readFileSync(join(dir, 'py.pem')), 'py pass');
    assert.equal(sdpp.dnsTxtRecord(sdpp.publicKey(key)), out.txt);
    const lookupTxt = name => ({ txt: name === 'py1._sdpp.example.com' ? [out.txt] : [], state: 'secure' });
    const [detached, ...embedded] = out.files;
    const report = await sdpp.verify(readFileSync(detached.path), { sidecar: readFileSync(detached.sidecar), lookupTxt });
    assert.ok(sdpp.isVerified(report));
    const line = sdpp.parseSidecar(readFileSync(detached.sidecar))[0];
    assert.equal(sdpp.parseRecord(line).source, 'https://example.com/py.txt');
    same(sdpp.signDetached(readFileSync(detached.path), 'example.com', 'py1', key, { time: T, source: 'https://example.com/py.txt' }),
      readFileSync(detached.sidecar));
    assert.equal(embedded.length, 16);
    for (const f of embedded) {
      const signed = readFileSync(f.path);
      const result = await sdpp.verify(signed, { lookupTxt, filename: f.filename });
      assert.deepEqual([result.binding, result.records.map(r => r.status)], [f.format, ['Verified (DNSSEC)']], f.format);
      same(await sdpp.signEmbedded(readFileSync(f.unsigned), 'example.com', 'py1', key, { time: T, filename: f.filename }), signed, f.format);
    }
  });

  test('timestamps: Node requests and attaches, a Python test TSA answers, Python verifies the time', async () => {
    const png = EMBEDDED.find(c => c.binding === 'png');
    const signedPng = await sdpp.signEmbedded(b64(png.signed_base64), 'example.net', 'n2', sdpp.generateKey(), { time: T });
    const sidecar = text(`${P.record}\n`);
    const targets = { 'sidecar.sdpp': sidecar, 'image.png': signedPng };
    const requests = [];
    for (const [name, data] of Object.entries(targets)) {
      const request = join(dir, `${name}.tsq`);
      writeFileSync(request, await sdpp.timestampRequest(data, { record: 'last', filename: name }));
      requests.push(request);
    }
    const root = python([HELPER, 'tsa', ...requests]);
    const attached = {};
    for (const [i, [name, data]] of Object.entries(targets).entries()) {
      const out = await sdpp.timestampAttach(data, readFileSync(requests[i]), readFileSync(`${requests[i]}.tsr`), root,
        { record: 'last', filename: name });
      attached[name] = out;
      writeFileSync(join(dir, `stamped-${name}`), out);
    }
    // The wrong roots reject the token.
    await assert.rejects(sdpp.timestampAttach(sidecar, readFileSync(requests[0]), readFileSync(`${requests[0]}.tsr`), 'public'),
      sdpp.EvidenceError);
    same(await sdpp.stripEmbedded(attached['image.png']), b64(png.unsigned_base64));
    const content = join(dir, 'content.bin');
    writeFileSync(content, Buffer.from(P.content_hex, 'hex'));
    const dns = { 'key1._sdpp.example.org': P.dns_txt };
    const reports = pyVerify([
      { path: content, sidecar: join(dir, 'stamped-sidecar.sdpp') },
      { path: join(dir, 'stamped-image.png') },
    ], dns, root);
    assert.equal(reports[0].records[0].status, 'Verified (DNSSEC)');
    assert.ok(reports[0].records[0].trusted_time > 0);
    assert.equal(reports[1].records.at(-1).trusted_time, reports[0].records[0].trusted_time);
    const nodeReport = await sdpp.verify(attached['image.png'], { tsaRoots: root, lookupTxt: name => ({ txt: dns[name] ? [dns[name]] : [], state: 'secure' }) });
    assert.equal(nodeReport.records.at(-1).timeEvidence.trustedTime, reports[0].records[0].trusted_time);
    assert.equal(str(attached['sidecar.sdpp']).split('; tst=').length, 2);
  });
});

// Sanity: the vector key used above is the published one.
test('vector key', () => assert.equal(Buffer.from(sdpp.publicKey(KEY)).toString('base64'), P.public_key_base64));
