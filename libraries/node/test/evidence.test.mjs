import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import * as sdpp from '../dist/index.js';
import { ROOT, SAMPLES, T, KEY65, KEY87, answers, hex, text } from './helpers.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(ROOT, 'fixtures', 'sdpp-evidence-vectors-00.json');
const VECTORS = JSON.parse(readFileSync(FIXTURE, 'utf8'));
if (!SAMPLES.has('png')) throw new Error('fixtures/sdpp-embedded-vectors-00.json provides no PNG sample');

/** verify() of one detached record with DNSSEC-secure key records from `records` and no publisher HTTPS access. */
async function verifyStatus(line, records, contentHex, tsaRoots = null) {
  const txt = Object.fromEntries(records.map(item => [item.name, item.txt]));
  const fetched = [];
  const report = await sdpp.verify(hex(contentHex), {
    sidecar: text(`${line}\n`),
    lookupTxt: name => ({ txt: Object.hasOwn(txt, name) ? [txt[name]] : [], state: 'secure' }),
    fetchHttpsKey: (_domain, selector) => {
      fetched.push(selector);
      throw new sdpp.DiscoveryError('no HTTPS in these vectors');
    },
    tsaRoots,
  });
  assert.deepEqual(fetched, []);
  assert.equal(report.records.length, 1);
  return report.records[0];
}

describe('evidence and retirement vectors', () => {
  for (const item of VECTORS.evidence_tail.cases) {
    test(`evidence tail: ${item.id}`, async () => {
      const section = VECTORS.evidence_tail;
      const line = section.base_record + item.tail;
      if (item.expect === 'parse') assert.deepEqual(sdpp.parseRecord(line).evidence, item.evidence);
      else assert.throws(() => sdpp.parseRecord(line), sdpp.FormatError);
      assert.equal((await verifyStatus(line, section.dns, section.content_hex)).status, item.expect_status);
    });
  }

  for (const item of VECTORS.key_record_cutoff.cases) {
    test(`key record cutoff: ${item.id}`, async () => {
      const section = VECTORS.key_record_cutoff;
      const record = item.tokens ? section.record_with_tokens : section.record_without_tokens;
      const result = await verifyStatus(record, [{ name: section.dns_owner, txt: item.dns_txt }], section.content_hex,
        item.tsa_roots ? section.tsa_root_pem : null);
      assert.equal(result.status, item.expect);
      if (item.expect_reason_contains) assert.ok(result.reason.includes(item.expect_reason_contains), result.reason);
    });
  }
});

describe('witnessPointers on signEmbedded, signFile and signFolder', () => {
  const D = 'example.org', S = 'key3';
  const pointer = 'ia:20261121120000';
  const evidence = line => sdpp.parseRecord(line).evidence;
  const BAD = ['AAAA', '', 'perma:abc', 'ia:123'];

  async function embeddedLines(file, filename) {
    const found = await sdpp.extractEmbedded(file, filename);
    assert.ok(found?.payload, `${filename} carries an embedded payload`);
    return sdpp.parseSidecar(found.payload);
  }

  test('signEmbedded and signFile (embedded and detached) append wit right after b=', async () => {
    const { filename, data } = SAMPLES.get('png');
    const options = { time: T, filename, witnessPointers: [pointer] };
    const embedded = await sdpp.signEmbedded(data, D, S, KEY65, options);
    const [line] = await embeddedLines(embedded, filename);
    assert.deepEqual(evidence(line), [['wit', pointer]]);
    const { records: [result] } = await sdpp.verify(embedded,
      { filename, lookupTxt: answers({ [`${S}._sdpp.${D}`]: [sdpp.dnsTxtRecord(sdpp.publicKey(KEY65))] }), fetchHttpsKey: () => { throw new Error('no HTTPS'); } });
    assert.equal(result.status, 'Verified (DNSSEC)');

    const signedFile = await sdpp.signFile(data, D, S, KEY65, options);
    assert.equal(signedFile.mode, 'embedded');
    assert.deepEqual(evidence((await embeddedLines(signedFile.file, filename))[0]), [['wit', pointer]]);

    for (const fileOptions of [{ ...options, filename: 'notes.bin' }, { ...options, embed: false }]) {
      const detached = await sdpp.signFile(text('plain bytes'), D, S, KEY65, fileOptions);
      assert.equal(detached.mode, 'detached');
      assert.deepEqual(evidence(sdpp.parseSidecar(detached.sidecar)[0]), [['wit', pointer]]);
    }
  });

  test('signFolder adds wit to every new record', async () => {
    const { filename, data } = SAMPLES.get('png');
    const root = mkdtempSync(join(HERE, '..', '.test-'));
    try {
      writeFileSync(join(root, filename), data);
      writeFileSync(join(root, 'notes.bin'), text('plain bytes'));
      const written = await sdpp.signFolder(root, D, S, KEY65, { time: T, witnessPointers: [pointer], warn: () => {} });
      assert.deepEqual(written.map(path => path.slice(root.length + 1)).sort(), ['notes.bin.sdpp', filename].sort());
      const lines = [
        ...sdpp.parseSidecar(new Uint8Array(readFileSync(join(root, 'notes.bin.sdpp')))),
        ...await embeddedLines(new Uint8Array(readFileSync(join(root, filename))), filename),
      ];
      assert.equal(lines.length, 2);
      for (const line of lines) assert.deepEqual(evidence(line), [['wit', pointer]]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test('an invalid pointer is refused before anything is signed or written', async () => {
    const { filename, data } = SAMPLES.get('png');
    for (const bad of BAD) {
      await assert.rejects(sdpp.signEmbedded(data, D, S, KEY65, { filename, witnessPointers: [bad] }), sdpp.FormatError);
      await assert.rejects(sdpp.signFile(data, D, S, KEY65, { filename, witnessPointers: [bad] }), sdpp.FormatError);
      await assert.rejects(sdpp.signFile(data, D, S, KEY65, { filename, embed: false, witnessPointers: [bad] }), sdpp.FormatError);
    }
    const root = mkdtempSync(join(HERE, '..', '.test-'));
    try {
      writeFileSync(join(root, 'notes.bin'), text('plain bytes'));
      await assert.rejects(sdpp.signFolder(root, D, S, KEY65, { witnessPointers: ['AAAA'], warn: () => {} }), sdpp.FormatError);
      assert.equal(existsSync(join(root, 'notes.bin.sdpp')), false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('key record retirement cutoff (na) builders', () => {
  test('dnsTxtRecord and httpsKeyFile append na; out-of-range cutoffs are refused', () => {
    const key = sdpp.publicKey(KEY87);
    const plain = sdpp.dnsTxtRecord(key);
    for (const notAfter of [0, 1790812800, 253402300799]) {
      assert.equal(sdpp.dnsTxtRecord(key, notAfter), `${plain}; na=${notAfter}`);
      assert.equal(sdpp.httpsKeyFile(KEY87, 'example.org', 'key1', notAfter),
        sdpp.httpsKeyFile(KEY87, 'example.org', 'key1').replace('}', `,"na":${notAfter}}`));
    }
    for (const notAfter of [-1, 1.5, 253402300800, Number.NaN]) {
      assert.throws(() => sdpp.dnsTxtRecord(key, notAfter), sdpp.FormatError, String(notAfter));
    }
  });
});
