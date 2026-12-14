// Conformance (libraries/API.md "Conformance", item 6): fixtures/sdpp-keyhistory-vectors-00.json, checked as
// python/tests/test_conformance_keyhistory.py checks it, plus the historyPointer signing option and fetchHistory.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import dns from 'node:dns';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { rolldown } from 'rolldown';

import * as sdpp from '../dist/index.js';
import { ROOT, SAMPLES, T, answers, b64, hex, same, str, text, toB64 } from './helpers.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(ROOT, 'fixtures', 'sdpp-keyhistory-vectors-00.json');
const VECTORS = existsSync(FIXTURE) ? JSON.parse(readFileSync(FIXTURE, 'utf8')) : undefined;
const SKIP = VECTORS ? false : 'fixtures/sdpp-keyhistory-vectors-00.json is missing';
const PNG_SKIP = SAMPLES.has('png') ? false : 'fixtures/sdpp-embedded-vectors-00.json provides no PNG sample';
// As in the other libraries: SDPP_REQUIRE_FIXTURES (anything but empty or 0) turns a missing fixture into a failure.
const REQUIRED = !['', '0'].includes(process.env.SDPP_REQUIRE_FIXTURES ?? '');
if (REQUIRED && (SKIP || PNG_SKIP)) throw new Error(`${SKIP || PNG_SKIP} (SDPP_REQUIRE_FIXTURES is set)`);

const byId = items => Object.fromEntries((items ?? []).map(item => [item.id, item]));
const KEYS = byId(VECTORS?.keys);
const PRIVATE = Object.fromEntries(Object.values(KEYS).map(item => [item.id, { algorithm: item.algorithm, seed: hex(item.seed_hex) }]));
const HISTORIES = byId(VECTORS?.histories);
const INVALID = byId(VECTORS?.invalid);

function linesOf(name) {
  if (name === null) return [];
  if (Object.hasOwn(HISTORIES, name)) return HISTORIES[name].lines;
  const item = INVALID[name];
  return [...linesOf(item.history).slice(0, item.count), ...item.append];
}
const domainOf = name => (HISTORIES[name] ?? INVALID[name]).domain;
const reportOf = name => sdpp.verifyHistory(linesOf(name), domainOf(name));
const publicOf = name => b64(KEYS[name].public_key_base64);
const sha512 = data => new Uint8Array(createHash('sha512').update(data).digest());
const hexOf = bytes => Buffer.from(bytes).toString('hex');

function finding(f) {
  return f.selector !== null ? { selector: f.selector, level: f.level, code: f.code } : { index: f.index, level: f.level, code: f.code };
}

function reportJson(report) {
  return {
    valid: report.valid,
    entries: report.entries.map(e => ({
      event: e.event, selector: e.selector, algorithm: e.algorithm, time: e.time, not_after: e.notAfter, root: e.root,
      endorser: e.endorser, digest_base64: toB64(e.digest), log_message_hex: hexOf(sdpp.historyLogMessage(e.line)),
    })),
    keys: [...report.keys.values()].map(k => ({
      selector: k.selector, algorithm: k.algorithm, key_fingerprint_base64: toB64(k.keyFingerprint), root: k.root,
      added: k.added, endorsed_by: k.endorsedBy, anchor: k.anchor, not_after: k.notAfter, revoked: k.revoked,
    })),
    findings: report.findings.map(finding),
  };
}

const frame = lines => text(lines.map(line => `${line}\n`).join(''));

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

describe('conformance 6: key history vectors', { skip: SKIP }, () => {
  for (const item of VECTORS?.keys ?? []) {
    test(`keys: ${item.id}`, async () => {
      const key = PRIVATE[item.id];
      const loaded = await sdpp.loadPrivateKey(item.private_key_pem);
      same(sdpp.publicKey(key), publicOf(item.id), 'public key from the seed');
      same(sdpp.publicKey(loaded), publicOf(item.id), 'public key from the PEM');
      assert.equal(sdpp.keyAlgorithm(key), item.algorithm);
      assert.equal(await sdpp.exportPrivateKey(key), item.private_key_pem);
      assert.equal(sdpp.keyFingerprint(publicOf(item.id)), item.key_fingerprint_base64);
      assert.equal(sdpp.dnsTxtRecord(publicOf(item.id)), item.dns_txt);
    });
  }

  for (const item of VECTORS?.histories ?? []) {
    test(`history: ${item.id}`, () => {
      const { pointer, ...expect } = item.expect;
      assert.deepEqual(reportJson(sdpp.verifyHistory(item.lines, item.domain)), expect);
      assert.deepEqual(reportJson(sdpp.readHistory(frame(item.lines), item.domain)), expect);
      assert.equal(sdpp.historyPointer(item.lines), pointer);
      assert.deepEqual(sdpp.splitHistory(frame(item.lines)), item.lines);
    });
  }

  for (const item of VECTORS?.invalid ?? []) {
    test(`invalid: ${item.id}`, () => {
      const lines = linesOf(item.id);
      const report = sdpp.verifyHistory(lines, item.domain);
      const { expect } = item;
      assert.equal(report.valid, false);
      assert.deepEqual([report.error.index, report.error.code], [expect.index, expect.code]);
      assert.equal(report.entries.length, expect.entries);
      assert.deepEqual(report.findings.map(finding), expect.findings);
      assert.equal(sdpp.historyKeySummary(report, 'key1', publicOf('key1')), item.expect_summary);
      if (lines.length) assert.deepEqual(reportJson(sdpp.readHistory(frame(lines), item.domain)), reportJson(report));
    });
  }

  for (const item of VECTORS?.framing ?? []) {
    test(`framing: ${item.id}`, () => {
      let data;
      if (item.data_base64 !== null) data = b64(item.data_base64);
      else if (item.history !== null) data = frame(linesOf(item.history));
      else {
        const { line_length: length, lines } = item.generate;
        data = new Uint8Array(lines * (length + 1)).fill(0x78);
        for (let i = 1; i <= lines; i++) data[i * (length + 1) - 1] = 0x0a;
      }
      if (item.expect_lines === null) assert.throws(() => sdpp.splitHistory(data), sdpp.HistoryError);
      else assert.equal(sdpp.splitHistory(data).length, item.expect_lines);
      const report = sdpp.readHistory(data, VECTORS.domain);
      assert.deepEqual(report.findings.map(finding), item.expect_findings);
      assert.equal(sdpp.historyKeySummary(report, 'key1', publicOf('key1')), item.expect_summary);
    });
  }

  for (const item of VECTORS?.summaries ?? []) {
    test(`summary: ${item.history}-${item.selector}-${item.key}`, () => {
      assert.equal(sdpp.historyKeySummary(reportOf(item.history), item.selector, publicOf(item.key)), item.expect);
    });
  }

  for (const item of VECTORS?.dns ?? []) {
    test(`dns comparison: ${item.id}`, () => {
      const records = Object.fromEntries(item.dns.map(entry => [entry.selector, entry.txt]));
      assert.deepEqual(sdpp.compareHistoryDns(reportOf(item.history), records).map(finding), item.expect);
    });
  }

  for (const item of VECTORS?.pointers?.cases ?? []) {
    test(`pointer: ${item.id}`, async () => {
      const section = VECTORS.pointers;
      const record = sdpp.parseRecord(item.record);
      assert.deepEqual(sdpp.checkHistoryPointer(reportOf(item.history), record).map(finding), item.expect);
      assert.equal(record.time, section.record_time);
      same(record.digest, sha512(hex(section.content_hex)), 'digest');
      assert.equal((await verifyStatus(item.record, section.dns, section.content_hex)).status, item.expect_status);
    });
  }

  test('signing with a pointer', async () => {
    const lines = linesOf('rotation');
    const sidecar = await sdpp.signDetached(hex(VECTORS.pointers.content_hex), 'example.org', 'key3', PRIVATE.key3,
      { historyPointer: sdpp.historyPointer(lines) });
    assert.ok(str(sidecar).endsWith(`; kh=${HISTORIES.rotation.expect.pointer}\n`));
    await assert.rejects(sdpp.signDetached(text('x'), 'example.org', 'key3', PRIVATE.key3, { historyPointer: 'AAAA' }), RangeError);
  });

  for (const item of VECTORS?.divergence ?? []) {
    test(`divergence: ${item.id}`, () => {
      const pinned = linesOf(item.pinned.history).slice(0, item.pinned.count);
      const current = linesOf(item.current.history).slice(0, item.current.count);
      assert.equal(sdpp.historyDivergence(pinned, current), item.expect);
    });
  }

  const resolveRef = ref => {
    const [history, index] = ref.split(':');
    return linesOf(history)[Number(index)];
  };
  for (const item of VECTORS?.forks ?? []) {
    test(`forks: ${item.id}`, () => {
      const found = sdpp.findHistoryForks(item.lines.map(resolveRef));
      assert.deepEqual(found, item.expect.map(group => group.map(resolveRef)));
    });
  }

  for (const item of VECTORS?.builders ?? []) {
    test(`builder: ${item.id}`, () => {
      const lines = linesOf(item.history).slice(0, item.count);
      const by = item.endorser === null ? null : [item.endorser, PRIVATE[item.endorser]];
      const domain = VECTORS.domain;
      const run = () => {
        if (item.operation === 'add') {
          return sdpp.historyAdd(lines, domain, item.selector, PRIVATE[item.key],
            { time: item.time, endorser: by, root: item.root, notAfter: item.not_after });
        }
        if (item.operation === 'retire') {
          return sdpp.historyRetire(lines, domain, item.selector, item.not_after, { time: item.time, endorser: by });
        }
        return sdpp.historyRevoke(lines, domain, item.selector, { time: item.time, endorser: by });
      };
      if (item.expect_error !== null) {
        assert.throws(run, error => error instanceof sdpp.HistoryError && error.code === item.expect_error);
        return;
      }
      const line = run(), u = item.expect_unsigned;
      if (item.operation === 'add') {
        assert.ok(line.startsWith(`${u}; pb=`));
        assert.equal(line.includes('; ob='), by !== null);
      } else if (by !== null) {
        assert.ok(line.startsWith(`${u}; ob=`));
      } else {
        assert.equal(line, u);
      }
      assert.equal(sdpp.parseHistoryEntry(line).unsigned, u);
      const report = sdpp.verifyHistory([...lines, line], domain);
      assert.ok(report.valid);
      assert.deepEqual(report.findings.map(finding), item.expect_findings);
    });
  }

  test('urls', () => {
    const { urls } = VECTORS;
    assert.equal(sdpp.historyUrl(urls.domain), urls.history_url);
    assert.equal(sdpp.historySubmitterUrl(urls.domain), urls.submitter_url);
    for (const proof of urls.proofs) assert.equal(sdpp.historyProofUrl(urls.domain, proof.index), proof.url);
    for (const index of urls.invalid_proof_indexes) assert.throws(() => sdpp.historyProofUrl(urls.domain, index), RangeError);
  });

  test('signing inputs', () => {
    const section = VECTORS.signing_inputs;
    const line = linesOf(section.history)[section.index];
    const entry = sdpp.parseHistoryEntry(line);
    assert.equal(entry.unsigned, section.unsigned);
    const signatures = { pop: b64(line.split('; pb=')[1].split('; ob=')[0]), endorse: entry.endorsement };
    const signers = { pop: entry.selector, endorse: entry.endorser };
    for (const item of section.inputs) {
      const data = hex(item.hex);
      same(sdpp.historySigningInput(item.role, section.unsigned), data, item.role);
      const key = PRIVATE[signers[item.role]];
      const dsa = key.algorithm === 'mldsa87' ? ml_dsa87 : ml_dsa65;
      assert.ok(dsa.verify(signatures[item.role], data, sdpp.publicKey(key)), `${item.role} signature`);
    }
  });

  test('log message rejects', () => {
    for (const value of [...VECTORS.log_message_rejects, 'x'.repeat(VECTORS.log_message_reject_length)]) {
      assert.throws(() => sdpp.historyLogMessage(value), RangeError, JSON.stringify(value.slice(0, 16)));
    }
  });

  for (const item of VECTORS?.evidence_tail?.cases ?? []) {
    test(`evidence tail: ${item.id}`, async () => {
      const section = VECTORS.evidence_tail;
      const line = section.base_record + item.tail;
      if (item.expect === 'parse') assert.deepEqual(sdpp.parseRecord(line).evidence, item.evidence);
      else assert.throws(() => sdpp.parseRecord(line), sdpp.FormatError);
      assert.equal((await verifyStatus(line, section.dns, section.content_hex)).status, item.expect_status);
    });
  }

  for (const item of VECTORS?.key_record_cutoff?.cases ?? []) {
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

// --- The historyPointer option on every signing entry point -----------------------------------------------------

describe('historyPointer on signEmbedded, signFile and signFolder', { skip: SKIP || PNG_SKIP }, () => {
  const D = 'example.org', S = 'key3';
  const pointer = () => HISTORIES.rotation.expect.pointer;
  const kh = line => sdpp.parseRecord(line).evidence;
  const BAD = ['AAAA', '', toB64(new Uint8Array(63)), `${toB64(new Uint8Array(64))}\n`];

  async function embeddedLines(file, filename) {
    const found = await sdpp.extractEmbedded(file, filename);
    assert.ok(found?.payload, `${filename} carries an embedded payload`);
    return sdpp.parseSidecar(found.payload);
  }

  test('signEmbedded and signFile (embedded and detached) append kh right after b=', async () => {
    const { filename, data } = SAMPLES.get('png');
    const options = { time: T, filename, historyPointer: pointer() };
    const embedded = await sdpp.signEmbedded(data, D, S, PRIVATE.key3, options);
    const [line] = await embeddedLines(embedded, filename);
    assert.match(line, new RegExp(`; b=[A-Za-z0-9+/]+=*; kh=${pointer().replace(/[+/]/g, '\\$&')}$`));
    assert.deepEqual(kh(line), [['kh', pointer()]]);
    const { records: [result] } = await sdpp.verify(embedded,
      { filename, lookupTxt: answers({ [`${S}._sdpp.${D}`]: [KEYS.key3.dns_txt] }), fetchHttpsKey: () => { throw new Error('no HTTPS'); } });
    assert.equal(result.status, 'Verified (DNSSEC)');

    const signedFile = await sdpp.signFile(data, D, S, PRIVATE.key3, options);
    assert.equal(signedFile.mode, 'embedded');
    assert.deepEqual(kh((await embeddedLines(signedFile.file, filename))[0]), [['kh', pointer()]]);

    for (const fileOptions of [{ ...options, filename: 'notes.bin' }, { ...options, embed: false }]) {
      const detached = await sdpp.signFile(text('plain bytes'), D, S, PRIVATE.key3, fileOptions);
      assert.equal(detached.mode, 'detached');
      assert.deepEqual(kh(sdpp.parseSidecar(detached.sidecar)[0]), [['kh', pointer()]]);
    }
  });

  test('signFolder adds kh to every new record', async () => {
    const { filename, data } = SAMPLES.get('png');
    const root = mkdtempSync(join(HERE, '..', '.test-'));
    try {
      writeFileSync(join(root, filename), data);
      writeFileSync(join(root, 'notes.bin'), text('plain bytes'));
      const written = await sdpp.signFolder(root, D, S, PRIVATE.key3, { time: T, historyPointer: pointer(), warn: () => {} });
      assert.deepEqual(written.map(path => path.slice(root.length + 1)).sort(), ['notes.bin.sdpp', filename].sort());
      const lines = [
        ...sdpp.parseSidecar(new Uint8Array(readFileSync(join(root, 'notes.bin.sdpp')))),
        ...await embeddedLines(new Uint8Array(readFileSync(join(root, filename))), filename),
      ];
      assert.equal(lines.length, 2);
      for (const line of lines) assert.deepEqual(kh(line), [['kh', pointer()]]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test('an invalid pointer is refused before anything is signed or written', async () => {
    const { filename, data } = SAMPLES.get('png');
    for (const bad of BAD) {
      await assert.rejects(sdpp.signEmbedded(data, D, S, PRIVATE.key3, { filename, historyPointer: bad }), RangeError);
      await assert.rejects(sdpp.signFile(data, D, S, PRIVATE.key3, { filename, historyPointer: bad }), RangeError);
      await assert.rejects(sdpp.signFile(data, D, S, PRIVATE.key3, { filename, embed: false, historyPointer: bad }), RangeError);
    }
    const root = mkdtempSync(join(HERE, '..', '.test-'));
    try {
      writeFileSync(join(root, 'notes.bin'), text('plain bytes'));
      await assert.rejects(sdpp.signFolder(root, D, S, PRIVATE.key3, { historyPointer: 'AAAA', warn: () => {} }), RangeError);
      assert.equal(existsSync(join(root, 'notes.bin.sdpp')), false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('key record retirement cutoff (na) builders', { skip: SKIP }, () => {
  test('dnsTxtRecord and httpsKeyFile append na; out-of-range cutoffs are refused', () => {
    const key = publicOf('key1');
    for (const notAfter of [0, 1790812800, 253402300799]) {
      assert.equal(sdpp.dnsTxtRecord(key, notAfter), `${KEYS.key1.dns_txt}; na=${notAfter}`);
      assert.equal(sdpp.httpsKeyFile(PRIVATE.key1, notAfter), `${KEYS.key1.dns_txt}; na=${notAfter}\n`);
    }
    for (const notAfter of [-1, 1.5, 253402300800, Number.NaN]) {
      assert.throws(() => sdpp.dnsTxtRecord(key, notAfter), sdpp.FormatError, String(notAfter));
    }
  });
});

// --- fetchHistory -------------------------------------------------------------------------------------------------

async function importWebModule(relPath) {
  const bundle = await rolldown({ input: resolve(ROOT, relPath), logLevel: 'silent' });
  try {
    const { output } = await bundle.generate({ format: 'esm' });
    return await import(`data:text/javascript;base64,${Buffer.from(output[0].code, 'utf8').toString('base64')}`);
  } finally {
    await bundle.close();
  }
}

describe('fetchHistory in browsers (web/network.ts with a stubbed fetch)', () => {
  const HISTORY = 'https://example.org/.well-known/sdpp/history/entries.txt';
  const MAX = 16777216;
  const realFetch = globalThis.fetch;
  let web;
  let calls;
  before(async () => { web = await importWebModule('web/network.ts'); });
  after(() => { globalThis.fetch = realFetch; });

  function serve(respond) {
    calls = [];
    globalThis.fetch = async (url, init) => {
      calls.push({ url: String(url), init });
      return respond(url, init);
    };
  }
  const reply = (body, { url = HISTORY, status = 200, type = 'text/plain; charset=utf-8' } = {}) =>
    ({ url, status, headers: new Headers(type ? { 'Content-Type': type } : {}), body: body === null ? null : new Response(body).body });
  /** A body of `sizes` chunks (octet counts), produced on demand. */
  const chunked = sizes => new ReadableStream({
    pull(controller) {
      if (!sizes.length) controller.close();
      else controller.enqueue(new Uint8Array(sizes.shift()).fill(0x78));
    },
  });
  const discovery = pattern => error => /DiscoveryError/.test(error.constructor.name) && pattern.test(error.message);

  test('GETs entries.txt without credentials, referrer or cache and returns the bytes', async () => {
    const body = HISTORIES.rotation ? frame(HISTORIES.rotation.lines) : text('x\n');
    serve(() => reply(body));
    same(await web.fetchHistory('example.org'), body);
    assert.equal(calls.length, 1);
    const [{ url, init }] = calls;
    assert.equal(url, HISTORY);
    assert.deepEqual([init.credentials, init.referrerPolicy, init.cache, init.mode, init.redirect, init.headers.Accept],
      ['omit', 'no-referrer', 'no-store', 'cors', 'follow', 'text/plain']);
    assert.ok(init.signal instanceof AbortSignal);
  });

  test('follows a redirect only to the same path on the alternate host', async () => {
    serve(() => reply(text('x\n'), { url: 'https://www.example.org/.well-known/sdpp/history/entries.txt' }));
    same(await web.fetchHistory('example.org'), text('x\n'));
    for (const url of ['https://cdn.example.org/.well-known/sdpp/history/entries.txt',
      'https://www.example.org/.well-known/sdpp/history/0.proof', 'http://example.org/.well-known/sdpp/history/entries.txt']) {
      serve(() => reply(text('x\n'), { url }));
      await assert.rejects(web.fetchHistory('example.org'), discovery(/Redirect from example\.org/), url);
    }
  });

  test('requires HTTP 200 and text/plain', async () => {
    for (const [options, pattern] of [
      [{ status: 404 }, /HTTP 404/], [{ type: 'text/html' }, /expected text\/plain/], [{ type: null }, /expected text\/plain/],
    ]) {
      serve(() => reply(text('x\n'), options));
      await assert.rejects(web.fetchHistory('example.org'), discovery(pattern));
    }
  });

  test('reads at most 16,777,216 octets', async () => {
    serve(() => reply(chunked(Array(16).fill(MAX / 16))));
    assert.equal((await web.fetchHistory('example.org')).length, MAX);
    serve(() => reply(chunked([...Array(16).fill(MAX / 16), 1])));
    await assert.rejects(web.fetchHistory('example.org'), discovery(/exceeds size limit/));
  });

  test('a network or CORS failure is a DiscoveryError', async () => {
    serve(() => { throw new TypeError('Failed to fetch'); });
    await assert.rejects(web.fetchHistory('example.org'), discovery(/failed or timed out/));
  });

  test('local names are refused without fetching; invalid domains are a FormatError', async () => {
    serve(() => reply(text('x\n')));
    for (const domain of ['printer.local', 'router.home.arpa', 'svc.internal', 'app.localhost']) {
      await assert.rejects(web.fetchHistory(domain), discovery(/public DNS hostname/), domain);
    }
    await assert.rejects(web.fetchHistory('Example.org'), error => /FormatError/.test(error.constructor.name));
    assert.equal(calls.length, 0);
  });
});

describe('fetchHistory in Node (publisher HTTPS rules)', () => {
  test('refuses local names, invalid domains and non-public destinations without connecting', async (t) => {
    await assert.rejects(sdpp.fetchHistory('printer.local'), error => error instanceof sdpp.DiscoveryError && /public DNS hostname/.test(error.message));
    await assert.rejects(sdpp.fetchHistory('Example.org'), sdpp.FormatError);
    const lookup = t.mock.method(dns.promises, 'lookup', async () => [{ address: '93.184.215.14', family: 4 }, { address: '10.0.0.1', family: 4 }]);
    await assert.rejects(sdpp.fetchHistory('example.org'), error => error instanceof sdpp.DiscoveryError && /not public/.test(error.message));
    assert.equal(lookup.mock.calls[0].arguments[0], 'example.org.');
  });

  test('allows 60 seconds, where a key line allows 8', async (t) => {
    t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
    t.mock.method(dns.promises, 'lookup', () => new Promise(() => {}));
    let settled = false;
    const pending = sdpp.fetchHistory('example.org');
    pending.catch(() => {}).finally(() => { settled = true; });
    const flush = () => new Promise(done => setImmediate(done));
    await flush();
    t.mock.timers.tick(8001);
    await flush();
    assert.equal(settled, false);
    t.mock.timers.tick(52000);
    await assert.rejects(pending, error => error instanceof sdpp.DiscoveryError && /deadline exceeded/i.test(error.message));
  });
});
