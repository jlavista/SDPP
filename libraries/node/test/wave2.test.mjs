import assert from 'node:assert/strict';
import { X509Certificate, createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { deflateSync } from 'node:zlib';

import { answer, decode as decodeDns, dnskey, encode as encodeDns, RECURSION_AVAILABLE, rrsig } from '@leichtgewicht/dns-packet';
import { rolldown } from 'rolldown';

import {
  DiscoveryError,
  EmbedError,
  FormatError,
  KeyFileError,
  PUBLIC_TSA_ROOTS_PEM,
  UnsupportedProfile,
  dnsTxtRecord,
  exportPrivateKey,
  extractEmbedded,
  fetchHttpsKey,
  httpsKeyFile,
  keyFingerprint,
  keyFileStem,
  parseRecord,
  publicKeyFile,
  generateKey,
  loadPrivateKey,
  publicKey,
  signDetached,
  signEmbedded,
  signFile,
  signFolder,
  verify,
} from '../dist/index.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, '..', '..', '..');
const AUTHENTIC_DATA = 1 << 5;
const FIXED_TIME = 1775000000;

// Vite's `?raw` imports (web/domain-age.ts reads the Public Suffix List that way), loaded as text.
const rawImports = {
  name: 'raw-imports',
  resolveId(source, importer) {
    return source.endsWith('?raw') && importer ? resolve(dirname(importer), source) : null;
  },
  async load(id) {
    return id.endsWith('?raw') ? `export default ${JSON.stringify(await fs.readFile(id.slice(0, -4), 'utf8'))};` : null;
  },
};

async function importWebModule(relPath) {
  const bundle = await rolldown({ input: resolve(REPO_ROOT, relPath), plugins: [rawImports] });
  try {
    const { output } = await bundle.generate({ format: 'esm', codeSplitting: false });
    const code = output[0].code;
    return await import(`data:text/javascript;base64,${Buffer.from(code, 'utf8').toString('base64')}`);
  } finally {
    await bundle.close();
  }
}

// --- Minimal valid PNG helper ---
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function pngChunk(type, data) {
  const head = Buffer.alloc(8);
  head.writeUInt32BE(data.length, 0);
  head.write(type, 4, 4, 'ascii');
  const body = Buffer.concat([head.subarray(4), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body), 0);
  return Buffer.concat([head, data, crc]);
}
function makePng() {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(1, 0);
  ihdr.writeUInt32BE(1, 4);
  ihdr[8] = 8; // 8-bit grayscale
  const idat = deflateSync(Buffer.from([0, 0]));
  return new Uint8Array(Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0)),
  ]));
}

// --- Minimal classic PDF & /ObjStm PDF builders ---
function makeClassicPdf(catalogExtra = '') {
  const chunks = [Buffer.from('%PDF-1.4\n', 'latin1')];
  const offsets = [0];
  let pos = chunks[0].length;
  const addObj = (num, body) => {
    offsets[num] = pos;
    const b = Buffer.from(`${num} 0 obj\n${body}\nendobj\n`, 'latin1');
    chunks.push(b);
    pos += b.length;
  };
  addObj(1, `<< /Type /Catalog /Pages 2 0 R ${catalogExtra}>>`);
  addObj(2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>');
  addObj(3, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>');
  const xrefOff = pos;
  const xref = [
    'xref',
    '0 4',
    '0000000000 65535 f ',
    ...offsets.slice(1).map(o => `${String(o).padStart(10, '0')} 00000 n `),
    'trailer',
    '<< /Size 4 /Root 1 0 R >>',
    'startxref',
    String(xrefOff),
    '%%EOF\n',
  ].join('\n');
  chunks.push(Buffer.from(xref, 'latin1'));
  return new Uint8Array(Buffer.concat(chunks));
}

function makeObjStmPdf({
  extraObj = null,
  objStmDictExtra = '',
  filter = '/FlateDecode',
  rawStream = null,
  badHeader = null,
} = {}) {
  const items = [
    [1, '<< /Type /Catalog /Pages 2 0 R >>'],
    [2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>'],
    [3, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>'],
  ];
  if (extraObj !== null) items.push([4, extraObj]);

  let bodyStr = '';
  const pairs = [];
  for (const [num, text] of items) {
    pairs.push([num, bodyStr.length]);
    bodyStr += text + '\n';
  }
  const headerStr = badHeader ?? (pairs.map(([n, o]) => `${n} ${o}`).join(' ') + '\n');
  const first = Buffer.byteLength(headerStr, 'latin1');
  const plainStream = rawStream ?? Buffer.from(headerStr + bodyStr, 'latin1');
  const encodedStream = filter === '/FlateDecode' ? deflateSync(plainStream) : plainStream;
  const filterEntry = filter ? `/Filter ${filter} ` : '';

  const chunks = [Buffer.from('%PDF-1.5\n', 'latin1')];
  let pos = chunks[0].length;
  const off10 = pos;
  const obj10Head = Buffer.from(
    `10 0 obj\n<< /Type /ObjStm /N ${items.length} /First ${first} ${filterEntry}${objStmDictExtra}/Length ${encodedStream.length} >>\nstream\n`,
    'latin1',
  );
  const obj10Tail = Buffer.from('\nendstream\nendobj\n', 'latin1');
  chunks.push(obj10Head, encodedStream, obj10Tail);
  pos += obj10Head.length + encodedStream.length + obj10Tail.length;

  const off11 = pos;
  const size = 12;
  const xrefBuf = Buffer.alloc(size * 4);
  const setEntry = (i, type, f2, f3) => {
    const o = i * 4;
    xrefBuf[o] = type;
    xrefBuf[o + 1] = (f2 >> 8) & 0xff;
    xrefBuf[o + 2] = f2 & 0xff;
    xrefBuf[o + 3] = f3 & 0xff;
  };
  setEntry(0, 0, 0, 255);
  for (let i = 0; i < items.length; i++) setEntry(items[i][0], 2, 10, i);
  setEntry(10, 1, off10, 0);
  setEntry(11, 1, off11, 0);

  const obj11Head = Buffer.from(
    `11 0 obj\n<< /Type /XRef /Size ${size} /Root 1 0 R /W [1 2 1] /Length ${xrefBuf.length} >>\nstream\n`,
    'latin1',
  );
  const obj11Tail = Buffer.from(`\nendstream\nendobj\nstartxref\n${off11}\n%%EOF\n`, 'latin1');
  chunks.push(obj11Head, xrefBuf, obj11Tail);
  return new Uint8Array(Buffer.concat(chunks));
}

// --- Minimal DER & PEM helpers for PKCS#8 manipulation ---
function derLen(n) {
  if (n < 0x80) return Buffer.of(n);
  const bytes = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.of(0x80 | bytes.length, ...bytes);
}
function derTlv(tag, body) {
  const b = Buffer.from(body);
  return Buffer.concat([Buffer.of(tag), derLen(b.length), b]);
}
function splitDerSeq(buf) {
  assert.equal(buf[0], 0x30);
  let pos = 1;
  let len = buf[pos++];
  if (len & 0x80) {
    const k = len & 0x7f;
    len = 0;
    for (let i = 0; i < k; i++) len = (len << 8) | buf[pos++];
  }
  const end = pos + len;
  const parts = [];
  while (pos < end) {
    const start = pos;
    pos++;
    let l = buf[pos++];
    if (l & 0x80) {
      const k = l & 0x7f;
      l = 0;
      for (let i = 0; i < k; i++) l = (l << 8) | buf[pos++];
    }
    pos += l;
    parts.push(buf.subarray(start, pos));
  }
  return parts;
}
function pemToDer(pem) {
  const b64 = pem.split(/\r?\n/).filter(l => l && !l.startsWith('-----')).join('');
  return Buffer.from(b64, 'base64');
}
function derToPem(der, label = 'PRIVATE KEY') {
  const b64 = Buffer.from(der).toString('base64').replace(/.{1,64}/g, '$&\n');
  return `-----BEGIN ${label}-----\n${b64}-----END ${label}-----\n`;
}

// --- DNSSEC NSEC3 opt-out proof builder (RSA custom exponent & Ed25519) ---
function b2i(buf) { return BigInt('0x' + Buffer.from(buf).toString('hex')); }
function i2b(n, len) {
  let h = n.toString(16);
  if (h.length % 2) h = '0' + h;
  let b = Buffer.from(h, 'hex');
  if (len && b.length < len) b = Buffer.concat([Buffer.alloc(len - b.length), b]);
  return b;
}
function egcd(a, b) {
  if (b === 0n) return [a, 1n, 0n];
  const [g, x, y] = egcd(b, a % b);
  return [g, y, x - (a / b) * y];
}
function modPow(base, exp, mod) {
  let res = 1n;
  for (let b = base % mod, e = exp; e > 0n; e >>= 1n, b = (b * b) % mod) if (e & 1n) res = (res * b) % mod;
  return res;
}
function makeOptOutPackets({ kind, minExponent, tamperSig = false, leadingZeroExp = false }) {
  const owner = `${'0'.repeat(32)}.org`;
  const rr = {
    name: owner, type: 'NSEC3', class: 'IN', ttl: 300,
    data: { algorithm: 1, flags: 1, iterations: 0, salt: Buffer.alloc(0), nextDomain: Buffer.alloc(20, 0xff), rrtypes: ['NS', 'SOA', 'RRSIG', 'DNSKEY'] },
  };
  let algorithm, pubKey, signBytes;
  if (kind === 'ed25519') {
    const pair = generateKeyPairSync('ed25519');
    algorithm = 15;
    pubKey = Buffer.from(pair.publicKey.export({ format: 'jwk' }).x, 'base64url');
    signBytes = data => cryptoSign(null, data, pair.privateKey);
  } else {
    const modulusBits = minExponent > (1n << 2048n) ? 3072 : 2048;
    const modBytes = modulusBits / 8;
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: modulusBits });
    const jwk = privateKey.export({ format: 'jwk' });
    const p = b2i(Buffer.from(jwk.p, 'base64url')), q = b2i(Buffer.from(jwk.q, 'base64url'));
    const n = p * q, phi = (p - 1n) * (q - 1n);
    let e = minExponent;
    if ((e & 1n) === 0n) e += 1n;
    while (egcd(e, phi)[0] !== 1n) e += 2n;
    const d = ((egcd(e, phi)[1] % phi) + phi) % phi;
    const eBuf = leadingZeroExp ? Buffer.concat([Buffer.of(0), i2b(e)]) : i2b(e);
    const nBuf = i2b(n, modBytes);
    const expLenPrefix = eBuf.length < 256
      ? Buffer.of(eBuf.length)
      : Buffer.of(0, (eBuf.length >> 8) & 0xff, eBuf.length & 0xff);
    algorithm = 8;
    pubKey = Buffer.concat([expLenPrefix, eBuf, nBuf]);
    const digestInfoPrefix = Buffer.from('3031300d060960864801650304020105000420', 'hex');
    signBytes = data => {
      const t = Buffer.concat([digestInfoPrefix, createHash('sha256').update(data).digest()]);
      const em = Buffer.concat([Buffer.of(0x00, 0x01), Buffer.alloc(modBytes - t.length - 3, 0xff), Buffer.of(0x00), t]);
      return i2b(modPow(b2i(em), d, n), modBytes);
    };
  }
  const keyData = { flags: 256, algorithm, key: pubKey };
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
  const signature = Buffer.from(signBytes(tbs));
  if (tamperSig) signature[0] ^= 0xff;
  const soa = {
    name: 'org', type: 'SOA', class: 'IN', ttl: 300,
    data: { mname: 'ns.org', rname: 'hostmaster.org', serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum: 300 },
  };
  const denial = decodeDns(encodeDns({
    id: 0, type: 'response', flags: RECURSION_AVAILABLE,
    questions: [{ name: 'example.org', type: 'DS', class: 'IN' }],
    authorities: [soa, rr, { name: owner, type: 'RRSIG', class: 'IN', ttl: 300, data: { ...sigBase, signature } }],
  }));
  const keys = decodeDns(encodeDns({
    id: 0, type: 'response', flags: RECURSION_AVAILABLE | AUTHENTIC_DATA,
    questions: [{ name: 'org', type: 'DNSKEY', class: 'IN' }],
    answers: [{ name: 'org', type: 'DNSKEY', class: 'IN', ttl: 300, data: keyData }],
  }));
  return { denial, keys };
}

function makeVerifierNetwork(key, { dnssec = true, revoked = false, httpsLine = null } = {}) {
  const txt = revoked ? 'v=SDPP1; a=mldsa87; ph=' : dnsTxtRecord(key);
  return {
    witnesses: [],
    lookupProvider: async () => ({ txt: [txt], state: dnssec ? 'secure' : 'insecure' }),
    fetchHttpsKey: async (domain, selector) => httpsLine ?? httpsKeyFile(key, domain, selector),
  };
}

// ============================================================================
// 1. PDF duplicate dict keys & /ObjStm compressed object streams
// ============================================================================
test('PDF rejects duplicate dictionary keys and inspects /ObjStm streams strictly', async () => {
  const priv = generateKey('mldsa87');
  const net = makeVerifierNetwork(priv, { dnssec: true });

  // Valid classic PDF signs and verifies cleanly.
  const validClassic = makeClassicPdf();
  const signedClassic = await signEmbedded(validClassic, 'example.org', 'key1', priv, { filename: 'a.pdf', time: FIXED_TIME });
  const { records: [resClassic] } = await verify(signedClassic, { filename: 'a.pdf', ...net });
  assert.equal(resClassic.status, 'Verified (DNSSEC)');
  assert.equal(resClassic.path, 'dnssec');

  // Duplicate key in top-level dictionary is rejected.
  const dupKeyPdf = makeClassicPdf('/Type /Catalog ');
  await assert.rejects(
    signEmbedded(dupKeyPdf, 'example.org', 'key1', priv, { filename: 'dup.pdf', time: FIXED_TIME }),
    err => err instanceof UnsupportedProfile || /Duplicate key in PDF dictionary/.test(err.message),
  );

  // Valid /ObjStm compressed object stream PDF signs and verifies cleanly.
  const validObjStm = makeObjStmPdf();
  const signedObjStm = await signEmbedded(validObjStm, 'example.org', 'key1', priv, { filename: 'stm.pdf', time: FIXED_TIME });
  const { records: [resObjStm] } = await verify(signedObjStm, { filename: 'stm.pdf', ...net });
  assert.equal(resObjStm.status, 'Verified (DNSSEC)');

  // Hidden /Encrypt inside compressed /ObjStm (invisible to raw byte scan) is rejected.
  const encStmPdf = makeObjStmPdf({ extraObj: '<< /Encrypt << /Filter /Standard >> >>' });
  assert.equal(Buffer.from(encStmPdf).includes('/Encrypt'), false);
  await assert.rejects(
    signEmbedded(encStmPdf, 'example.org', 'key1', priv, { filename: 'enc.pdf', time: FIXED_TIME }),
    /Encrypt/i,
  );

  // Hidden /ByteRange inside compressed /ObjStm (invisible to raw byte scan) is rejected.
  const sigStmPdf = makeObjStmPdf({ extraObj: '<< /ByteRange [0 1 2 3] >>' });
  assert.equal(Buffer.from(sigStmPdf).includes('/ByteRange'), false);
  await assert.rejects(
    signEmbedded(sigStmPdf, 'example.org', 'key1', priv, { filename: 'sig.pdf', time: FIXED_TIME }),
    /digital signature|ByteRange/i,
  );

  // Hidden /Type /Sig inside compressed /ObjStm is rejected.
  const typeSigPdf = makeObjStmPdf({ extraObj: '<< /Type /Sig >>' });
  assert.equal(Buffer.from(typeSigPdf).includes('/Sig'), false);
  await assert.rejects(
    signEmbedded(typeSigPdf, 'example.org', 'key1', priv, { filename: 'typesig.pdf', time: FIXED_TIME }),
    /digital signature|Sig/i,
  );

  // Duplicate dictionary key inside /ObjStm is rejected.
  await assert.rejects(
    signEmbedded(makeObjStmPdf({ extraObj: '<< /Foo 1 /Foo 2 >>' }), 'example.org', 'key1', priv, { filename: 'dupstm.pdf', time: FIXED_TIME }),
    /Duplicate key in PDF dictionary/,
  );

  // /Extends on /ObjStm is rejected.
  await assert.rejects(
    signEmbedded(makeObjStmPdf({ objStmDictExtra: '/Extends 99 0 R ' }), 'example.org', 'key1', priv, { filename: 'ext.pdf', time: FIXED_TIME }),
    /Extends|Extended object streams/i,
  );

  // Unsupported /Filter on /ObjStm is rejected.
  await assert.rejects(
    signEmbedded(makeObjStmPdf({ filter: '/ASCIIHexDecode' }), 'example.org', 'key1', priv, { filename: 'flt.pdf', time: FIXED_TIME }),
    /filter/i,
  );

  // Non-monotonic offsets inside /ObjStm header are rejected.
  await assert.rejects(
    signEmbedded(makeObjStmPdf({ badHeader: '1 10 2 5 3 20\n' }), 'example.org', 'key1', priv, { filename: 'ord.pdf', time: FIXED_TIME }),
    /offset|order/i,
  );
});

// ============================================================================
// 2. PDF duplicate %SDPP-BEGIN yields Invalid (EmbedError), not Unable to verify
// ============================================================================
test('PDF with duplicate %SDPP-BEGIN throws EmbedError, yields Invalid, and is not swallowed by signFile', async () => {
  const priv = generateKey('mldsa87');
  const net = makeVerifierNetwork(priv, { dnssec: true });

  const signed = Buffer.from(await signEmbedded(makeClassicPdf(), 'example.org', 'key1', priv, { filename: 'doc.pdf', time: FIXED_TIME }));
  const beginIdx = signed.indexOf(Buffer.from('%SDPP-BEGIN\n'));
  const endIdx = signed.indexOf(Buffer.from('%SDPP-END\n'));
  assert.ok(beginIdx > 0 && endIdx > beginIdx);
  const block = signed.subarray(beginIdx, endIdx + '%SDPP-END\n'.length);

  // Case A: two adjacent blocks before the final startxref/%%EOF.
  const dupBeforeEof = new Uint8Array(Buffer.concat([signed.subarray(0, beginIdx), block, signed.subarray(beginIdx)]));
  // Case B: second block appended after %%EOF.
  const dupAfterEof = new Uint8Array(Buffer.concat([signed, signed.subarray(beginIdx)]));

  for (const [label, sample] of [['before-eof', dupBeforeEof], ['after-eof', dupAfterEof]]) {
    await assert.rejects(
      extractEmbedded(sample, 'doc.pdf'),
      err => {
        assert.ok(err instanceof EmbedError, `${label}: expected EmbedError, got ${err?.constructor?.name}`);
        assert.ok(!(err instanceof UnsupportedProfile), `${label}: must not be UnsupportedProfile`);
        assert.match(err.message, /multiple SDPP blocks/i);
        return true;
      },
    );
    const { records: [res] } = await verify(sample, { filename: 'doc.pdf', ...net });
    assert.equal(res.status, 'Invalid', `${label}: verify must return Invalid, not Unable to verify`);
    assert.equal(res.path, undefined);

    await assert.rejects(
      signFile(sample, 'example.org', 'key1', priv, { filename: 'doc.pdf', time: FIXED_TIME }),
      err => err instanceof EmbedError,
      `${label}: signFile must propagate EmbedError instead of falling back to detached`,
    );
  }
});

// ============================================================================
// 3. Strict outer PKCS#8 DER validation & HTTPS bare-CR rejection
// ============================================================================
test('loadPrivateKey enforces strict outer PKCS#8 DER and [1] publicKey validation', async () => {
  const priv = generateKey('mldsa87');
  const pemText = (await exportPrivateKey(priv, 'example.org', 'key1')).split('\n\n')[1];
  const parts = splitDerSeq(pemToDer(pemText));
  assert.equal(parts.length, 3);
  const [v0, algId, privOctet] = parts;
  const v1 = derTlv(0x02, Buffer.of(1));
  const pubRaw = Buffer.from(publicKey(priv));
  const pemBytes = der => new Uint8Array(Buffer.from(derToPem(der), 'ascii'));

  // Valid v1 with implicit [1] matching publicKey (0x81).
  const v1Implicit = pemBytes(derTlv(0x30, Buffer.concat([v1, algId, privOctet, derTlv(0x81, Buffer.concat([Buffer.of(0), pubRaw]))])));
  assert.deepEqual(publicKey(await loadPrivateKey(v1Implicit)), new Uint8Array(pubRaw));

  // Valid v1 with explicit [1] BIT STRING matching publicKey (0xa1 wrapping 0x03).
  const v1Explicit = pemBytes(derTlv(0x30, Buffer.concat([v1, algId, privOctet, derTlv(0xa1, derTlv(0x03, Buffer.concat([Buffer.of(0), pubRaw])))])));
  assert.deepEqual(publicKey(await loadPrivateKey(v1Explicit)), new Uint8Array(pubRaw));

  // Valid v0 with empty [0] attributes (0xa0).
  const v0Attrs = pemBytes(derTlv(0x30, Buffer.concat([v0, algId, privOctet, derTlv(0xa0, Buffer.alloc(0))])));
  assert.deepEqual(publicKey(await loadPrivateKey(v0Attrs)), new Uint8Array(pubRaw));

  // Invalid: trailing DER garbage after privateKey.
  const trailing = pemBytes(derTlv(0x30, Buffer.concat([v0, algId, privOctet, derTlv(0x05, Buffer.alloc(0))])));
  await assert.rejects(loadPrivateKey(trailing), err => err instanceof KeyFileError);

  // Invalid: [1] publicKey present when version == 0.
  const v0WithPub = pemBytes(derTlv(0x30, Buffer.concat([v0, algId, privOctet, derTlv(0x81, Buffer.concat([Buffer.of(0), pubRaw]))])));
  await assert.rejects(loadPrivateKey(v0WithPub), err => err instanceof KeyFileError);

  // Invalid: mismatched [1] publicKey on version 1.
  const badPub = Buffer.from(pubRaw);
  badPub[0] ^= 0x01;
  const v1Mismatch = pemBytes(derTlv(0x30, Buffer.concat([v1, algId, privOctet, derTlv(0x81, Buffer.concat([Buffer.of(0), badPub]))])));
  await assert.rejects(
    loadPrivateKey(v1Mismatch),
    err => err instanceof KeyFileError && /ML-DSA/i.test(err.message),
  );

  // Invalid: non-zero unused-bits prefix in [1] publicKey.
  const v1BadBits = pemBytes(derTlv(0x30, Buffer.concat([v1, algId, privOctet, derTlv(0x81, Buffer.concat([Buffer.of(1), pubRaw]))])));
  await assert.rejects(loadPrivateKey(v1BadBits), err => err instanceof KeyFileError);

  // Invalid: malformed [0] attributes containing non-SEQUENCE child.
  const badAttrs = pemBytes(derTlv(0x30, Buffer.concat([v0, algId, privOctet, derTlv(0xa0, derTlv(0x05, Buffer.alloc(0)))])));
  await assert.rejects(loadPrivateKey(badAttrs), err => err instanceof KeyFileError);

  // Invalid: non-canonical DER length encoding (0x81 0x01 for length 1).
  const nonCanonV0 = Buffer.from([0x02, 0x81, 0x01, 0x00]);
  const nonCanon = pemBytes(derTlv(0x30, Buffer.concat([nonCanonV0, algId, privOctet])));
  await assert.rejects(loadPrivateKey(nonCanon), err => err instanceof KeyFileError);
});

test('HTTPS key-file parsing rejects bare CR and accepts LF and CRLF', async () => {
  const priv = generateKey('mldsa87');
  const txt = httpsKeyFile(priv, 'example.org', 'key1').trimEnd();
  const data = new TextEncoder().encode('hello');
  const sidecar = await signDetached(data, 'example.org', 'key1', priv, { time: FIXED_TIME });

  const { records: [bareCr] } = await verify(data, { sidecar, ...makeVerifierNetwork(priv, { dnssec: false, httpsLine: txt + '\r' }) });
  assert.equal(bareCr.status, 'Unable to verify');

  const { records: [lf] } = await verify(data, { sidecar, ...makeVerifierNetwork(priv, { dnssec: false, httpsLine: txt + '\n' }) });
  assert.equal(lf.status, 'Verified (DNS + HTTPS)');
  assert.equal(lf.path, 'dns+https');

  const { records: [crlf] } = await verify(data, { sidecar, ...makeVerifierNetwork(priv, { dnssec: false, httpsLine: txt + '\r\n' }) });
  assert.equal(crlf.status, 'Verified (DNS + HTTPS)');
  assert.equal(crlf.path, 'dns+https');
});

// ============================================================================
// 4. DNSSEC opt-out (web/optout.ts): RSA exponent > 4 bytes & Ed25519 (alg 15)
// ============================================================================
test('web/optout.ts verifies RSA exponents > 4 bytes (1-octet and 3-octet RFC 3110) and Ed25519 (alg 15)', async () => {
  const { authenticatedOptOut } = await importWebModule('web/optout.ts');

  // 5-byte RSA exponent (0x01_00_00_00_01 = 2^32 + 1) — would overflow 32-bit shifts.
  const rsa5 = makeOptOutPackets({ kind: 'rsa', minExponent: 0x0100000001n });
  assert.equal(await authenticatedOptOut(rsa5.denial, 'example.org', 'org', rsa5.keys), true);

  // 260-byte RSA exponent — exercises RFC 3110 §2 3-octet length prefix (0x00, hi, lo).
  const rsa260 = makeOptOutPackets({ kind: 'rsa', minExponent: (1n << 2072n) + 1n });
  assert.equal(await authenticatedOptOut(rsa260.denial, 'example.org', 'org', rsa260.keys), true);

  // Invalid leading-zero RSA exponent is rejected.
  const rsaBadExp = makeOptOutPackets({ kind: 'rsa', minExponent: 0x0100000001n, leadingZeroExp: true });
  assert.equal(await authenticatedOptOut(rsaBadExp.denial, 'example.org', 'org', rsaBadExp.keys), false);

  // DNSSEC algorithm 15 (Ed25519) valid signature succeeds; tampered signature fails.
  const ed = makeOptOutPackets({ kind: 'ed25519' });
  assert.equal(await authenticatedOptOut(ed.denial, 'example.org', 'org', ed.keys), true);

  const edBad = makeOptOutPackets({ kind: 'ed25519', tamperSig: true });
  assert.equal(await authenticatedOptOut(edBad.denial, 'example.org', 'org', edBad.keys), false);
});

// ============================================================================
// 5. Optional .pub warning in web/check-domain.ts
// ============================================================================
test('web/check-domain.ts reports optional .pub errors as warnings and preserves readiness', async () => {
  const { checkPublicKeyFile, pubFinding, verdict } = await importWebModule('web/check-domain.ts');
  const key = generateKey('mldsa87');
  const other = generateKey('mldsa87');
  const pubB64 = publicKeyFile(key, 'example.org', 'key1').trimEnd();
  const otherB64 = publicKeyFile(other, 'example.org', 'key1').trimEnd();
  const ph = createHash('sha512').update(publicKey(key)).digest('base64');
  const line = dnsTxtRecord(key);
  const keyRec = { algorithm: 'mldsa87', fingerprint: ph, revoked: false, line };

  const ok = checkPublicKeyFile(new TextEncoder().encode(pubB64), keyRec, 'example.org', 'key1');
  assert.equal(ok.kind, 'verified');

  const dnsSecure = { diag: { owner: 'key1._sdpp.example.org', state: 'secure', rcode: 'NOERROR', txt: [line] }, key: keyRec };
  const dnsInsecure = { diag: { state: 'insecure', rcode: 'NOERROR', txt: [line] }, key: keyRec };

  // Servers such as GitHub Pages map .pub to application/x-mspublisher; a matching .pub must verify without warning.
  const pubNonText = pubFinding(dnsSecure, {
    ok: true, body: new TextEncoder().encode(pubB64 + '\n'),
    reason: 'HTTP 200', contentType: 'application/x-mspublisher',
  });
  assert.equal(pubNonText.kind, 'verified');
  assert.equal(pubNonText.summary, 'Present; its SHA-512 equals ph (ML-DSA-87 public key).');

  const wrong = checkPublicKeyFile(new TextEncoder().encode(otherB64), keyRec, 'example.org', 'key1');
  assert.equal(wrong.kind, 'warn');
  assert.match(wrong.summary, /^Optional \.pub key file /);
  assert.ok(!/Verifiers cannot confirm/i.test(wrong.summary));

  const missing = pubFinding(dnsSecure, { ok: false, reason: 'Server returned HTTP 404 (expected HTTP 200).' });
  assert.equal(missing.kind, 'warn');
  assert.match(missing.summary, /^Optional \.pub key file not available:/);
  assert.ok(!/Verifiers cannot confirm/i.test(missing.summary));

  // Valid DNSSEC domain remains Ready (DNSSEC) even when optional .pub is wrong or missing.
  const dnssecReady = verdict(dnsSecure, undefined, wrong, 'example.org', 'key1', 'key1._sdpp.example.org');
  assert.equal(dnssecReady.kind, 'verified');
  assert.equal(dnssecReady.badge, 'Ready (DNSSEC)');
  assert.ok(!/Verifiers cannot confirm/i.test(dnssecReady.summary));

  // Website files do not supply missing DNS votes or a capture.
  const httpsOk = { ok: true, body: new TextEncoder().encode(httpsKeyFile(key, 'example.org', 'key1')), reason: 'HTTP 200', contentType: 'text/plain' };
  assert.equal(verdict(dnsInsecure, httpsOk, wrong, 'example.org', 'key1', 'key1._sdpp.example.org').kind, 'invalid');
  dnsInsecure.diag.resolvers = ['Cloudflare', 'Google', 'Quad9'];
  const incomplete = verdict(dnsInsecure, httpsOk, wrong, 'example.org', 'key1', 'key1._sdpp.example.org');
  assert.equal(incomplete.badge, 'Setup incomplete');
  const httpsReady = verdict(dnsInsecure, httpsOk, wrong, 'example.org', 'key1', 'key1._sdpp.example.org',
    { onRecordSince: FIXED_TIME });
  assert.equal(httpsReady.kind, 'verified');
  assert.equal(httpsReady.badge, 'Ready (DNS + public record)');
  assert.match(httpsReady.summary, /Warning: Optional \.pub key file/);
  assert.ok(!/Verifiers cannot confirm/i.test(httpsReady.summary));

  const { assess } = await importWebModule('web/witness.ts');
  const tie = assess([
    { id: 'ia', observations: [{ at: FIXED_TIME, match: true }] },
    { id: 'arquivo', observations: [{ at: FIXED_TIME, match: false }] },
  ], FIXED_TIME);
  const conflict = verdict(dnsInsecure, httpsOk, ok, 'example.org', 'key1', 'key1._sdpp.example.org', tie);
  assert.equal(conflict.badge, 'Not ready');
  assert.match(conflict.summary, /Newest capture differs/);
});

// ============================================================================
// 6. Node signFile & signFolder: error handling, symlinks, crypto verification
// ============================================================================
test('signFile propagates invalid arguments and EmbedError; falls back only on container/profile/size limits', async () => {
  const priv = generateKey('mldsa87');

  // Unsupported container (.txt) falls back to detached.
  const txt = await signFile(new TextEncoder().encode('plain text'), 'example.org', 'key1', priv, { filename: 'a.txt', time: FIXED_TIME });
  assert.equal(txt.mode, 'detached');
  assert.ok(txt.sidecar);

  // Unsupported profile (duplicate dict key PDF) falls back to detached.
  const badPdf = await signFile(makeClassicPdf('/Type /Catalog '), 'example.org', 'key1', priv, { filename: 'bad.pdf', time: FIXED_TIME });
  assert.equal(badPdf.mode, 'detached');
  assert.ok(badPdf.sidecar);

  // Invalid signer argument (invalid domain) MUST NOT fall back to detached — propagates FormatError.
  await assert.rejects(
    signFile(makePng(), 'not a domain!', 'key1', priv, { filename: 'a.png', time: FIXED_TIME }),
    err => err instanceof FormatError,
  );

  // Payload-too-large when co-signing an already-full embedded file falls back to detached.
  let fullPng = makePng();
  for (let i = 0; i < 16; i++) {
    fullPng = await signEmbedded(fullPng, 'example.org', `k${i}`, priv, { filename: 'full.png', time: FIXED_TIME });
  }
  const over = await signFile(fullPng, 'example.org', 'k16', priv, { filename: 'full.png', time: FIXED_TIME });
  assert.equal(over.mode, 'detached');
  assert.ok(over.sidecar);
});

test('signFolder skips symlinks, protects symlinked sidecars, and verifies existing records cryptographically', async (t) => {
  const priv1 = generateKey('mldsa87');
  const priv2 = generateKey('mldsa87');
  const net1 = makeVerifierNetwork(priv1, { dnssec: true });

  const base = await fs.mkdtemp(join(HERE, '.wave2-folder-'));
  try {
    const target = join(base, 'target');
    const outside = join(base, 'outside');
    await fs.mkdir(target);
    await fs.mkdir(outside);
    await fs.writeFile(join(outside, 'secret.txt'), 'do not touch');

    // 1. Directory symlink (junction on Windows, dir symlink on POSIX) pointing outside target.
    await fs.symlink(outside, join(target, 'escape-dir'), process.platform === 'win32' ? 'junction' : 'dir');

    // 2. Sidecar symlink (junction on Windows, file symlink on POSIX) at notes.txt.sdpp.
    await fs.writeFile(join(target, 'notes.txt'), 'hello notes');
    const outsideSidecarTarget = join(outside, 'sidecar-target');
    await fs.mkdir(outsideSidecarTarget);
    await fs.symlink(outsideSidecarTarget, join(target, 'notes.txt.sdpp'), process.platform === 'win32' ? 'junction' : 'dir');

    // 3. Real file symlink if permitted by OS (POSIX or Windows Dev Mode).
    let createdFileLink = false;
    try {
      await fs.symlink(join(outside, 'secret.txt'), join(target, 'file-link.txt'), 'file');
      createdFileLink = true;
    } catch (err) {
      if (err.code !== 'EPERM') throw err;
    }

    // 4. Forged detached sidecar: matching d=example.org; s=key1; k=<our key>; h=<correct digest>; CORRUPTED b=!
    const forgedTxt = new TextEncoder().encode('forged target content');
    await fs.writeFile(join(target, 'forged.txt'), forgedTxt);
    const validSidecar = Buffer.from(await signDetached(forgedTxt, 'example.org', 'key1', priv1, { time: FIXED_TIME })).toString('ascii');
    const forgedSidecar = validSidecar.replace(/; b=([A-Za-z0-9+/=]+)/, (_, s) => `; b=${s[0] === 'A' ? 'B' : 'A'}${s.slice(1)}`);
    assert.notEqual(forgedSidecar, validSidecar);
    await fs.writeFile(join(target, 'forged.txt.sdpp'), forgedSidecar, 'ascii');

    // 5. Same (domain, selector) signed validly by a DIFFERENT key (priv2): must NOT be treated as isMine!
    const otherKeyTxt = new TextEncoder().encode('other key content');
    await fs.writeFile(join(target, 'otherkey.txt'), otherKeyTxt);
    const otherKeySidecar = await signDetached(otherKeyTxt, 'example.org', 'key1', priv2, { time: FIXED_TIME });
    await fs.writeFile(join(target, 'otherkey.txt.sdpp'), otherKeySidecar);

    // 6. Forged embedded PNG (corrupted b= inside valid sdPP chunk): must be overwritten with valid signature!
    const signedPng = Buffer.from(await signEmbedded(makePng(), 'example.org', 'key1', priv1, { filename: 'img.png', time: FIXED_TIME }));
    const sigPos = signedPng.indexOf(Buffer.from('; b='));
    assert.ok(sigPos > 0);
    // Flip a character inside the Base64 signature and recompute the sdPP chunk CRC so PNG framing stays valid.
    const sdppTypePos = signedPng.indexOf(Buffer.from('sdPP'));
    const chunkLen = signedPng.readUInt32BE(sdppTypePos - 4);
    const mutated = Buffer.from(signedPng);
    const flipIdx = sigPos + 4;
    mutated[flipIdx] = mutated[flipIdx] === 0x41 ? 0x42 : 0x41;
    mutated.writeUInt32BE(crc32(mutated.subarray(sdppTypePos, sdppTypePos + 4 + chunkLen)), sdppTypePos + 4 + chunkLen);
    await fs.writeFile(join(target, 'img.png'), mutated);

    const warnings = [];
    const written = await signFolder(target, 'example.org', 'key1', priv1, {
      time: FIXED_TIME,
      warn: msg => warnings.push(msg),
    });

    // Outside directory was never touched.
    assert.deepEqual(await fs.readdir(outside), ['secret.txt', 'sidecar-target']);
    assert.deepEqual(await fs.readdir(outsideSidecarTarget), []);

    // Symlinked sidecar produced a warning and was skipped.
    assert.ok(warnings.some(w => w.includes('notes.txt.sdpp') && /symbolic link/i.test(w)));
    assert.ok(!written.some(p => p.endsWith('notes.txt.sdpp')));
    if (createdFileLink) assert.ok(!written.some(p => p.endsWith('file-link.txt.sdpp')));

    // Forged detached sidecar was replaced with a single valid signature from priv1.
    assert.ok(written.includes(join(target, 'forged.txt.sdpp')));
    const { records: forgedResults } = await verify(forgedTxt, { sidecar: new Uint8Array(await fs.readFile(join(target, 'forged.txt.sdpp'))), ...net1 });
    assert.equal(forgedResults.length, 1);
    assert.equal(forgedResults[0].status, 'Verified (DNSSEC)');

    // Same (domain, selector) with a different key was NOT skipped: priv1 co-signed alongside priv2.
    assert.ok(written.includes(join(target, 'otherkey.txt.sdpp')));
    const coSidecarText = await fs.readFile(join(target, 'otherkey.txt.sdpp'), 'ascii');
    assert.equal(coSidecarText.trim().split('\n').length, 2);

    // Forged embedded PNG was replaced with a single valid embedded signature from priv1.
    assert.ok(written.includes(join(target, 'img.png')));
    const { records: pngResults } = await verify(new Uint8Array(await fs.readFile(join(target, 'img.png'))), { filename: 'img.png', ...net1 });
    assert.equal(pngResults.length, 1);
    assert.equal(pngResults[0].status, 'Verified (DNSSEC)');

    // Second run is idempotent: skips all already-signed files.
    const second = await signFolder(target, 'example.org', 'key1', priv1, { time: FIXED_TIME, warn: () => {} });
    assert.deepEqual(second, []);

    // If Windows prevented creating a real file symlink, verify entry.isSymbolicLink() skips file entries via mock.
    if (!createdFileLink) {
      const origReaddir = fs.readdir;
      t.mock.method(fs, 'readdir', async (dir, opts) => {
        const res = await origReaddir(dir, opts);
        if (dir === target && opts?.withFileTypes) {
          res.push({
            name: 'mocked-file-link.txt',
            isSymbolicLink: () => true,
            isDirectory: () => false,
            isFile: () => true,
          });
        }
        return res;
      });
      const third = await signFolder(target, 'example.org', 'key1', priv1, { time: FIXED_TIME, warn: () => {} });
      assert.deepEqual(third, []);
    }
  } finally {
    await fs.rm(base, { recursive: true, force: true });
  }
});

// ============================================================================
// 7. Node adapter preserves `path` & HTTPS deadline bounds dns.promises.lookup
// ============================================================================
test('verify preserves authorization path for Verified/Revoked and omits it otherwise', async () => {
  const priv = generateKey('mldsa87');
  const data = new TextEncoder().encode('path check payload');
  const sidecar = await signDetached(data, 'example.org', 'key1', priv, { time: FIXED_TIME });

  const { records: [vDnssec] } = await verify(data, { sidecar, ...makeVerifierNetwork(priv, { dnssec: true }) });
  assert.equal(vDnssec.status, 'Verified (DNSSEC)');
  assert.equal(vDnssec.path, 'dnssec');

  const { records: [vHttps] } = await verify(data, { sidecar, ...makeVerifierNetwork(priv, { dnssec: false }) });
  assert.equal(vHttps.status, 'Verified (DNS + HTTPS)');
  assert.equal(vHttps.path, 'dns+https');

  const { records: [rDnssec] } = await verify(data, { sidecar, ...makeVerifierNetwork(priv, { dnssec: true, revoked: true }) });
  assert.equal(rDnssec.status, 'Revoked');
  assert.equal(rDnssec.path, 'dnssec');

  const { records: [rDns], httpsLookups } = await verify(data, { sidecar, ...makeVerifierNetwork(priv, { dnssec: false, revoked: true }) });
  assert.equal(rDns.status, 'Revoked');
  assert.equal(rDns.path, 'dns');
  assert.equal(httpsLookups, 0);
  const single = await verify(data, { sidecar, lookupTxt: () => ({ state: 'insecure', txt: [dnsTxtRecord(priv)] }),
    fetchHttpsKey: () => dnsTxtRecord(priv) });
  assert.equal(single.records[0].status, 'Unable to verify');
  assert.equal(single.httpsLookups, 0);

  const { records: [invalid] } = await verify(new TextEncoder().encode('tampered'), { sidecar, ...makeVerifierNetwork(priv, { dnssec: true }) });
  assert.equal(invalid.status, 'Invalid');
  assert.equal(invalid.path, undefined);

  const { records: [unsigned] } = await verify(data, { ...makeVerifierNetwork(priv, { dnssec: true }) });
  assert.equal(unsigned.status, 'Unsigned');
  assert.equal(unsigned.path, undefined);
});

test('fetchHttpsKey deadline bounds a hung dns.promises.lookup call', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
  let lookupCalls = 0;
  t.mock.method(dns.promises, 'lookup', () => {
    lookupCalls++;
    return new Promise(() => {});
  });

  const pending = fetchHttpsKey('example.org', 'key1', Buffer.alloc(64).toString('base64'));
  // Yield once so fetchHttpsKey enters lookupWithDeadline and schedules its timer.
  await Promise.resolve();
  t.mock.timers.tick(8001);

  await assert.rejects(
    pending,
    err => err instanceof DiscoveryError && /deadline exceeded/i.test(err.message),
  );
  assert.equal(lookupCalls, 1);
});

// ============================================================================
// 8. RFC 3161 TSA path building with cross-signed roots (e.g. DigiCert G4)
// ============================================================================
test('verify trusts RFC 3161 tokens that embed a cross-signed copy of a trusted root', async () => {
  const content = new Uint8Array(await fs.readFile(join(REPO_ROOT, 'examples', 'dispatch.txt')));
  const sidecar = new Uint8Array(await fs.readFile(join(REPO_ROOT, 'examples', 'dispatch.txt.sdpp')));
  const key = parseRecord(Buffer.from(sidecar).toString('ascii').trimEnd()).publicKey;
  const keyLine = dnsTxtRecord(key);
  const file = await fs.readFile(join(REPO_ROOT, 'public', '.well-known', 'sdpp', `${keyFileStem(keyFingerprint(key))}.txt`), 'ascii');
  const net = {
    witnesses: [],
    lookupProvider: async () => ({ txt: [keyLine], state: 'insecure' }),
    fetchHttpsKey: async () => file,
  };

  const trusted = await verify(content, { sidecar, tsaRoots: 'public', ...net });
  assert.equal(trusted.records[0].status, 'Verified (DNS + HTTPS)');
  assert.equal(trusted.records[0].timeEvidence.status, 'trusted');
  assert.match(trusted.records[0].timeEvidence.authority, /DigiCert/);
  assert.deepEqual(trusted.records[0].timeEvidence.warnings, []);

  // Using an unrelated root must still reject the same token.
  const roots = PUBLIC_TSA_ROOTS_PEM.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  const nonDigiCert = roots.find(pem => !new X509Certificate(pem).subject.includes('DigiCert'));
  assert.ok(nonDigiCert);
  const untrusted = await verify(content, { sidecar, tsaRoots: nonDigiCert, ...net });
  assert.equal(untrusted.records[0].timeEvidence.status, 'untrusted');
});
