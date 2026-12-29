// Cryptographic, attack-vector, and browser UI tests for:
//  - Optional archived DNSSEC chains (dns=) + joint RFC 3161 timestamps
//  - Key retirement cutoffs (na=<unix>) fail-closed enforcement
//  - RFC 4998 §5.3 historical-policy timestamp renewal & per-branch isolation
//  - Explicit offline archive-only verification mode (0 network calls)
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import {
  BitString, Integer, ObjectIdentifier, OctetString, Sequence, Utf8String,
} from 'asn1js';
import {
  Accuracy, AlgorithmIdentifier, Attribute, AttributeTypeAndValue, BasicConstraints, Certificate, ContentInfo,
  EncapsulatedContentInfo, Extension, ExtKeyUsage, IssuerAndSerialNumber, MessageImprint, SignedAndUnsignedAttributes,
  SignedData, SignerInfo, TSTInfo,
} from 'pkijs';
import { expect, test } from '@playwright/test';
import { answer, decode, type Answer as RR, type Packet } from '@leichtgewicht/dns-packet';
import live from '../fixtures/sdpp-live-dnssec-00.json' with { type: 'json' };
import evidence from '../fixtures/sdpp-dnssec-evidence-00.json' with { type: 'json' };
import { validateLive, type Query } from '../web/dnssec-live';
import { liveResolver } from '../web/doh';
import {
  archivalImprintInput, base64, httpsRecordLine, keyRecordLine, parse, sha512, signingInput, utf8, verify,
  type DnssecState, type RootTrustAnchor,
} from '../web/core';
import { computeDsDigest, computeKeyTag } from '../web/dnssec-crypto';
import { generateKey, publicKeyOf } from '../web/keyfile';
import { signRecord } from '../web/sign-core';
import { timestampValidator, type TimestampPolicy } from '../web/timestamps';
import { clickVerify, content, openAdvanced, outcome, ref, secureDns, selectFiles } from './helpers';

// =============================================================================
// Programmatic uncompressed DNSSEC wire + real crypto chain builder
// =============================================================================

function encodeWireName(name: string): Buffer {
  const clean = name.replace(/\.+$/, '').toLowerCase();
  if (!clean) return Buffer.from([0]);
  const parts: Buffer[] = [];
  for (const label of clean.split('.')) {
    const b = Buffer.from(label, 'ascii');
    parts.push(Buffer.from([b.length]), b);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

function labelCount(name: string): number {
  const clean = name.replace(/\.+$/, '');
  return clean ? clean.split('.').length : 0;
}

function encodeWireRr(owner: string, type: number, ttl: number, rdata: Buffer, cls = 1): Buffer {
  const nameBuf = encodeWireName(owner);
  const hdr = Buffer.alloc(10);
  hdr.writeUInt16BE(type, 0);
  hdr.writeUInt16BE(cls, 2);
  hdr.writeUInt32BE(ttl, 4);
  hdr.writeUInt16BE(rdata.length, 8);
  return Buffer.concat([nameBuf, hdr, rdata]);
}

interface WireRr {
  owner: string;
  type: number;
  ttl: number;
  rdata: Buffer;
  wire: Buffer;
}

function makeWireRr(owner: string, type: number, ttl: number, rdata: Buffer): WireRr {
  return { owner, type, ttl, rdata, wire: encodeWireRr(owner, type, ttl, rdata) };
}

function makeTxtRdata(text: string): Buffer {
  const bytes = Buffer.from(text, 'utf8');
  const chunks: Buffer[] = [];
  for (let i = 0; i < bytes.length; i += 255) {
    const slice = bytes.subarray(i, i + 255);
    chunks.push(Buffer.from([slice.length]), slice);
  }
  if (!chunks.length) chunks.push(Buffer.from([0]));
  return Buffer.concat(chunks);
}

interface ZoneKey {
  algorithm: number;
  flags: number;
  rdata: Buffer;
  keyTag: number;
  signBytes: (data: Buffer) => Buffer;
}

function makeZoneKey(alg: 8 | 13 | 15, flags: 256 | 257, rsaBits = 2048): ZoneKey {
  let pubKeyBytes: Buffer;
  let signBytes: (data: Buffer) => Buffer;
  if (alg === 8) {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: rsaBits });
    const jwk = publicKey.export({ format: 'jwk' });
    const e = Buffer.from(jwk.e!, 'base64url');
    const n = Buffer.from(jwk.n!, 'base64url');
    pubKeyBytes = e.length < 256
      ? Buffer.concat([Buffer.from([e.length]), e, n])
      : Buffer.concat([Buffer.from([0, e.length >> 8, e.length & 0xff]), e, n]);
    signBytes = data => cryptoSign('sha256', data, privateKey);
  } else if (alg === 13) {
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const jwk = publicKey.export({ format: 'jwk' });
    pubKeyBytes = Buffer.concat([
      Buffer.from(jwk.x!, 'base64url'),
      Buffer.from(jwk.y!, 'base64url'),
    ]);
    signBytes = data => cryptoSign('sha256', data, { key: privateKey, dsaEncoding: 'ieee-p1363' });
  } else {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const jwk = publicKey.export({ format: 'jwk' });
    pubKeyBytes = Buffer.from(jwk.x!, 'base64url');
    signBytes = data => cryptoSign(null, data, privateKey);
  }
  const rdata = Buffer.alloc(4 + pubKeyBytes.length);
  rdata.writeUInt16BE(flags, 0);
  rdata[2] = 3; // protocol
  rdata[3] = alg;
  pubKeyBytes.copy(rdata, 4);
  return { algorithm: alg, flags, rdata, keyTag: computeKeyTag(rdata), signBytes };
}

function makeDsRdata(owner: string, key: ZoneKey, digestType = 2): Buffer {
  const digest = computeDsDigest(encodeWireName(owner), key.rdata, digestType)!;
  const hdr = Buffer.alloc(4);
  hdr.writeUInt16BE(key.keyTag, 0);
  hdr[2] = key.algorithm;
  hdr[3] = digestType;
  return Buffer.concat([hdr, Buffer.from(digest)]);
}

function signRrset(
  rrs: WireRr[],
  signer: ZoneKey,
  signersName: string,
  inception: number,
  expiration: number,
  opts: { labels?: number; originalTtl?: number } = {},
): WireRr {
  const first = rrs[0];
  const labels = opts.labels ?? labelCount(first.owner);
  const originalTtl = opts.originalTtl ?? first.ttl;
  const signerWire = encodeWireName(signersName);
  const sigHdr = Buffer.alloc(18);
  sigHdr.writeUInt16BE(first.type, 0);
  sigHdr[2] = signer.algorithm;
  sigHdr[3] = labels;
  sigHdr.writeUInt32BE(originalTtl, 4);
  sigHdr.writeUInt32BE(expiration >>> 0, 8);
  sigHdr.writeUInt32BE(inception >>> 0, 12);
  sigHdr.writeUInt16BE(signer.keyTag, 16);
  const rrsigPrefix = Buffer.concat([sigHdr, signerWire]);

  // RFC 4034 §6.3 canonical sort by RDATA
  const sorted = [...rrs].sort((a, b) => Buffer.compare(a.rdata, b.rdata));
  const ownerWire = encodeWireName(first.owner);
  const canonical = sorted.map(rr => {
    const h = Buffer.alloc(10);
    h.writeUInt16BE(rr.type, 0);
    h.writeUInt16BE(1, 2);
    h.writeUInt32BE(originalTtl, 4);
    h.writeUInt16BE(rr.rdata.length, 8);
    return Buffer.concat([ownerWire, h, rr.rdata]);
  });

  const tbs = Buffer.concat([rrsigPrefix, ...canonical]);
  const sig = signer.signBytes(tbs);
  const rdata = Buffer.concat([rrsigPrefix, sig]);
  return makeWireRr(first.owner, 46, first.ttl, rdata);
}

interface BuiltChain {
  rawDns: Uint8Array;
  dnsBase64: string;
  rootAnchor: RootTrustAnchor;
  rootDigestHex: string;
  rootKsk: ZoneKey;
  domainZsk: ZoneKey;
  txtOwner: string;
  inception: number;
  expiration: number;
}

function buildArchiveChain(opts: {
  domain?: string;
  selector?: string;
  txtLine: string;
  tldAlg?: 8 | 13 | 15;
  tldRsaBits?: number;
  domainAlg?: 8 | 13 | 15;
  cnameHops?: number;
  inception?: number;
  expiration?: number;
  rootValidFrom?: number;
  rootValidUntil?: number | null;
  txtLabelsOverride?: number;
  extraRrs?: Buffer[];
}): BuiltChain {
  const domain = opts.domain ?? 'example.org';
  const selector = opts.selector ?? 'key1';
  const tld = domain.split('.').slice(-1)[0];
  const inception = opts.inception ?? 1795000000;
  const expiration = opts.expiration ?? 1796000000;

  // Root zone (RSA-2048 KSK + ZSK)
  const rootKsk = makeZoneKey(8, 257, 2048);
  const rootZsk = makeZoneKey(8, 256, 2048);
  const rootDigest = computeDsDigest(encodeWireName('.'), rootKsk.rdata, 2)!;
  const rootDigestHex = Buffer.from(rootDigest).toString('hex').toUpperCase();
  const rootAnchor: RootTrustAnchor = {
    id: 'TEST-ROOT',
    keyTag: rootKsk.keyTag,
    algorithm: rootKsk.algorithm,
    digestType: 2,
    digest: rootDigestHex,
    validFrom: opts.rootValidFrom ?? Date.UTC(2020, 0, 1),
    validUntil: opts.rootValidUntil ?? null,
  };

  // TLD zone (default RSA-1024 to test real-world historical TLD ZSKs)
  const tldKsk = makeZoneKey(opts.tldAlg ?? 8, 257, opts.tldRsaBits ?? 1024);
  const tldZsk = makeZoneKey(opts.tldAlg ?? 8, 256, opts.tldRsaBits ?? 1024);

  // Leaf domain zone (default ECDSA P-256)
  const domainKsk = makeZoneKey(opts.domainAlg ?? 13, 257, 2048);
  const domainZsk = makeZoneKey(opts.domainAlg ?? 13, 256, 2048);

  const rootKeys = [makeWireRr('.', 48, 172800, rootKsk.rdata), makeWireRr('.', 48, 172800, rootZsk.rdata)];
  const rootKeysSig = signRrset(rootKeys, rootKsk, '.', inception, expiration);
  const tldDs = [makeWireRr(tld, 43, 86400, makeDsRdata(tld, tldKsk, 2))];
  const tldDsSig = signRrset(tldDs, rootZsk, '.', inception, expiration);

  const tldKeys = [makeWireRr(tld, 48, 3600, tldKsk.rdata), makeWireRr(tld, 48, 3600, tldZsk.rdata)];
  const tldKeysSig = signRrset(tldKeys, tldKsk, tld, inception, expiration);
  const domDs = [makeWireRr(domain, 43, 3600, makeDsRdata(domain, domainKsk, 2))];
  const domDsSig = signRrset(domDs, tldZsk, tld, inception, expiration);

  const domKeys = [makeWireRr(domain, 48, 3600, domainKsk.rdata), makeWireRr(domain, 48, 3600, domainZsk.rdata)];
  const domKeysSig = signRrset(domKeys, domainKsk, domain, inception, expiration);

  const wireList: Buffer[] = [
    ...rootKeys.map(r => r.wire), rootKeysSig.wire,
    ...tldDs.map(r => r.wire), tldDsSig.wire,
    ...tldKeys.map(r => r.wire), tldKeysSig.wire,
    ...domDs.map(r => r.wire), domDsSig.wire,
    ...domKeys.map(r => r.wire), domKeysSig.wire,
  ];

  // Optional CNAME hops inside domain
  let currentOwner = `${selector}._sdpp.${domain}`;
  const hops = opts.cnameHops ?? 0;
  for (let h = 1; h <= hops; h++) {
    const nextOwner = `hop${h}._sdpp.${domain}`;
    const cnameRr = [makeWireRr(currentOwner, 5, 300, encodeWireName(nextOwner))];
    const cnameSig = signRrset(cnameRr, domainZsk, domain, inception, expiration);
    wireList.push(cnameRr[0].wire, cnameSig.wire);
    currentOwner = nextOwner;
  }

  const txtRr = [makeWireRr(currentOwner, 16, 300, makeTxtRdata(opts.txtLine))];
  const txtSig = signRrset(txtRr, domainZsk, domain, inception, expiration, { labels: opts.txtLabelsOverride });
  wireList.push(txtRr[0].wire, txtSig.wire);

  if (opts.extraRrs) wireList.push(...opts.extraRrs);

  const rawDns = new Uint8Array(Buffer.concat(wireList));
  return {
    rawDns,
    dnsBase64: base64(rawDns),
    rootAnchor,
    rootDigestHex,
    rootKsk,
    domainZsk,
    txtOwner: currentOwner,
    inception,
    expiration,
  };
}

// =============================================================================
// Programmatic real RFC 3161 TSA builder (WebCrypto + pkijs)
// =============================================================================

test('live DNSSEC conformance: freshness and authenticated delegation denials', async () => {
  const owner = 'key1._sdpp.example.org';
  const rootAnchors = [{ id: 'test', keyTag: live.root_tag, digest: live.root_digest, digestType: 2,
    algorithm: 15, validFrom: 0, validUntil: null }];
  const run = async (denial?: string, offset = 0) => {
    const packets = new Map(Object.entries(live.replies));
    if (denial) {
      packets.set('example.org. DS', denial);
      packets.set(`${owner}. TXT`, live.unsigned_txt);
    }
    const query: Query = async (name, type) => {
      const key = `${name === '.' ? '' : name}. ${type}`;
      const value = packets.get(key);
      if (!value) throw new Error(`Missing test response for ${key}`);
      return decode(Buffer.from(value, 'base64'));
    };
    return validateLive(owner, await query(owner, 'TXT'), query, { rootAnchors }, (live.now + offset) * 1000);
  };
  expect(await run()).toEqual({ state: 'secure', txt: ['verified locally'] });
  for (const offset of [-61, 61]) await expect(run(undefined, offset)).rejects.toThrow();
  for (const packet of Object.values(live.denials)) {
    expect(await run(packet)).toEqual({ state: 'insecure', txt: ['verified locally'] });
  }
  for (const packet of Object.values(live.invalid_denials)) await expect(run(packet)).rejects.toThrow(/delegation/);
});

test('a locally captured DNSSEC chain binds the file signature to a trusted timestamp offline', async () => {
  const rootAnchors = [{ id: 'test', keyTag: evidence.root_tag, digest: evidence.root_digest, digestType: 2,
    algorithm: 15, validFrom: 0, validUntil: null }];
  const query: Query = async (name, type) => {
    const key = `${name === '.' ? '' : name}. ${type}`;
    const value = new Map(Object.entries(evidence.replies)).get(key);
    if (!value) throw new Error(`Missing test response for ${key}`);
    return decode(Buffer.from(value, 'base64'));
  };
  const record = parse(ref.record);
  const now = evidence.now * 1000;
  let captured = new Uint8Array();
  const result = await validateLive(record.name, await query(record.name, 'TXT'), query,
    { rootAnchors, capture: wire => { captured = new Uint8Array(wire); } }, now);
  expect(result.state).toBe('secure');
  const target = archivalImprintInput(signingInput(record.unsigned, 'detached'), record.signature, captured);
  const tsa = await createTestTsa({ cn: 'Capture test TSA' });
  const token = await tsa.issueToken(target, now, { millis: 500 });
  const line = `${ref.record}; dns=${base64(captured)}; tst=${base64(token)}\n`;
  const report = await verify(content, utf8.encode(line), {
    offlineArchiveOnly: true, validateTimestamp: timestampValidator(tsa.pem), archiveRootAnchors: rootAnchors,
  });
  expect(report.records[0].archiveEvidence).toMatchObject({ status: 'verified', existedByMs: now + 500 });
});

test('local DNSSEC validates the fetched chain, not the resolver AD flag', async () => {
  const now = Math.floor(Date.now() / 1000);
  const chain = buildArchiveChain({ txtLine: 'verified locally', cnameHops: 1, inception: now - 60, expiration: now + 600 });
  const rows: RR[] = [];
  for (let offset = 0; offset < chain.rawDns.length;) {
    const row = answer.decode(chain.rawDns, offset);
    rows.push(row);
    offset += answer.encodingLength(row);
  }
  const query: Query = async (owner, type) => ({ answers: rows.filter(rr => rr.name === owner &&
    (rr.type === type || (rr.type === 'RRSIG' && rr.data.typeCovered === type))) });
  const packet: Packet = { flag_ad: false, answers: rows.filter(rr => rr.type === 'TXT' || rr.type === 'CNAME' ||
    (rr.type === 'RRSIG' && ['TXT', 'CNAME'].includes(rr.data.typeCovered))) };
  const run = (rootAnchors = [chain.rootAnchor]) => validateLive('key1._sdpp.example.org', packet, query, { rootAnchors });
  expect(await run()).toEqual({ state: 'secure', txt: ['verified locally'] });
  packet.flag_ad = true;
  await expect(run([])).rejects.toThrow();
  const sig = packet.answers!.find(rr => rr.type === 'RRSIG');
  if (sig?.type !== 'RRSIG') throw new Error('missing test signature');
  sig.data.signature[0] ^= 1;
  await expect(run()).rejects.toThrow();
  packet.answers = packet.answers!.filter(rr => rr.type !== 'RRSIG');
  await expect(run()).rejects.toThrow();
});

interface TestTsa {
  pem: string;
  issueToken: (
    target: Uint8Array,
    genTimeMs: number,
    accuracy?: { seconds?: number; millis?: number; micros?: number } | null,
  ) => Promise<Uint8Array>;
}

function derToPem(der: ArrayBuffer): string {
  const b64 = Buffer.from(der).toString('base64');
  return `-----BEGIN CERTIFICATE-----\n${b64.match(/.{1,64}/g)!.join('\n')}\n-----END CERTIFICATE-----\n`;
}

async function createTestTsa(opts: {
  cn: string;
  keyType?: 'p256' | 'rsa2048' | 'rsa1024';
  notBefore?: Date;
  notAfter?: Date;
}): Promise<TestTsa> {
  const keyType = opts.keyType ?? 'p256';
  const notBefore = opts.notBefore ?? new Date(Date.UTC(2020, 0, 1));
  const notAfter = opts.notAfter ?? new Date(Date.UTC(2035, 0, 1));

  const genKey = async (kind: 'p256' | 'rsa2048' | 'rsa1024') => {
    if (kind === 'p256') {
      return crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    }
    const modulusLength = kind === 'rsa1024' ? 1024 : 2048;
    return crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify'],
    );
  };

  // Root CA uses P-256 (always strong) unless leaf is RSA-1024, in which case leaf carries the weak key.
  const rootPair = await genKey('p256');
  const leafPair = await genKey(keyType);

  const rootCert = new Certificate();
  rootCert.version = 2;
  rootCert.serialNumber = new Integer({ value: 1 });
  const setDn = (cert: Certificate, issuerCn: string, subjectCn: string) => {
    cert.issuer.typesAndValues.push(new AttributeTypeAndValue({ type: '2.5.4.3', value: new Utf8String({ value: issuerCn }) }));
    cert.subject.typesAndValues.push(new AttributeTypeAndValue({ type: '2.5.4.3', value: new Utf8String({ value: subjectCn }) }));
  };
  setDn(rootCert, `${opts.cn} Root`, `${opts.cn} Root`);
  rootCert.notBefore.value = notBefore;
  rootCert.notAfter.value = notAfter;
  rootCert.extensions = [
    new Extension({
      extnID: '2.5.29.19',
      critical: true,
      extnValue: new BasicConstraints({ cA: true }).toSchema().toBER(false),
    }),
  ];
  await rootCert.subjectPublicKeyInfo.importKey(rootPair.publicKey);
  await rootCert.sign(rootPair.privateKey, 'SHA-256');
  const rootDer = rootCert.toSchema().toBER(false);

  const leafCert = new Certificate();
  leafCert.version = 2;
  leafCert.serialNumber = new Integer({ value: 2 });
  setDn(leafCert, `${opts.cn} Root`, opts.cn);
  leafCert.notBefore.value = notBefore;
  leafCert.notAfter.value = notAfter;
  leafCert.extensions = [
    new Extension({
      extnID: '2.5.29.19',
      critical: true,
      extnValue: new BasicConstraints({ cA: false }).toSchema().toBER(false),
    }),
    new Extension({
      extnID: '2.5.29.37',
      critical: true,
      extnValue: new ExtKeyUsage({ keyPurposes: ['1.3.6.1.5.5.7.3.8'] }).toSchema().toBER(false),
    }),
    new Extension({
      extnID: '2.5.29.15',
      critical: true,
      extnValue: new BitString({ valueHex: new Uint8Array([0x80]), unusedBits: 7 }).toBER(false),
    }),
  ];
  await leafCert.subjectPublicKeyInfo.importKey(leafPair.publicKey);
  await leafCert.sign(rootPair.privateKey, 'SHA-256');
  const leafDer = leafCert.toSchema().toBER(false);
  const leafCertHash = createHash('sha256').update(Buffer.from(leafDer)).digest();

  const issueToken = async (
    target: Uint8Array,
    genTimeMs: number,
    accuracy: { seconds?: number; millis?: number; micros?: number } | null = { seconds: 1 },
  ): Promise<Uint8Array> => {
    const tst = new TSTInfo({
      version: 1,
      policy: '1.2.3.4.5',
      messageImprint: new MessageImprint({
        hashAlgorithm: new AlgorithmIdentifier({ algorithmId: '2.16.840.1.101.3.4.2.3' }),
        hashedMessage: new OctetString({ valueHex: sha512(target) }),
      }),
      serialNumber: new Integer({ value: Math.floor(genTimeMs / 1000) }),
      genTime: new Date(genTimeMs),
      ...(accuracy ? { accuracy: new Accuracy(accuracy) } : {}),
    });
    // Preserve sub-second precision in GeneralizedTime if genTimeMs has fractional ms
    const tstSchema = tst.toSchema();
    const tstDer = new Uint8Array(tstSchema.toBER(false));
    const tstDigest = createHash('sha256').update(tstDer).digest();

    // ESSCertIDv2 SigningCertificateV2 attribute (RFC 5035)
    const essCertIdV2 = new Sequence({ value: [new OctetString({ valueHex: leafCertHash })] });
    const signingCertV2 = new Sequence({ value: [new Sequence({ value: [essCertIdV2] })] });

    const signedAttrs = new SignedAndUnsignedAttributes({
      type: 0,
      attributes: [
        new Attribute({
          type: '1.2.840.113549.1.9.3',
          values: [new ObjectIdentifier({ value: '1.2.840.113549.1.9.16.1.4' })],
        }),
        new Attribute({
          type: '1.2.840.113549.1.9.4',
          values: [new OctetString({ valueHex: tstDigest })],
        }),
        new Attribute({
          type: '1.2.840.113549.1.9.16.2.47',
          values: [signingCertV2],
        }),
      ],
    });

    const encap = new EncapsulatedContentInfo({ eContentType: '1.2.840.113549.1.9.16.1.4' });
    encap.eContent = new OctetString({ valueHex: tstDer });

    const sd = new SignedData({
      version: 3,
      encapContentInfo: encap,
      certificates: [leafCert, rootCert],
      signerInfos: [
        new SignerInfo({
          version: 1,
          sid: new IssuerAndSerialNumber({ issuer: leafCert.issuer, serialNumber: leafCert.serialNumber }),
          signedAttrs,
        }),
      ],
    });
    await sd.sign(leafPair.privateKey, 0, 'SHA-256');
    const ci = new ContentInfo({ contentType: ContentInfo.SIGNED_DATA, content: sd.toSchema() });
    return new Uint8Array(ci.toSchema().toBER(false));
  };

  return { pem: derToPem(rootDer), issueToken };
}

// Helper to sign a fresh ML-DSA-87 record and build joint archival imprint input.
async function makeSignedSample(domain = 'example.org', selector = 'key1', time = 1795284000) {
  const key = generateKey('mldsa87');
  const pub = publicKeyOf(key);
  const data = utf8.encode('Archived DNSSEC & RFC 3161 provenance document');
  const baseRecord = await signRecord(data, key, domain, selector, { binding: 'detached', time });
  const parsed = parse(baseRecord);
  const txtLine = keyRecordLine('mldsa87', pub);
  const sigInput = signingInput(parsed.unsigned, 'detached');
  return { key, pub, data, baseRecord, parsed, txtLine, sigInput };
}

// =============================================================================
// 1. Core cryptographic & attack-vector suite (pure Node, run once on chromium)
// =============================================================================

test.describe('archived DNSSEC chains, na= retirement, and RFC 4998 §5.3 renewal', () => {
  test.beforeEach(({}, testInfo) => {
    test.skip(testInfo.project.name !== 'chromium', 'Pure cryptographic tests run once');
  });

  test('valid Root -> RSA-1024 TLD -> ECDSA P-256 domain -> 2-hop CNAME -> TXT + joint timestamp', async () => {
    const sample = await makeSignedSample();
    const chain = buildArchiveChain({ txtLine: sample.txtLine, tldAlg: 8, tldRsaBits: 1024, domainAlg: 13, cnameHops: 2 });
    const tsa = await createTestTsa({ cn: 'Archive TSA One' });
    const jointInput = archivalImprintInput(sample.sigInput, sample.parsed.signature, chain.rawDns);
    const tGenMs = 1795284060 * 1000;
    const jointTok = await tsa.issueToken(jointInput, tGenMs, { seconds: 1 });
    const line = `${sample.baseRecord}; dns=${chain.dnsBase64}; tst=${base64(jointTok)}\n`;

    const report = await verify(sample.data, utf8.encode(line), {
      resolve: async () => ({ txt: [sample.txtLine], state: 'secure' }),
      confirm: async () => { throw new Error('HTTPS must not be called for DNSSEC'); },
      validateTimestamp: timestampValidator(tsa.pem),
      archiveRootAnchors: [chain.rootAnchor],
    });
    const r = report.records[0];
    expect(r.status).toBe('Verified (DNSSEC)');
    expect(r.timeEvidence?.status).toBe('trusted');
    expect(r.timeEvidence?.imprint).toBe('joint');
    expect(r.timeEvidence?.accuracyMs).toBe(1000);
    expect(r.archiveEvidence?.status).toBe('verified');
    expect(r.archiveEvidence?.revocationChecked).toBe(true);
    expect(r.archiveEvidence?.chainDepth).toBe(2);
    expect(r.archiveEvidence?.cnameHops).toBe(2);
    expect(r.archiveEvidence?.rootAnchorId).toBe('TEST-ROOT');
    expect(r.archiveEvidence?.algorithmsUsed).toContain('RSASHA256');
    expect(r.archiveEvidence?.algorithmsUsed).toContain('ECDSAP256SHA256');

    // Raising archiveMinRsaBits to 2048 must reject the RSA-1024 TLD key cleanly without hurting live DNSSEC.
    const strict = await verify(sample.data, utf8.encode(line), {
      resolve: async () => ({ txt: [sample.txtLine], state: 'secure' }),
      confirm: async () => { throw new Error('unused'); },
      validateTimestamp: timestampValidator(tsa.pem),
      archiveRootAnchors: [chain.rootAnchor],
      archiveMinRsaBits: 2048,
    });
    expect(strict.records[0].status).toBe('Verified (DNSSEC)');
    expect(strict.records[0].archiveEvidence?.status).toBe('unverified');
  });

  test('valid Ed25519 (alg 15) domain zone in archived DNSSEC chain', async () => {
    const sample = await makeSignedSample();
    const chain = buildArchiveChain({ txtLine: sample.txtLine, tldAlg: 13, domainAlg: 15 });
    const tsa = await createTestTsa({ cn: 'Ed25519 Archive TSA' });
    const jointInput = archivalImprintInput(sample.sigInput, sample.parsed.signature, chain.rawDns);
    const jointTok = await tsa.issueToken(jointInput, 1795284060 * 1000, { millis: 250 });
    const line = `${sample.baseRecord}; dns=${chain.dnsBase64}; tst=${base64(jointTok)}\n`;

    const report = await verify(sample.data, utf8.encode(line), {
      resolve: async () => ({ txt: [sample.txtLine], state: 'secure' }),
      confirm: async () => { throw new Error('unused'); },
      validateTimestamp: timestampValidator(tsa.pem),
      archiveRootAnchors: [chain.rootAnchor],
    });
    expect(report.records[0].archiveEvidence?.status).toBe('verified');
    expect(report.records[0].archiveEvidence?.accuracyMs).toBe(250);
    expect(report.records[0].archiveEvidence?.algorithmsUsed).toContain('ED25519');
  });

  test('zero silent fallback on live NXDOMAIN/indeterminate and live Revoked always overrides archived DNSSEC', async () => {
    const sample = await makeSignedSample();
    const chain = buildArchiveChain({ txtLine: sample.txtLine });
    const tsa = await createTestTsa({ cn: 'Precedence TSA' });
    const jointTok = await tsa.issueToken(archivalImprintInput(sample.sigInput, sample.parsed.signature, chain.rawDns), 1795284060 * 1000, { seconds: 1 });
    const line = `${sample.baseRecord}; dns=${chain.dnsBase64}; tst=${base64(jointTok)}\n`;

    // 1. Live NXDOMAIN -> stays Unable to verify (NEVER promoted to Verified (DNSSEC)); archive verified separately
    const nx = await verify(sample.data, utf8.encode(line), {
      resolve: async () => ({ txt: [], state: 'secure' }),
      confirm: async () => { throw new Error('unused'); },
      validateTimestamp: timestampValidator(tsa.pem),
      archiveRootAnchors: [chain.rootAnchor],
    });
    expect(nx.records[0].status).toBe('Unable to verify');
    expect(nx.records[0].archiveEvidence?.status).toBe('verified');
    expect(nx.records[0].archiveEvidence?.revocationChecked).toBe(true);

    // 2. Live DNSSEC indeterminate -> stays Unable to verify; revocationChecked is false
    const indet = await verify(sample.data, utf8.encode(line), {
      resolve: async () => ({ txt: [sample.txtLine], state: 'indeterminate' }),
      confirm: async () => { throw new Error('must not call HTTPS on indeterminate'); },
      validateTimestamp: timestampValidator(tsa.pem),
      archiveRootAnchors: [chain.rootAnchor],
    });
    expect(indet.records[0].status).toBe('Unable to verify');
    expect(indet.records[0].archiveEvidence?.status).toBe('verified');
    expect(indet.records[0].archiveEvidence?.revocationChecked).toBe(false);

    // 3. Live Revoked -> MUST override valid archived DNSSEC proof with warning
    const revokedLine = 'v=SDPP1; a=mldsa87; ph=';
    const rev = await verify(sample.data, utf8.encode(line), {
      resolve: async () => ({ txt: [revokedLine], state: 'secure' }),
      confirm: async () => { throw new Error('unused'); },
      validateTimestamp: timestampValidator(tsa.pem),
      archiveRootAnchors: [chain.rootAnchor],
    });
    expect(rev.records[0].status).toBe('Revoked');
    expect(rev.records[0].archiveEvidence?.status).toBe('verified');
    expect(rev.records[0].archiveEvidence?.revocationChecked).toBe(true);
    expect(rev.records[0].archiveEvidence?.warnings.some(w => /revoked|overrides/i.test(w))).toBe(true);
  });

  test('explicit offlineArchiveOnly mode makes 0 DNS/HTTPS calls and flags revocationChecked: false', async () => {
    const sample = await makeSignedSample();
    const chain = buildArchiveChain({ txtLine: sample.txtLine });
    const tsa = await createTestTsa({ cn: 'Offline TSA' });
    const jointTok = await tsa.issueToken(archivalImprintInput(sample.sigInput, sample.parsed.signature, chain.rawDns), 1795284060 * 1000, { seconds: 1 });
    const line = `${sample.baseRecord}; dns=${chain.dnsBase64}; tst=${base64(jointTok)}\n`;

    let networkCalls = 0;
    const report = await verify(sample.data, utf8.encode(line), {
      offlineArchiveOnly: true,
      resolve: async () => { networkCalls++; throw new Error('DNS must not be called'); },
      confirm: async () => { networkCalls++; throw new Error('HTTPS must not be called'); },
      validateTimestamp: timestampValidator(tsa.pem),
      archiveRootAnchors: [chain.rootAnchor],
    });
    expect(networkCalls).toBe(0);
    expect(report.keyLookups).toBe(0);
    expect(report.httpsLookups).toBe(0);
    expect(report.records[0].status).toBe('Unable to verify');
    expect(report.records[0].archiveEvidence?.status).toBe('verified');
    expect(report.records[0].archiveEvidence?.revocationChecked).toBe(false);
    expect(report.records[0].archiveEvidence?.warnings.some(w => /offline|revocation/i.test(w))).toBe(true);

    // If the archived TXT record itself is a revocation line, offline mode reports Revoked.
    const revChain = buildArchiveChain({ txtLine: 'v=SDPP1; a=mldsa87; ph=' });
    const revTok = await tsa.issueToken(archivalImprintInput(sample.sigInput, sample.parsed.signature, revChain.rawDns), 1795284060 * 1000, { seconds: 1 });
    const revOffline = await verify(sample.data, utf8.encode(`${sample.baseRecord}; dns=${revChain.dnsBase64}; tst=${base64(revTok)}\n`), {
      offlineArchiveOnly: true,
      validateTimestamp: timestampValidator(tsa.pem),
      archiveRootAnchors: [revChain.rootAnchor],
    });
    expect(revOffline.records[0].status).toBe('Revoked');
    expect(revOffline.records[0].archiveEvidence?.status).toBe('revoked');
  });

  test('attack vectors: bare tst, corrupted/oversized dns, compression, wildcard, DNAME, bad root, window & accuracy, multi-TSA, KeyTrap cap', async () => {
    const sample = await makeSignedSample();
    const tsa1 = await createTestTsa({ cn: 'Attack TSA One' });
    const tsa2 = await createTestTsa({ cn: 'Attack TSA Two' });
    const combinedPem = `${tsa1.pem}\n${tsa2.pem}`;
    const liveOk = {
      resolve: async () => ({ txt: [sample.txtLine], state: 'secure' as DnssecState }),
      confirm: async () => { throw new Error('unused'); },
      validateTimestamp: timestampValidator(combinedPem),
    };

    // (a) Bare tst= MUST NOT validate dns=
    const goodChain = buildArchiveChain({ txtLine: sample.txtLine });
    const bareTok = await tsa1.issueToken(sample.parsed.signature, 1795284060 * 1000, { seconds: 1 });
    const bareRes = (await verify(sample.data, utf8.encode(`${sample.baseRecord}; dns=${goodChain.dnsBase64}; tst=${base64(bareTok)}\n`), {
      ...liveOk, archiveRootAnchors: [goodChain.rootAnchor],
    })).records[0];
    expect(bareRes.status).toBe('Verified (DNSSEC)');
    expect(bareRes.timeEvidence?.status).toBe('trusted');
    expect(bareRes.timeEvidence?.imprint).toBe('bare');
    expect(bareRes.archiveEvidence?.status).toBe('unverified');

    // (b) Corrupted or >16384-byte dns= NEVER downgrades live Verified (DNSSEC) to Invalid
    const hugeDns = base64(new Uint8Array(16385).fill(0x41));
    for (const badDns of ['!!!not-base64!!!', base64(new Uint8Array([0x01, 0x02])), hugeDns]) {
      const r = (await verify(sample.data, utf8.encode(`${sample.baseRecord}; dns=${badDns}\n`), {
        ...liveOk, archiveRootAnchors: [goodChain.rootAnchor],
      })).records[0];
      expect(r.status).toBe('Verified (DNSSEC)');
      expect(r.archiveEvidence?.status).toBe('unverified');
    }

    // (c) Wire compression pointer (0xc0 0x0c) inside dns= -> rejected
    const compressedExtra = Buffer.from([0xc0, 0x0c, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x01, 0x00]);
    const compChain = buildArchiveChain({ txtLine: sample.txtLine, extraRrs: [compressedExtra] });
    const compTok = await tsa1.issueToken(archivalImprintInput(sample.sigInput, sample.parsed.signature, compChain.rawDns), 1795284060 * 1000, { seconds: 1 });
    const compRes = (await verify(sample.data, utf8.encode(`${sample.baseRecord}; dns=${compChain.dnsBase64}; tst=${base64(compTok)}\n`), {
      ...liveOk, archiveRootAnchors: [compChain.rootAnchor],
    })).records[0];
    expect(compRes.archiveEvidence?.status).toBe('unverified');
    expect(compRes.archiveEvidence?.reason).toMatch(/compression/i);

    // (d) Wildcard RRSIG (labels < owner label count) -> rejected
    const wildChain = buildArchiveChain({ txtLine: sample.txtLine, txtLabelsOverride: 2 });
    const wildTok = await tsa1.issueToken(archivalImprintInput(sample.sigInput, sample.parsed.signature, wildChain.rawDns), 1795284060 * 1000, { seconds: 1 });
    const wildRes = (await verify(sample.data, utf8.encode(`${sample.baseRecord}; dns=${wildChain.dnsBase64}; tst=${base64(wildTok)}\n`), {
      ...liveOk, archiveRootAnchors: [wildChain.rootAnchor],
    })).records[0];
    expect(wildRes.archiveEvidence?.status).toBe('unverified');

    // (e) DNAME RR (type 39) -> rejected
    const dnameRr = encodeWireRr('example.org', 39, 300, encodeWireName('other.org'));
    const dnameChain = buildArchiveChain({ txtLine: sample.txtLine, extraRrs: [dnameRr] });
    const dnameTok = await tsa1.issueToken(archivalImprintInput(sample.sigInput, sample.parsed.signature, dnameChain.rawDns), 1795284060 * 1000, { seconds: 1 });
    const dnameRes = (await verify(sample.data, utf8.encode(`${sample.baseRecord}; dns=${dnameChain.dnsBase64}; tst=${base64(dnameTok)}\n`), {
      ...liveOk, archiveRootAnchors: [dnameChain.rootAnchor],
    })).records[0];
    expect(dnameRes.archiveEvidence?.status).toBe('unverified');
    expect(dnameRes.archiveEvidence?.reason).toMatch(/disallowed DNS RR type 39/i);

    // (f) Spoofed root digest (matching keyTag, wrong SHA-256 digest) & distrustedRootDigests -> rejected
    const goodJointTok = await tsa1.issueToken(archivalImprintInput(sample.sigInput, sample.parsed.signature, goodChain.rawDns), 1795284060 * 1000, { seconds: 1 });
    const goodLine = `${sample.baseRecord}; dns=${goodChain.dnsBase64}; tst=${base64(goodJointTok)}\n`;
    const wrongDigestAnchor: RootTrustAnchor = { ...goodChain.rootAnchor, digest: '00'.repeat(32) };
    expect((await verify(sample.data, utf8.encode(goodLine), { ...liveOk, archiveRootAnchors: [wrongDigestAnchor] })).records[0].archiveEvidence?.status).toBe('unverified');
    expect((await verify(sample.data, utf8.encode(goodLine), {
      ...liveOk, archiveRootAnchors: [goodChain.rootAnchor], distrustedRootDigests: [goodChain.rootDigestHex],
    })).records[0].archiveEvidence?.status).toBe('unverified');

    // (g) Root anchor RFC 9718 validity window out-of-range -> rejected
    const expiredRoot: RootTrustAnchor = { ...goodChain.rootAnchor, validUntil: 1795000000 * 1000 };
    expect((await verify(sample.data, utf8.encode(goodLine), { ...liveOk, archiveRootAnchors: [expiredRoot] })).records[0].archiveEvidence?.status).toBe('unverified');

    // (h) RRSIG window boundary checked against conservative [T_low, T_high] with exact accuracyMs
    const edgeTokExceed = await tsa1.issueToken(
      archivalImprintInput(sample.sigInput, sample.parsed.signature, goodChain.rawDns),
      (goodChain.expiration - 1) * 1000,
      { seconds: 2 }, // T_high = expiration + 1s > expiration -> must FAIL!
    );
    expect((await verify(sample.data, utf8.encode(`${sample.baseRecord}; dns=${goodChain.dnsBase64}; tst=${base64(edgeTokExceed)}\n`), {
      ...liveOk, archiveRootAnchors: [goodChain.rootAnchor],
    })).records[0].archiveEvidence?.status).toBe('unverified');

    const edgeTokExact = await tsa1.issueToken(
      archivalImprintInput(sample.sigInput, sample.parsed.signature, goodChain.rawDns),
      (goodChain.expiration - 1) * 1000,
      { seconds: 1 }, // T_high === expiration * 1000 -> must PASS!
    );
    expect((await verify(sample.data, utf8.encode(`${sample.baseRecord}; dns=${goodChain.dnsBase64}; tst=${base64(edgeTokExact)}\n`), {
      ...liveOk, archiveRootAnchors: [goodChain.rootAnchor],
    })).records[0].archiveEvidence?.status).toBe('verified');

    // (i) Omitted TSTInfo.accuracy fails closed unless unknownAccuracyMs is configured
    const noAccTok = await tsa1.issueToken(archivalImprintInput(sample.sigInput, sample.parsed.signature, goodChain.rawDns), 1795284060 * 1000, null);
    const noAccLine = `${sample.baseRecord}; dns=${goodChain.dnsBase64}; tst=${base64(noAccTok)}\n`;
    expect((await verify(sample.data, utf8.encode(noAccLine), { ...liveOk, archiveRootAnchors: [goodChain.rootAnchor] })).records[0].archiveEvidence?.status).toBe('unverified');
    expect((await verify(sample.data, utf8.encode(noAccLine), {
      ...liveOk, archiveRootAnchors: [goodChain.rootAnchor], unknownAccuracyMs: 1000,
    })).records[0].archiveEvidence?.status).toBe('verified');

    // (j) Multi-TSA policy (minArchiveTsas: 2)
    expect((await verify(sample.data, utf8.encode(goodLine), {
      ...liveOk, archiveRootAnchors: [goodChain.rootAnchor], minArchiveTsas: 2,
    })).records[0].archiveEvidence?.status).toBe('unverified');
    const secondJointTok = await tsa2.issueToken(archivalImprintInput(sample.sigInput, sample.parsed.signature, goodChain.rawDns), 1795284070 * 1000, { seconds: 1 });
    const twoTsaLine = `${sample.baseRecord}; dns=${goodChain.dnsBase64}; tst=${base64(goodJointTok)}; tst=${base64(secondJointTok)}\n`;
    expect((await verify(sample.data, utf8.encode(twoTsaLine), {
      ...liveOk, archiveRootAnchors: [goodChain.rootAnchor], minArchiveTsas: 2,
    })).records[0].archiveEvidence).toMatchObject({status: 'verified', existedByMs: 1795284071000});

    const repeat = await tsa1.issueToken(archivalImprintInput(sample.sigInput, sample.parsed.signature, goodChain.rawDns),
      (goodChain.inception - 60) * 1000, { seconds: 1 });
    const pairOptions = { ...liveOk, archiveRootAnchors: [goodChain.rootAnchor], minArchiveTsas: 2 };
    const withEarlierToken = twoTsaLine.replace('; tst=', `; tst=${base64(repeat)}; tst=`);
    expect((await verify(sample.data, utf8.encode(withEarlierToken), pairOptions)).records[0].archiveEvidence?.proofs
      .map(p => p.token)).toEqual([2, 3]);
    expect((await verify(sample.data, utf8.encode(twoTsaLine.replace(base64(secondJointTok), base64(goodJointTok))),
      pairOptions)).records[0].archiveEvidence?.status).toBe('unverified');

    // (j2) Multi-TSA subset search: 3 distinct TSAs where the earliest TSA is outside the RRSIG window,
    // while TSAs #2 and #3 are both inside the window -> minArchiveTsas: 2 must still verify.
    const tsa3 = await createTestTsa({ cn: 'Archive TSA Three' });
    const earlyOutTok = await tsa3.issueToken(archivalImprintInput(sample.sigInput, sample.parsed.signature, goodChain.rawDns), (goodChain.inception - 60) * 1000, { seconds: 1 });
    const threeTsaLine = `${sample.baseRecord}; dns=${goodChain.dnsBase64}; tst=${base64(earlyOutTok)}; tst=${base64(goodJointTok)}; tst=${base64(secondJointTok)}\n`;
    const selected = (await verify(sample.data, utf8.encode(threeTsaLine), {
      resolve: async () => ({ txt: [sample.txtLine], state: 'secure' as DnssecState }),
      confirm: async () => { throw new Error('unused'); },
      validateTimestamp: timestampValidator(`${tsa1.pem}\n${tsa2.pem}\n${tsa3.pem}`),
      archiveRootAnchors: [goodChain.rootAnchor],
      minArchiveTsas: 2,
    })).records[0].archiveEvidence;
    expect(selected?.status).toBe('verified');
    expect(selected?.proofs.map(p => p.token)).toEqual([2, 3]);
    expect(new Set(selected?.proofs.map(p => p.anchorSha256)).size).toBe(2);

    // (j3) Duplicate identical TXT RR in archived bag must be deduplicated cleanly (not treated as ambiguous)
    const dupTxtRr = encodeWireRr(goodChain.txtOwner, 16, 300, Buffer.concat([Buffer.from([sample.txtLine.length]), Buffer.from(sample.txtLine, 'utf8')]));
    const dupDns = new Uint8Array(Buffer.concat([Buffer.from(goodChain.rawDns), dupTxtRr]));
    const dupTok = await tsa1.issueToken(archivalImprintInput(sample.sigInput, sample.parsed.signature, dupDns), 1795284060 * 1000, { seconds: 1 });
    expect((await verify(sample.data, utf8.encode(`${sample.baseRecord}; dns=${base64(dupDns)}; tst=${base64(dupTok)}\n`), {
      ...liveOk, archiveRootAnchors: [goodChain.rootAnchor],
    })).records[0].archiveEvidence?.status).toBe('verified');

    // (k) KeyTrap cap (32 verifications/record): flood leaf TXT RRSIG with 35 bogus RRSIGs having matching keyTag
    const bogusSigs: Buffer[] = [];
    for (let i = 0; i < 35; i++) {
      const sigHdr = Buffer.alloc(18);
      sigHdr.writeUInt16BE(16, 0);
      sigHdr[2] = goodChain.domainZsk.algorithm;
      sigHdr[3] = 4;
      sigHdr.writeUInt32BE(300, 4);
      sigHdr.writeUInt32BE(goodChain.expiration >>> 0, 8);
      sigHdr.writeUInt32BE(goodChain.inception >>> 0, 12);
      sigHdr.writeUInt16BE(goodChain.domainZsk.keyTag, 16);
      const fakeSig = Buffer.alloc(64, (i + 1) & 0xff);
      const rdata = Buffer.concat([sigHdr, encodeWireName('example.org'), fakeSig]);
      bogusSigs.push(encodeWireRr(goodChain.txtOwner, 46, 300, rdata));
    }
    // Put bogus sigs BEFORE the real ones by rebuilding chain with extraRrs? Wait: max 64 RRs total,
    // and base chain has 14 RRs + 35 = 49 RRs <= 64. Put bogus sigs at front by concatenating directly.
    const trapDns = new Uint8Array(Buffer.concat([...bogusSigs, Buffer.from(goodChain.rawDns)]));
    const trapTok = await tsa1.issueToken(archivalImprintInput(sample.sigInput, sample.parsed.signature, trapDns), 1795284060 * 1000, { seconds: 1 });
    const trapRes = (await verify(sample.data, utf8.encode(`${sample.baseRecord}; dns=${base64(trapDns)}; tst=${base64(trapTok)}\n`), {
      ...liveOk, archiveRootAnchors: [goodChain.rootAnchor],
    })).records[0];
    expect(trapRes.archiveEvidence?.status).toBe('unverified');
    expect(trapRes.archiveEvidence?.reason).toMatch(/verification budget exceeded/i);
  });

  test('key retirement cutoff (na=<unix>) fails closed and checks exact unrounded T_high <= na * 1000', async () => {
    const sample = await makeSignedSample();
    const tsa = await createTestTsa({ cn: 'Retirement TSA' });
    const cutoff = 1795284100;
    const retiredTxt = keyRecordLine('mldsa87', sample.pub, cutoff);
    expect(retiredTxt).toContain(`; na=${cutoff}`);

    const dnssecRetired = async () => ({ txt: [retiredTxt], state: 'secure' as DnssecState });
    const dnsHttpsRetired = liveResolver('Cloudflare', false, async () => ({ txt: [retiredTxt], state: 'insecure' }));
    const httpsRetired = async () => utf8.encode(`${httpsRecordLine(sample.parsed.domain, sample.parsed.selector, retiredTxt, sample.pub)}\n`);

    // 1. Untimestamped record -> fails closed as Unable to verify with keyNotAfter populated
    const noTs = (await verify(sample.data, utf8.encode(`${sample.baseRecord}\n`), {
      resolve: dnssecRetired, confirm: async () => { throw new Error('unused'); }, validateTimestamp: timestampValidator(tsa.pem),
    })).records[0];
    expect(noTs.status).toBe('Unable to verify');
    expect(noTs.keyNotAfter).toBe(cutoff);

    // 2. Timestamp with omitted accuracy -> fails closed unless unknownAccuracyMs configured
    const noAccTok = await tsa.issueToken(sample.parsed.signature, (cutoff - 10) * 1000, null);
    const noAccLine = `${sample.baseRecord}; tst=${base64(noAccTok)}\n`;
    expect((await verify(sample.data, utf8.encode(noAccLine), {
      resolve: dnssecRetired, confirm: async () => { throw new Error('unused'); }, validateTimestamp: timestampValidator(tsa.pem),
    })).records[0].status).toBe('Unable to verify');
    expect((await verify(sample.data, utf8.encode(noAccLine), {
      resolve: dnssecRetired, confirm: async () => { throw new Error('unused'); }, validateTimestamp: timestampValidator(tsa.pem),
      unknownAccuracyMs: 1000,
    })).records[0].status).toBe('Verified (DNSSEC)');

    // 3. Exact unrounded boundary: T_gen = cutoff - 1s, accuracy = 1000ms -> T_high === cutoff * 1000 -> PASS!
    const exactOkTok = await tsa.issueToken(sample.parsed.signature, (cutoff - 1) * 1000, { seconds: 1 });
    const okRes = (await verify(sample.data, utf8.encode(`${sample.baseRecord}; tst=${base64(exactOkTok)}\n`), {
      resolve: dnssecRetired, confirm: async () => { throw new Error('unused'); }, validateTimestamp: timestampValidator(tsa.pem),
    })).records[0];
    expect(okRes.status).toBe('Verified (DNSSEC)');
    expect(okRes.keyNotAfter).toBe(cutoff);

    // 4. Exact unrounded boundary + 1ms over: T_gen = cutoff - 1s, accuracy = 1001ms -> T_high > cutoff * 1000 -> FAIL!
    const over1msTok = await tsa.issueToken(sample.parsed.signature, (cutoff - 1) * 1000, { seconds: 1, millis: 1 });
    expect((await verify(sample.data, utf8.encode(`${sample.baseRecord}; tst=${base64(over1msTok)}\n`), {
      resolve: dnssecRetired, confirm: async () => { throw new Error('unused'); }, validateTimestamp: timestampValidator(tsa.pem),
    })).records[0].status).toBe('Unable to verify');

    // 5. DNS + HTTPS unsigned zone with identical na= line + valid pre-cutoff timestamp -> Verified (DNS + HTTPS)
    const httpsRes = (await verify(sample.data, utf8.encode(`${sample.baseRecord}; tst=${base64(exactOkTok)}\n`), {
      resolve: dnsHttpsRetired, witness: false, confirm: httpsRetired, validateTimestamp: timestampValidator(tsa.pem),
    })).records[0];
    expect(httpsRes.status).toBe('Verified (DNS + HTTPS)');
    expect(httpsRes.keyNotAfter).toBe(cutoff);
  });

  test('RFC 4998 §5.3 historical-policy renewal and strict per-branch isolation', async () => {
    const sample = await makeSignedSample();
    const legacyTsa = await createTestTsa({ cn: 'Legacy RSA-1024 TSA', keyType: 'rsa1024' });
    const modernTsa = await createTestTsa({ cn: 'Modern P-256 TSA', keyType: 'p256' });
    const cutoffMs = 1796000000 * 1000;
    const policy: TimestampPolicy = { rsaSub2048Cutoff: cutoffMs };
    const validator = timestampValidator(`${legacyTsa.pem}\n${modernTsa.pem}`, policy);

    const t1 = 1795284060 * 1000;
    const innerLegacyTok = await legacyTsa.issueToken(sample.parsed.signature, t1, { seconds: 1 });
    const liveOk = {
      resolve: async () => ({ txt: [sample.txtLine], state: 'secure' as DnssecState }),
      confirm: async () => { throw new Error('unused'); },
      validateTimestamp: validator,
    };

    // 1. Unrenewed RSA-1024 token MUST fail under current policy
    const unrenewed = (await verify(sample.data, utf8.encode(`${sample.baseRecord}; tst=${base64(innerLegacyTok)}\n`), liveOk)).records[0];
    expect(unrenewed.timeEvidence?.status).toBe('untrusted');

    // 2. Renewed by Modern P-256 TSA BEFORE rsaSub2048Cutoff -> PASSES under historical policy!
    const t2Before = 1795500000 * 1000;
    const renewBefore = await modernTsa.issueToken(innerLegacyTok, t2Before, { seconds: 1 });
    const passed = (await verify(
      sample.data,
      utf8.encode(`${sample.baseRecord}; tst=${base64(innerLegacyTok)}; tst=${base64(renewBefore)}\n`),
      liveOk,
    )).records[0];
    expect(passed.timeEvidence?.status).toBe('trusted');
    expect(passed.timeEvidence?.trustedTime).toBe(Math.floor(t1 / 1000));
    expect(passed.timeEvidence?.renewedTime).toBe(Math.floor(t2Before / 1000));
    expect(passed.timeEvidence?.authority).toContain('Legacy RSA-1024 TSA');
    expect(passed.timeEvidence?.renewedAuthority).toContain('Modern P-256 TSA');

    // 3. Renewed AFTER rsaSub2048Cutoff -> inner token STILL REJECTED!
    const t2After = 1796500000 * 1000;
    const renewAfter = await modernTsa.issueToken(innerLegacyTok, t2After, { seconds: 1 });
    const failedAfter = (await verify(
      sample.data,
      utf8.encode(`${sample.baseRecord}; tst=${base64(innerLegacyTok)}; tst=${base64(renewAfter)}\n`),
      liveOk,
    )).records[0];
    expect(failedAfter.timeEvidence?.status).toBe('untrusted');

    // 4. Branch isolation: unrenewed early legacy bare token MUST NOT borrow renewal of a separate later branch!
    const laterModernDirect = await modernTsa.issueToken(sample.parsed.signature, 1795400000 * 1000, { seconds: 1 });
    const laterRenewal = await modernTsa.issueToken(laterModernDirect, 1795500000 * 1000, { seconds: 1 });
    const isolated = (await verify(
      sample.data,
      utf8.encode(`${sample.baseRecord}; tst=${base64(innerLegacyTok)}; tst=${base64(laterModernDirect)}; tst=${base64(laterRenewal)}\n`),
      liveOk,
    )).records[0];
    expect(isolated.timeEvidence?.status).toBe('trusted');
    // Must report laterModernDirect's time (1795400000), NOT unrenewed innerLegacyTok's time (1795284060)!
    expect(isolated.timeEvidence?.trustedTime).toBe(1795400000);
    expect(isolated.timeEvidence?.authority).toContain('Modern P-256 TSA');
  });
});

// =============================================================================
// 2. Browser UI tests across Chromium, Firefox, and WebKit
// =============================================================================

test('verify-file.html offline archive-only mode performs zero network calls and keeps #advanced-options closed by default', async ({ page }) => {
  const calls: string[] = [];
  await page.route(/^https:\/\//, route => { calls.push(route.request().url()); return route.abort(); });

  await page.goto('./verify-file.html');
  // #advanced-options MUST remain closed by default.
  await expect(page.locator('#advanced-options')).not.toHaveAttribute('open', '');

  await openAdvanced(page);
  await expect(page.locator('#verify-mode')).toHaveValue('online');
  await page.locator('#verify-mode').selectOption('offline-archive');
  await page.locator('#registration-opt-in').check();

  // Feed a valid ML-DSA-87 signature carrying an unverified/syntactic dns= payload.
  const dummyDns = base64(new Uint8Array([0x00, 0x00, 0x10, 0x00, 0x01]));
  await selectFiles(page, content, `${ref.record}; dns=${dummyDns}\n`);
  await clickVerify(page);

  // Zero network lookups made in offline archive-only mode.
  expect(calls).toHaveLength(0);
  await expect(outcome(page).locator('strong')).toHaveText(['Unable to verify']);
  await expect(outcome(page)).toContainText('0 DNS key lookup(s); 0 publisher HTTPS lookup(s).');
  await expect(outcome(page)).toContainText('Archived DNSSEC');
  await expect(outcome(page)).toContainText('Archive unverified');
  await expect(outcome(page)).toContainText('live DNS revocation was not checked');
});

test('preservation needs a separate action and a locally authenticated chain, not a resolver assertion', async ({ page }) => {
  const lookups: string[] = [];
  await secureDns(page, lookups);
  await page.goto('./verify-file.html');
  await selectFiles(page, content, `${ref.record}\n`);
  await clickVerify(page);
  const preserve = page.getByRole('button', { name: 'Preserve verification evidence' });
  await expect(preserve).toBeVisible();
  expect(lookups).toEqual(['TXT key1._sdpp.example.org']);
  await preserve.click();
  await expect(outcome(page)).toContainText('Evidence not added');
  expect(lookups.slice(1)).toEqual(['TXT key1._sdpp.example.org', 'SOA key1._sdpp.example.org']);
  await expect(page.locator('a[data-preserved]')).toHaveCount(0);
  await selectFiles(page, Buffer.from('modified'), `${ref.record}\n`);
  await clickVerify(page);
  await expect(preserve).toHaveCount(0);
});

test('check-domain.html displays na= key retirement cutoff cleanly and keeps zero checkboxes', async ({ page }) => {
  const cutoff = 1800000000;
  await page.clock.setFixedTime(new Date((cutoff - 1) * 1000));
  const retiredTxt = `${ref.dns_txt}; na=${cutoff}`;
  const lookups: string[] = [];
  await secureDns(page, lookups, { txt: retiredTxt });

  await page.goto('./check-domain.html');
  await expect(page.getByRole('checkbox')).toHaveCount(0);
  await page.fill('#domain', ref.domain);
  await page.fill('#selector', ref.selector);
  await page.click('#domain-form button[type="submit"]');

  const result = page.locator('#domain-result');
  await expect(result).toContainText('Ready (DNSSEC)');
  await expect(result).toContainText('Scheduled retirement');
  await expect(result).toContainText(`na=${cutoff}`);
  await expect(result).toContainText('How to retire or revoke this selector later');
  await page.clock.setFixedTime(new Date(cutoff * 1000));
  await page.click('#domain-form button[type="submit"]');
  await expect(result.locator('strong').first()).toHaveText('Ready (DNSSEC)');
  await page.clock.setFixedTime(new Date((cutoff + 1) * 1000));
  await page.click('#domain-form button[type="submit"]');
  await expect(result.locator('strong').first()).toHaveText('Retired');
  await expect(result).toContainText('trusted timestamp');
  await expect(result).not.toContainText('Ready (DNSSEC)');
});

test('verify-file.html enforces na= key retirement cutoff and runs browser WebCrypto joint timestamp + DNSSEC archive checks', async ({ page }) => {
  const sample = await makeSignedSample();
  const tsa = await createTestTsa({ cn: 'Browser Test TSA' });
  const cutoff = 1795285000;
  const retiredTxt = `${sample.txtLine}; na=${cutoff}`;
  const lookups: string[] = [];
  await secureDns(page, lookups, { txt: retiredTxt });

  // 1. Untimestamped record against retired key fails closed in browser UI.
  await page.goto('./verify-file.html');
  await openAdvanced(page);
  await page.locator('#tsa-mode').selectOption('custom');
  await page.locator('#tsa-ca').setInputFiles({ name: 'test-tsa.pem', mimeType: 'application/x-pem-file', buffer: Buffer.from(tsa.pem) });

  await selectFiles(page, Buffer.from(sample.data), `${sample.baseRecord}\n`);
  await clickVerify(page);
  await expect(outcome(page).locator('strong')).toHaveText(['Unable to verify']);
  await expect(outcome(page)).toContainText(`na=${cutoff}`);

  // 2. Same record with trusted joint RFC 3161 timestamp before cutoff + synthetic dns= passes live Verified (DNSSEC)
  // and runs browser-side WebCrypto archive validation cleanly down to pinned IANA root anchor check.
  const chain = buildArchiveChain({
    txtLine: retiredTxt,
    inception: 1795280000,
    expiration: 1795290000,
  });
  const jointTok = await tsa.issueToken(archivalImprintInput(sample.sigInput, sample.parsed.signature, chain.rawDns), 1795284060 * 1000, { seconds: 1 });
  const lineWithArchive = `${sample.baseRecord}; dns=${chain.dnsBase64}; tst=${base64(jointTok)}\n`;
  await selectFiles(page, Buffer.from(sample.data), lineWithArchive);
  await clickVerify(page);
  await expect(outcome(page).locator('strong')).toHaveText(['Verified (DNSSEC)']);
  await expect(outcome(page)).toContainText('Browser Test TSA');
  await expect(outcome(page)).toContainText('Archive unverified');
  await expect(outcome(page)).toContainText('pinned root trust anchor digest');
});

