import { BitString, Boolean as Asn1Boolean, fromBER, Integer, ObjectIdentifier, OctetString, Sequence } from 'asn1js';
import {
  AlgorithmIdentifier, AltName, Certificate, ContentInfo, ECPublicKey, ExtKeyUsage, getCrypto, IssuerSerial, PolicyInformation,
  RSAPublicKey, SignedData, TimeStampReq, TimeStampResp, TSTInfo, type Attribute, type CertificateChainValidationEngine, type FindIssuerCallback,
  type GeneralName, type ICryptoEngine,
} from 'pkijs';
import {
  equalBytes, EvidenceError, from64, ImprintMismatch, MAX_LINE, sha512,
  type TimestampValidateOptions, type TimestampValidator,
} from './core';
import { PUBLIC_TSA_ROOTS_PEM, PUBLIC_TSA_ROOTS_VERSION } from './public-tsa-roots';

export interface TimestampPolicy {
  /**
   * Optional historical cutoff (ms since epoch) before which RSA keys between 1024 and 2047 bits
   * were permitted when covered by a passing renewal timestamped before this cutoff (RFC 4998 §5.3).
   * Under current policy (unrenewed / outermost tokens), RSA keys under 2048 bits are always rejected.
   */
  rsaSub2048Cutoff?: number;
  /**
   * Optional per-signature-algorithm deprecation cutoffs (algorithm OID -> ms since epoch).
   * An outermost token using a deprecated OID whose cutoff has passed is rejected; a covered inner
   * token passes only if covered by a passing renewal whose genTime is strictly before the cutoff.
   */
  algorithmCutoffs?: Readonly<Record<string, number>>;
}

const tstInfo = '1.2.840.113549.1.9.16.1.4', sha256 = '2.16.840.1.101.3.4.2.1', sha512Oid = '2.16.840.1.101.3.4.2.3';
// id-ml-dsa-44/65/87: TSAs signing with ML-DSA (RFC 9882) are not supported here yet.
const mldsa = ['2.16.840.1.101.3.4.3.17', '2.16.840.1.101.3.4.3.18', '2.16.840.1.101.3.4.3.19'];
const hashes: Readonly<Record<string, string>> = {
  [sha256]: 'SHA-256', '2.16.840.1.101.3.4.2.2': 'SHA-384', '2.16.840.1.101.3.4.2.3': 'SHA-512',
};
const essV1 = '1.2.840.113549.1.9.16.2.12', essV2 = '1.2.840.113549.1.9.16.2.47';

function requireProof(ok: unknown, message: string): asserts ok {
  if (!ok) throw new EvidenceError(message);
}
function schema(bytes: Uint8Array) {
  const parsed = fromBER(bytes);
  requireProof(bytes.length && parsed.offset === bytes.length, 'Invalid or trailing ASN.1 data');
  return parsed.result;
}

export function makeTimestampRequest(target: Uint8Array): Uint8Array {
  const nonce = crypto.getRandomValues(new Uint8Array(16));
  if (nonce[0] === 0) nonce[0] = 1;
  const request = new Sequence({ value: [
    new Integer({ value: 1 }),
    new Sequence({ value: [
      new Sequence({ value: [new ObjectIdentifier({ value: sha512Oid })] }),
      new OctetString({ valueHex: sha512(target) }),
    ] }),
    new Integer({ valueHex: nonce[0] & 0x80 ? Uint8Array.of(0, ...nonce) : nonce }),
    new Asn1Boolean({ value: true }),
  ] });
  return new Uint8Array(request.toBER(false));
}

export function parseRequest(query: Uint8Array): TimeStampReq {
  let req: TimeStampReq;
  try { req = new TimeStampReq({ schema: schema(query) }); } catch (error) {
    throw new EvidenceError(`Invalid timestamp request: ${(error as Error).message}`);
  }
  requireProof(req.version === 1 && req.certReq === true && req.nonce && req.messageImprint.hashAlgorithm.algorithmId === sha512Oid &&
    req.messageImprint.hashedMessage.valueBlock.valueHexView.length === 64,
    'Expected a version 1 TimeStampReq with a SHA-512 imprint, a nonce and certReq');
  return req;
}

/** Bind the response to this exchange. The caller must also validate the token and its trust path. */
export function responseToken(response: Uint8Array, query: Uint8Array, target: Uint8Array): Uint8Array {
  const req = parseRequest(query);
  try {
    const outer = schema(response);
    const resp = new TimeStampResp({ schema: outer });
    requireProof(resp.status.status === 0 || resp.status.status === 1, 'The authority did not grant the timestamp request');
    requireProof(resp.timeStampToken && outer instanceof Sequence, 'The response carries no timestamp token');
    const token = new Uint8Array(outer.valueBlock.value[1].valueBeforeDecodeView);
    requireProof(token.length <= MAX_LINE, 'Timestamp token is too large');
    const ci = new ContentInfo({ schema: schema(token) });
    const content = new SignedData({ schema: ci.content }).encapContentInfo.eContent;
    requireProof(content, 'Token does not contain TSTInfo');
    const info = new TSTInfo({ schema: schema(new Uint8Array(content.getValue())) });
    const imprint = sha512(target);
    requireProof(req.nonce && info.nonce && equalBytes(req.nonce.valueBlock.valueHexView, info.nonce.valueBlock.valueHexView) &&
      equalBytes(req.messageImprint.hashedMessage.valueBlock.valueHexView, imprint) &&
      info.messageImprint.hashAlgorithm.algorithmId === sha512Oid &&
      equalBytes(info.messageImprint.hashedMessage.valueBlock.valueHexView, imprint) &&
      (req.reqPolicy === undefined || req.reqPolicy === info.policy),
      'Timestamp request, response nonce, imprint or policy does not match');
    return token;
  } catch (error) {
    if (error instanceof EvidenceError || !(error instanceof Error)) throw error;
    throw new EvidenceError(`Invalid timestamp exchange: ${error.message}`);
  }
}

function certificateBytes(cert: Certificate) {
  return cert.toSchema().toBER(false);
}
function uniqueValue(attrs: Attribute[], oid: string): unknown {
  const matches = attrs.filter(a => a.type === oid);
  requireProof(matches.length === 1 && matches[0].values.length === 1, 'Missing or repeated CMS signed attribute');
  return matches[0].values[0];
}
function subjectMatches(name: GeneralName, cert: Certificate) {
  if (name.type === 4 && cert.subject.isEqual(name.value)) return true;
  const sans = cert.extensions?.find(ext => ext.extnID === '2.5.29.17')?.parsedValue;
  return sans instanceof AltName && sans.altNames.some(san => {
    const a = name.toSchema(), b = san.toSchema();
    return 'toBER' in a && 'toBER' in b && equalBytes(new Uint8Array(a.toBER()), new Uint8Array(b.toBER()));
  });
}
function fields(value: unknown) {
  requireProof(value instanceof Sequence, 'Expected a sequence in signing-certificate attribute');
  return value.valueBlock.value;
}
function signingIds(attr: unknown, v2: boolean) {
  const [certs, policies, extra] = fields(attr);
  requireProof(!extra, 'Unexpected signing-certificate field');
  if (policies) for (const policy of fields(policies)) new PolicyInformation({ schema: policy });
  return fields(certs).map(ref => {
    const parts = [...fields(ref)];
    let algorithm = v2 ? 'SHA-256' : 'SHA-1'; // The ESS v1 identifier is not a SHA-1 signature.
    if (v2 && parts[0] instanceof Sequence) algorithm = hashes[new AlgorithmIdentifier({ schema: parts.shift() }).algorithmId];
    const [hash, issuer, tail] = parts;
    requireProof(algorithm && hash instanceof OctetString && !tail, 'Invalid signing-certificate identifier');
    const issuerSerial = issuer ? new IssuerSerial({ schema: issuer }) : undefined;
    requireProof(!issuerSerial?.issuerUID, 'Unexpected issuer UID in ESS identifier');
    return { algorithm, hash: new Uint8Array(hash.getValue()), issuerSerial };
  });
}
async function matchesId(id: ReturnType<typeof signingIds>[number], cert: Certificate) {
  const hash = new Uint8Array(await crypto.subtle.digest(id.algorithm, certificateBytes(cert)));
  if (!equalBytes(hash, id.hash)) return false;
  const ref = id.issuerSerial;
  return !ref || (ref.serialNumber.isEqual(cert.serialNumber) &&
    ref.issuer.names.some(n => n.type === 4 && cert.issuer.isEqual(n.value)));
}
function rsaKeyBits(cert: Certificate): number | null {
  const key = cert.subjectPublicKeyInfo.parsedKey;
  if (!(key instanceof RSAPublicKey)) return null;
  const bytes = key.modulus.valueBlock.valueHexView, first = bytes.findIndex(v => v !== 0);
  return first >= 0 ? (bytes.length - first - 1) * 8 + 32 - Math.clz32(bytes[first]) : 0;
}

function strongKey(cert: Certificate, policyTime: number | undefined, policy?: TimestampPolicy) {
  const key = cert.subjectPublicKeyInfo.parsedKey;
  if (key instanceof ECPublicKey) {
    return ['P-256', 'P-384', 'P-521', '1.2.840.10045.3.1.7', '1.3.132.0.34', '1.3.132.0.35'].includes(key.namedCurve);
  }
  const bits = rsaKeyBits(cert);
  if (bits === null) return false;
  if (bits >= 2048) return true;
  // Historical RSA 1024..2047 only when covered by a passing renewal prior to configured cutoff (RFC 4998 §5.3).
  return policyTime !== undefined && bits >= 1024 &&
    policy?.rsaSub2048Cutoff !== undefined && policyTime < policy.rsaSub2048Cutoff;
}

function algorithmAllowed(oid: string, policyTime: number | undefined, policy?: TimestampPolicy): boolean {
  const cutoff = policy?.algorithmCutoffs?.[oid];
  if (cutoff === undefined) return true;
  if (policyTime !== undefined) return policyTime < cutoff;
  return Date.now() < cutoff;
}

/** Parses RFC 3161 §2.4.2 TSTInfo.accuracy into exact unrounded milliseconds, or null when omitted. */
function parseAccuracyMs(info: TSTInfo): number | null {
  const acc = info.accuracy;
  if (!acc) return null;
  const { seconds, millis, micros } = acc;
  if (seconds !== undefined) {
    requireProof(Number.isInteger(seconds) && seconds >= 0, 'Invalid TSTInfo accuracy seconds');
  }
  if (millis !== undefined) {
    requireProof(Number.isInteger(millis) && millis >= 1 && millis <= 999, 'Invalid TSTInfo accuracy millis');
  }
  if (micros !== undefined) {
    requireProof(Number.isInteger(micros) && micros >= 1 && micros <= 999, 'Invalid TSTInfo accuracy micros');
  }
  return (seconds ?? 0) * 1000 + (millis ?? 0) + (micros ?? 0) / 1000;
}
// PKI.js's path builder aborts the whole search if any alternate branch (such as a cross-signed
// copy of a trusted root embedded by a public TSA like DigiCert) reaches a dead end. Filter out
// issuer candidates that cannot reach a configured trust anchor before PKI.js traverses them.
function makeFindIssuer(): FindIssuerCallback {
  const raw = new Map<Certificate, Certificate[]>();
  let remaining = 512;
  const spend = () => requireProof(--remaining >= 0, 'Timestamp certificate path search limit exceeded');
  const lookup = async (cert: Certificate, engine: CertificateChainValidationEngine, crypto?: ICryptoEngine) => {
    let list = raw.get(cert);
    if (!list) {
      list = await engine.defaultFindIssuer(cert, engine, crypto);
      raw.set(cert, list);
    }
    return list;
  };
  return async (certificate, engine, crypto) => {
    spend();
    const isAnchor = (c: Certificate) => engine.trustedCerts.some(r => equalBytes(r.tbsView, c.tbsView));
    const validAt = (c: Certificate) => c.notBefore.value <= engine.checkDate && engine.checkDate <= c.notAfter.value;
    const reachesAnchor = async (c: Certificate, seen: Certificate[], checkDate: boolean): Promise<boolean> => {
      spend();
      if (checkDate && !validAt(c)) return false;
      if (isAnchor(c)) return true;
      if (seen.length > 10 || seen.some(s => equalBytes(s.tbsView, c.tbsView))) return false;
      const next = [...seen, c];
      for (const parent of await lookup(c, engine, crypto)) {
        if (equalBytes(parent.tbsView, c.tbsView)) continue;
        if (await reachesAnchor(parent, next, checkDate)) return true;
      }
      return false;
    };
    const candidates = await lookup(certificate, engine, crypto);
    const filter = async (checkDate: boolean) => {
      const out: Certificate[] = [];
      for (const c of candidates) {
        if (equalBytes(c.tbsView, certificate.tbsView)) continue;
        if (await reachesAnchor(c, [certificate], checkDate)) out.push(c);
      }
      return out;
    };
    const valid = await filter(true);
    return valid.length ? valid : filter(false);
  };
}

const NAME_FIELDS: Readonly<Record<string, string>> = {
  '2.5.4.3': 'Common Name', '2.5.4.4': 'Surname', '2.5.4.5': 'Serial Number', '2.5.4.6': 'Country',
  '2.5.4.7': 'Locality', '2.5.4.8': 'State/Province', '2.5.4.9': 'Street Address', '2.5.4.10': 'Organization',
  '2.5.4.11': 'Organizational Unit', '2.5.4.12': 'Title', '2.5.4.15': 'Business Category', '2.5.4.17': 'Postal Code',
  '2.5.4.20': 'Telephone Number', '2.5.4.41': 'Name', '2.5.4.42': 'Given Name', '2.5.4.43': 'Initials',
  '2.5.4.44': 'Generation Qualifier', '2.5.4.45': 'Unique Identifier', '2.5.4.46': 'DN Qualifier',
  '2.5.4.65': 'Pseudonym', '2.5.4.97': 'Organization Identifier', '1.2.840.113549.1.9.1': 'Email Address',
  '1.3.6.1.4.1.311.60.2.1.1': 'Incorporation Locality', '1.3.6.1.4.1.311.60.2.1.2': 'Incorporation State/Province',
  '1.3.6.1.4.1.311.60.2.1.3': 'Incorporation Country', '0.9.2342.19200300.100.1.1': 'User ID',
  '0.9.2342.19200300.100.1.25': 'Domain Component', '2.23.133.2.1': 'TPM Manufacturer', '2.23.133.2.2': 'TPM Model',
  '2.23.133.2.3': 'TPM Version', '2.23.133.2.4': 'Platform Manufacturer', '2.23.133.2.5': 'Platform Model',
  '2.23.133.2.6': 'Platform Version', '0.2.262.1.10.7.20': 'Name Distinguisher',
};

/** The TSA name as every SDPP library reports it (asn1crypto's `Name.human_friendly`, like the Go reference). */
export function humanFriendlyName(name: Certificate['subject']): string {
  const keys: string[] = [];
  const values = new Map<string, string[]>();
  let last = '';
  for (const attr of name.typesAndValues) {
    const field = NAME_FIELDS[attr.type] ?? attr.type;
    last = field;
    if (!values.has(field)) {
      keys.push(field);
      values.set(field, []);
    }
    const value = (attr.value as { valueBlock?: { value?: unknown } }).valueBlock?.value;
    values.get(field)!.push(typeof value === 'string' ? value : '');
  }
  if (last === 'Country') keys.reverse();
  const parts = keys.map(k => `${k}: ${[...values.get(k)!].reverse().join(', ')}`);
  const separator = parts.some(p => p.includes(',')) ? '; ' : ', ';
  return parts.reverse().join(separator);
}

export function timestampValidator(pem: string, policy?: TimestampPolicy): TimestampValidator {
  return validator(pem, null, policy);
}

export function publicTimestampValidator(policy?: TimestampPolicy): TimestampValidator {
  return validator(PUBLIC_TSA_ROOTS_PEM, PUBLIC_TSA_ROOTS_VERSION, policy);
}

function validator(pem: string, trustVersion: string | null, policy?: TimestampPolicy): TimestampValidator {
  const certPattern = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
  const roots = Array.from(pem.matchAll(certPattern), m =>
    new Certificate({ schema: schema(from64(m[1].replace(/\s/g, ''))) }));
  requireProof(roots.length && !pem.replace(certPattern, '').trim(), 'Expected a PEM bundle of independently trusted TSA CA certificates');

  return async (token, target, options?: TimestampValidateOptions) => {
    const policyTime = options?.policyTime;
    try {
      const ci = new ContentInfo({ schema: schema(token) });
      requireProof(ci.contentType === ContentInfo.SIGNED_DATA, 'Expected a CMS SignedData token');
      const sd = new SignedData({ schema: ci.content }), enc = sd.encapContentInfo;
      requireProof(sd.signerInfos.length === 1 && enc.eContent && enc.eContentType === tstInfo, 'Expected one signer and TSTInfo');
      const info = new TSTInfo({ schema: schema(new Uint8Array(enc.eContent.getValue())) });
      requireProof(info.version === 1 && !info.extensions?.some(e => e.critical), 'Unsupported timestamp version or critical extension');
      requireProof(info.messageImprint.hashAlgorithm.algorithmId === sha512Oid, 'Timestamp imprint is not SHA-512');
      if (!equalBytes(new Uint8Array(info.messageImprint.hashedMessage.valueBlock.valueHexView), sha512(target))) {
        throw new ImprintMismatch('Timestamp imprint does not match');
      }
      const accuracyMs = parseAccuracyMs(info);
      const signer = sd.signerInfos[0], attrs = signer.signedAttrs?.attributes;
      requireProof(!mldsa.includes(signer.signatureAlgorithm.algorithmId), 'unsupported token algorithm (ML-DSA TSA signature)');
      requireProof(attrs && hashes[signer.digestAlgorithm.algorithmId], 'Missing signed attributes or unsupported digest');
      requireProof(
        algorithmAllowed(signer.digestAlgorithm.algorithmId, policyTime, policy) &&
        algorithmAllowed(signer.signatureAlgorithm.algorithmId, policyTime, policy),
        'TSA signature algorithm disallowed by policy',
      );
      const hashName = (alg: typeof signer.signatureAlgorithm) => getCrypto(true).getHashAlgorithm(alg);
      requireProof(signer.signatureAlgorithm.algorithmId === '1.2.840.113549.1.1.1' ||
        hashName(signer.signatureAlgorithm) === hashes[signer.digestAlgorithm.algorithmId], 'Unsupported TSA signature algorithm');
      const type = uniqueValue(attrs, '1.2.840.113549.1.9.3');
      requireProof(type instanceof ObjectIdentifier && type.valueBlock.toString() === tstInfo &&
        uniqueValue(attrs, '1.2.840.113549.1.9.4') instanceof OctetString, 'Invalid CMS content-type or digest');
      const refs = [essV1, essV2].filter(oid => attrs.some(a => a.type === oid));
      requireProof(refs.length, 'Missing signing-certificate attribute');

      // PKI.js checks the imprint over data, CMS signature and certificate path at TSTInfo.genTime.
      const result = await sd.verify({ signer: 0, data: target.slice().buffer, trustedCerts: roots,
        checkChain: true, extendedMode: true, findIssuer: makeFindIssuer() });
      const leaf = result.signerCertificate, path = result.certificatePath, anchor = path.at(-1);
      const trusted = anchor && roots.find(root => equalBytes(root.tbsView, anchor.tbsView));
      requireProof(result.signatureVerified && result.signerCertificateVerified && leaf && trusted,
        'TSA did not chain to a configured root');
      const eku = leaf.extensions?.find(ext => ext.extnID === '2.5.29.37');
      requireProof(eku?.critical && eku.parsedValue instanceof ExtKeyUsage && eku.parsedValue.keyPurposes.length === 1 &&
        eku.parsedValue.keyPurposes[0] === '1.3.6.1.5.5.7.3.8', 'TSA requires critical, exclusive timestamp-signing EKU');
      const usage = leaf.extensions?.find(ext => ext.extnID === '2.5.29.15');
      requireProof(!usage || (usage.parsedValue instanceof BitString && (usage.parsedValue.valueBlock.valueHexView[0] & 0xc0)),
        'TSA key usage does not permit signing');
      requireProof(!info.tsa || subjectMatches(info.tsa, leaf), 'TSA name does not identify signer');
      requireProof(path.every((cert, i) =>
        strongKey(cert, policyTime, policy) &&
        cert.notBefore.value <= info.genTime && info.genTime <= cert.notAfter.value &&
        (i === path.length - 1 || (
          Object.values(hashes).includes(hashName(cert.signatureAlgorithm)) &&
          algorithmAllowed(cert.signatureAlgorithm.algorithmId, policyTime, policy)
        )),
      ), 'Unacceptable TSA certificate path');
      for (const oid of refs) {
        const ids = signingIds(uniqueValue(attrs, oid), oid === essV2);
        requireProof(ids.length && await matchesId(ids[0], leaf), 'TSA signing-certificate identifier mismatch');
        for (const id of ids.slice(1)) {
          requireProof((await Promise.all(path.map(cert => matchesId(id, cert)))).includes(true), 'TSA path identifier mismatch');
        }
      }
      const authority = humanFriendlyName(leaf.subject);
      const exactTime = info.genTime.getTime();
      const notAfter = Math.min(...path.map(cert => cert.notAfter.value.getTime()));
      const digest = await crypto.subtle.digest('SHA-256', certificateBytes(trusted));
      const anchorSha256 = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
      return { time: Math.floor(exactTime / 1000), exactTime, accuracyMs, authority, notAfter: Math.floor(notAfter / 1000),
        anchorSha256, trustSource: trustVersion ? 'built-in' : 'user-supplied', trustVersion };
    } catch (error) {
      if (error instanceof EvidenceError) throw error;
      // ASN.1, CMS and WebCrypto report malformed or unsupported token data with different Error types.
      if (error instanceof Error) throw new EvidenceError(error.message);
      throw new EvidenceError(String(error));
    }
  };
}
