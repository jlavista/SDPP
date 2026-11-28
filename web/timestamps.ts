import { equalBytes } from '@noble/curves/utils.js';
import { BitString, fromBER, ObjectIdentifier, OctetString, Sequence } from 'asn1js';
import {
  AlgorithmIdentifier, AltName, Certificate, ContentInfo, ECPublicKey, ExtKeyUsage, getCrypto, IssuerSerial, PolicyInformation,
  RSAPublicKey, SignedData, TSTInfo, type Attribute, type GeneralName,
} from 'pkijs';
import { EvidenceError, from64, type TimestampValidator } from './core';

const tstInfo = '1.2.840.113549.1.9.16.1.4', sha256 = '2.16.840.1.101.3.4.2.1';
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
function strongKey(cert: Certificate) {
  const key = cert.subjectPublicKeyInfo.parsedKey;
  if (key instanceof ECPublicKey) return ['1.2.840.10045.3.1.7', '1.3.132.0.34', '1.3.132.0.35'].includes(key.namedCurve);
  if (!(key instanceof RSAPublicKey)) return false;
  const bytes = key.modulus.valueBlock.valueHexView, first = bytes.findIndex(v => v !== 0);
  return first >= 0 && (bytes.length - first - 1) * 8 + 32 - Math.clz32(bytes[first]) >= 2048;
}

export function timestampValidator(pem: string): TimestampValidator {
  const certPattern = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
  const roots = Array.from(pem.matchAll(certPattern), m =>
    new Certificate({ schema: schema(from64(m[1].replace(/\s/g, ''))) }));
  requireProof(roots.length && !pem.replace(certPattern, '').trim(), 'Expected a PEM bundle of independently trusted TSA CA certificates');

  return async (token, signature) => {
    try {
      const ci = new ContentInfo({ schema: schema(token) });
      requireProof(ci.contentType === ContentInfo.SIGNED_DATA, 'Expected a CMS SignedData token');
      const sd = new SignedData({ schema: ci.content }), enc = sd.encapContentInfo;
      requireProof(sd.signerInfos.length === 1 && enc.eContent && enc.eContentType === tstInfo, 'Expected one signer and TSTInfo');
      const info = new TSTInfo({ schema: schema(new Uint8Array(enc.eContent.getValue())) });
      requireProof(info.version === 1 && info.messageImprint.hashAlgorithm.algorithmId === sha256 &&
        !info.extensions?.some(e => e.critical), 'Unsupported timestamp imprint or extension');
      const signer = sd.signerInfos[0], attrs = signer.signedAttrs?.attributes;
      requireProof(attrs && hashes[signer.digestAlgorithm.algorithmId], 'Missing signed attributes or unsupported digest');
      const hashName = (alg: typeof signer.signatureAlgorithm) => getCrypto(true).getHashAlgorithm(alg);
      requireProof(signer.signatureAlgorithm.algorithmId === '1.2.840.113549.1.1.1' ||
        hashName(signer.signatureAlgorithm) === hashes[signer.digestAlgorithm.algorithmId], 'Unsupported TSA signature algorithm');
      const type = uniqueValue(attrs, '1.2.840.113549.1.9.3');
      requireProof(type instanceof ObjectIdentifier && type.valueBlock.toString() === tstInfo &&
        uniqueValue(attrs, '1.2.840.113549.1.9.4') instanceof OctetString, 'Invalid CMS content-type or digest');
      const refs = [essV1, essV2].filter(oid => attrs.some(a => a.type === oid));
      requireProof(refs.length, 'Missing signing-certificate attribute');

      // PKI.js checks the imprint over data, CMS signature and certificate path at TSTInfo.genTime.
      const result = await sd.verify({ signer: 0, data: signature.slice().buffer, trustedCerts: roots,
        checkChain: true, extendedMode: true });
      const leaf = result.signerCertificate, path = result.certificatePath, anchor = path.at(-1);
      requireProof(result.signatureVerified && result.signerCertificateVerified && leaf && anchor &&
        roots.some(root => equalBytes(root.tbsView, anchor.tbsView)), 'TSA did not chain to a configured root');
      const eku = leaf.extensions?.find(ext => ext.extnID === '2.5.29.37');
      requireProof(eku?.critical && eku.parsedValue instanceof ExtKeyUsage && eku.parsedValue.keyPurposes.length === 1 &&
        eku.parsedValue.keyPurposes[0] === '1.3.6.1.5.5.7.3.8', 'TSA requires critical, exclusive timestamp-signing EKU');
      const usage = leaf.extensions?.find(ext => ext.extnID === '2.5.29.15');
      requireProof(!usage || (usage.parsedValue instanceof BitString && (usage.parsedValue.valueBlock.valueHexView[0] & 0xc0)),
        'TSA key usage does not permit signing');
      requireProof(!info.tsa || subjectMatches(info.tsa, leaf), 'TSA name does not identify signer');
      requireProof(path.every((cert, i) => strongKey(cert) && cert.notBefore.value <= info.genTime && info.genTime <= cert.notAfter.value &&
        (i === path.length - 1 || Object.values(hashes).includes(hashName(cert.signatureAlgorithm)))), 'Unacceptable TSA certificate path');
      for (const oid of refs) {
        const ids = signingIds(uniqueValue(attrs, oid), oid === essV2);
        requireProof(ids.length && await matchesId(ids[0], leaf), 'TSA signing-certificate identifier mismatch');
        for (const id of ids.slice(1)) {
          requireProof((await Promise.all(path.map(cert => matchesId(id, cert)))).includes(true), 'TSA path identifier mismatch');
        }
      }
      const authority = leaf.subject.typesAndValues.map(a => a.value.valueBlock.value).join(', ');
      return { trusted_time: Math.floor(info.genTime.getTime() / 1000), authority };
    } catch (error) {
      // ASN.1, CMS and WebCrypto report malformed or unsupported token data with different Error types.
      if (error instanceof Error) throw new EvidenceError(error.message);
      throw error;
    }
  };
}
