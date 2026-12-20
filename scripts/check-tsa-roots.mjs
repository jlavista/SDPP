import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { PUBLIC_TSA_ROOTS_PEM, PUBLIC_TSA_ROOTS_VERSION as version } from '../web/public-tsa-roots.ts';

const read = path => readFileSync(path, 'utf8');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const fingerprints = text => Array.from(text.matchAll(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g),
  ([block]) => {
    const cert = new X509Certificate(block);
    assert.ok(cert.ca && cert.verify(cert.publicKey), `Not a self-signed CA: ${cert.subject}`);
    return sha256(cert.raw);
  });

export const listName = `public-tsa-roots-${version}.pem`;
const pem = read(`trust/${listName}`);
const policy = read(`trust/tsa-policy-${version}.txt`);
assert.ok(read('verify-file.html').includes(`Built-in TSA roots ${version}`), 'Verifier TSA list version mismatch');
const downloads = read('downloads.html');
assert.ok(downloads.includes(`./downloads/${listName}`) && downloads.includes(`./downloads/tsa-policy-${version}.txt`),
  'Downloads page references a different TSA policy');
const expected = fingerprints(pem);
assert.equal(new Set(expected).size, expected.length, 'Duplicate TSA root');
assert.ok(expected.length > 0 && policy.includes(
  `Version: ${version}\nList: ${listName}\nCertificates: ${expected.length}\nPEM SHA-256: ${sha256(pem)}\n`),
  'TSA policy version, list, count or digest mismatch');
assert.deepEqual([...policy.matchAll(/^([0-9a-f]{64})  /gm)].map(m => m[1]), expected, 'TSA policy fingerprint mismatch');
assert.deepEqual(fingerprints(PUBLIC_TSA_ROOTS_PEM), expected, 'Browser/Node TSA roots differ from the reference list');

// Package-local copies keep the six libraries self-contained and usable offline.
for (const [source, versionSource, constant] of [
  ['python/sdpp/public_tsa_roots.py', null, 'PUBLIC_TSA_ROOTS_VERSION'],
  ['libraries/go/tsaroots.go', null, 'PublicTSARootsVersion'],
  ['libraries/csharp/src/Sdpp/PublicTsaRoots.cs', 'libraries/csharp/src/Sdpp/Sdpp.cs', 'PublicTsaRootsVersion'],
  ['libraries/java/src/main/resources/net/sdpp/public-tsa-roots.pem', 'libraries/java/src/main/java/net/sdpp/Sdpp.java', 'PUBLIC_TSA_ROOTS_VERSION'],
  ['libraries/rust/src/public_tsa_roots.pem', 'libraries/rust/src/lib.rs', 'PUBLIC_TSA_ROOTS_VERSION: &str'],
]) {
  assert.deepEqual(fingerprints(read(source)), expected, `${source}: different TSA roots or ordering`);
  assert.ok(read(versionSource ?? source).includes(`${constant} = "${version}"`), `${source}: TSA version mismatch`);
}
console.log(`TSA list ${version}: ${expected.length} matching roots, SHA-256 ${sha256(pem)}`);
