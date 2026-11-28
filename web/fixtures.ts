import { hexToBytes } from '@noble/hashes/utils.js';
import vectors from '../fixtures/sdpp-test-vectors-00.json';
import assurance from '../fixtures/sdpp-dns-assurance-cases-00.json';
import boundaries from '../fixtures/ed25519-boundaries.json';
import timeExample from '../fixtures/sdpp-timestamp-example-00.json';
import { base64, DiscoveryError, from64, keyFromHttps, strictVerify, utf8, verify, type Confirm, type Resolver } from './core';

const p = vectors.positive;
export const fixtureBytes = hexToBytes(p.content_hex);
export const fixtureSidecar = utf8.encode(p.record + '\n');
export const stampedSidecar = utf8.encode(`${p.record}; tst=${timeExample.token_base64}\n`);
export const testTsaRoot = timeExample.tsa_root_pem;
export const fixtureResolver: Resolver = async name => {
  if (name + '.' !== p.dns_owner) throw new DiscoveryError('No matching fixture key');
  return { txt: [p.dns_txt], state: 'insecure' };
};
export const fixtureConfirmation: Confirm = async (domain, selector) => {
  if (`https://${domain}/.well-known/sdpp/${selector}.txt` !== p.https_url) throw new DiscoveryError('No matching fixture confirmation');
  return keyFromHttps(utf8.encode(p.https_body));
};

interface Check { name: string; expected: string; actual: string }

export async function runVectors(): Promise<Check[]> {
  const checks: Check[] = [];
  const add = (name: string, expected: unknown, actual: unknown) =>
    checks.push({ name, expected: String(expected), actual: String(actual) });
  const positive = await verify(fixtureBytes, fixtureSidecar, fixtureResolver, fixtureConfirmation);
  add('Detached positive vector (simulated DNS + HTTPS)', 'Verified (DNS + HTTPS)', positive.records[0].status);
  const tsa = (await import('./timestamps')).timestampValidator(testTsaRoot);
  const time = (await verify(fixtureBytes, stampedSidecar, fixtureResolver, fixtureConfirmation, tsa)).records[0].time_evidence;
  add('Inline RFC 3161 token (test-only trust anchor)', timeExample.trusted_time, time?.status === 'trusted' && time.trusted_time);
  for (const t of vectors.strict_ed25519_negative_tests) {
    add(t.id, false, strictVerify(from64(t.public_key_base64), from64(t.signature_base64), hexToBytes(t.message_hex)));
  }
  for (const t of boundaries.tests) {
    add(t.name, t.accept, strictVerify(hexToBytes(t.key), hexToBytes(t.sig), utf8.encode(t.msg)));
  }
  for (const t of vectors.version_envelopes) {
    const r = await verify(fixtureBytes, utf8.encode(t.record + '\n'), fixtureResolver, fixtureConfirmation);
    add(`Version envelope ${JSON.stringify(t.record)} (status; lookups)`, `${t.expected}; 0`, `${r.records[0].status}; ${r.key_lookups + r.https_lookups}`);
  }
  for (const c of assurance.cases) {
    const resolve: Resolver = async () => {
      if (c.resolver_trusted === false || c.transport === 'https-authentication-failed' ||
          c.dnssec_status === 'bogus' || c.dnssec_status === 'resolver-error') {
        throw new DiscoveryError('Simulated resolver failure');
      }
      const txt = c.key_record === 'different' ? [`v=SDPP1; k=ed25519; p=${base64(hexToBytes(boundaries.tests[0].key))}`] :
        c.key_record === 'p=' ? ['v=SDPP1; k=ed25519; p='] :
        c.key_record === 'invalid-base64' ? ['v=SDPP1; k=ed25519; p=!'] :
        c.key_record === 'two-sdpp-candidates' ? [p.dns_txt, p.dns_txt] : c.key_record === 'missing' ? [] : [p.dns_txt];
      return { txt, state: c.dnssec_status === 'secure' ? 'secure' : c.dnssec_status === 'insecure' ? 'insecure' : 'indeterminate' };
    };
    const report = await verify(c.digest === 'mismatch' ? new Uint8Array() : fixtureBytes, fixtureSidecar, resolve, async () => {
      if (c.https_key === 'match') return from64(p.public_key_base64);
      if (c.https_key === 'different') return hexToBytes(boundaries.tests[0].key);
      throw new DiscoveryError('Simulated HTTPS unavailable');
    });
    const expected = c.expect.split(';')[0];
    add(c.id, expected, report.records[0].status);
    if (c.digest === 'mismatch') add('No key lookup after digest mismatch', 0, report.key_lookups);
  }
  return checks;
}
