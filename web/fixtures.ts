// The reference test vector (fixtures/sdpp-test-vectors-00.json, id `mldsa87-detached`) as a simulated sample for
// the verifier pages. Domain authorization is simulated: no network lookup is made.
import { hexToBytes } from '@noble/hashes/utils.js';
import vectorsJson from '../fixtures/sdpp-test-vectors-00.json';
import timeJson from '../fixtures/sdpp-timestamp-example-00.json';
import { DiscoveryError, utf8, type Resolver } from './core';
import type { WitnessOptions } from './witness';

export interface Vector {
  id: string;
  algorithm: string;
  seed_hex: string;
  private_key_pem: string;
  public_key_base64: string;
  key_fingerprint_base64: string;
  domain: string;
  selector: string;
  dns_owner: string;
  dns_txt: string;
  https_url: string;
  https_body: string;
  pub_url: string;
  pub_body: string;
  binding: string;
  time: number;
  source: string | null;
  content_hex: string;
  content_hash_base64: string;
  signing_input_hex: string;
  signature_base64: string;
  record: string;
}

export interface TestVectors {
  vectors?: Vector[];
  key_files?: { id: string; description: string; pem: string; passphrase: string | null; expect: 'load' | 'reject';
    algorithm?: string; seed_hex?: string }[];
  version_envelopes?: { record: string; expect: string }[];
  witness_tails?: string[];
}

export interface TimeEvidenceJson {
  proofs: { token: number; renewal: boolean; time: number; authority: string; anchor_sha256: string;
    trust_source: string; trust_version: string | null }[];
  status: string;
  tokens: number;
  trusted_time: number | null;
  authority: string | null;
  renewed_time: number | null;
  renewed_authority: string | null;
  renew_before: number | null;
  warnings: string[];
}

export interface TimestampExample {
  record_with_joint_token: string;
  test_dns_root: import('./dnssec-archive').RootTrustAnchor;
  tsa_root_pem: string;
  direct_token_base64: string;
  direct_time: number;
  renewal_token_base64: string;
  renewal_time: number;
  backdated_renewal_token_base64: string;
  backdated_renewal_time: number;
  record_with_tokens: string;
  expected_time_evidence: TimeEvidenceJson;
  record_with_backdated_renewal: string;
  expected_backdated_time_evidence: TimeEvidenceJson;
  pq?: { tsa_root_pem: string; token_base64: string; time: number; authority: string; record_with_token: string };
}

export const testVectors = vectorsJson as unknown as TestVectors;
export const timestampExample = timeJson as unknown as TimestampExample;

export const REFERENCE_VECTOR = 'mldsa87-detached';

/** The reference vector, or an error while the fixtures still predate the ML-DSA design. */
export function referenceVector(): Vector {
  const v = Array.isArray(testVectors.vectors) ? testVectors.vectors.find(x => x.id === REFERENCE_VECTOR) : undefined;
  if (!v) throw new Error('The test fixtures have not been regenerated for ML-DSA yet');
  return v;
}

export const ownerName = (name: string) => name.replace(/\.$/, '');

export interface DemoFixture {
  content: Uint8Array;
  sidecar: Uint8Array;
  /** The reference record with a direct timestamp and a renewal (test-only TSA). */
  stampedSidecar: Uint8Array | undefined;
  testTsaRoot: string | undefined;
  resolve: Resolver;
  witness: WitnessOptions;
}

export function demoFixture(): DemoFixture {
  const v = referenceVector();
  const stamped = typeof timestampExample.record_with_tokens === 'string' ? timestampExample.record_with_tokens : undefined;
  return {
    content: hexToBytes(v.content_hex),
    sidecar: utf8.encode(`${v.record}\n`),
    stampedSidecar: stamped ? utf8.encode(`${stamped}\n`) : undefined,
    testTsaRoot: stamped ? timestampExample.tsa_root_pem : undefined,
    resolve: async name => {
      if (name !== ownerName(v.dns_owner)) throw new DiscoveryError('No matching fixture key record');
      return { txt: [v.dns_txt], state: 'insecure', resolvers: ['Example A', 'Example B', 'Example C'] };
    },
    witness: {
      witnesses: ['arquivo'],
      get: async (_url, _limit, _signal, at) => utf8.encode(at === undefined
        ? JSON.stringify({ timestamp: '20200101000000', url: v.https_url, status: '200' }) : v.https_body),
    },
  };
}
