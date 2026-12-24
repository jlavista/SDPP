import { DiscoveryError, fingerprint, isKeyCandidate, keyCandidate, owner, TransportUnavailable } from './core';
import { singleResolver } from './doh';
import { publicKeyOf, type KeyFile } from './keyfile';

const utc = (seconds: number) => new Date(seconds * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC');

/**
 * Compares a key with the key record published for its domain and selector, before anything is signed. It asks one
 * resolver: this protects the signer from the wrong key, and authorizes nothing for readers. Throws when the key must
 * not sign. Returns a warning for a key that can sign but does not verify yet, otherwise an empty string.
 */
export async function checkSigningKey({ domain, selector, key }: KeyFile): Promise<string> {
  const name = owner(domain, selector);
  const unconfirmed = (problem: string) => new DiscoveryError(`DNS could not confirm the key for ${name} (${problem}). ` +
    'Nothing was signed. To sign without checking DNS, turn off DNSSEC evidence.');
  let answer, record;
  try {
    answer = await singleResolver('Cloudflare')(name);
    if (!answer.txt.some(isKeyCandidate)) {
      return `DNS has no key record at ${name} yet. Signatures verify only once it is published.`;
    }
    record = keyCandidate(answer.txt);
  } catch (error) {
    if (error instanceof TransportUnavailable) return `DNS could not be reached to check ${name} (${error.message}).`;
    if (error instanceof DiscoveryError) throw unconfirmed(error.message);
    throw error;
  }
  if (record.revoked) throw new DiscoveryError(`DNS says the key at ${name} is revoked. Nothing was signed.`);
  if (record.algorithm !== key.algorithm || record.fingerprint !== fingerprint(publicKeyOf(key))) {
    throw new DiscoveryError(`DNS has a different key at ${name}. Nothing was signed.`);
  }
  if (answer.state === 'indeterminate') throw unconfirmed('DNSSEC status unknown');
  if (record.notAfter === null) return '';
  if (record.notAfter < Math.floor(Date.now() / 1000)) {
    throw new DiscoveryError(`The key at ${name} was retired on ${utc(record.notAfter)}. Nothing was signed.`);
  }
  return `The key at ${name} retires on ${utc(record.notAfter)}. Every signature needs a trusted timestamp by then to verify.`;
}
