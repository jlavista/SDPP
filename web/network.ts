import { DiscoveryError, keyFromHttps, type Confirm } from './core';

export async function fetchBytes(url: URL, mediaType: string, limit: number, signal: AbortSignal): Promise<Uint8Array> {
  const options = { signal, credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error',
    mode: 'cors', cache: 'no-store', headers: { Accept: mediaType }, targetAddressSpace: 'public' } as const;
  try {
    const res = await fetch(url, options);
    if (res.status !== 200 || res.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() !== mediaType || !res.body) {
      throw new DiscoveryError(`Unexpected response from ${url.hostname} (HTTP ${res.status}; expected ${mediaType})`);
    }
    const reader = res.body.getReader(), data = new Uint8Array(limit);
    let offset = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return data.subarray(0, offset);
      if (offset + value.length > limit) { await reader.cancel(); throw new DiscoveryError('Response exceeds size limit'); }
      data.set(value, offset); offset += value.length;
    }
  } catch (error) {
    if (error instanceof TypeError || error instanceof DOMException) throw new DiscoveryError(`Request to ${url.hostname} failed or timed out; no fallback`);
    throw error;
  }
}

export const publisherKey: Confirm = async (domain, selector) => {
  const url = new URL(`https://${domain}/.well-known/sdpp/${selector}.txt`);
  if (url.hostname !== domain || /(?:^|\.)(?:localhost|local|internal|home\.arpa)$/.test(domain)) {
    throw new DiscoveryError('Publisher key requires a public DNS hostname');
  }
  return keyFromHttps(await fetchBytes(url, 'text/plain', 46, AbortSignal.timeout(6000)));
};
