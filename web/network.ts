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

export interface HttpsCheck {
  ok: boolean;
  url: string;
  key?: Uint8Array;
  reason: string;
  hint?: string;
}

export async function inspectPublisherHttps(domain: string, selector: string): Promise<HttpsCheck> {
  const url = new URL(`https://${domain}/.well-known/sdpp/${selector}.txt`);
  if (url.hostname !== domain || /(?:^|\.)(?:localhost|local|internal|home\.arpa)$/.test(domain)) {
    return { ok: false, url: url.href, reason: 'Publisher HTTPS check requires a public DNS hostname.' };
  }
  const signal = AbortSignal.timeout(6000);
  let res: Response;
  try {
    res = await fetch(url, {
      signal, credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error',
      mode: 'cors', cache: 'no-store', headers: { Accept: 'text/plain' }, targetAddressSpace: 'public',
    } as RequestInit);
  } catch (error) {
    if (error instanceof TypeError || error instanceof DOMException) {
      return {
        ok: false,
        url: url.href,
        reason: `Browser request to ${url.hostname} failed or was blocked.`,
        hint: 'Ensure the server responds directly with HTTP 200 (no redirects), valid HTTPS, and header Access-Control-Allow-Origin: *.',
      };
    }
    throw error;
  }
  if (res.status !== 200) {
    return {
      ok: false, url: url.href,
      reason: `Server returned HTTP ${res.status} (expected HTTP 200).`,
      hint: res.status === 404 ? `Publish the bare padded Base64 key file at ${url.pathname}.` : undefined,
    };
  }
  const contentType = res.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() ?? '(missing)';
  if (contentType !== 'text/plain') {
    return {
      ok: false, url: url.href,
      reason: `Content-Type was ${contentType} (expected text/plain).`,
      hint: 'Serve the .txt file with Content-Type: text/plain.',
    };
  }
  if (!res.body) return { ok: false, url: url.href, reason: 'Empty HTTP response body.' };
  const reader = res.body.getReader(), buf = new Uint8Array(64);
  let offset = 0, tooLarge = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (offset + value.length > 46) {
      const keep = Math.min(value.length, buf.length - offset);
      if (keep > 0) buf.set(value.subarray(0, keep), offset);
      offset += value.length;
      tooLarge = true;
      await reader.cancel();
      break;
    }
    buf.set(value, offset);
    offset += value.length;
  }
  const preview = new TextDecoder().decode(buf.subarray(0, Math.min(offset, buf.length)));
  if (tooLarge) {
    return {
      ok: false, url: url.href,
      reason: 'Response exceeds the 46-byte key file limit.',
      hint: preview.startsWith('v=SDPP1;')
        ? 'The HTTPS file contains a full DNS TXT record. Store only the bare 44-character padded Base64 public key.'
        : 'The HTTPS file must contain only the bare 44-character padded Base64 public key (plus an optional newline).',
    };
  }
  try {
    const key = keyFromHttps(buf.subarray(0, offset));
    return { ok: true, url: url.href, key, reason: 'HTTP 200, text/plain, CORS-readable, valid 32-byte Ed25519 key.' };
  } catch (error) {
    return {
      ok: false, url: url.href,
      reason: error instanceof Error ? error.message : 'Invalid publisher HTTPS public key.',
      hint: 'Store only the bare 44-character padded Base64 public key generated by sdpp keygen --https-out.',
    };
  }
}
