// Browser network access: DoH transport for web/doh.ts and the publisher HTTPS files under /.well-known/sdpp/.
// The Node.js library swaps this module for libraries/node/src/node-network.ts (DoH only).
import { alternateHost, DiscoveryError, httpsKeyUrl, MAX_HTTPS_LINE, publicKeyUrl, type Confirm } from './core';
import { historyUrl, MAX_HISTORY } from './keyhistory';

/** Upper bound for a `.pub` file read by the configuration checker (ML-DSA-87: 3,456 Base64 characters). */
export const MAX_PUB_FILE = 16384;

/** Final response URLs a browser accepts for a publisher file: the original or the same path on the alternate host. */
export function allowedFinalUrls(url: URL, domain: string): string[] {
  const alternate = alternateHost(domain);
  return alternate ? [url.href, `https://${alternate}${url.pathname}`] : [url.href];
}

function corsOptions(mediaType: string, signal: AbortSignal, redirect: RequestRedirect = 'error'): RequestInit {
  return {
    signal, credentials: 'omit', referrerPolicy: 'no-referrer', redirect,
    mode: 'cors', cache: 'no-store', headers: { Accept: mediaType }, targetAddressSpace: 'public',
  } as RequestInit;
}

function isPublicPublisherHost(url: URL, domain: string): boolean {
  return url.hostname === domain && !/(?:^|\.)(?:localhost|local|internal|home\.arpa)$/.test(domain);
}

async function readBounded(
  body: ReadableStream<Uint8Array>,
  limit: number,
  previewLimit = limit,
): Promise<{ bytes: Uint8Array; truncated: boolean }> {
  const reader = body.getReader();
  const capacity = Math.max(limit, previewLimit);
  // Chunks are collected rather than preallocated: the key history limit is 16 MiB.
  const chunks: Uint8Array[] = [];
  let offset = 0;
  const joined = () => {
    const bytes = new Uint8Array(offset);
    let at = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, at);
      at += chunk.length;
    }
    return bytes;
  };
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return { bytes: joined(), truncated: false };
    if (offset + value.length > limit) {
      const keep = Math.min(value.length, capacity - offset);
      if (keep > 0) chunks.push(value.subarray(0, keep));
      offset += keep;
      await reader.cancel();
      return { bytes: joined(), truncated: true };
    }
    chunks.push(value);
    offset += value.length;
  }
}

const mediaTypeOf = (res: Response) => res.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase();

/**
 * GETs a bounded response of the given media type. Redirects fail unless `finalUrls` is given; then the browser follows
 * them and the final URL must be one of `finalUrls` (browsers cannot observe the individual redirects).
 */
export async function fetchBytes(url: URL, mediaType: string, limit: number, signal: AbortSignal,
  finalUrls?: readonly string[]): Promise<Uint8Array> {
  try {
    const res = await fetch(url, corsOptions(mediaType, signal, finalUrls ? 'follow' : 'error'));
    if (finalUrls && !finalUrls.includes(res.url)) {
      throw new DiscoveryError(`Redirect from ${url.hostname} to ${res.url} is not allowed`);
    }
    if (res.status !== 200 || mediaTypeOf(res) !== mediaType || !res.body) {
      throw new DiscoveryError(`Unexpected response from ${url.hostname} (HTTP ${res.status}; expected ${mediaType})`);
    }
    const { bytes, truncated } = await readBounded(res.body, limit);
    if (truncated) throw new DiscoveryError('Response exceeds size limit');
    return bytes;
  } catch (error) {
    if (error instanceof TypeError || error instanceof DOMException) throw new DiscoveryError(`Request to ${url.hostname} failed or timed out; no fallback`);
    throw error;
  }
}

/** The body served at the publisher HTTPS key location (the verifier compares it with the DNS line). */
export const publisherLine: Confirm = async (domain, selector) => {
  const url = new URL(httpsKeyUrl(domain, selector));
  if (!isPublicPublisherHost(url, domain)) {
    throw new DiscoveryError('Publisher HTTPS confirmation requires a public DNS hostname');
  }
  return fetchBytes(url, 'text/plain', MAX_HTTPS_LINE, AbortSignal.timeout(6000), allowedFinalUrls(url, domain));
};

/**
 * The publisher's key history at historyUrl(domain), under the rules of the HTTPS key line: HTTP 200 and `text/plain`
 * from the original URL or the same path on the alternate host, no credentials, referrer or cache, at most
 * 16,777,216 octets, 60 seconds. A failure is a DiscoveryError (browsers can read the file only when the publisher
 * sends `Access-Control-Allow-Origin: *`); an invalid domain a FormatError.
 */
export async function fetchHistory(domain: string): Promise<Uint8Array> {
  const url = new URL(historyUrl(domain));
  if (!isPublicPublisherHost(url, domain)) throw new DiscoveryError('Key history requires a public DNS hostname');
  return fetchBytes(url, 'text/plain', MAX_HISTORY, AbortSignal.timeout(60000), allowedFinalUrls(url, domain));
}

export interface HttpsCheck {
  /** HTTP 200, text/plain, CORS-readable, within the size limit and from an allowed URL. */
  ok: boolean;
  url: string;
  /** The final URL when the server redirected. */
  redirectedTo?: string;
  body?: Uint8Array;
  /** The response media type, when the server sent one. */
  contentType?: string;
  reason: string;
  hint?: string;
}

async function inspectFile(url: URL, domain: string, limit: number, what: string, textPlainOnly = true): Promise<HttpsCheck> {
  if (!isPublicPublisherHost(url, domain)) {
    return { ok: false, url: url.href, reason: 'Publisher HTTPS checks require a public DNS hostname.' };
  }
  let res: Response;
  try {
    res = await fetch(url, corsOptions('text/plain', AbortSignal.timeout(6000), 'follow'));
  } catch (error) {
    if (error instanceof TypeError || error instanceof DOMException) {
      return {
        ok: false, url: url.href,
        reason: `Browser request to ${url.hostname} failed or was blocked.`,
        hint: 'Serve the file over valid HTTPS with header Access-Control-Allow-Origin: * (also on any redirect response).',
      };
    }
    throw error;
  }
  const redirectedTo = res.redirected || res.url !== url.href ? res.url : undefined;
  if (redirectedTo && !allowedFinalUrls(url, domain).includes(redirectedTo)) {
    return {
      ok: false, url: url.href, redirectedTo,
      reason: `Redirected to ${redirectedTo}; only one redirect to the same path on ${alternateHost(domain) ?? 'no alternate host'} is allowed.`,
      hint: `Serve the ${what} directly at ${url.href}.`,
    };
  }
  if (res.status !== 200) {
    return {
      ok: false, url: url.href, redirectedTo,
      reason: `Server returned HTTP ${res.status} (expected HTTP 200).`,
      hint: res.status === 404 ? `Publish the ${what} at ${url.pathname}.` : undefined,
    };
  }
  const contentType = mediaTypeOf(res) ?? '(missing)';
  if (contentType !== 'text/plain' && textPlainOnly) {
    return {
      ok: false, url: url.href, redirectedTo, contentType,
      reason: `Content-Type was ${contentType} (expected text/plain).`,
      hint: `Serve the ${what} with Content-Type: text/plain.`,
    };
  }
  if (!res.body) return { ok: false, url: url.href, redirectedTo, contentType, reason: 'Empty HTTP response body.' };
  const { bytes, truncated } = await readBounded(res.body, limit);
  if (truncated) {
    return { ok: false, url: url.href, redirectedTo, contentType, reason: `Response exceeds the ${limit}-octet limit for the ${what}.` };
  }
  return { ok: true, url: url.href, redirectedTo, contentType, body: bytes, reason: `HTTP 200, ${contentType}, CORS-readable.` };
}

/** Fetches `/.well-known/sdpp/<selector>.txt` for the configuration checker (the caller compares it with DNS). */
export function inspectPublisherHttps(domain: string, selector: string): Promise<HttpsCheck> {
  return inspectFile(new URL(httpsKeyUrl(domain, selector)), domain, MAX_HTTPS_LINE, 'key record line');
}

/** Fetches the optional `/.well-known/sdpp/<selector>.pub` (Base64 public key) for the configuration checker. */
export function inspectPublicKeyFile(domain: string, selector: string): Promise<HttpsCheck> {
  return inspectFile(new URL(publicKeyUrl(domain, selector)), domain, MAX_PUB_FILE, 'public key file', false);
}
