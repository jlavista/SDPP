// Node.js transport for the bundled web/doh.ts: replaces web/network.ts at build time (see build.mjs).
// DNS-over-HTTPS uses HTTP/2 like python/sdpp/doh.py (Quad9 rejects HTTP/1.1 with 505), no redirects, no compression.
import { connect, constants } from 'node:http2';
import { DiscoveryError } from '../../../web/core';

const { HTTP2_HEADER_STATUS, HTTP2_HEADER_CONTENT_TYPE, HTTP2_HEADER_CONTENT_ENCODING } = constants;

export async function fetchBytes(url: URL, mediaType: string, limit: number, signal: AbortSignal): Promise<Uint8Array> {
  if (url.protocol !== 'https:') throw new DiscoveryError('DNS-over-HTTPS requires an https URL');
  return new Promise<Uint8Array>((resolve, reject) => {
    let settled = false;
    const session = connect(url.origin);
    const finish = (error?: Error, value?: Uint8Array) => {
      if (settled) return;
      settled = true;
      signal.removeEventListener('abort', onAbort);
      session.close();
      session.destroy();
      if (error) reject(error instanceof DiscoveryError ? error : new DiscoveryError(`Request to ${url.hostname} failed or timed out; no fallback`));
      else resolve(value!);
    };
    const onAbort = () => finish(new DiscoveryError(`Request to ${url.hostname} failed or timed out; no fallback`));
    if (signal.aborted) return onAbort();
    signal.addEventListener('abort', onAbort, { once: true });
    session.on('error', error => finish(error));
    const req = session.request({ ':method': 'GET', ':path': url.pathname + url.search, accept: mediaType, 'accept-encoding': 'identity' });
    req.on('error', error => finish(error));
    req.on('response', headers => {
      const status = Number(headers[HTTP2_HEADER_STATUS]);
      const type = String(headers[HTTP2_HEADER_CONTENT_TYPE] ?? '').split(';')[0].trim().toLowerCase();
      const encoding = String(headers[HTTP2_HEADER_CONTENT_ENCODING] ?? 'identity');
      if (status !== 200 || type !== mediaType || encoding !== 'identity') {
        finish(new DiscoveryError(`Unexpected response from ${url.hostname} (HTTP ${status}; expected ${mediaType})`));
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      req.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > limit) finish(new DiscoveryError('Response exceeds size limit'));
        else chunks.push(chunk);
      });
      req.on('end', () => finish(undefined, new Uint8Array(Buffer.concat(chunks))));
    });
    req.end();
  });
}
