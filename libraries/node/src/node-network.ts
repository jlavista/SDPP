// Node.js transport: replaces web/network.ts at build time for the bundled web/doh.ts (see build.mjs), and holds the
// publisher HTTPS GET (`fetchHttpsKey`, `fetchHistory`) of the library.
// DNS-over-HTTPS uses HTTP/2 like python/sdpp/doh.py (Quad9 rejects HTTP/1.1 with 505), no redirects, no compression.
import { promises as dnsPromises } from 'node:dns';
import { connect, constants } from 'node:http2';
import { request as httpsRequest } from 'node:https';
import { BlockList, isIP } from 'node:net';
import { alternateHost, DiscoveryError, TransportUnavailable, redirectAllowedTo } from '../../../web/core';
import { HISTORY_DIRECTORY, historyUrl, MAX_HISTORY } from '../../../web/keyhistory';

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
      if (error) reject(error instanceof DiscoveryError ? error : new TransportUnavailable(`Request to ${url.hostname} failed or timed out; no fallback`));
      else resolve(value!);
    };
    const onAbort = () => finish(new TransportUnavailable(`Request to ${url.hostname} failed or timed out; no fallback`));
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
        const ErrorType = status !== 200 ? TransportUnavailable : DiscoveryError;
        finish(new ErrorType(`Unexpected response from ${url.hostname} (HTTP ${status}; expected ${mediaType})`));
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

// --- Publisher HTTPS (fetchHttpsKey, fetchHistory) ----------------------------------------------------------------

const nonPublic = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
] as const) nonPublic.addSubnet(net, prefix, 'ipv4');
for (const [net, prefix] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]] as const) {
  nonPublic.addSubnet(net, prefix, 'ipv6');
}
const globalUnicast6 = new BlockList();
globalUnicast6.addSubnet('2000::', 3, 'ipv6');

function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return !nonPublic.check(address, 'ipv4');
  return family === 6 && globalUnicast6.check(address, 'ipv6') && !nonPublic.check(address, 'ipv6');
}

interface HttpsReply { status: number; location?: string; body?: Uint8Array }

/**
 * One GET pinned to a checked address; the body is read only for HTTP 200 (text/plain, identity, ≤ `limit` octets).
 * `timeout` bounds the whole exchange, or with `bodyDeadline` (a long body) only the connection and headers, after
 * which the body must arrive before `bodyDeadline` (epoch milliseconds).
 */
function httpsGet(host: string, address: string, family: number, path: string, timeout: number, limit: number,
                  bodyDeadline?: number): Promise<HttpsReply> {
  return new Promise((resolve, reject) => {
    const expire = () => req.destroy(Object.assign(new Error('Publisher HTTPS deadline exceeded'), { code: 'ETIMEDOUT' }));
    const req = httpsRequest({
      host, servername: host, path, method: 'GET', agent: false,
      headers: { Accept: 'text/plain', 'Accept-Encoding': 'identity' },
      // Pin the connection to the address checked by publicGet; TLS still authenticates the host name.
      lookup: ((_host: string, opts: { all?: boolean }, callback: (...args: unknown[]) => void) => {
        if (opts?.all) callback(null, [{ address, family }]);
        else callback(null, address, family);
      }) as never,
    }, res => {
      const status = res.statusCode ?? 0;
      if (status !== 200) {
        const location = res.headers.location;
        res.destroy();
        resolve({ status, location: typeof location === 'string' ? location : undefined });
        return;
      }
      const type = (res.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
      const encoding = (res.headers['content-encoding'] ?? 'identity').trim().toLowerCase();
      if (type !== 'text/plain' || encoding !== 'identity') {
        res.destroy();
        reject(new DiscoveryError(`Publisher HTTPS response is not identity-encoded text/plain (${type || 'no media type'})`));
        return;
      }
      if (bodyDeadline !== undefined) {
        // A body timeout is not a connection failure: reject instead of letting publicGet try another address.
        clearTimeout(timer);
        timer = setTimeout(() => {
          reject(new DiscoveryError('Publisher HTTPS deadline exceeded'));
          req.destroy();
        }, Math.max(0, bodyDeadline - Date.now()));
      }
      const chunks: Buffer[] = [];
      let size = 0;
      res.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > limit) {
          res.destroy();
          reject(new DiscoveryError(`Publisher HTTPS response exceeds ${limit} octets`));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => resolve({ status, body: new Uint8Array(Buffer.concat(chunks)) }));
      res.on('error', reject);
    });
    let timer = setTimeout(expire, timeout);
    req.on('close', () => clearTimeout(timer));
    req.on('error', reject);
    req.end();
  });
}

const connectErrors = new Set(['ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH', 'EADDRNOTAVAIL']);

async function lookupWithDeadline(host: string, deadline: number) {
  const remaining = deadline - Date.now();
  if (remaining <= 0) throw new DiscoveryError('Publisher HTTPS deadline exceeded');
  let timer: ReturnType<typeof setTimeout> | undefined;
  const lookup = dnsPromises.lookup(`${host}.`, { all: true, verbatim: true });
  // Prevent an unhandled rejection if the deadline fires before lookup fails.
  lookup.catch(() => {});
  try {
    return await Promise.race([
      lookup,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new DiscoveryError('Publisher HTTPS deadline exceeded')), remaining);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** GET https://<host><path> on port 443, only when every address of the host is public. */
async function publicGet(host: string, path: string, deadline: number, limit: number, longBody: boolean): Promise<HttpsReply> {
  if (/(?:^|\.)(?:localhost|local|internal|home\.arpa)$/.test(host)) {
    throw new DiscoveryError('Publisher HTTPS requires a public DNS hostname');
  }
  const found = await lookupWithDeadline(host, deadline);
  if (!found.length || found.some(a => !isPublicAddress(a.address))) {
    throw new DiscoveryError('Publisher HTTPS destination is not public');
  }
  const addresses = [...new Map(found.map(a => [a.address, a])).values()];
  for (const [i, { address, family }] of addresses.entries()) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) break;
    try {
      return await httpsGet(host, address, family, path, Math.min(remaining, 4000), limit, longBody ? deadline : undefined);
    } catch (error) {
      const code = (error as { code?: string }).code;
      if (!(code && connectErrors.has(code)) || i === addresses.length - 1) throw error;
    }
  }
  throw new DiscoveryError('Publisher HTTPS deadline exceeded');
}

/**
 * GET https://<domain><path> under the publisher HTTPS rules: HTTPS only, no credentials, query or referrer, public
 * destinations only, HTTP 200 and identity `text/plain` of at most `limit` octets, at most one redirect, to the same
 * path on the alternate host (`redirectAllowedTo`). Every failure is a DiscoveryError; `what` names the file.
 */
export async function publisherGet(domain: string, path: string, limit: number, milliseconds: number,
                                   what: string, longBody = false): Promise<Uint8Array> {
  const deadline = Date.now() + milliseconds;
  const redirect = (status: number) => [301, 302, 303, 307, 308].includes(status) || (status >= 300 && status < 400);
  try {
    let reply = await publicGet(domain, path, deadline, limit, longBody);
    if (!reply.body) {
      if (!redirect(reply.status)) throw new DiscoveryError(`Publisher HTTPS returned HTTP ${reply.status}`);
      if (!redirectAllowedTo(domain, path, reply.status, reply.location ?? '')) {
        throw new DiscoveryError(`Publisher HTTPS redirect is not allowed (HTTP ${reply.status})`);
      }
      reply = await publicGet(alternateHost(domain)!, path, deadline, limit, longBody);
      if (!reply.body) {
        throw new DiscoveryError(redirect(reply.status) ? 'Publisher HTTPS redirected more than once'
          : `Publisher HTTPS returned HTTP ${reply.status}`);
      }
    }
    return reply.body;
  } catch (error) {
    if (error instanceof DiscoveryError) throw error;
    throw new DiscoveryError(`${what} unavailable: ${(error as Error).message}`);
  }
}

/**
 * GET the key history at historyUrl(domain) under the rules of the publisher HTTPS key line, at most 16,777,216 octets,
 * within 60 seconds. A failure is a DiscoveryError; an invalid domain a FormatError.
 */
export async function fetchHistory(domain: string): Promise<Uint8Array> {
  historyUrl(domain);
  return publisherGet(domain, `${HISTORY_DIRECTORY}entries.txt`, MAX_HISTORY, 60000, 'Key history', true);
}
