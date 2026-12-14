/**
 * SDPP .well-known/sdpp/ Cloudflare Worker (v0.2.0, BSD-3-Clause)
 *
 * Serves /.well-known/sdpp/<selector>.txt and /.well-known/sdpp/<selector>.pub
 * at the Cloudflare edge with exact SDPP headers (text/plain + CORS), while
 * passing every other request straight through to your origin site (Wix,
 * Squarespace, Webflow, Shopify, Ghost, WordPress, or any custom host).
 *
 * An optional key history stays on your origin: GET and HEAD requests for
 * /.well-known/sdpp/history/entries.txt, /.well-known/sdpp/history/<n>.proof
 * (n from 0 to 2047) and /.well-known/sdpp/history/submitter.pub are passed
 * through unchanged, with Access-Control-Allow-Origin: * added. Every other
 * path under /.well-known/sdpp/ is 404.
 *
 * Configure keys either via the SDPP_KEYS environment variable (JSON map) or
 * directly in INLINE_KEYS below when pasting into the Cloudflare Dashboard.
 */

export const INLINE_KEYS = {
  // Example (replace with your own selector from https://sdpp.net/setup.html):
  // press1: {
  //   txt: 'v=SDPP1; a=mldsa87; ph=<base64-sha512-fingerprint>',
  //   pub: '<base64-public-key>',
  // },
};

const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const PREFIX = '/.well-known/sdpp/';
const MAX_CACHE_SECONDS = 300;
const HISTORY_RE = /^history\/(?:entries\.txt|submitter\.pub|(0|[1-9][0-9]{0,3})\.proof)$/;
const MAX_HISTORY_ENTRIES = 2048;

export function isValidSelector(selector) {
  return typeof selector === 'string' && SELECTOR_RE.test(selector);
}

// True for exactly entries.txt, submitter.pub and <n>.proof (decimal, no leading zeros, n < 2048) under history/.
export function isHistoryPath(tail) {
  const match = typeof tail === 'string' ? HISTORY_RE.exec(tail) : null;
  return match !== null && (match[1] === undefined || Number(match[1]) < MAX_HISTORY_ENTRIES);
}

const MAX_UNIX_TIME = 253402300799;

export function isValidKeyRecord(line) {
  if (typeof line !== 'string') return false;
  const trimmed = line.trim();
  const match = /^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)$/.exec(trimmed);
  if (!match) return false;
  if (match[2] !== undefined && Number(match[2]) > MAX_UNIX_TIME) return false;
  return true;
}

export function isValidPublicKey(pub) {
  if (typeof pub !== 'string') return false;
  const trimmed = pub.trim();
  return trimmed.length >= 2500 && trimmed.length <= 4096 && /^[A-Za-z0-9+/]+={0,2}$/.test(trimmed);
}

export function parseKeysConfig(env) {
  let raw = env?.SDPP_KEYS;
  if (typeof raw === 'string' && raw.trim()) {
    try {
      raw = JSON.parse(raw);
    } catch {
      return {};
    }
  }
  const source = raw && typeof raw === 'object' ? raw : INLINE_KEYS;
  const out = Object.create(null);
  for (const [selector, entry] of Object.entries(source)) {
    if (!isValidSelector(selector) || !entry || typeof entry !== 'object') continue;
    const txt = typeof entry.txt === 'string' ? entry.txt.trim() : '';
    const pub = typeof entry.pub === 'string' ? entry.pub.trim() : '';
    if (!isValidKeyRecord(txt)) continue;
    out[selector] = {
      txt,
      pub: isValidPublicKey(pub) ? pub : '',
    };
  }
  return out;
}

function sdppHeaders(extra = {}) {
  return {
    'Content-Type': 'text/plain; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',
    'Access-Control-Max-Age': '86400',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': `public, max-age=${MAX_CACHE_SECONDS}`,
    ...extra,
  };
}

export async function handleSdppRequest(request, env, originFetch = fetch) {
  const url = new URL(request.url);
  if (!url.pathname.startsWith(PREFIX)) {
    return originFetch(request);
  }

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: sdppHeaders() });
  }
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return new Response('Method Not Allowed\n', {
      status: 405,
      headers: sdppHeaders({ Allow: 'GET, HEAD, OPTIONS', 'Cache-Control': 'no-store' }),
    });
  }

  const tail = url.pathname.slice(PREFIX.length);
  if (isHistoryPath(tail)) {
    const origin = await originFetch(request);
    const response = new Response(origin.body, origin);
    response.headers.set('Access-Control-Allow-Origin', '*');
    return response;
  }

  const match = /^([^/]+)\.(txt|pub)$/.exec(tail);
  if (!match) {
    return new Response('Not Found\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });
  }

  const [, selector, ext] = match;
  if (!isValidSelector(selector)) {
    return new Response('Not Found\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });
  }

  const keys = parseKeysConfig(env);
  const entry = keys[selector];
  if (!entry) {
    return new Response('Not Found\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });
  }

  const value = ext === 'txt' ? entry.txt : entry.pub;
  if (!value) {
    return new Response('Not Found\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });
  }

  const body = `${value}\n`;
  return new Response(request.method === 'HEAD' ? null : body, {
    status: 200,
    headers: sdppHeaders(),
  });
}

export default {
  async fetch(request, env) {
    return handleSdppRequest(request, env);
  },
};
