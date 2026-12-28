/**
 * SDPP .well-known/sdpp/ Cloudflare Worker (v0.4.0-preview.9, BSD-3-Clause)
 *
 * Serves /.well-known/sdpp/<hash-stem>.txt and /.well-known/sdpp/<hash-stem>.pub
 * at the Cloudflare edge with text/plain and CORS headers. Other GET and
 * HEAD requests under /.well-known/sdpp/ return 404. Requests outside that
 * path pass through unchanged to the origin.
 *
 * Configure keys either via the SDPP_KEYS environment variable (JSON map) or
 * directly in INLINE_KEYS below when pasting into the Cloudflare Dashboard.
 */

export const INLINE_KEYS = {
  // Paste the keysMap from setup-cloudflare.mjs --dry-run here.
};

const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const PREFIX = '/.well-known/sdpp/';
const MAX_CACHE_SECONDS = 300;

export function isValidSelector(selector) {
  return typeof selector === 'string' && SELECTOR_RE.test(selector) && !/[\r\n]/.test(selector);
}

const MAX_UNIX_TIME = 253402300799;

export function validIdnaCharacters(text) {
  return !/[^\p{Ll}\p{Lu}\p{Lo}\p{Lm}\p{Mn}\p{Mc}\p{Nd}.\u06fd\u06fe\u0f0b\u3007\u00b7\u0375\u05f3\u05f4\u30fb\u200c\u200d-]/u.test(text)
    && !/[\u0640\u07fa\u302e\u302f\u3031-\u3035\u303b\u20d0-\u20ff\u{1d100}-\u{1d24f}\u1100-\u11ff\ua960-\ua97f\ud7b0-\ud7ff]/u.test(text);
}

// The URL parser validates A-labels but accepts symbols outside SDPP's IDNA repertoire.
// Workers have no domainToUnicode; read the non-ASCII code points via RFC 3492 §6.2.
function validALabel(label) {
  const input = label.slice(4);
  let at = input.lastIndexOf('-') + 1;
  let length = Math.max(0, at - 1), n = 128, i = 0, bias = 72;
  while (at < input.length) {
    const old = i;
    for (let weight = 1, k = 36; ; k += 36) {
      const digit = 'abcdefghijklmnopqrstuvwxyz0123456789'.indexOf(input[at++]);
      if (digit < 0) return false;
      i += digit * weight;
      if (!Number.isSafeInteger(i)) return false;
      const threshold = Math.max(1, Math.min(26, k - bias));
      if (digit < threshold) break;
      weight *= 36 - threshold;
    }
    length++;
    let delta = Math.floor((i - old) / (old === 0 ? 700 : 2));
    delta += Math.floor(delta / length);
    bias = 0;
    while (delta > 455) {
      delta = Math.floor(delta / 35);
      bias += 36;
    }
    bias += Math.floor(36 * delta / (delta + 38));
    n += Math.floor(i / length);
    if (n > 0x10ffff || !validIdnaCharacters(String.fromCodePoint(n))) return false;
    i = (i % length) + 1;
  }
  return true;
}

function checkOwner(d, s) {
  if (!isValidSelector(s)) throw new Error('Invalid selector');
  const labels = typeof d === 'string' ? d.split('.') : [];
  if (labels.length < 2 || `${s}._sdpp.${d}`.length > 253 ||
      labels.some(l => !isValidSelector(l) || /^(?!xn--)..--/.test(l)) ||
      /^(?:[0-9]+|0x[0-9a-f]*)$/.test(labels.at(-1)) || new URL(`https://${d}`).hostname !== d ||
      labels.some(l => l.startsWith('xn--') && !validALabel(l))) {
    throw new Error('Invalid signing domain');
  }
}

function decode(value, length) {
  if (typeof value !== 'string' || value.length !== 4 * Math.ceil(length / 3)) throw new Error('Invalid Base64 length');
  const binary = atob(value);
  if (binary.length !== length || btoa(binary) !== value) throw new Error('Invalid canonical Base64');
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

export function keyFileStem(ph) {
  const digest = decode(ph, 64);
  let stem = '';
  for (let bit = 0; bit < 100; bit += 5) {
    const i = bit >> 3;
    if (bit && bit % 20 === 0) stem += '-';
    stem += 'abcdefghijklmnopqrstuvwxyz234567'[((digest[i] << 8 | digest[i + 1]) >> (11 - (bit % 8))) & 31];
  }
  return stem;
}

// FIPS 204 raw public-key encoding only: 2592 bytes (87), 1952 bytes (65).
export async function fingerprint(bytes) {
  const digest = await crypto.subtle.digest('SHA-512', bytes);
  return btoa(String.fromCharCode(...new Uint8Array(digest)));
}

export function isValidKeyRecord(line) {
  if (typeof line !== 'string' || /[\r\n]/.test(line)) return false;
  const match = /^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)$/.exec(line);
  if (!match || Number(match[2]) > MAX_UNIX_TIME) return false;
  try {
    if (match[1]) decode(match[1], 64);
    return true;
  } catch {
    return false;
  }
}

function readFile(body, limit) {
  if (typeof body !== 'string' || body.length > limit) throw new Error('Invalid public file size');
  const line = body.replace(/\n$/, '');
  const m = /^v=SDPP1; d=([a-z0-9.-]+); s=([a-z0-9-]+); a=(mldsa87|mldsa65); (.+)$/.exec(line);
  if (!m || /[\r\n]/.test(line)) throw new Error('Malformed labeled public file');
  checkOwner(m[1], m[2]);
  return { line, d: m[1], s: m[2], algorithm: m[3], payload: m[4] };
}

function expectOwner(file, d, s) {
  if (file.d !== d) throw new Error('Domain mismatch');
  if (file.s !== s) throw new Error('Selector mismatch');
}

function parseRecord(body) {
  const { line, d, s, algorithm, payload } = readFile(body, 512);
  const dns = `v=SDPP1; a=${algorithm}; ${payload}`;
  if (!isValidKeyRecord(dns)) throw new Error('Malformed key record');
  return { line, d, s, dns, algorithm, ph: payload.split(';')[0].slice(3) };
}

async function parsePublicKey(body) {
  const { line, d, s, algorithm, payload } = readFile(body, 4096);
  if (!payload.startsWith('p=')) throw new Error('Malformed public key');
  const bytes = decode(payload.slice(2), algorithm === 'mldsa87' ? 2592 : 1952);
  return { line, d, s, algorithm, ph: await fingerprint(bytes) };
}

/** Inspect public bytes locally. A declared URL is never a discovery instruction or proof of authorization. */
export async function inspectPublicFile(body) {
  const ext = typeof body === 'string' && body.includes('; p=') ? 'pub' : 'txt';
  const file = ext === 'pub' ? await parsePublicKey(body) : parseRecord(body);
  const filename = file.ph ? `${keyFileStem(file.ph)}.${ext}` : null;
  return { ...file, filename, url: filename ? `https://${file.d}${PREFIX}${filename}` : null, authorized: false };
}

export function readRecord(body, d, s) {
  const file = parseRecord(body);
  expectOwner(file, d, s);
  return file;
}

export async function readPublicKey(body, d, s, algorithm, ph) {
  const file = await parsePublicKey(body);
  expectOwner(file, d, s);
  if (file.algorithm !== algorithm) throw new Error('Public key algorithm mismatch');
  if (file.ph !== ph) throw new Error('Public key hash mismatch');
  return file.line;
}

/** Validate the entire binding before serving or updating any of it. Tombstones retain the prior ph. */
export async function parseKeysConfig(env, domain) {
  const raw = env?.SDPP_KEYS ?? INLINE_KEYS;
  const source = typeof raw === 'string' ? JSON.parse(raw) : raw;
  if (!source || typeof source !== 'object' || Array.isArray(source)) throw new Error('Malformed SDPP_KEYS map');
  // This is a two-level map of string fields. JSON.parse alone silently drops duplicate selectors/fields.
  if (typeof raw === 'string') {
    const names = [...raw.matchAll(/"(?:[^"\\]|\\.)*"\s*(:)?/g)].filter(token => token[1]).length;
    const unique = Object.values(source).reduce((sum, entry) => sum + 1 + Object.keys(entry).length, 0);
    if (names !== unique) throw new Error('Duplicate or nested SDPP_KEYS field');
  }
  const stems = new Set();
  for (const [name, entry] of Object.entries(source)) {
    const { d, s, txt, pub = '', ph } = entry;
    if (s !== name) throw new Error('Selector mismatch');
    if (d !== domain) throw new Error('Domain mismatch');
    const record = readRecord(txt, d, s);
    if (record.ph && record.ph !== ph) throw new Error('Key hash mismatch');
    if (!record.ph && pub) throw new Error('Revoked key has a .pub');
    const stem = keyFileStem(ph);
    if (stems.has(stem)) throw new Error(`Conflicting selectors or digests at ${stem}.txt`);
    stems.add(stem);
    if (pub) await readPublicKey(pub, d, s, record.algorithm, ph);
    if (txt !== record.line || typeof pub !== 'string' || /[\r\n]/.test(pub)) throw new Error('Malformed SDPP_KEYS entry');
  }
  return source;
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
  const match = /^([a-z2-7]{4}(?:-[a-z2-7]{4}){4})\.(txt|pub)$/.exec(tail);
  if (!match) {
    return new Response('Not Found\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });
  }

  const [, stem, ext] = match;
  let keys;
  try {
    keys = await parseKeysConfig(env, url.hostname);
  } catch {
    return new Response('Not Found\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });
  }

  const entry = Object.values(keys).find(record => keyFileStem(record.ph) === stem);
  const value = entry?.[ext];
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
