import"./modulepreload-polyfill-P2Xu9kJm.js";/* empty css              */import{D as e,E as t,F as n,L as r,M as i,N as a,W as o,_ as s,l as c,m as l,n as u,o as d,r as f,t as p}from"./dom-pb58wIUk.js";import{r as m}from"./results-D0J4BaIO.js";import{a as h}from"./domain-helpers-D41eo6LT.js";import{t as g}from"./clipboard-DHlP8goP.js";import{a as _,o as v,u as y}from"./keyfile-ZRCjp4Co.js";var b=`/**
 * SDPP .well-known/sdpp/ Cloudflare Worker (v0.4.0-preview.10, BSD-3-Clause)
 *
 * Serves /.well-known/sdpp/<hash-stem>.json
 * at the Cloudflare edge with application/json and CORS headers. Other GET and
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
  return typeof selector === 'string' && SELECTOR_RE.test(selector) && !/[\\r\\n]/.test(selector);
}

const MAX_UNIX_TIME = 253402300799;

export function validIdnaCharacters(text) {
  return !/[^\\p{Ll}\\p{Lu}\\p{Lo}\\p{Lm}\\p{Mn}\\p{Mc}\\p{Nd}.\\u06fd\\u06fe\\u0f0b\\u3007\\u00b7\\u0375\\u05f3\\u05f4\\u30fb\\u200c\\u200d-]/u.test(text)
    && !/[\\u0640\\u07fa\\u302e\\u302f\\u3031-\\u3035\\u303b\\u20d0-\\u20ff\\u{1d100}-\\u{1d24f}\\u1100-\\u11ff\\ua960-\\ua97f\\ud7b0-\\ud7ff]/u.test(text);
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
  if (labels.length < 2 || \`\${s}._sdpp.\${d}\`.length > 253 ||
      labels.some(l => !isValidSelector(l) || /^(?!xn--)..--/.test(l)) ||
      /^(?:[0-9]+|0x[0-9a-f]*)$/.test(labels.at(-1)) || new URL(\`https://\${d}\`).hostname !== d ||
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
  if (typeof line !== 'string' || /[\\r\\n]/.test(line)) return false;
  const match = /^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)$/.exec(line);
  if (!match || Number(match[2]) > MAX_UNIX_TIME) return false;
  try {
    if (match[1]) decode(match[1], 64);
    return true;
  } catch {
    return false;
  }
}

// JSON.parse alone would lose duplicate members, escapes and number spelling.
async function parseRecord(body) {
  if (typeof body !== 'string' || body.length > 4096) throw new Error('Invalid public file size');
  const m = /^\\{"v":"SDPP1","d":"([a-z0-9.-]+)","s":"([a-z0-9-]+)","a":"(mldsa87|mldsa65)",(?:"p":"([A-Za-z0-9+/]+={0,2})","ph":"([A-Za-z0-9+/]{86}==)"(?:,"na":(0|[1-9][0-9]{0,11}))?|"ph":"")\\}\\n$/.exec(body);
  if (!m) throw new Error('Malformed publisher JSON record');
  const [, d, s, algorithm, encoded, ph = '', na] = m;
  checkOwner(d, s);
  const dns = \`v=SDPP1; a=\${algorithm}; ph=\${ph}\${na === undefined ? '' : \`; na=\${na}\`}\`;
  if (!isValidKeyRecord(dns)) throw new Error('Malformed key record');
  if (ph && await fingerprint(decode(encoded, algorithm === 'mldsa87' ? 2592 : 1952)) !== ph) {
    throw new Error('Public key hash mismatch');
  }
  return { line: body.slice(0, -1), d, s, dns, algorithm, ph };
}

/** Inspect public bytes locally. A declared URL is never a discovery instruction or proof of authorization. */
export async function inspectPublicFile(body) {
  const file = await parseRecord(body);
  const filename = file.ph ? \`\${keyFileStem(file.ph)}.json\` : null;
  return { ...file, filename, url: filename ? \`https://\${file.d}\${PREFIX}\${filename}\` : null, authorized: false };
}

export async function readRecord(body, d, s) {
  const file = await parseRecord(body);
  if (file.d !== d) throw new Error('Domain mismatch');
  if (file.s !== s) throw new Error('Selector mismatch');
  return file;
}

/** Read Preview 9 bindings only. A missing key reserves the selector and URL but produces no JSON. */
export async function storedRecord(entry) {
  const { d, s, txt, pub = '', json } = entry;
  if (Object.hasOwn(entry, 'json')) {
    if (typeof json !== 'string' || Object.hasOwn(entry, 'txt') || Object.hasOwn(entry, 'pub')) {
      throw new Error('Ambiguous SDPP_KEYS entry');
    }
    return readRecord(\`\${json}\\n\`, d, s);
  }
  checkOwner(d, s);
  const prefix = \`v=SDPP1; d=\${d}; s=\${s}; \`;
  if (typeof txt !== 'string' || typeof pub !== 'string' || !txt.startsWith(prefix) || pub.length > 4096) {
    throw new Error('Malformed legacy record');
  }
  const dns = \`v=SDPP1; \${txt.slice(prefix.length)}\`;
  if (!isValidKeyRecord(dns)) throw new Error('Malformed legacy DNS record');
  const [, algorithm, ph, na] = /^v=SDPP1; a=(\\w+); ph=([^;]*)(?:; na=(\\d+))?$/.exec(dns);
  if (ph && !pub) return { d, s, algorithm, ph, dns, line: '' };
  const keyPrefix = \`\${prefix}a=\${algorithm}; p=\`;
  if (pub && (!ph || !pub.startsWith(keyPrefix))) throw new Error('Inconsistent legacy public key');
  const fields = { v: 'SDPP1', d, s, a: algorithm, p: pub ? pub.slice(keyPrefix.length) : undefined, ph,
    na: na === undefined ? undefined : Number(na) };
  return readRecord(\`\${JSON.stringify(fields)}\\n\`, d, s);
}

/** Validate the entire binding before serving or updating any of it. Tombstones retain the prior ph. */
export async function parseKeysConfig(env, domain) {
  const raw = env?.SDPP_KEYS ?? INLINE_KEYS;
  const source = typeof raw === 'string' ? JSON.parse(raw) : raw;
  if (!source || typeof source !== 'object' || Array.isArray(source)) throw new Error('Malformed SDPP_KEYS map');
  // This is a two-level map of string fields. JSON.parse alone silently drops duplicate selectors/fields.
  if (typeof raw === 'string') {
    const names = [...raw.matchAll(/"(?:[^"\\\\]|\\\\.)*"\\s*(:)?/g)].filter(token => token[1]).length;
    const unique = Object.values(source).reduce((sum, entry) => sum + 1 + Object.keys(entry).length, 0);
    if (names !== unique) throw new Error('Duplicate or nested SDPP_KEYS field');
  }
  const stems = new Set();
  const keys = {};
  for (const [name, entry] of Object.entries(source)) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry) ||
        Object.keys(entry).some(field => !['d', 's', 'ph', 'json', 'txt', 'pub'].includes(field))) {
      throw new Error('Malformed SDPP_KEYS entry');
    }
    const { d, s, ph } = entry;
    if (s !== name) throw new Error('Selector mismatch');
    if (d !== domain) throw new Error('Domain mismatch');
    const record = await storedRecord(entry);
    if (record.ph && record.ph !== ph) throw new Error('Key hash mismatch');
    const stem = keyFileStem(ph);
    if (stems.has(stem)) throw new Error(\`Conflicting selectors or digests at \${stem}.json\`);
    stems.add(stem);
    keys[s] = record.line ? { d, s, ph, json: record.line } : entry;
  }
  return keys;
}

function sdppHeaders(extra = {}) {
  return {
    'Content-Type': 'text/plain; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',
    'Access-Control-Max-Age': '86400',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': \`public, max-age=\${MAX_CACHE_SECONDS}\`,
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
    return new Response('Method Not Allowed\\n', {
      status: 405,
      headers: sdppHeaders({ Allow: 'GET, HEAD, OPTIONS', 'Cache-Control': 'no-store' }),
    });
  }

  const tail = url.pathname.slice(PREFIX.length);
  const match = /^([a-z2-7]{4}(?:-[a-z2-7]{4}){4})\\.json$/.exec(tail);
  if (!match) {
    return new Response('Not Found\\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });
  }

  const [, stem] = match;
  let keys;
  try {
    keys = await parseKeysConfig(env, url.hostname);
  } catch {
    return new Response('Not Found\\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });
  }

  const entry = Object.values(keys).find(record => keyFileStem(record.ph) === stem);
  const value = entry?.json;
  if (!value) {
    return new Response('Not Found\\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });
  }

  const body = \`\${value}\\n\`;
  return new Response(request.method === 'HEAD' ? null : body, {
    status: 200,
    headers: sdppHeaders({ 'Content-Type': 'application/json' }),
  });
}

export default {
  async fetch(request, env) {
    return handleSdppRequest(request, env);
  },
};
`;function x(e){return e.endsWith(`
`)?e:e+`
`}function S(e,t,n){let i=r(e);if(!i||!s(i.algorithm))throw new c(`Malformed publisher JSON record`);if(i.domain!==m(t))throw new c(`Domain mismatch`);if(i.selector!==n)throw new c(`Selector mismatch`);return{line:i.line,dns:i.dnsLine,algorithm:i.algorithm,ph:i.fingerprint,notAfter:i.notAfter}}var C=/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/,w=u(`cf-form`),T=u(`cf-domain`),E=u(`cf-selector`),D=u(`cf-pass`),O=u(`cf-alg`),k=u(`cf-json`),A=u(`cf-generate-btn`),j=u(`cf-build-existing`),M=u(`cf-status`),N=u(`cf-output`),P=u(`cf-pem-banner`),F=u(`cf-check-link`),I=u(`cf-out-host`),L=u(`cf-out-host-hint`),R=u(`cf-out-txt`),z=u(`cf-out-route`),B=u(`cf-out-worker`),V=u(`cf-out-cli`),H=``,U=``,W=``,G=``,K=``,q=new l,J;for(let e of[`cf-copy-txt`,`cf-copy-worker`,`cf-copy-cli`,`cf-dl-worker`,`cf-dl-json`])u(e).addEventListener(`click`,()=>{J&&q.check(J,!0)});g(u(`cf-copy-host`),()=>H,I),g(u(`cf-copy-txt`),()=>U,R),g(u(`cf-copy-route`),()=>W,z),g(u(`cf-copy-worker`),()=>G,B),g(u(`cf-copy-cli`),()=>K,V);function Y(e,t){let n=f(`p`,t);n.dataset.kind=e,M.replaceChildren(n)}function X(e){return`'${e.replace(/'/g,`'\\''`)}'`}function Z(e,t,n,r){let i=`export const INLINE_KEYS = ${JSON.stringify({[t]:{d:e,s:t,ph:n,json:r}},null,2)};`,a=b.replace(/export const INLINE_KEYS = \{[\s\S]*?\n\};/,()=>i);if(!a.includes(i))throw Error(`Could not inject INLINE_KEYS into Cloudflare Worker template.`);return a}function Q(e,n,r,a){let{line:s,ph:c,dns:l}=r;if(!c)throw Error(`Revocation requires the original publication. Update the existing Worker with setup-cloudflare.mjs.`);let d={domain:e,selector:n,algorithm:r.algorithm,fingerprint:c,notAfter:r.notAfter};q.check(d);let f=h(e,n);H=f.shortHost,U=l,W=`${e}/.well-known/sdpp/*`,G=Z(e,n,c,s),J=d,u(`cf-out-url`).textContent=t(e,n,c);let m=`${i(c)}.json`;K=[`export CLOUDFLARE_API_TOKEN="your-scoped-token"`,`node setup-cloudflare.mjs --domain ${X(e)} --selector ${X(n)} --json ./${m}`].join(`
`),I.textContent=H,L.textContent=`${f.hint} Full DNS name: ${f.fullHost}`,R.textContent=U,z.textContent=W,B.textContent=G,V.textContent=K,F.href=`./check-domain.html?domain=${encodeURIComponent(e)}&selector=${encodeURIComponent(n)}`,p(`cf-dl-worker`,`worker.js`,o.encode(G)),p(`cf-dl-json`,m,o.encode(s+`
`)),a?(p(`cf-dl-pem`,`${n}.pem`,o.encode(a)),P.hidden=!1):P.hidden=!0,N.hidden=!1}function $(){let e=E.value.trim();if(!T.value.trim())throw Error(`Enter your website domain (for example, example.org).`);let t=m(T.value);if(!C.test(e))throw Error(`Selector must use lowercase letters, digits, and hyphens (for example, press1).`);return n(t,e),T.value=t,E.value=e,{domain:t,selector:e}}w.addEventListener(`submit`,async t=>{t.preventDefault(),A.disabled=!0;try{let{domain:t,selector:n}=$(),r=D.value;if(r.length<8)throw Error(`Choose a passphrase of at least 8 characters to encrypt your downloaded .pem private key.`);let i=O.value===`mldsa65`?`mldsa65`:d;Y(`warn`,`Generating ${i.toUpperCase()} key pair locally in your browser...`),await new Promise(e=>setTimeout(e,10));let o=v(i);try{let s=y(o),c=e(t,n,a(i,s),s),l=await _(o,t,n,r);k.value=c,D.value=``,Q(t,n,S(x(c),t,n),l),Y(`ready`,`Worker ready for ${t} (${n}). Download your .pem private key below and keep it offline.`)}finally{o.seed.fill(0)}}catch(e){N.hidden=!0,Y(`bad`,e instanceof Error?e.message:String(e))}finally{A.disabled=!1}}),j.addEventListener(`click`,()=>{j.disabled=!0;try{let{domain:e,selector:t}=$();Q(e,t,S(x(k.value),e,t)),Y(`ready`,`Worker ready for ${e} (${t}) using your existing public key.`)}catch(e){N.hidden=!0,Y(`bad`,e instanceof Error?e.message:String(e))}finally{j.disabled=!1}});