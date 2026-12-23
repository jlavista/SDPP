import"./modulepreload-polyfill-P2Xu9kJm.js";/* empty css              */import{$ as e,C as t,H as n,W as r,b as i,j as a,n as o,r as s,t as c}from"./dom-DKOpD5-X.js";import{o as l}from"./domain-helpers-BfvM84ZF.js";import{t as u}from"./clipboard-DHlP8goP.js";import{i as d,r as f,s as p}from"./keyfile-Cub5klXd.js";var m=`/**
 * SDPP .well-known/sdpp/ Cloudflare Worker (v0.4.0-preview.4, BSD-3-Clause)
 *
 * Serves /.well-known/sdpp/<selector>.txt and /.well-known/sdpp/<selector>.pub
 * at the Cloudflare edge with exact SDPP headers (text/plain + CORS), while
 * passing every other request straight through to your origin site (Wix,
 * Squarespace, Webflow, Shopify, Ghost, WordPress, or any custom host).
 *
 * Key history (required for unsigned DNS) stays on your origin: GET and HEAD requests for
 * /.well-known/sdpp/history/entries.txt pass through unchanged, with
 * Access-Control-Allow-Origin: * added. Every other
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

export function isValidSelector(selector) {
  return typeof selector === 'string' && SELECTOR_RE.test(selector);
}

export function isHistoryPath(tail) {
  return tail === 'history/entries.txt';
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
  if (isHistoryPath(tail)) {
    const origin = await originFetch(request);
    const response = new Response(origin.body, origin);
    response.headers.set('Access-Control-Allow-Origin', '*');
    return response;
  }

  const match = /^([^/]+)\\.(txt|pub)$/.exec(tail);
  if (!match) {
    return new Response('Not Found\\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });
  }

  const [, selector, ext] = match;
  if (!isValidSelector(selector)) {
    return new Response('Not Found\\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });
  }

  const keys = parseKeysConfig(env);
  const entry = keys[selector];
  if (!entry) {
    return new Response('Not Found\\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });
  }

  const value = ext === 'txt' ? entry.txt : entry.pub;
  if (!value) {
    return new Response('Not Found\\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });
  }

  const body = \`\${value}\\n\`;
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
`,h=/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/,g=/^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)$/,_=253402300799,v=/^[A-Za-z0-9+/]+={0,2}$/;function y(e){let t=g.exec(e);return!(!t||t[2]!==void 0&&Number(t[2])>_)}var b=o(`cf-form`),x=o(`cf-domain`),S=o(`cf-selector`),C=o(`cf-pass`),w=o(`cf-alg`),T=o(`cf-txt`),E=o(`cf-pub`),D=o(`cf-generate-btn`),O=o(`cf-build-existing`),k=o(`cf-status`),A=o(`cf-output`),j=o(`cf-pem-banner`),M=o(`cf-check-link`),N=o(`cf-out-host`),P=o(`cf-out-host-hint`),F=o(`cf-out-txt`),I=o(`cf-out-route`),L=o(`cf-out-worker`),R=o(`cf-out-cli`),z=``,B=``,V=``,H=``,U=``;u(o(`cf-copy-host`),()=>z,N),u(o(`cf-copy-txt`),()=>B,F),u(o(`cf-copy-route`),()=>V,I),u(o(`cf-copy-worker`),()=>H,L),u(o(`cf-copy-cli`),()=>U,R);function W(e,t){let n=s(`p`,t);n.dataset.kind=e,k.replaceChildren(n)}function G(e){return e.trim().toLowerCase().replace(/^https?:\/\//,``).replace(/\/.*$/,``).replace(/\.$/,``)}function K(e){return`'${e.replace(/'/g,`'\\''`)}'`}function q(e,t,n){let r=n?{txt:t,pub:n}:{txt:t},i=`export const INLINE_KEYS = ${JSON.stringify({[e]:r},null,2)};`,a=m.replace(/export const INLINE_KEYS = \{[\s\S]*?\n\};/,()=>i);if(!a.includes(t))throw Error(`Could not inject INLINE_KEYS into Cloudflare Worker template.`);return a}function J(t,n,r,i,a){let o=l(t,n);z=o.shortHost,B=r,V=`${t}/.well-known/sdpp/*`,H=q(n,r,i),U=[`export CLOUDFLARE_API_TOKEN="your-scoped-token"`,`node setup-cloudflare.mjs --domain ${K(t)} --selector ${K(n)} --txt ${K(r)}`+(i?` --pub ${K(i)}`:``)].join(`
`),N.textContent=z,P.textContent=`${o.hint} Full DNS name: ${o.fullHost}`,F.textContent=B,I.textContent=V,L.textContent=H,R.textContent=U,M.href=`./check-domain.html?domain=${encodeURIComponent(t)}&selector=${encodeURIComponent(n)}`,c(`cf-dl-worker`,`worker.js`,e.encode(H)),a?(c(`cf-dl-pem`,`${n}.pem`,e.encode(a)),j.hidden=!1):j.hidden=!0,A.hidden=!1}function Y(){let e=G(x.value),n=(S.value.trim()||`press1`).toLowerCase();if(!e||!e.includes(`.`))throw Error(`Enter your website domain (for example, example.org).`);if(!h.test(n))throw Error(`Selector must use lowercase letters, digits, and hyphens (for example, press1).`);try{r(e,n)}catch(e){throw Error(e instanceof t?e.message:`Enter a valid domain and selector.`)}return x.value=e,S.value=n,{domain:e,selector:n}}b.addEventListener(`submit`,async e=>{e.preventDefault(),D.disabled=!0;try{let{domain:e,selector:t}=Y(),r=C.value;if(r.length<8)throw Error(`Choose a passphrase of at least 8 characters to encrypt your downloaded .pem private key.`);let o=w.value===`mldsa65`?`mldsa65`:i;W(`warn`,`Generating ${o.toUpperCase()} key pair locally in your browser...`),await new Promise(e=>setTimeout(e,10));let s=d(o);try{let i=p(s),c=n(o,i),l=a(i),u=await f(s,r);T.value=c,E.value=l,C.value=``,J(e,t,c,l,u),W(`ready`,`Worker ready for ${e} (${t}). Download your .pem private key below and keep it offline.`)}finally{s.seed.fill(0)}}catch(e){A.hidden=!0,W(`bad`,e instanceof Error?e.message:String(e))}finally{D.disabled=!1}}),O.addEventListener(`click`,()=>{try{let{domain:e,selector:t}=Y(),n=T.value.trim(),r=E.value.trim();if(!y(n))throw Error(`Enter a valid SDPP key record line (v=SDPP1; a=mldsa87|mldsa65; ph=...).`);if(r&&(r.length<2500||r.length>4096||!v.test(r)))throw Error(`The pasted .pub value does not look like a valid Base64 ML-DSA public key.`);J(e,t,n,r),W(`ready`,`Worker ready for ${e} (${t}) using your existing public key.`)}catch(e){A.hidden=!0,W(`bad`,e instanceof Error?e.message:String(e))}});