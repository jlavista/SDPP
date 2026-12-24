import"./modulepreload-polyfill-P2Xu9kJm.js";/* empty css              */import{A as e,O as t,_ as n,l as r,n as i,o as a,r as o,t as s,z as c}from"./dom-BiG4MIEZ.js";import{a as l}from"./domain-helpers-BZUdNN9D.js";import{t as u}from"./clipboard-DHlP8goP.js";import{a as d,o as f,u as p}from"./keyfile-D4fHT4tD.js";var m=`/**
 * SDPP .well-known/sdpp/ Cloudflare Worker (v0.4.0-preview.6, BSD-3-Clause)
 *
 * Serves /.well-known/sdpp/<selector>.txt and /.well-known/sdpp/<selector>.pub
 * at the Cloudflare edge with text/plain and CORS headers. Other GET and
 * HEAD requests under /.well-known/sdpp/ return 404. Requests outside that
 * path pass through unchanged to the origin.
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
`,h=/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/,g=/^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)$/,_=253402300799,v=/^[A-Za-z0-9+/]+={0,2}$/;function y(e){let t=g.exec(e);return!(!t||t[2]!==void 0&&Number(t[2])>_)}var b=i(`cf-form`),x=i(`cf-domain`),S=i(`cf-selector`),C=i(`cf-pass`),w=i(`cf-alg`),T=i(`cf-txt`),E=i(`cf-pub`),D=i(`cf-generate-btn`),O=i(`cf-build-existing`),k=i(`cf-status`),A=i(`cf-output`),j=i(`cf-pem-banner`),M=i(`cf-check-link`),N=i(`cf-out-host`),P=i(`cf-out-host-hint`),F=i(`cf-out-txt`),I=i(`cf-out-route`),L=i(`cf-out-worker`),R=i(`cf-out-cli`),z=``,B=``,V=``,H=``,U=``;u(i(`cf-copy-host`),()=>z,N),u(i(`cf-copy-txt`),()=>B,F),u(i(`cf-copy-route`),()=>V,I),u(i(`cf-copy-worker`),()=>H,L),u(i(`cf-copy-cli`),()=>U,R);function W(e,t){let n=o(`p`,t);n.dataset.kind=e,k.replaceChildren(n)}function G(e){return e.trim().toLowerCase().replace(/^https?:\/\//,``).replace(/\/.*$/,``).replace(/\.$/,``)}function K(e){return`'${e.replace(/'/g,`'\\''`)}'`}function q(e,t,n){let r=n?{txt:t,pub:n}:{txt:t},i=`export const INLINE_KEYS = ${JSON.stringify({[e]:r},null,2)};`,a=m.replace(/export const INLINE_KEYS = \{[\s\S]*?\n\};/,()=>i);if(!a.includes(t))throw Error(`Could not inject INLINE_KEYS into Cloudflare Worker template.`);return a}function J(e,t,n,r,i){let a=l(e,t);z=a.shortHost,B=n,V=`${e}/.well-known/sdpp/*`,H=q(t,n,r),U=[`export CLOUDFLARE_API_TOKEN="your-scoped-token"`,`node setup-cloudflare.mjs --domain ${K(e)} --selector ${K(t)} --txt ${K(n)}`+(r?` --pub ${K(r)}`:``)].join(`
`),N.textContent=z,P.textContent=`${a.hint} Full DNS name: ${a.fullHost}`,F.textContent=B,I.textContent=V,L.textContent=H,R.textContent=U,M.href=`./check-domain.html?domain=${encodeURIComponent(e)}&selector=${encodeURIComponent(t)}`,s(`cf-dl-worker`,`worker.js`,c.encode(H)),i?(s(`cf-dl-pem`,`${t}.pem`,c.encode(i)),j.hidden=!1):j.hidden=!0,A.hidden=!1}function Y(){let t=G(x.value),n=(S.value.trim()||`press1`).toLowerCase();if(!t||!t.includes(`.`))throw Error(`Enter your website domain (for example, example.org).`);if(!h.test(n))throw Error(`Selector must use lowercase letters, digits, and hyphens (for example, press1).`);try{e(t,n)}catch(e){throw Error(e instanceof r?e.message:`Enter a valid domain and selector.`)}return x.value=t,S.value=n,{domain:t,selector:n}}b.addEventListener(`submit`,async e=>{e.preventDefault(),D.disabled=!0;try{let{domain:e,selector:r}=Y(),i=C.value;if(i.length<8)throw Error(`Choose a passphrase of at least 8 characters to encrypt your downloaded .pem private key.`);let o=w.value===`mldsa65`?`mldsa65`:a;W(`warn`,`Generating ${o.toUpperCase()} key pair locally in your browser...`),await new Promise(e=>setTimeout(e,10));let s=f(o);try{let a=p(s),c=t(o,a),l=n(a),u=await d(s,e,r,i);T.value=c,E.value=l,C.value=``,J(e,r,c,l,u),W(`ready`,`Worker ready for ${e} (${r}). Download your .pem private key below and keep it offline.`)}finally{s.seed.fill(0)}}catch(e){A.hidden=!0,W(`bad`,e instanceof Error?e.message:String(e))}finally{D.disabled=!1}}),O.addEventListener(`click`,()=>{try{let{domain:e,selector:t}=Y(),n=T.value.trim(),r=E.value.trim();if(!y(n))throw Error(`Enter a valid SDPP key record line (v=SDPP1; a=mldsa87|mldsa65; ph=...).`);if(r&&(r.length<2500||r.length>4096||!v.test(r)))throw Error(`The pasted .pub value does not look like a valid Base64 ML-DSA public key.`);J(e,t,n,r),W(`ready`,`Worker ready for ${e} (${t}) using your existing public key.`)}catch(e){A.hidden=!0,W(`bad`,e instanceof Error?e.message:String(e))}});