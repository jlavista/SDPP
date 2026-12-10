import"./modulepreload-polyfill-P2Xu9kJm.js";/* empty css              */import{E as e,L as t,O as n,h as r,l as i,n as a,o,r as s,t as c}from"./dom-uhz9VdDM.js";import{r as l}from"./domain-helpers-DTpldSV8.js";import{t as u}from"./clipboard-DHlP8goP.js";import{i as d,r as f,s as p}from"./keyfile-CKLnvoxc.js";var m=`/**\r
 * SDPP .well-known/sdpp/ Cloudflare Worker (v0.2.0, BSD-3-Clause)\r
 *\r
 * Serves /.well-known/sdpp/<selector>.txt and /.well-known/sdpp/<selector>.pub\r
 * at the Cloudflare edge with exact SDPP headers (text/plain + CORS), while\r
 * passing every other request straight through to your origin site (Wix,\r
 * Squarespace, Webflow, Shopify, Ghost, WordPress, or any custom host).\r
 *\r
 * Configure keys either via the SDPP_KEYS environment variable (JSON map) or\r
 * directly in INLINE_KEYS below when pasting into the Cloudflare Dashboard.\r
 */\r
\r
export const INLINE_KEYS = {\r
  // Example (replace with your own selector from https://sdpp.net/setup.html):\r
  // press1: {\r
  //   txt: 'v=SDPP1; a=mldsa87; ph=<base64-sha512-fingerprint>',\r
  //   pub: '<base64-public-key>',\r
  // },\r
};\r
\r
const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;\r
const PREFIX = '/.well-known/sdpp/';\r
const MAX_CACHE_SECONDS = 300;\r
\r
export function isValidSelector(selector) {\r
  return typeof selector === 'string' && SELECTOR_RE.test(selector);\r
}\r
\r
const MAX_UNIX_TIME = 253402300799;\r
\r
export function isValidKeyRecord(line) {\r
  if (typeof line !== 'string') return false;\r
  const trimmed = line.trim();\r
  const match = /^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)$/.exec(trimmed);\r
  if (!match) return false;\r
  if (match[2] !== undefined && Number(match[2]) > MAX_UNIX_TIME) return false;\r
  return true;\r
}\r
\r
export function isValidPublicKey(pub) {\r
  if (typeof pub !== 'string') return false;\r
  const trimmed = pub.trim();\r
  return trimmed.length >= 2500 && trimmed.length <= 4096 && /^[A-Za-z0-9+/]+={0,2}$/.test(trimmed);\r
}\r
\r
export function parseKeysConfig(env) {\r
  let raw = env?.SDPP_KEYS;\r
  if (typeof raw === 'string' && raw.trim()) {\r
    try {\r
      raw = JSON.parse(raw);\r
    } catch {\r
      return {};\r
    }\r
  }\r
  const source = raw && typeof raw === 'object' ? raw : INLINE_KEYS;\r
  const out = Object.create(null);\r
  for (const [selector, entry] of Object.entries(source)) {\r
    if (!isValidSelector(selector) || !entry || typeof entry !== 'object') continue;\r
    const txt = typeof entry.txt === 'string' ? entry.txt.trim() : '';\r
    const pub = typeof entry.pub === 'string' ? entry.pub.trim() : '';\r
    if (!isValidKeyRecord(txt)) continue;\r
    out[selector] = {\r
      txt,\r
      pub: isValidPublicKey(pub) ? pub : '',\r
    };\r
  }\r
  return out;\r
}\r
\r
function sdppHeaders(extra = {}) {\r
  return {\r
    'Content-Type': 'text/plain; charset=utf-8',\r
    'Access-Control-Allow-Origin': '*',\r
    'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',\r
    'Access-Control-Max-Age': '86400',\r
    'X-Content-Type-Options': 'nosniff',\r
    'Cache-Control': \`public, max-age=\${MAX_CACHE_SECONDS}\`,\r
    ...extra,\r
  };\r
}\r
\r
export async function handleSdppRequest(request, env, originFetch = fetch) {\r
  const url = new URL(request.url);\r
  if (!url.pathname.startsWith(PREFIX)) {\r
    return originFetch(request);\r
  }\r
\r
  if (request.method === 'OPTIONS') {\r
    return new Response(null, { status: 204, headers: sdppHeaders() });\r
  }\r
  if (request.method !== 'GET' && request.method !== 'HEAD') {\r
    return new Response('Method Not Allowed\\n', {\r
      status: 405,\r
      headers: sdppHeaders({ Allow: 'GET, HEAD, OPTIONS', 'Cache-Control': 'no-store' }),\r
    });\r
  }\r
\r
  const tail = url.pathname.slice(PREFIX.length);\r
  const match = /^([^/]+)\\.(txt|pub)$/.exec(tail);\r
  if (!match) {\r
    return new Response('Not Found\\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });\r
  }\r
\r
  const [, selector, ext] = match;\r
  if (!isValidSelector(selector)) {\r
    return new Response('Not Found\\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });\r
  }\r
\r
  const keys = parseKeysConfig(env);\r
  const entry = keys[selector];\r
  if (!entry) {\r
    return new Response('Not Found\\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });\r
  }\r
\r
  const value = ext === 'txt' ? entry.txt : entry.pub;\r
  if (!value) {\r
    return new Response('Not Found\\n', { status: 404, headers: sdppHeaders({ 'Cache-Control': 'no-store' }) });\r
  }\r
\r
  const body = \`\${value}\\n\`;\r
  return new Response(request.method === 'HEAD' ? null : body, {\r
    status: 200,\r
    headers: sdppHeaders(),\r
  });\r
}\r
\r
export default {\r
  async fetch(request, env) {\r
    return handleSdppRequest(request, env);\r
  },\r
};\r
`,h=/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/,g=/^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)$/,_=253402300799,v=/^[A-Za-z0-9+/]+={0,2}$/;function y(e){let t=g.exec(e);return!(!t||t[2]!==void 0&&Number(t[2])>_)}var b=a(`cf-form`),x=a(`cf-domain`),S=a(`cf-selector`),C=a(`cf-pass`),w=a(`cf-alg`),T=a(`cf-txt`),E=a(`cf-pub`),D=a(`cf-generate-btn`),O=a(`cf-build-existing`),k=a(`cf-status`),A=a(`cf-output`),j=a(`cf-pem-banner`),M=a(`cf-check-link`),N=a(`cf-out-host`),P=a(`cf-out-host-hint`),F=a(`cf-out-txt`),I=a(`cf-out-route`),L=a(`cf-out-worker`),R=a(`cf-out-cli`),z=``,B=``,V=``,H=``,U=``;u(a(`cf-copy-host`),()=>z,N),u(a(`cf-copy-txt`),()=>B,F),u(a(`cf-copy-route`),()=>V,I),u(a(`cf-copy-worker`),()=>H,L),u(a(`cf-copy-cli`),()=>U,R);function W(e,t){let n=s(`p`,t);n.dataset.kind=e,k.replaceChildren(n)}function G(e){return e.trim().toLowerCase().replace(/^https?:\/\//,``).replace(/\/.*$/,``).replace(/\.$/,``)}function K(e){return`'${e.replace(/'/g,`'\\''`)}'`}function q(e,t,n){let r=n?{txt:t,pub:n}:{txt:t},i=`export const INLINE_KEYS = ${JSON.stringify({[e]:r},null,2)};`,a=m.replace(/export const INLINE_KEYS = \{[\s\S]*?\n\};/,()=>i);if(!a.includes(t))throw Error(`Could not inject INLINE_KEYS into Cloudflare Worker template.`);return a}function J(e,n,r,i,a){let o=l(e,n);z=o.shortHost,B=r,V=`${e}/.well-known/sdpp/*`,H=q(n,r,i),U=[`export CLOUDFLARE_API_TOKEN="your-scoped-token"`,`node setup-cloudflare.mjs --domain ${K(e)} --selector ${K(n)} --txt ${K(r)}`+(i?` --pub ${K(i)}`:``)].join(`
`),N.textContent=z,P.textContent=`${o.hint} Full DNS name: ${o.fullHost}`,F.textContent=B,I.textContent=V,L.textContent=H,R.textContent=U,M.href=`./check-domain.html?domain=${encodeURIComponent(e)}&selector=${encodeURIComponent(n)}`,c(`cf-dl-worker`,`worker.js`,t.encode(H)),a?(c(`cf-dl-pem`,`${n}.pem`,t.encode(a)),j.hidden=!1):j.hidden=!0,A.hidden=!1}function Y(){let e=G(x.value),t=(S.value.trim()||`press1`).toLowerCase();if(!e||!e.includes(`.`))throw Error(`Enter your website domain (for example, example.org).`);if(!h.test(t))throw Error(`Selector must use lowercase letters, digits, and hyphens (for example, press1).`);try{n(e,t)}catch(e){throw Error(e instanceof i?e.message:`Enter a valid domain and selector.`)}return x.value=e,S.value=t,{domain:e,selector:t}}b.addEventListener(`submit`,async t=>{t.preventDefault(),D.disabled=!0;try{let{domain:t,selector:n}=Y(),i=C.value;if(i.length<8)throw Error(`Choose a passphrase of at least 8 characters to encrypt your downloaded .pem private key.`);let a=w.value===`mldsa65`?`mldsa65`:o;W(`warn`,`Generating ${a.toUpperCase()} key pair locally in your browser...`),await new Promise(e=>setTimeout(e,10));let s=d(a);try{let o=p(s),c=e(a,o),l=r(o),u=await f(s,i);T.value=c,E.value=l,C.value=``,J(t,n,c,l,u),W(`ready`,`Worker ready for ${t} (${n}). Download your .pem private key below and keep it offline.`)}finally{s.seed.fill(0)}}catch(e){A.hidden=!0,W(`bad`,e instanceof Error?e.message:String(e))}finally{D.disabled=!1}}),O.addEventListener(`click`,()=>{try{let{domain:e,selector:t}=Y(),n=T.value.trim(),r=E.value.trim();if(!y(n))throw Error(`Enter a valid SDPP key record line (v=SDPP1; a=mldsa87|mldsa65; ph=...).`);if(r&&(r.length<2500||r.length>4096||!v.test(r)))throw Error(`The pasted .pub value does not look like a valid Base64 ML-DSA public key.`);J(e,t,n,r),W(`ready`,`Worker ready for ${e} (${t}) using your existing public key.`)}catch(e){A.hidden=!0,W(`bad`,e instanceof Error?e.message:String(e))}});