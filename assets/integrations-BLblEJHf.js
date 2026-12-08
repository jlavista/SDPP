import"./modulepreload-polyfill-P2Xu9kJm.js";/* empty css              */import{E as e,I as t,O as n,h as r,l as i,n as a,o,r as s,t as c}from"./dom-DHmc3V7c.js";import{r as l}from"./domain-helpers-Dm_bpcr7.js";import{t as u}from"./clipboard-DHlP8goP.js";import{i as d,r as f,s as p}from"./keyfile-CRZbiH59.js";var m=`/**\r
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
export function isValidKeyRecord(line) {\r
  if (typeof line !== 'string') return false;\r
  const trimmed = line.trim();\r
  return /^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|[A-Za-z0-9+/]{86}==)$/.test(trimmed);\r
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
`,h=/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/,g=/^v=SDPP1; a=(?:mldsa87|mldsa65); ph=(?:|[A-Za-z0-9+/]{86}==)$/,_=/^[A-Za-z0-9+/]+={0,2}$/,v=a(`cf-form`),y=a(`cf-domain`),b=a(`cf-selector`),x=a(`cf-pass`),S=a(`cf-alg`),C=a(`cf-txt`),w=a(`cf-pub`),T=a(`cf-generate-btn`),E=a(`cf-build-existing`),D=a(`cf-status`),O=a(`cf-output`),k=a(`cf-pem-banner`),A=a(`cf-check-link`),j=a(`cf-out-host`),M=a(`cf-out-host-hint`),N=a(`cf-out-txt`),P=a(`cf-out-route`),F=a(`cf-out-worker`),I=a(`cf-out-cli`),L=``,R=``,z=``,B=``,V=``;u(a(`cf-copy-host`),()=>L,j),u(a(`cf-copy-txt`),()=>R,N),u(a(`cf-copy-route`),()=>z,P),u(a(`cf-copy-worker`),()=>B,F),u(a(`cf-copy-cli`),()=>V,I);function H(e,t){let n=s(`p`,t);n.dataset.kind=e,D.replaceChildren(n)}function U(e){return e.trim().toLowerCase().replace(/^https?:\/\//,``).replace(/\/.*$/,``).replace(/\.$/,``)}function W(e){return`'${e.replace(/'/g,`'\\''`)}'`}function G(e,t,n){let r=n?{txt:t,pub:n}:{txt:t},i=`export const INLINE_KEYS = ${JSON.stringify({[e]:r},null,2)};`,a=m.replace(/export const INLINE_KEYS = \{[\s\S]*?\n\};/,()=>i);if(!a.includes(t))throw Error(`Could not inject INLINE_KEYS into Cloudflare Worker template.`);return a}function K(e,n,r,i,a){let o=l(e,n);L=o.shortHost,R=r,z=`${e}/.well-known/sdpp/*`,B=G(n,r,i),V=[`export CLOUDFLARE_API_TOKEN="your-scoped-token"`,`node setup-cloudflare.mjs --domain ${W(e)} --selector ${W(n)} --txt ${W(r)}`+(i?` --pub ${W(i)}`:``)].join(`
`),j.textContent=L,M.textContent=`${o.hint} Full DNS name: ${o.fullHost}`,N.textContent=R,P.textContent=z,F.textContent=B,I.textContent=V,A.href=`./check-domain.html?domain=${encodeURIComponent(e)}&selector=${encodeURIComponent(n)}`,c(`cf-dl-worker`,`worker.js`,t.encode(B)),a?(c(`cf-dl-pem`,`${n}.pem`,t.encode(a)),k.hidden=!1):k.hidden=!0,O.hidden=!1}function q(){let e=U(y.value),t=(b.value.trim()||`press1`).toLowerCase();if(!e||!e.includes(`.`))throw Error(`Enter your website domain (for example, example.org).`);if(!h.test(t))throw Error(`Selector must use lowercase letters, digits, and hyphens (for example, press1).`);try{n(e,t)}catch(e){throw Error(e instanceof i?e.message:`Enter a valid domain and selector.`)}return y.value=e,b.value=t,{domain:e,selector:t}}v.addEventListener(`submit`,async t=>{t.preventDefault(),T.disabled=!0;try{let{domain:t,selector:n}=q(),i=x.value;if(i.length<8)throw Error(`Choose a passphrase of at least 8 characters to encrypt your downloaded .pem private key.`);let a=S.value===`mldsa65`?`mldsa65`:o;H(`warn`,`Generating ${a.toUpperCase()} key pair locally in your browser...`),await new Promise(e=>setTimeout(e,10));let s=d(a),c=p(s),l=e(a,c),u=r(c),m=await f(s,i);C.value=l,w.value=u,K(t,n,l,u,m),H(`ready`,`Worker ready for ${t} (${n}). Download your .pem private key below and keep it offline.`)}catch(e){O.hidden=!0,H(`bad`,e instanceof Error?e.message:String(e))}finally{T.disabled=!1}}),E.addEventListener(`click`,()=>{try{let{domain:e,selector:t}=q(),n=C.value.trim(),r=w.value.trim();if(!g.test(n))throw Error(`Enter a valid SDPP key record line (v=SDPP1; a=mldsa87|mldsa65; ph=...).`);if(r&&(r.length<2500||r.length>4096||!_.test(r)))throw Error(`The pasted .pub value does not look like a valid Base64 ML-DSA public key.`);K(e,t,n,r),H(`ready`,`Worker ready for ${e} (${t}) using your existing public key.`)}catch(e){O.hidden=!0,H(`bad`,e instanceof Error?e.message:String(e))}});