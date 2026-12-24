#!/usr/bin/env node
/**
 * One-command SDPP setup for Cloudflare DNS + Edge Worker (Node 24+, zero dependencies).
 *
 * Automates three steps on Cloudflare:
 *   1. Creates or updates the DNS TXT record <selector>._sdpp.<domain>
 *   2. Deploys the SDPP /.well-known/sdpp/* Worker with your public .txt and .pub files
 *   3. Attaches the route <domain>/.well-known/sdpp/*
 *
 * Usage:
 *   export CLOUDFLARE_API_TOKEN="..."
 *   node setup-cloudflare.mjs \
 *     --domain example.org \
 *     --selector press1 \
 *     --txt ./press1.txt \
 *     --pub ./press1.pub
 *
 * Required Cloudflare API token permissions (least privilege):
 *   - Zone > Zone > Read (for your domain)
 *   - Zone > DNS > Edit (for your domain)
 *   - Zone > Workers Routes > Edit (for your domain)
 *   - Account > Workers Scripts > Edit
 *
 * Important: Cloudflare Worker Routes execute only on proxied (orange-cloud)
 * hostnames. If your domain is DNS-only (grey-cloud), enable proxy on its
 * A/AAAA/CNAME record or host /.well-known/sdpp/ directly on your origin.
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { domainToASCII, domainToUnicode, fileURLToPath } from 'node:url';
import { isValidKeyRecord, isValidPublicKey, isValidSelector, parseKeysConfig } from './src/worker.js';

const CF_API = 'https://api.cloudflare.com/client/v4';

export function normalizeDomain(domain) {
  return String(domain || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/\.$/, '');
}

/**
 * Generates a deterministic per-domain Worker script name (max 63 chars, [a-z0-9-])
 * so multiple domains in the same Cloudflare account never overwrite each other.
 */
export function defaultScriptName(domain) {
  const clean = normalizeDomain(domain);
  const slug = clean.replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
  const candidate = `sdpp-${slug || 'site'}`;
  if (candidate.length <= 63) return candidate;
  const suffix = createHash('sha256').update(clean).digest('hex').slice(0, 8);
  return `${candidate.slice(0, 54).replace(/-+$/, '')}-${suffix}`;
}

export function isRevocationRecord(line) {
  return /^v=SDPP1; a=(?:mldsa87|mldsa65); ph=$/.test(String(line || '').trim());
}

export function resolveTextOrFile(value) {
  if (!value) return '';
  const trimmed = String(value).trim();
  if (existsSync(trimmed)) {
    return readFileSync(trimmed, 'utf8').trim();
  }
  return trimmed;
}

export function buildDnsTxtPayload(domain, selector, txtRecord) {
  const cleanDomain = normalizeDomain(domain);
  const cleanSelector = String(selector || '').trim().toLowerCase();
  const unicode = domainToUnicode(cleanDomain);
  if (`${cleanSelector}._sdpp.${cleanDomain}`.length > 253 || !cleanDomain.includes('.')
      || /^(?:\d+|0x[0-9a-f]*)$/.test(cleanDomain.split('.').at(-1))
      || domainToASCII(unicode) !== cleanDomain
      || unicode.split('.').some(label => label.startsWith('xn--'))
      || /[^\p{Ll}\p{Lu}\p{Lo}\p{Lm}\p{Mn}\p{Mc}\p{Nd}.\u06fd\u06fe\u0f0b\u3007\u00b7\u0375\u05f3\u05f4\u30fb\u200c\u200d-]/u.test(unicode)
      || /[\u0640\u07fa\u302e\u302f\u3031-\u3035\u303b\u20d0-\u20ff\u{1d100}-\u{1d24f}\u1100-\u11ff\ua960-\ua97f\ud7b0-\ud7ff]/u.test(unicode)
      || !cleanDomain.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw new Error(`Invalid domain: "${domain}"`);
  }
  if (!isValidSelector(cleanSelector)) {
    throw new Error(`Invalid selector: "${selector}" (use lowercase letters, digits, hyphens)`);
  }
  const cleanTxt = String(txtRecord || '').trim();
  if (!isValidKeyRecord(cleanTxt)) {
    throw new Error(`Invalid SDPP key record (expected "v=SDPP1; a=mldsa87|mldsa65; ph=...")`);
  }
  return {
    type: 'TXT',
    name: `${cleanSelector}._sdpp.${cleanDomain}`,
    content: `"${cleanTxt}"`,
    ttl: 300,
    comment: `SDPP signing key record (${cleanSelector})`,
  };
}

export function buildWorkerFormData(workerSource, keysMap) {
  const form = new FormData();
  const metadata = {
    main_module: 'worker.js',
    compatibility_date: '2026-01-01',
    bindings: [
      {
        type: 'plain_text',
        name: 'SDPP_KEYS',
        text: JSON.stringify(keysMap),
      },
    ],
  };
  form.append('metadata', new Blob([JSON.stringify(metadata)], { type: 'application/json' }), 'metadata.json');
  form.append('worker.js', new Blob([workerSource], { type: 'application/javascript+module' }), 'worker.js');
  return form;
}

async function cfRequest(fetchImpl, token, path, init = {}) {
  const headers = new Headers(init.headers || {});
  headers.set('Authorization', `Bearer ${token}`);
  if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const res = await fetchImpl(`${CF_API}${path}`, { ...init, headers });
  const data = await res.json().catch(() => ({ success: false, errors: [{ message: `HTTP ${res.status}` }] }));
  if (!res.ok || !data.success) {
    const msg = (data.errors || []).map(e => e.message || JSON.stringify(e)).join('; ') || `HTTP ${res.status}`;
    throw new Error(`Cloudflare API error (${path}): ${msg}`);
  }
  return data.result;
}

/** Find the Cloudflare zone covering `domain` (supports apex and subdomains). */
export async function findZone(fetchImpl, token, domain) {
  const labels = normalizeDomain(domain).split('.');
  for (let i = 0; i <= labels.length - 2; i++) {
    const candidate = labels.slice(i).join('.');
    const zones = await cfRequest(fetchImpl, token, `/zones?name=${encodeURIComponent(candidate)}&status=active`);
    if (Array.isArray(zones) && zones.length > 0) {
      return zones[0];
    }
  }
  throw new Error(`No active Cloudflare zone found for "${domain}". Check that the domain is on Cloudflare and the API token has Zone:Read/DNS:Edit.`);
}

/** Reads existing SDPP_KEYS bindings from an already-deployed Worker so key rotation preserves older selectors. */
async function fetchExistingWorkerKeys(fetchImpl, token, accountId, scriptName) {
  const headers = new Headers({ Authorization: `Bearer ${token}` });
  const res = await fetchImpl(
    `${CF_API}/accounts/${accountId}/workers/scripts/${encodeURIComponent(scriptName)}/settings`,
    { headers },
  );
  if (res.status === 404) return {};
  const data = await res.json();
  if (!res.ok || !data?.success || !Array.isArray(data.result?.bindings)) {
    throw new Error(`Cannot read existing Worker settings (HTTP ${res.status}); no keys were updated.`);
  }
  const bindings = data.result.bindings.filter(b => b?.name === 'SDPP_KEYS');
  if (bindings.length !== 1 || typeof bindings[0].text !== 'string') {
    throw new Error('Existing Worker has no readable SDPP_KEYS binding; refusing to replace it.');
  }
  const source = JSON.parse(bindings[0].text);
  if (!source || typeof source !== 'object' || Array.isArray(source)) throw new Error('Malformed SDPP_KEYS map');
  const keys = parseKeysConfig({ SDPP_KEYS: source });
  for (const [name, entry] of Object.entries(source)) {
    if (!keys[name] || (entry.pub && keys[name].pub !== entry.pub)) {
      throw new Error('Cannot preserve all existing SDPP_KEYS entries; refusing to update.');
    }
  }
  return keys;
}

function checkTransition(selector, previous, next) {
  if (previous === next) return;
  const retiring = next.includes('; na=') && next.split('; na=')[0] === previous;
  const revoking = isRevocationRecord(next) && previous.startsWith(next);
  if (!isValidKeyRecord(previous) || (!retiring && !revoking)) {
    throw new Error(`Selector "${selector}" is already published with a different key or cutoff. ` +
      'Use a new selector for rotation. A cutoff can be added only once and revocation is permanent.');
  }
}

/** Preserve every existing binding, allowing only a one-time retirement or permanent revocation. */
export function mergeKeysMap(existingKeys, selector, txt, pub) {
  const cleanSelector = String(selector || '').trim().toLowerCase();
  const cleanTxt = String(txt || '').trim();
  const revoking = isRevocationRecord(cleanTxt);
  const cleanPub = revoking ? '' : String(pub || '').trim();
  const merged = { ...(existingKeys || {}) };
  const prev = merged[cleanSelector];
  if (!isValidSelector(cleanSelector) || !isValidKeyRecord(cleanTxt)) throw new Error('Invalid selector or key record.');
  if (prev?.txt) checkTransition(cleanSelector, prev.txt, cleanTxt);
  merged[cleanSelector] = { txt: cleanTxt, pub: revoking ? '' : cleanPub || prev?.pub || '' };
  return merged;
}

export async function upsertSdppOnCloudflare({
  token,
  domain,
  selector,
  txt,
  pub = '',
  scriptName,
  existingKeys = {},
  workerSource,
  dryRun = false,
  fetchImpl = fetch,
}) {
  const cleanDomain = normalizeDomain(domain);
  const cleanSelector = String(selector || '').trim().toLowerCase();
  const cleanTxt = String(txt || '').trim();
  const dnsPayload = buildDnsTxtPayload(cleanDomain, cleanSelector, cleanTxt);
  const revoking = isRevocationRecord(cleanTxt);
  const cleanPub = revoking ? '' : String(pub || '').trim();
  if (cleanPub && !isValidPublicKey(cleanPub)) {
    throw new Error('Invalid .pub public key (expected Base64 ML-DSA-87 or ML-DSA-65 public key)');
  }

  const resolvedScriptName = scriptName || defaultScriptName(cleanDomain);
  const routePattern = `${cleanDomain}/.well-known/sdpp/*`;
  const warnings = [];

  if (dryRun) {
    const keysMap = mergeKeysMap(existingKeys, cleanSelector, cleanTxt, cleanPub);
    return {
      dryRun: true,
      dnsRecord: dnsPayload,
      scriptName: resolvedScriptName,
      routePattern,
      keysMap,
      preservedSelectors: Object.keys(keysMap).filter(k => k !== cleanSelector),
      warnings,
    };
  }

  if (!token) {
    throw new Error('Missing Cloudflare API token (pass --token or set CLOUDFLARE_API_TOKEN).');
  }

  const zone = await findZone(fetchImpl, token, cleanDomain);
  const zoneId = zone.id;
  const accountId = zone.account?.id;
  if (!accountId) {
    throw new Error(`Zone "${zone.name}" response did not include an account ID.`);
  }

  // Check whether the hostname is proxied (orange cloud) on Cloudflare; Worker routes only run on proxied hostnames.
  try {
    const hostRecords = await cfRequest(
      fetchImpl,
      token,
      `/zones/${zoneId}/dns_records?name=${encodeURIComponent(cleanDomain)}`,
    );
    if (Array.isArray(hostRecords)) {
      const routingRecs = hostRecords.filter(r => r && ['A', 'AAAA', 'CNAME'].includes(r.type));
      if (routingRecs.length > 0 && routingRecs.every(r => r.proxied === false)) {
        warnings.push(
          `Hostname "${cleanDomain}" is currently DNS-only (grey cloud) on Cloudflare. ` +
          `Enable Proxied (orange cloud) on its A/AAAA/CNAME record so the /.well-known/sdpp/* Worker route runs.`,
        );
      }
    }
  } catch {
    // Non-fatal diagnostic check.
  }

  // Check existing Worker routes first so we preserve keys even if an earlier run used a custom/legacy script name.
  const existingRoutes = await cfRequest(fetchImpl, token, `/zones/${zoneId}/workers/routes`);
  const matchedRoute = Array.isArray(existingRoutes)
    ? existingRoutes.find(r => r.pattern === routePattern)
    : undefined;

  const remoteKeys = await fetchExistingWorkerKeys(fetchImpl, token, accountId, resolvedScriptName);
  const legacyKeys = matchedRoute?.script && matchedRoute.script !== resolvedScriptName
    ? await fetchExistingWorkerKeys(fetchImpl, token, accountId, matchedRoute.script)
    : {};
  const combinedExisting = { ...legacyKeys };
  for (const source of [remoteKeys, existingKeys]) {
    for (const [name, entry] of Object.entries(source)) {
      if (Object.hasOwn(combinedExisting, name) && combinedExisting[name].txt !== entry.txt) {
        throw new Error(`Conflicting Worker records for selector "${name}"; no keys were updated.`);
      }
      combinedExisting[name] = entry;
    }
  }
  const keysMap = mergeKeysMap(combinedExisting, cleanSelector, cleanTxt, cleanPub);

  // Read existing DNS before making any changes.
  const existingDns = await cfRequest(
    fetchImpl,
    token,
    `/zones/${zoneId}/dns_records?type=TXT&name=${encodeURIComponent(dnsPayload.name)}`,
  );
  if (!Array.isArray(existingDns) || existingDns.length > 1) {
    throw new Error('Cannot identify a unique DNS TXT record; no keys were updated.');
  }
  if (existingDns.length) {
    const previous = String(existingDns[0].content ?? '').replace(/^"([^"]*)"$/, '$1');
    checkTransition(cleanSelector, previous, cleanTxt);
  }
  // 1. Upload Worker script with merged SDPP_KEYS binding (preserves all previous selectors!)
  const src = workerSource ?? readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'src', 'worker.js'), 'utf8');
  const form = buildWorkerFormData(src, keysMap);
  await cfRequest(fetchImpl, token, `/accounts/${accountId}/workers/scripts/${encodeURIComponent(resolvedScriptName)}`, {
    method: 'PUT',
    body: form,
  });

  // 2. Attach Worker route for <domain>/.well-known/sdpp/*
  let routeAction = 'created';
  if (matchedRoute) {
    if (matchedRoute.script !== resolvedScriptName) {
      await cfRequest(fetchImpl, token, `/zones/${zoneId}/workers/routes/${matchedRoute.id}`, {
        method: 'PUT',
        body: JSON.stringify({ pattern: routePattern, script: resolvedScriptName }),
      });
      routeAction = 'updated';
    } else {
      routeAction = 'unchanged';
    }
  } else {
    await cfRequest(fetchImpl, token, `/zones/${zoneId}/workers/routes`, {
      method: 'POST',
      body: JSON.stringify({ pattern: routePattern, script: resolvedScriptName }),
    });
  }

  // 3. Publish DNS only after both the Worker and its route are ready.
  let dnsAction = 'created';
  if (existingDns.length > 0) {
    await cfRequest(fetchImpl, token, `/zones/${zoneId}/dns_records/${existingDns[0].id}`, {
      method: 'PUT',
      body: JSON.stringify(dnsPayload),
    });
    dnsAction = 'updated';
  } else {
    await cfRequest(fetchImpl, token, `/zones/${zoneId}/dns_records`, {
      method: 'POST',
      body: JSON.stringify(dnsPayload),
    });
  }

  return {
    dryRun: false,
    zoneId,
    zoneName: zone.name,
    accountId,
    dnsAction,
    dnsName: dnsPayload.name,
    scriptName: resolvedScriptName,
    routePattern,
    routeAction,
    selectors: Object.keys(keysMap),
    httpsTxtUrl: `https://${cleanDomain}/.well-known/sdpp/${cleanSelector}.txt`,
    httpsPubUrl: cleanPub ? `https://${cleanDomain}/.well-known/sdpp/${cleanSelector}.pub` : null,
    warnings,
  };
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--help' || a === '-h') args.help = true;
    else if (a === '--dry-run') args.dryRun = true;
    else if (a.startsWith('--') && i + 1 < argv.length) {
      args[a.slice(2)] = argv[++i];
    }
  }
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log([
      'SDPP Cloudflare 1-Command Setup',
      '',
      'Usage:',
      '  CLOUDFLARE_API_TOKEN=... node setup-cloudflare.mjs \\',
      '    --domain example.org --selector press1 --txt ./press1.txt [--pub ./press1.pub]',
      '',
      'Options:',
      '  --domain    Your domain (e.g. example.org)',
      '  --selector  Key selector (e.g. press1)',
      '  --txt       Path to <selector>.txt OR the raw "v=SDPP1; ..." line',
      '  --pub       Optional path to <selector>.pub OR Base64 public key',
      '  --token     Cloudflare API token (defaults to CLOUDFLARE_API_TOKEN)',
      '  --script    Worker name (default: sdpp-<domain-slug>)',
      '  --dry-run   Validate inputs and print planned changes without calling Cloudflare',
      '',
      'Use DNSSEC if available. For unsigned DNS, confirm a matching witness capture',
      'of the deployed .txt before signing. Never reuse a selector.',
    ].join('\n'));
    return;
  }

  let { domain, selector, txt, pub, token, script } = args;
  token = token || process.env.CLOUDFLARE_API_TOKEN || '';

  if (!domain || !selector || !txt) {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    try {
      if (!domain) domain = await rl.question('Domain (e.g. example.org): ');
      if (!selector) selector = (await rl.question('Selector [press1]: ')) || 'press1';
      if (!txt) txt = await rl.question('Path to <selector>.txt (or paste v=SDPP1; ... line): ');
      if (!pub) pub = await rl.question('Optional path to <selector>.pub (or press Enter to skip): ');
      if (!token && !args.dryRun) token = await rl.question('Cloudflare API Token: ');
    } finally {
      rl.close();
    }
  }

  const resolvedTxt = resolveTextOrFile(txt);
  const resolvedPub = resolveTextOrFile(pub);

  const result = await upsertSdppOnCloudflare({
    token,
    domain,
    selector,
    txt: resolvedTxt,
    pub: resolvedPub,
    scriptName: script || undefined,
    dryRun: !!args.dryRun,
  });

  if (result.dryRun) {
    console.log('Dry run succeeded. Planned Cloudflare configuration:');
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  const cleanDomain = normalizeDomain(domain);
  const cleanSelector = String(selector).trim().toLowerCase();
  console.log(`Done! SDPP is configured on Cloudflare for ${cleanDomain}:`);
  console.log(`  DNS TXT   (${result.dnsAction}): ${result.dnsName}`);
  console.log(`  Worker    (deployed): ${result.scriptName} (selectors: ${result.selectors.join(', ')})`);
  console.log(`  Route     (${result.routeAction}): ${result.routePattern}`);
  console.log(`  HTTPS     .txt: ${result.httpsTxtUrl}`);
  if (result.httpsPubUrl) console.log(`  HTTPS     .pub: ${result.httpsPubUrl}`);
  console.log('  For unsigned DNS, confirm a matching witness capture of the .txt before signing.');
  for (const w of result.warnings || []) {
    console.warn(`  Warning:  ${w}`);
  }
  console.log(`\nVerify live at: https://sdpp.net/check-domain.html?domain=${encodeURIComponent(cleanDomain)}&selector=${encodeURIComponent(cleanSelector)}`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().catch(err => {
    console.error(`Error: ${err.message}`);
    process.exitCode = 1;
  });
}
