import {
  algorithmLabel, algorithmSpec, fingerprint, from64, httpsKeyUrl, httpsLineMatches, octets, owner, type KeyRecord,
} from './core';
import type { ClassifiedDns } from './doh';
import type { HttpsCheck } from './network';

export type Kind = 'verified' | 'invalid' | 'other' | 'warn';
export interface Finding { kind: Kind; summary: string; extras?: HTMLElement[] }
export interface Verdict { badge: string; kind: Kind; summary: string }

/** Common two-label public suffixes so apex domains like `example.co.uk` are not split as subdomains. */
const TWO_LABEL_SUFFIXES = new Set([
  'ac.uk', 'co.uk', 'gov.uk', 'ltd.uk', 'me.uk', 'net.uk', 'nhs.uk', 'org.uk', 'plc.uk', 'sch.uk',
  'asn.au', 'com.au', 'edu.au', 'gov.au', 'id.au', 'net.au', 'org.au',
  'ac.nz', 'co.nz', 'geek.nz', 'govt.nz', 'net.nz', 'org.nz', 'school.nz',
  'ac.jp', 'co.jp', 'ed.jp', 'go.jp', 'ne.jp', 'or.jp',
  'com.br', 'edu.br', 'gov.br', 'net.br', 'org.br',
  'ac.in', 'co.in', 'edu.in', 'gov.in', 'net.in', 'org.in',
  'ac.za', 'co.za', 'gov.za', 'net.za', 'org.za',
  'ac.kr', 'co.kr', 'go.kr', 'ne.kr', 'or.kr',
  'com.cn', 'edu.cn', 'gov.cn', 'net.cn', 'org.cn',
  'com.mx', 'edu.mx', 'gob.mx', 'net.mx', 'org.mx',
  'com.sg', 'edu.sg', 'gov.sg', 'net.sg', 'org.sg',
  'com.hk', 'edu.hk', 'gov.hk', 'net.hk', 'org.hk',
  'com.tw', 'edu.tw', 'gov.tw', 'net.tw', 'org.tw',
  'com.ar', 'edu.ar', 'gob.ar', 'net.ar', 'org.ar',
  'com.tr', 'edu.tr', 'gov.tr', 'net.tr', 'org.tr',
  'ac.il', 'co.il', 'gov.il', 'muni.il', 'org.il',
  'ac.id', 'co.id', 'go.id', 'or.id', 'web.id',
  'com.my', 'edu.my', 'gov.my', 'net.my', 'org.my',
  'com.ph', 'edu.ph', 'gov.ph', 'net.ph', 'org.ph',
  'ac.th', 'co.th', 'go.th', 'or.th',
  'com.vn', 'edu.vn', 'gov.vn', 'net.vn', 'org.vn',
  'com.ua', 'edu.ua', 'gov.ua', 'net.ua', 'org.ua',
  'com.pl', 'edu.pl', 'gov.pl', 'net.pl', 'org.pl',
  'com.es', 'edu.es', 'gob.es', 'nom.es', 'org.es',
  'ac.ke', 'co.ke', 'go.ke', 'or.ke',
  'com.ng', 'edu.ng', 'gov.ng', 'org.ng',
  'com.co', 'edu.co', 'gov.co', 'org.co',
  'com.pe', 'edu.pe', 'gob.pe', 'org.pe',
  'com.eg', 'edu.eg', 'gov.eg', 'org.eg',
  'com.sa', 'edu.sa', 'gov.sa', 'org.sa',
  'com.pk', 'edu.pk', 'gov.pk', 'org.pk',
]);

/** Suggests the short Name/Host most DNS consoles expect (e.g. `press1._sdpp` for `example.org` or `example.co.uk`). */
export function suggestedDnsHost(domain: string, selector: string): { shortHost: string; fullHost: string; hint: string } {
  const cleanDomain = domain.trim().toLowerCase().replace(/\.+$/, '');
  const cleanSelector = selector.trim().toLowerCase();
  const fullHost = owner(cleanDomain, cleanSelector);
  const parts = cleanDomain.split('.');
  const lastTwo = parts.slice(-2).join('.');
  const rootLabelCount = parts.length >= 3 && TWO_LABEL_SUFFIXES.has(lastTwo) ? 3 : 2;

  if (parts.length <= rootLabelCount) {
    return {
      shortHost: `${cleanSelector}._sdpp`,
      fullHost,
      hint: `Most DNS providers (GoDaddy, Cloudflare, Namecheap) add .${cleanDomain} automatically.`,
    };
  }
  const sub = parts.slice(0, -rootLabelCount).join('.');
  const root = parts.slice(-rootLabelCount).join('.');
  return {
    shortHost: `${cleanSelector}._sdpp.${sub}`,
    fullHost,
    hint: `Use ${cleanSelector}._sdpp.${sub} if your DNS zone is ${root}, or ${cleanSelector}._sdpp if your zone is ${cleanDomain}.`,
  };
}

/** Suggests an unused selector name when rotating keys so an existing selector is never overwritten. */
export function suggestNextSelector(existingSelectors: Iterable<string>, preferred = 'press1'): string {
  const taken = new Set(Array.from(existingSelectors, (s) => s.trim().toLowerCase()).filter(Boolean));
  const clean = preferred.trim().toLowerCase() || 'press1';
  if (!taken.has(clean)) return clean;
  const match = /^(.*?)(\d+)$/.exec(clean);
  const prefix = match && match[1] ? match[1] : `${clean}-`;
  let n = match ? Number(match[2]) + 1 : 2;
  while (taken.has(`${prefix}${n}`)) n++;
  return `${prefix}${n}`;
}

/** Checks the body of the optional `.pub` file against the key record's `ph`. */
export function checkPublicKeyFile(body: Uint8Array, key: KeyRecord): Finding {
  let text = octets(body);
  if (text.endsWith('\n')) text = text.slice(0, -1);
  let publicKey: Uint8Array;
  try {
    publicKey = from64(text);
  } catch {
    return {
      kind: 'warn',
      summary: 'Optional .pub key file must contain only the canonical padded Base64 public key, optionally followed by one LF. Verifiers never use .pub.',
    };
  }
  const spec = algorithmSpec(key.algorithm);
  if (spec && publicKey.length !== spec.publicKeyLength) {
    return {
      kind: 'warn',
      summary: `Optional .pub key file has ${publicKey.length} octets; ${spec.label} public keys have ${spec.publicKeyLength}. Verifiers never use .pub.`,
    };
  }
  if (fingerprint(publicKey) !== key.fingerprint) {
    return {
      kind: 'warn',
      summary: 'Optional .pub key file does not match ph in the DNS record (its SHA-512 differs): it is a different key. Verifiers never use .pub.',
    };
  }
  return { kind: 'verified', summary: `Present; its SHA-512 equals ph (${spec?.label ?? key.algorithm} public key).` };
}

export function pubFinding(dns: ClassifiedDns, pub: HttpsCheck | undefined): Finding {
  if (!dns.key || dns.key.revoked || !pub) return { kind: 'other', summary: 'Not checked: there is no active key record.' };
  if (!pub.ok || !pub.body) {
    return {
      kind: 'warn',
      summary: `Optional .pub key file not available: ${pub.reason} Verifiers never use .pub; publishing the Base64 public key here only helps tools that audit your setup.`,
    };
  }
  return checkPublicKeyFile(pub.body, dns.key);
}

export function verdict(
  dns: ClassifiedDns,
  https: HttpsCheck | undefined,
  pub: Finding,
  domain: string,
  selector: string,
  ownerName: string,
): Verdict {
  const { diag, key, dnsError } = dns;
  const httpsUrl = httpsKeyUrl(domain, selector);
  const notReady = (summary: string): Verdict => ({ badge: 'Not ready', kind: 'invalid', summary });
  if (diag.state === 'indeterminate') {
    return notReady(`The DNSSEC state of ${ownerName} could not be established. Verifiers stop here and report Unable to verify, without contacting your server (not even for a revocation). Fix DNSSEC validation first.`);
  }
  if (!key) return notReady(diag.rcode === 'NXDOMAIN' ? `No DNS TXT record exists at ${ownerName}.` : `${dnsError ?? 'No SDPP key record'} at ${ownerName}.`);
  const httpsMatches = !!https?.ok && !!https.body && httpsLineMatches(https.body, key.line);
  if (key.revoked) {
    if (diag.state === 'secure') {
      return { badge: 'Revoked (DNSSEC)', kind: 'invalid', summary: `Selector "${selector}" is revoked, authenticated by DNSSEC. Every signature under it is reported as Revoked.` };
    }
    if (httpsMatches) {
      return { badge: 'Revoked (DNS + HTTPS)', kind: 'invalid', summary: `Selector "${selector}" is revoked and the revocation is confirmed on both channels. Every signature under it is reported as Revoked.` };
    }
    return {
      badge: 'Revocation not confirmed', kind: 'warn',
      summary: `DNS revokes selector "${selector}", but ${domain} has no DNSSEC and ${httpsUrl} does not serve the same revocation line. Verifiers report Unable to verify (revocation not confirmed) until both channels agree.`,
    };
  }
  if (!algorithmSpec(key.algorithm)) return notReady(`The key record names an unregistered algorithm (a=${key.algorithm}).`);
  const pubWarning = pub.kind === 'warn' && !pub.summary.startsWith('Optional .pub key file not available:')
    ? ` Warning: ${pub.summary}`
    : '';
  const retiredNote = key.notAfter != null
    ? ` Retired at ${new Date(key.notAfter * 1000).toISOString().replace('.000Z', 'Z')} (na=${key.notAfter}): only signatures with a trusted RFC 3161 timestamp before cutoff verify.`
    : '';
  if (diag.state === 'secure') {
    return { badge: 'Ready (DNSSEC)', kind: 'verified', summary: `${domain} (selector "${selector}") is ready: files signed with this ${algorithmLabel(key.algorithm)} key verify as Verified (DNSSEC). No HTTPS file is required.${retiredNote}${pubWarning}` };
  }
  if (httpsMatches) {
    return { badge: 'Ready (DNS + HTTPS)', kind: 'verified', summary: `${domain} (selector "${selector}") is ready: files signed with this ${algorithmLabel(key.algorithm)} key verify as Verified (DNS + HTTPS). The HTTPS line matches the DNS record byte for byte.${retiredNote}${pubWarning}` };
  }
  return notReady(`${domain} has no DNSSEC, so the same line must also be served at ${httpsUrl}. ${https?.ok ? 'The served line differs from the DNS record.' : https?.reason ?? ''}`.trim());
}
