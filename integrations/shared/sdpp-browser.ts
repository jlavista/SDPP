// Self-contained browser helper bundled into SDPP CMS integrations (WordPress, Drupal, OJS).
// Runs entirely in the administrator's browser: private keys are generated and used locally
// and are never sent to the CMS server or database.
import {
  base64, DEFAULT_ALGORITHM, httpsKeyUrl, httpsLineMatches, keyRecordLine, owner, publicKeyUrl,
  revocationLine, utf8, type Algorithm,
} from '../../web/core';
import { classifyDnsRecord, diagnoseDns, type Provider } from '../../web/doh';
import {
  exportPrivateKey, generateKey, isEncryptedKey, loadPrivateKey, PassphraseError, publicKeyOf, type PrivateKey,
} from '../../web/keyfile';
import { inspectPublicKeyFile, inspectPublisherHttps } from '../../web/network';
import { signFile, signedName, type SignOptions, type SignResult } from '../../web/sign-core';

export {
  base64, DEFAULT_ALGORITHM, exportPrivateKey, generateKey, httpsKeyUrl, isEncryptedKey,
  keyRecordLine, loadPrivateKey, owner, PassphraseError, publicKeyOf, publicKeyUrl,
  revocationLine, signedName, signFile, utf8,
};
export type { Algorithm, PrivateKey, SignOptions, SignResult };

export interface KeyBundle {
  domain: string;
  selector: string;
  algorithm: Algorithm;
  ownerName: string;
  shortHost: string;
  dnsHint: string;
  pem: string;
  txt: string;
  pub: string;
  revocation: string;
  httpsTxtUrl: string;
  httpsPubUrl: string;
}

export function suggestedDnsHost(domain: string, selector: string): { shortHost: string; fullHost: string; hint: string } {
  const fullHost = owner(domain, selector);
  const parts = domain.split('.');
  if (parts.length <= 2) {
    return {
      shortHost: `${selector}._sdpp`,
      fullHost,
      hint: `Most DNS panels (GoDaddy, Cloudflare, Namecheap) append .${domain} automatically.`,
    };
  }
  const sub = parts.slice(0, -2).join('.');
  const root = parts.slice(-2).join('.');
  return {
    shortHost: `${selector}._sdpp.${sub}`,
    fullHost,
    hint: `Use ${selector}._sdpp.${sub} if your DNS zone is ${root}, or ${selector}._sdpp if your zone is ${domain}.`,
  };
}

/** Generates a new ML-DSA key in the browser and returns the encrypted PEM plus public TXT/PUB records. */
export async function createKeyBundle(
  domain: string,
  selector: string,
  passphrase: string,
  algorithm: Algorithm = DEFAULT_ALGORITHM,
): Promise<KeyBundle> {
  const cleanDomain = domain.trim().toLowerCase().replace(/\.$/, '');
  const cleanSelector = selector.trim().toLowerCase();
  const ownerName = owner(cleanDomain, cleanSelector);
  const key = generateKey(algorithm);
  const pubBytes = publicKeyOf(key);
  const txt = keyRecordLine(algorithm, pubBytes);
  const pub = base64(pubBytes);
  const pem = await exportPrivateKey(key, passphrase);
  const host = suggestedDnsHost(cleanDomain, cleanSelector);
  return {
    domain: cleanDomain,
    selector: cleanSelector,
    algorithm,
    ownerName,
    shortHost: host.shortHost,
    dnsHint: host.hint,
    pem,
    txt,
    pub,
    revocation: revocationLine(algorithm),
    httpsTxtUrl: httpsKeyUrl(cleanDomain, cleanSelector),
    httpsPubUrl: publicKeyUrl(cleanDomain, cleanSelector),
  };
}

export interface LiveCheckResult {
  ok: boolean;
  verdict: 'ready-dnssec' | 'ready-dns-https' | 'revoked' | 'dns-missing' | 'dns-mismatch' | 'dns-indeterminate' | 'https-missing' | 'https-mismatch' | 'error';
  summary: string;
  dnsState: string;
  dnsFound?: string;
  httpsMatched: boolean;
  pubPresent: boolean;
  warnings: string[];
}

/** Runs a live DNS-over-HTTPS + HTTPS well-known check straight from the admin browser. */
export async function checkDomainLive(
  domain: string,
  selector: string,
  expectedTxt?: string,
  provider: Provider = 'Cloudflare',
): Promise<LiveCheckResult> {
  const cleanDomain = domain.trim().toLowerCase().replace(/\.$/, '');
  const cleanSelector = selector.trim().toLowerCase();
  const ownerName = owner(cleanDomain, cleanSelector);
  const warnings: string[] = [];

  const diag = await diagnoseDns(ownerName, provider);
  const cls = classifyDnsRecord(diag);
  if (cls.revoked) {
    return {
      ok: false,
      verdict: 'revoked',
      summary: `Selector "${cleanSelector}" is revoked in DNS (${cls.key?.line ?? ''}).`,
      dnsState: diag.state,
      dnsFound: cls.key?.line,
      httpsMatched: false,
      pubPresent: false,
      warnings,
    };
  }
  if (cls.dnsError || !cls.key) {
    return {
      ok: false,
      verdict: 'dns-missing',
      summary: cls.dnsError || `No valid SDPP TXT record found at ${ownerName}.`,
      dnsState: diag.state,
      httpsMatched: false,
      pubPresent: false,
      warnings,
    };
  }

  const dnsFound = cls.key.line;
  if (expectedTxt && dnsFound !== expectedTxt.trim()) {
    return {
      ok: false,
      verdict: 'dns-mismatch',
      summary: `DNS TXT record at ${ownerName} does not match this selector's configured key record.`,
      dnsState: diag.state,
      dnsFound,
      httpsMatched: false,
      pubPresent: false,
      warnings,
    };
  }

  const httpsTxt = await inspectPublisherHttps(cleanDomain, cleanSelector);
  const httpsPub = await inspectPublicKeyFile(cleanDomain, cleanSelector);
  const httpsMatched = httpsTxt.ok && !!httpsTxt.body && httpsLineMatches(httpsTxt.body, dnsFound);
  const pubPresent = httpsPub.ok && !!httpsPub.body && httpsPub.body.length > 0;

  if (httpsTxt.ok && httpsTxt.contentType && !/^text\/plain\b/i.test(httpsTxt.contentType)) {
    warnings.push(`/.well-known/sdpp/${cleanSelector}.txt returned Content-Type "${httpsTxt.contentType}" instead of text/plain.`);
  }
  if (!pubPresent) {
    warnings.push(`Optional public key file /.well-known/sdpp/${cleanSelector}.pub is not reachable yet.`);
  }

  if (diag.state === 'secure') {
    return {
      ok: true,
      verdict: 'ready-dnssec',
      summary: `Ready (DNSSEC): ${cleanDomain} (${cleanSelector}) is authenticated via DNSSEC.`,
      dnsState: diag.state,
      dnsFound,
      httpsMatched,
      pubPresent,
      warnings,
    };
  }

  if (diag.state !== 'insecure') {
    return {
      ok: false,
      verdict: 'dns-indeterminate',
      summary: `DNSSEC state for ${ownerName} could not be confirmed as signed or cleanly unsigned (${diag.state}).`,
      dnsState: diag.state,
      dnsFound,
      httpsMatched,
      pubPresent,
      warnings,
    };
  }

  if (!httpsTxt.ok) {
    return {
      ok: false,
      verdict: 'https-missing',
      summary: [httpsTxt.reason, httpsTxt.hint].filter(Boolean).join(' ') || `HTTPS key file ${httpsKeyUrl(cleanDomain, cleanSelector)} could not be fetched.`,
      dnsState: diag.state,
      dnsFound,
      httpsMatched: false,
      pubPresent,
      warnings,
    };
  }

  if (!httpsMatched) {
    return {
      ok: false,
      verdict: 'https-mismatch',
      summary: `HTTPS file at ${httpsKeyUrl(cleanDomain, cleanSelector)} does not match the DNS TXT record byte-for-byte.`,
      dnsState: diag.state,
      dnsFound,
      httpsMatched: false,
      pubPresent,
      warnings,
    };
  }

  return {
    ok: true,
    verdict: 'ready-dns-https',
    summary: `Ready (DNS + HTTPS): ${cleanDomain} (${cleanSelector}) is live and DNS matches HTTPS byte-for-byte.`,
    dnsState: diag.state,
    dnsFound,
    httpsMatched: true,
    pubPresent,
    warnings,
  };
}
