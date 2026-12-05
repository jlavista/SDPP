// Self-contained browser helper bundled into SDPP CMS integrations (WordPress, Drupal, OJS).
// Runs entirely in the administrator's browser: private keys are generated and used locally
// and are never sent to the CMS server or database.
import {
  base64, DEFAULT_ALGORITHM, httpsKeyUrl, httpsLineMatches, keyRecordLine, owner, publicKeyUrl,
  revocationLine, utf8, type Algorithm,
} from '../../web/core';
import {
  checkPublicKeyFile, pubFinding, suggestedDnsHost, suggestNextSelector, verdict as domainVerdict,
} from '../../web/domain-helpers';
import { classifyDnsRecord, diagnoseDns, type Provider } from '../../web/doh';
import {
  exportPrivateKey, generateKey, isEncryptedKey, loadPrivateKey, PassphraseError, publicKeyOf, type PrivateKey,
} from '../../web/keyfile';
import { inspectPublicKeyFile, inspectPublisherHttps } from '../../web/network';
import { signFile, signedName, type SignOptions, type SignResult } from '../../web/sign-core';

export {
  base64, checkPublicKeyFile, DEFAULT_ALGORITHM, exportPrivateKey, generateKey, httpsKeyUrl, isEncryptedKey,
  keyRecordLine, loadPrivateKey, owner, PassphraseError, pubFinding, publicKeyOf, publicKeyUrl,
  revocationLine, signedName, signFile, suggestedDnsHost, suggestNextSelector, utf8,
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
  verdict:
    | 'ready-dnssec'
    | 'ready-dns-https'
    | 'revoked'
    | 'revocation-unconfirmed'
    | 'dns-missing'
    | 'dns-mismatch'
    | 'dns-indeterminate'
    | 'https-missing'
    | 'https-mismatch'
    | 'error';
  badge: string;
  summary: string;
  dnsState: string;
  dnsFound?: string;
  httpsMatched: boolean;
  pubPresent: boolean;
  warnings: string[];
}

/**
 * Runs a live DNS-over-HTTPS + HTTPS well-known check straight from the admin browser,
 * sharing the exact draft-lavista-sdpp-00 verdict and .pub validation logic with sdpp.net/check-domain.html.
 */
export async function checkDomainLive(
  domain: string,
  selector: string,
  expectedTxt?: string,
  provider: Provider = 'Cloudflare',
): Promise<LiveCheckResult> {
  const cleanDomain = domain.trim().toLowerCase().replace(/\.+$/, '');
  const cleanSelector = selector.trim().toLowerCase();
  const ownerName = owner(cleanDomain, cleanSelector);
  const warnings: string[] = [];

  const diag = await diagnoseDns(ownerName, provider);
  const dns = classifyDnsRecord(diag);
  const classified = dns.diag.state !== 'indeterminate' && !!dns.key;

  // Per draft-lavista-sdpp-00, never contact the publisher while DNSSEC state is indeterminate,
  // and only check the HTTPS key/revocation line when the delegation is confirmed unsigned.
  const [httpsTxt, httpsPub] = await Promise.all([
    classified && dns.diag.state === 'insecure' ? inspectPublisherHttps(cleanDomain, cleanSelector) : undefined,
    classified && !dns.key!.revoked ? inspectPublicKeyFile(cleanDomain, cleanSelector) : undefined,
  ]);

  const pub = pubFinding(dns, httpsPub);
  const v = domainVerdict(dns, httpsTxt, pub, cleanDomain, cleanSelector, ownerName);
  const dnsFound = dns.key?.line;
  const httpsMatched = !!httpsTxt?.ok && !!httpsTxt.body && !!dnsFound && httpsLineMatches(httpsTxt.body, dnsFound);
  const pubPresent = pub.kind === 'verified';

  if (httpsTxt?.ok && httpsTxt.contentType && !/^text\/plain\b/i.test(httpsTxt.contentType)) {
    warnings.push(`/.well-known/sdpp/${cleanSelector}.txt returned Content-Type "${httpsTxt.contentType}" instead of text/plain.`);
  }
  if (pub.kind === 'warn') {
    warnings.push(pub.summary);
  }

  if (dns.diag.state === 'indeterminate') {
    return {
      ok: false,
      verdict: 'dns-indeterminate',
      badge: v.badge,
      summary: v.summary,
      dnsState: diag.state,
      dnsFound,
      httpsMatched: false,
      pubPresent: false,
      warnings,
    };
  }

  if (!dns.key) {
    return {
      ok: false,
      verdict: 'dns-missing',
      badge: v.badge,
      summary: v.summary,
      dnsState: diag.state,
      httpsMatched: false,
      pubPresent: false,
      warnings,
    };
  }

  if (dns.key.revoked) {
    const confirmed = v.badge.startsWith('Revoked');
    return {
      ok: false,
      verdict: confirmed ? 'revoked' : 'revocation-unconfirmed',
      badge: v.badge,
      summary: v.summary,
      dnsState: diag.state,
      dnsFound,
      httpsMatched,
      pubPresent: false,
      warnings,
    };
  }

  if (expectedTxt && dnsFound !== expectedTxt.trim()) {
    return {
      ok: false,
      verdict: 'dns-mismatch',
      badge: 'Not ready',
      summary: `DNS TXT record at ${ownerName} does not match this selector's configured key record.`,
      dnsState: diag.state,
      dnsFound,
      httpsMatched,
      pubPresent,
      warnings,
    };
  }

  if (v.kind === 'verified') {
    return {
      ok: true,
      verdict: diag.state === 'secure' ? 'ready-dnssec' : 'ready-dns-https',
      badge: v.badge,
      summary: v.summary,
      dnsState: diag.state,
      dnsFound,
      httpsMatched,
      pubPresent,
      warnings,
    };
  }

  return {
    ok: false,
    verdict: httpsTxt?.ok ? 'https-mismatch' : 'https-missing',
    badge: v.badge,
    summary: v.summary,
    dnsState: diag.state,
    dnsFound,
    httpsMatched: false,
    pubPresent,
    warnings,
  };
}
