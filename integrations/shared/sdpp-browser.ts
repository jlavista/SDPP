// Self-contained browser helper bundled into SDPP CMS integrations (WordPress, Drupal, OJS).
// Runs entirely in the administrator's browser: private keys are generated and used locally
// and are never sent to the CMS server or database.
import {
  base64, DEFAULT_ALGORITHM, httpsKeyUrl, httpsLineMatches, keyRecordLine, owner, publicKeyUrl,
  revocationLine, utf8, type Algorithm,
} from '../../web/core';
import {
  checkPublicKeyFile, checkPublicRecord, pubFinding, publicationHistory, publicRecordFinding, suggestedDnsHost, suggestNextSelector,
  verdict as domainVerdict, witnessFileWarning,
} from '../../web/domain-helpers';
import { diagnoseAgreement, type Provider } from '../../web/doh';
import { lookupHistory } from '../../web/history-ui';
import {
  exportPrivateKey, generateKey, isEncryptedKey, loadPrivateKey, PassphraseError, publicKeyOf, type PrivateKey,
} from '../../web/keyfile';
import { inspectPublicKeyFile, inspectPublisherHttps } from '../../web/network';
import { signFile, signedName, type SignOptions, type SignResult } from '../../web/sign-core';
export { addSigningEvidence } from '../../web/sign-evidence';
import type { Assessment } from '../../web/witness';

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
    | 'ready-witness'
    | 'ready-public-record'
    | 'publication-incomplete'
    | 'witness-conflict'
    | 'revoked'
    | 'dns-missing'
    | 'dns-mismatch'
    | 'dns-invalid'
    | 'dns-indeterminate';
  badge: string;
  summary: string;
  dnsState: string;
  dnsFound?: string;
  resolvers: readonly string[];
  publicRecord?: Assessment;
  httpsMatched: boolean;
  pubPresent: boolean;
  warnings: string[];
}

/** Skipping either check leaves unsigned DNS setup incomplete. Never submits a URL for capture. */
export async function checkDomainLive(
  domain: string,
  selector: string,
  expectedTxt?: string,
  provider: Provider = 'Cloudflare',
  options: { witnesses?: boolean; website?: boolean } = {},
): Promise<LiveCheckResult> {
  const cleanDomain = domain.trim().toLowerCase().replace(/\.+$/, '');
  const cleanSelector = selector.trim().toLowerCase();
  const ownerName = owner(cleanDomain, cleanSelector);
  const warnings: string[] = [];

  const dns = await diagnoseAgreement(ownerName, provider);
  const { diag, key } = dns;
  const v = domainVerdict(dns, undefined, pubFinding(dns, undefined), cleanDomain, cleanSelector, ownerName);
  const result: LiveCheckResult = {
    ok: false, verdict: 'dns-invalid', badge: v.badge, summary: v.summary,
    dnsState: diag.state, dnsFound: key?.line, resolvers: diag.resolvers ?? [provider],
    httpsMatched: false, pubPresent: false, warnings,
  };
  if (diag.state === 'indeterminate') return { ...result, verdict: 'dns-indeterminate' };
  if (!key) return { ...result, verdict: 'dns-missing' };
  if (dns.revoked) return { ...result, verdict: 'revoked' };
  if (v.kind === 'invalid') return result;
  if (expectedTxt && key.line !== expectedTxt.trim()) {
    return { ...result, verdict: 'dns-mismatch', badge: 'Not ready',
      summary: `DNS TXT record at ${ownerName} does not match this selector's configured key record.` };
  }

  const [record, txt, pub, history] = await Promise.all([
    diag.state === 'insecure' && options.witnesses !== false
      ? checkPublicRecord(cleanDomain, cleanSelector, key.line) : undefined,
    options.website ? inspectPublisherHttps(cleanDomain, cleanSelector) : undefined,
    options.website ? inspectPublicKeyFile(cleanDomain, cleanSelector) : undefined,
    options.website && diag.state === 'insecure' ? lookupHistory(cleanDomain) : undefined,
  ]);
  const file = pubFinding(dns, pub);
  const historyCheck = history && publicationHistory(history, cleanSelector, key.line);
  const setup = domainVerdict(dns, txt, file, cleanDomain, cleanSelector, ownerName, historyCheck, record);
  result.ok = setup.kind === 'verified';
  result.badge = setup.badge;
  result.summary = setup.summary;
  result.verdict = diag.state === 'secure' ? 'ready-dnssec' : record?.conflict != null ? 'witness-conflict'
    : !result.ok ? 'publication-incomplete' : record?.onRecordSince != null ? 'ready-public-record' : 'ready-witness';
  if (historyCheck && historyCheck.kind !== 'verified') warnings.push(historyCheck.summary);
  if (record) {
    const finding = publicRecordFinding(record);
    result.publicRecord = record;
    result.summary += ` ${finding.summary} ${finding.details.join(' ')}`;
  }
  if (txt && pub) {
    result.httpsMatched = txt.ok && !!txt.body && httpsLineMatches(txt.body, key.line);
    const warning = witnessFileWarning(txt);
    if (!txt.ok) warnings.push(txt.reason);
    else if (!result.httpsMatched) warnings.push('The website .txt does not match DNS.');
    else if (warning) warnings.push(warning);
    else result.summary += ' The website .txt matches DNS.';
    result.pubPresent = file.kind === 'verified';
    if (file.kind === 'warn') warnings.push(file.summary);
  }
  return result;
}
