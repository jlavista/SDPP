import {
  algorithmLabel, algorithmSpec, FormatError, httpsKeyUrl, httpsLineMatches, httpsRecordLine, MAX_PUB_FILE,
  octets, owner, parsePublicKeyLine, type KeyRecord,
} from './core';
import { suffixList } from './domain-age';
import { registrableDomain } from './rdap';
import type { ClassifiedDns } from './doh';
import type { HttpsCheck } from './network';
import { checkWitnesses, type Assessment } from './witness';

export type Kind = 'verified' | 'invalid' | 'other' | 'warn';
export interface Finding { kind: Kind; summary: string; extras?: HTMLElement[] }
export interface Verdict { badge: string; kind: Kind; summary: string; retired?: boolean }

export function dnsZones(domain: string) {
  const root = registrableDomain(domain, suffixList()).registrable ?? domain;
  const labels = domain.split('.');
  const size = root.split('.').length;
  return Array.from({ length: labels.length - size + 1 }, (_, i) => labels.slice(-size - i).join('.'));
}

/** Suggests the short Name/Host most DNS consoles expect. */
export function suggestedDnsHost(domain: string, selector: string, selectedZone?: string): { shortHost: string; fullHost: string; hint: string } {
  const cleanDomain = domain.trim().toLowerCase().replace(/\.+$/, '');
  const cleanSelector = selector.trim().toLowerCase();
  const fullHost = owner(cleanDomain, cleanSelector);
  const parts = cleanDomain.split('.');
  const zones = dnsZones(cleanDomain);
  const zone = selectedZone && zones.includes(selectedZone) ? selectedZone : zones[0];
  const rootLabelCount = zone.split('.').length;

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
export function checkPublicKeyFile(body: Uint8Array, key: KeyRecord, domain: string, selector: string): Finding {
  const warn = (reason: string): Finding => ({ kind: 'warn', summary: `Optional .pub key file ${reason}. Verifiers never use .pub.` });
  if (body.length > MAX_PUB_FILE) return warn('exceeds the size limit');
  try {
    const file = parsePublicKeyLine(octets(body).replace(/\n$/, ''));
    if (file.domain !== domain) return warn('domain mismatch');
    if (file.selector !== selector) return warn('selector mismatch');
    if (file.algorithm !== key.algorithm) return warn('algorithm mismatch');
    if (file.fingerprint !== key.fingerprint) return warn('does not match ph in the DNS record (its SHA-512 differs): it is a different key');
  } catch (error) {
    if (error instanceof FormatError) return warn(`is malformed: ${error.message}`);
    throw error;
  }
  const spec = algorithmSpec(key.algorithm);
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
  const [selector, domain] = dns.diag.owner.split('._sdpp.');
  return checkPublicKeyFile(pub.body, dns.key, domain, selector);
}

export function witnessFileWarning(file: HttpsCheck) {
  return file.redirectedTo || file.body?.at(-2) === 13
    ? 'For witnesses, avoid redirects and use only an optional final LF.' : '';
}

export function retirement(key: KeyRecord, now = Math.floor(Date.now() / 1000)) {
  if (key.notAfter == null) return;
  const cutoff = new Date(key.notAfter * 1000).toISOString().replace('.000Z', 'Z');
  const retired = key.notAfter < now;
  const message = retired ? `This key retired at ${cutoff}. Use a new key and selector for new signatures.`
    : `Scheduled retirement: ${cutoff}. Switch to a new key and selector before the cutoff.`;
  return { retired, summary: `${message} Signatures under this key need a trusted timestamp proving they existed by the cutoff, including its uncertainty.` };
}

/** Publisher readiness is stricter than a reader's live DNS result. */
export function verdict(
  dns: ClassifiedDns,
  https: HttpsCheck | undefined,
  pub: Finding,
  domain: string,
  selector: string,
  ownerName: string,
  record?: Assessment,
): Verdict {
  const { diag, key, dnsError } = dns;
  const notReady = (summary: string): Verdict => ({ badge: 'Not ready', kind: 'invalid', summary });
  if (diag.problem) return notReady(diag.problem);
  if (diag.state === 'indeterminate') {
    return notReady(`The DNSSEC state of ${ownerName} could not be established. Verifiers stop here and report Unable to verify, without contacting your server (not even for a revocation). Fix DNSSEC validation first.`);
  }
  if (!key) return notReady(diag.rcode === 'NXDOMAIN' ? `No DNS TXT record exists at ${ownerName}.` : `${dnsError ?? 'No SDPP key record'} at ${ownerName}.`);
  if (key.revoked) {
    if (diag.state === 'secure') {
      return { badge: 'Revoked (DNSSEC)', kind: 'invalid', summary: `Selector "${selector}" is revoked, authenticated by DNSSEC. Every signature under it is reported as Revoked.` };
    }
    return {
      badge: 'Revoked (DNS)', kind: 'invalid',
      summary: `DNS revokes selector "${selector}". Update the original hash-named file using the saved fingerprint. Captures cannot undo revocation.`,
    };
  }
  if (!algorithmSpec(key.algorithm)) return notReady(`The key record names an unregistered algorithm (a=${key.algorithm}).`);
  if (diag.state === 'insecure' && new Set(diag.resolvers).size < 3) return notReady('Fewer than three independent DNS answers.');
  const cutoff = retirement(key);
  if (cutoff?.retired) return { badge: 'Retired', kind: 'warn', summary: cutoff.summary, retired: true };
  const pubWarning = pub.kind === 'warn' && !pub.summary.startsWith('Optional .pub key file not available:')
    ? ` Warning: ${pub.summary}`
    : '';
  const retiredNote = cutoff ? ` ${cutoff.summary}` : '';
  if (diag.state === 'secure') {
    return { badge: 'Ready (DNSSEC)', kind: 'verified', summary: `${domain} (selector "${selector}") has an authenticated ${algorithmLabel(key.algorithm)} key record. No HTTPS file is required.${retiredNote}${pubWarning}` };
  }
  if (record?.conflict != null) return notReady(publicRecordFinding(record).summary);
  const httpsUrl = httpsKeyUrl(domain, selector, key.fingerprint);
  const httpsMatches = !!https?.ok && !!https.body && httpsLineMatches(https.body, httpsRecordLine(domain, selector, key.line));
  const agreement = `${diag.resolvers!.join(', ')} agree on the key record for ${domain}.`;
  const pending: string[] = [];
  if (!https) pending.push('Check the live website files.');
  else if (!httpsMatches) pending.push(`For witnesses, serve the labeled record at ${httpsUrl} without redirects.`);
  else {
    const warning = witnessFileWarning(https);
    if (warning) pending.push(warning);
  }
  if (record?.onRecordSince == null) pending.push('Confirm a matching witness capture.');
  if (pending.length) {
    return { badge: 'Setup incomplete', kind: 'warn', summary: `${agreement} ${pending.join(' ')}${retiredNote}${pubWarning}` };
  }
  return { badge: 'Ready (DNS + public record)', kind: 'verified',
    summary: `${agreement} The website record and a witness capture match DNS.${retiredNote}${pubWarning}` };
}

export function checkPublicRecord(domain: string, selector: string, line: string) {
  return checkWitnesses(domain, selector, line, [], { browser: true, witnesses: ['ia', 'arquivo'], refresh: true });
}

export function publicRecordFinding(result: Assessment) {
  const date = (at: number) => new Date(at * 1000).toISOString();
  const details = result.witnesses.map(w => {
    const dates = w.observations.map(o => `${date(o.at)} ${o.match ? 'matches' : 'differs'}`);
    return `${w.id === 'perma' ? 'Perma.cc' : w.id}: ${[...dates, w.note].filter(Boolean).join('; ')}`;
  });
  if (result.relayed) details.unshift('Archive results via the SDPP relay, not direct archive checks.');
  if (result.conflict != null) {
    return { details, summary: `Newest capture differs at ${date(result.conflict)}. Check publication and save again.` };
  }
  if (result.onRecordSince != null) {
    return { details, summary: `On record since ${date(result.onRecordSince)}.${result.recent
      ? ` Readers also see a new-key warning until that copy is ${result.threshold / 86400} days old.` : ''}` };
  }
  return { details, summary: result.relayed ? 'No usable capture. Check the archive results or try again later.'
    : 'No usable capture. This browser can compare Arquivo.pt replays, not Wayback dates alone. Try sdpp witness status for Wayback.' };
}
