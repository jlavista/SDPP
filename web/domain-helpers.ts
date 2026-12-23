import {
  algorithmLabel, algorithmSpec, fingerprint, from64, httpsKeyUrl, httpsLineMatches, octets, owner, type KeyRecord,
} from './core';
import { suffixList } from './domain-age';
import { registrableDomain } from './rdap';
import type { ClassifiedDns } from './doh';
import type { HistoryLookup } from './history-ui';
import { compareHistoryDns } from './keyhistory';
import type { HttpsCheck } from './network';
import { checkWitnesses, type Assessment } from './witness';

export type Kind = 'verified' | 'invalid' | 'other' | 'warn';
export interface Finding { kind: Kind; summary: string; extras?: HTMLElement[] }
export interface Verdict { badge: string; kind: Kind; summary: string }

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

export function witnessFileWarning(file: HttpsCheck) {
  return file.redirectedTo || file.body?.at(-2) === 13
    ? 'For witnesses, avoid redirects and use only an optional final LF.' : '';
}

export function publicationHistory(lookup: HistoryLookup, selector: string, line: string): Finding {
  const { report } = lookup;
  if (!report) return { kind: 'warn', summary: `Key history unavailable: ${lookup.unavailable}` };
  if (report.error) return { kind: 'invalid', summary: `Invalid key history: ${report.error.text}` };
  const difference = compareHistoryDns(report, new Map([[selector, line]])).find(f => f.selector === selector);
  if (difference) return { kind: 'invalid', summary: difference.text };
  return { kind: 'verified', summary: `The signed key history matches DNS for ${selector}.` };
}

/** Publisher readiness is stricter than a reader's live DNS result. */
export function verdict(
  dns: ClassifiedDns,
  https: HttpsCheck | undefined,
  pub: Finding,
  domain: string,
  selector: string,
  ownerName: string,
  history?: Finding,
  record?: Assessment,
): Verdict {
  const { diag, key, dnsError } = dns;
  const httpsUrl = httpsKeyUrl(domain, selector);
  const notReady = (summary: string): Verdict => ({ badge: 'Not ready', kind: 'invalid', summary });
  if (diag.problem) return notReady(`${diag.problem}. Three independent operators must agree before checking witnesses.`);
  if (diag.state === 'indeterminate') {
    return notReady(`The DNSSEC state of ${ownerName} could not be established. Verifiers stop here and report Unable to verify, without contacting your server (not even for a revocation). Fix DNSSEC validation first.`);
  }
  if (!key) return notReady(diag.rcode === 'NXDOMAIN' ? `No DNS TXT record exists at ${ownerName}.` : `${dnsError ?? 'No SDPP key record'} at ${ownerName}.`);
  const httpsMatches = !!https?.ok && !!https.body && httpsLineMatches(https.body, key.line);
  if (key.revoked) {
    if (diag.state === 'secure') {
      return { badge: 'Revoked (DNSSEC)', kind: 'invalid', summary: `Selector "${selector}" is revoked, authenticated by DNSSEC. Every signature under it is reported as Revoked.` };
    }
    return {
      badge: 'Revoked (DNS)', kind: 'invalid',
      summary: `DNS revokes selector "${selector}". ${httpsMatches ? 'The website copy agrees.' : `Update any copy at ${httpsUrl}.`} Captures cannot undo revocation.`,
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
  if (new Set(diag.resolvers).size < 3) return notReady('Fewer than three independent DNS answers.');
  if (record?.conflict != null) return notReady(publicRecordFinding(record).summary);
  const agreement = `${diag.resolvers!.join(', ')} agree on the key record for ${domain}.`;
  const pending: string[] = [];
  if (!https) pending.push('Check the live website files.');
  else if (!httpsMatches) pending.push(`For witnesses, serve the same line at ${httpsUrl} without redirects.`);
  else {
    const warning = witnessFileWarning(https);
    if (warning) pending.push(warning);
  }
  if (!history) pending.push('Check the signed key history.');
  else if (history.kind !== 'verified') pending.push('Publish a valid signed key history matching this record.');
  if (record?.firstSeen == null) pending.push('Confirm a matching witness capture.');
  if (pending.length) {
    return { badge: 'Setup incomplete', kind: 'warn', summary: `${agreement} ${pending.join(' ')}${retiredNote}${pubWarning}` };
  }
  return { badge: record?.onRecordSince != null ? 'Ready (DNS + public record)' : 'Ready (DNS + witness)', kind: 'verified',
    summary: `${agreement} The website record, signed key history and a witness capture match.${retiredNote}${pubWarning}` };
}

export function checkPublicRecord(domain: string, selector: string, line: string) {
  return checkWitnesses(domain, selector, line, [], { browser: true, witnesses: ['ia', 'arquivo'], refresh: true });
}

export function publicRecordFinding(result: Assessment) {
  const date = (at: number) => new Date(at * 1000).toISOString();
  const details = result.witnesses.map(w => {
    const dates = w.observations.map(o => `${date(o.at)} ${o.match ? 'matches' : 'differs'}`);
    return `${w.id}: ${[...dates, w.note].filter(Boolean).join('; ')}`;
  });
  if (result.conflict != null) {
    return { details, summary: `Newest capture differs at ${date(result.conflict)}. Check publication and save again.` };
  }
  if (result.onRecordSince != null) {
    return { details, summary: `On record since ${date(result.onRecordSince)}.` };
  }
  const summary = result.firstSeen != null
    ? `Key first seen ${date(result.firstSeen)}. This meets the witness requirement for setup. The default reader threshold is 30 days.`
    : 'No usable capture. This browser can compare Arquivo.pt replays, not Wayback dates alone. Try sdpp witness status for Wayback.';
  return { details, summary };
}
