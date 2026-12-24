import { punycode, uts46map } from 'idn-hostname';
import { FormatError, owner, type Report, type Status } from './core';

/** User input only. Received record fields must go directly through owner(). */
export function inputDomain(input: string) {
  const text = input.trim().replace(/[\u3002\uff0e\uff61]/g, '.').replace(/\.$/, '');
  if (!text || text.length > 1024 || /[^\p{L}\p{M}\p{N}\p{Cf}.\-\u00b7\u0375\u05f3\u05f4\u30fb]/u.test(text)) {
    throw new FormatError('Enter a domain name, not a URL or email address.');
  }
  try {
    const domain = text.split('.').map(label => punycode.toASCII(uts46map(label).normalize('NFC'))).join('.');
    owner(domain, 'a');
    return domain;
  } catch (error) {
    if (error instanceof RangeError || error instanceof SyntaxError) throw new FormatError('Invalid international domain');
    throw error;
  }
}

/** The DNS name a key signs for, with the Unicode form of an international domain. */
export const signerName = (domain: string, selector: string) => `${selector}._sdpp.${displayDomain(domain)}`;

export function displayDomain(domain: string) {
  if (!domain.split('.').some(label => label.startsWith('xn--'))) return domain;
  const unicode = punycode.toUnicode(domain);
  const mixed = unicode.split('.').some(label =>
    [/\p{Script=Latin}/u, /\p{Script=Cyrillic}/u, /\p{Script=Greek}/u, /\p{Script=Arabic}/u, /\p{Script=Hebrew}/u]
      .filter(script => script.test(label)).length > 1);
  return `${domain} (\u2068${unicode}\u2069)${mixed ? ' - mixed scripts; check the ASCII spelling' : ''}`;
}

/** Advisory comparison only; never replace a canonical label during authorization. */
export function resembles(a: string, b: string) {
  if (a === b) return false;
  const key = (s: string) => punycode.toUnicode(s).replace(/[0\u043e\u03bf]/gu, 'o')
    .replace(/[1\u0456\u04cf]/gu, 'l').replace(/\u0430/gu, 'a').replace(/\u0435/gu, 'e')
    .replace(/\u0440/gu, 'p').replace(/\u0441/gu, 'c').replace(/\u0445/gu, 'x');
  const left = key(a), right = key(b);
  if (left === right || left.slice(0, left.lastIndexOf('.')) === right.slice(0, right.lastIndexOf('.'))) return true;
  if (Math.abs(left.length - right.length) > 1) return false;
  let i = 0;
  while (i < left.length && left[i] === right[i]) i++;
  if (left.length !== right.length) {
    const [long, short] = left.length > right.length ? [left, right] : [right, left];
    return long.slice(i + 1) === short.slice(i);
  }
  return left.slice(i + 1) === right.slice(i + 1) ||
    (left[i] === right[i + 1] && left[i + 1] === right[i] && left.slice(i + 2) === right.slice(i + 2));
}

export function humanState(status: Status) {
  switch (status) {
    case 'Verified (DNSSEC)': case 'Verified (DNS + HTTPS)':
    case 'Verified (DNS, 3 resolvers)': case 'Verified (DNS + public record)': return 'Verified';
    case 'Revoked': case 'Invalid': return 'Not verified';
    case 'Unable to verify': return 'Could not check';
    case 'Unsigned': return 'No signature';
  }
}

export function summarize(report: Pick<Report, 'records'>, expected?: string) {
  const domain = expected === undefined ? undefined : inputDomain(expected);
  const groups = new Map<string | null, number[]>();
  const verified = new Set<string>();
  const states = report.records.map((row, i) => {
    if (!groups.has(row.domain)) groups.set(row.domain, []);
    groups.get(row.domain)!.push(i);
    const state = humanState(row.status);
    if (state === 'Verified' && row.domain) verified.add(row.domain);
    return state;
  });
  const priority = (indices: number[]) => Math.min(...indices.map(i => {
    const status = report.records[i].status;
    return states[i] === 'Verified' ? 0 : status === 'Revoked' ? 1 : status === 'Invalid' ? 2 : 3;
  }));
  const domains = Array.from(groups, ([domain, records]) => ({ domain, records }));
  domains.sort((a, b) => priority(a.records) - priority(b.records));
  return {
    states, domains, mixedResults: new Set(report.records.map(row => row.status)).size > 1,
    allRecordsVerified: states.length > 0 && states.every(state => state === 'Verified'),
    expectedDomainPresent: domain === undefined ? null : groups.has(domain),
    expectedDomainVerified: domain === undefined ? null : verified.has(domain),
  };
}
