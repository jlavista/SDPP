// When the signing domain was registered, from RDAP (draft-lavista-sdpp-00, "Lookalike domains"): a port of
// python/sdpp/rdap.py. A lookalike of a well-known domain is usually registered shortly before it is used. A verifier
// can show when the registrable domain of the signer (its public suffix in the ICANN section of the Public Suffix List,
// plus one label) was registered, as the domain's registry reports it over RDAP (RFC 9083), found through IANA's RDAP
// bootstrap registry (RFC 9224). Under a shared suffix such as github.io the registration belongs to the suffix's
// operator and says nothing about the signer, so none is shown. The date is informational: it never changes a
// verification result. Pure: the caller supplies the fetch and the Public Suffix List (web/domain-age.ts).

export const BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
export const MAX_BOOTSTRAP = 1 << 20;
export const MAX_RESPONSE = 1 << 20;
/** 1985-01-01T00:00:00Z; the first .com names were registered in March 1985. */
export const EARLIEST = 473385600;
export const FUTURE_SLACK = 86400;
export const RECENT_DAYS = 30;

export const RECENT_FINDING = `registered less than ${RECENT_DAYS} days ago; make sure this is the domain you expect`;
export const EARLIER_FINDING = 'the key history was on public record before this registration; it may belong to an ' +
  'earlier holder of the domain or have been prepared in advance';

const RFC3339 = /^([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?(?:[Zz]|([+-])([0-9]{2}):([0-9]{2}))$/;
const MARKER = /^\/\/ ===(BEGIN|END) (ICANN|PRIVATE) DOMAINS===$/;
/** The line boundaries of Python's str.splitlines. */
const LINE_BREAK = /\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/;
/** Python's str.isspace characters. */
const SPACE = '\\t\\n\\v\\f\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
const RULE = new RegExp(`^[^${SPACE}]*`);
const IS_SPACE = new RegExp(`^[${SPACE}]$`);

/** An RDAP bootstrap registry or response that cannot be used. */
export class RdapError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RdapError';
  }
}

/** Public suffix rules with A-labels: a wildcard rule `*.x` is kept as x and an exception rule `!x` as x. */
export interface Rules {
  readonly normal: ReadonlySet<string>;
  readonly wildcard: ReadonlySet<string>;
  readonly exception: ReadonlySet<string>;
}

/** The Public Suffix List: the rules of its ICANN section and of both sections, and its VERSION comment. */
export interface SuffixList {
  readonly icann: Rules;
  readonly all: Rules;
  readonly version: string | null;
}

/**
 * The registration of `domain`'s registrable domain: `found` (registered at `registered`, from the RDAP URL `source`),
 * `not-applicable` (the domain is a public suffix or under a shared one) or `unavailable`, with the reason for the last
 * two.
 */
export interface Registration {
  readonly domain: string;
  readonly status: 'found' | 'not-applicable' | 'unavailable';
  readonly registrable: string | null;
  readonly registered: number | null;
  readonly source: string | null;
  readonly reason: string | null;
}

/** An HTTPS GET of at most `limit` octets that resolves to the body, or rejects. */
export type Fetch = (url: string, limit: number) => Promise<Uint8Array>;

const reasonOf = (error: unknown) => (error instanceof Error ? error.message || error.name : String(error));

const isSpace = (ch: string) => IS_SPACE.test(ch);

function rstrip(value: string): string {
  let end = value.length;
  while (end > 0 && isSpace(value[end - 1])) end--;
  return value.slice(0, end);
}

function strip(value: string): string {
  let start = 0;
  while (start < value.length && isSpace(value[start])) start++;
  return rstrip(value.slice(start));
}

// --- Labels --------------------------------------------------------------------------------------------------------

function digit(d: number): string {
  return String.fromCharCode(d < 26 ? 97 + d : 22 + d);
}

function adapt(delta: number, points: number, first: boolean): number {
  let d = Math.floor(delta / (first ? 700 : 2));
  d += Math.floor(d / points);
  let k = 0;
  while (d > 455) {
    d = Math.floor(d / 35);
    k += 36;
  }
  return k + Math.floor((36 * d) / (d + 38));
}

/** RFC 3492 Punycode of `input`'s code points, as Python's punycode codec encodes them. */
export function punycode(input: string): string {
  const points = Array.from(input, ch => ch.codePointAt(0)!);
  let output = '';
  for (const cp of points) if (cp < 0x80) output += String.fromCharCode(cp);
  const basic = output.length;
  if (basic) output += '-';
  let n = 0x80;
  let delta = 0;
  let bias = 72;
  for (let h = basic; h < points.length;) {
    let m = Infinity;
    for (const cp of points) if (cp >= n && cp < m) m = cp;
    delta += (m - n) * (h + 1);
    n = m;
    for (const cp of points) {
      if (cp < n) delta++;
      if (cp !== n) continue;
      let q = delta;
      for (let k = 36; ; k += 36) {
        const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
        if (q < t) break;
        output += digit(t + ((q - t) % (36 - t)));
        q = Math.floor((q - t) / (36 - t));
      }
      output += digit(q);
      bias = adapt(delta, h + 1, h === basic);
      delta = 0;
      h++;
    }
    delta++;
    n++;
  }
  return output;
}

const aLabel = (label: string) => (/^[\x00-\x7f]*$/.test(label) ? label : `xn--${punycode(label)}`);

const lowerAscii = (value: string) => value.replace(/[A-Z]/g, ch => String.fromCharCode(ch.charCodeAt(0) + 32));

const withoutDot = (value: string) => (value.endsWith('.') ? value.slice(0, -1) : value);

/** A domain's labels: A-Z lowercased, one trailing dot removed, and each non-ASCII label as its A-label. */
export function labels(domain: string): string[] {
  return withoutDot(lowerAscii(domain)).split('.').map(aLabel);
}

// --- The Public Suffix List ----------------------------------------------------------------------------------------

/**
 * Parses the Public Suffix List: each line is read up to its first whitespace, lines starting with // are comments,
 * and the ===BEGIN/END ICANN|PRIVATE DOMAINS=== comments delimit the two sections.
 */
export function parseSuffixList(data: Uint8Array | string): SuffixList {
  const text = typeof data === 'string' ? data : new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data);
  const empty = () => ({ normal: new Set<string>(), wildcard: new Set<string>(), exception: new Set<string>() });
  const sections = { ICANN: empty(), PRIVATE: empty() };
  let section: 'ICANN' | 'PRIVATE' | null = null;
  let version: string | null = null;
  for (const line of text.split(LINE_BREAK)) {
    if (line.startsWith('//')) {
      const marker = MARKER.exec(rstrip(line));
      if (marker) section = marker[1] === 'BEGIN' ? (marker[2] as 'ICANN' | 'PRIVATE') : null;
      else if (line.startsWith('// VERSION: ') && version === null) version = strip(line.slice('// VERSION: '.length));
      continue;
    }
    let rule = RULE.exec(line)![0];
    if (!rule || section === null) continue;
    const rules = sections[section];
    let target = rules.normal;
    if (rule.startsWith('!')) {
      target = rules.exception;
      rule = rule.slice(1);
    } else if (rule.startsWith('*.')) {
      target = rules.wildcard;
      rule = rule.slice(2);
    }
    target.add(labels(rule).join('.'));
  }
  const union = (a: ReadonlySet<string>, b: ReadonlySet<string>) => new Set([...a, ...b]);
  const { ICANN: icann, PRIVATE: shared } = sections;
  return {
    icann,
    all: {
      normal: union(icann.normal, shared.normal),
      wildcard: union(icann.wildcard, shared.wildcard),
      exception: union(icann.exception, shared.exception),
    },
    version,
  };
}

/** The number of labels of the public suffix under `rules`, and whether a wildcard rule gave it. */
function suffix(parts: readonly string[], rules: Rules): [number, boolean] {
  const n = parts.length;
  for (let i = 0; i < n; i++) if (rules.exception.has(parts.slice(i).join('.'))) return [n - i - 1, false];
  for (let i = 0; i < n; i++) {
    if (rules.normal.has(parts.slice(i).join('.'))) return [n - i, false];
    if (i + 1 < n && rules.wildcard.has(parts.slice(i + 1).join('.'))) return [n - i, true];
  }
  return [1, false];
}

/**
 * The registrable domain of `domain` (its ICANN public suffix plus one label), or the reason there is none: the domain
 * is itself a public suffix, or it is under a shared suffix of the list's private section (where the suffix's own name,
 * such as github.io, still has the registration of its ICANN registrable domain).
 */
export function registrableDomain(domain: string, suffixes: SuffixList):
  { readonly registrable: string; readonly reason: null } | { readonly registrable: null; readonly reason: string } {
  const parts = labels(domain);
  const n = parts.length;
  const [icann] = suffix(parts, suffixes.icann);
  if (icann >= n) return { registrable: null, reason: `${domain} is a public suffix` };
  const [shared, wildcard] = suffix(parts, suffixes.all);
  if (shared > icann && (n > shared || wildcard)) {
    const tail = n > shared ? parts.slice(-shared) : parts.slice(1);
    return { registrable: null, reason: `${domain} is under the shared suffix ${tail.join('.')}` };
  }
  return { registrable: parts.slice(-icann - 1).join('.'), reason: null };
}

// --- RDAP ----------------------------------------------------------------------------------------------------------

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const own = (value: Record<string, unknown>, key: string): unknown => (Object.hasOwn(value, key) ? value[key] : undefined);

function json(data: Uint8Array, what: string): unknown {
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data));
  } catch {
    throw new RdapError(`The ${what} is not JSON`);
  }
}

/**
 * The RDAP base URL for `domain` in IANA's DNS bootstrap registry (RFC 9224): the first HTTPS URL of the service with
 * the longest entry that `domain` ends with, with a trailing slash.
 */
export function rdapBase(bootstrap: Uint8Array, domain: string): string {
  const data = json(bootstrap, 'RDAP bootstrap registry');
  const services = isObject(data) ? own(data, 'services') : undefined;
  if (!Array.isArray(services)) throw new RdapError('The RDAP bootstrap registry has no services');
  const want = labels(domain);
  let best = 0;
  let base: string | null = null;
  for (const service of services) {
    if (!(Array.isArray(service) && service.length >= 2 && Array.isArray(service[0]) && Array.isArray(service[1]))) {
      continue;
    }
    const urls = (service[1] as unknown[])
      .filter((url): url is string => typeof url === 'string' && url.slice(0, 8).toLowerCase() === 'https://');
    if (!urls.length) continue;
    for (const entry of service[0] as unknown[]) {
      const have = typeof entry === 'string' && entry ? labels(entry) : [];
      const tail = want.slice(want.length - have.length);
      if (best < have.length && have.length <= want.length && have.every((label, i) => label === tail[i])) {
        best = have.length;
        base = urls[0];
      }
    }
  }
  if (base === null) throw new RdapError(`No RDAP service for .${want[want.length - 1]}`);
  return base.endsWith('/') ? base : `${base}/`;
}

function daysFromCivil(year: number, month: number, day: number): number {
  const y = month <= 2 ? year - 1 : year;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (month + (month > 2 ? -3 : 9)) + 2) / 5) + day - 1;
  return era * 146097 + yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy - 719468;
}

/** An RFC 3339 date-time as seconds since 1970 (fractions truncated, a leap second counted as :59), or null. */
export function parseRfc3339(value: unknown): number | null {
  const match = typeof value === 'string' ? RFC3339.exec(value) : null;
  if (match === null) return null;
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  if (month < 1 || month > 12 || day < 1 || day > [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1] ||
    hour > 23 || minute > 59 || second > 60) {
    return null;
  }
  let offset = 0;
  if (match[7]) {
    const offsetHour = Number(match[8]);
    const offsetMinute = Number(match[9]);
    if (offsetHour > 23 || offsetMinute > 59) return null;
    offset = (offsetHour * 3600 + offsetMinute * 60) * (match[7] === '+' ? 1 : -1);
  }
  return daysFromCivil(year, month, day) * 86400 + hour * 3600 + minute * 60 + Math.min(second, 59) - offset;
}

/**
 * The registration time of `domain` in an RDAP domain object (RFC 9083): its first event with eventAction
 * "registration". The object must be for `domain` and the date between 1985 and a day from `now`.
 */
export function registrationTime(response: Uint8Array, domain: string, now: number): number {
  const data = json(response, 'RDAP response');
  if (!isObject(data) || own(data, 'objectClassName') !== 'domain') {
    throw new RdapError('The RDAP response is not a domain object');
  }
  const name = own(data, 'ldhName');
  if (typeof name !== 'string' || withoutDot(lowerAscii(name)) !== domain) {
    throw new RdapError('The RDAP response is for another domain');
  }
  const events = own(data, 'events');
  const event = Array.isArray(events)
    ? (events as unknown[]).find((e): e is Record<string, unknown> => isObject(e) && own(e, 'eventAction') === 'registration')
    : undefined;
  if (event === undefined) throw new RdapError('The RDAP response has no registration date');
  const when = parseRfc3339(own(event, 'eventDate'));
  if (when === null) throw new RdapError('The RDAP registration date is not an RFC 3339 date-time');
  if (!(EARLIEST <= when && when <= now + FUTURE_SLACK)) throw new RdapError('The RDAP registration date is implausible');
  return when;
}

/**
 * Looks up when `domain`'s registrable domain was registered. `fetch(url, limit)` is called for BOOTSTRAP_URL and then
 * for the RDAP domain URL.
 */
export async function checkRegistration(domain: string, fetch: Fetch, now: number,
  suffixes: SuffixList): Promise<Registration> {
  const { registrable, reason } = registrableDomain(domain, suffixes);
  if (registrable === null) {
    return { domain, status: 'not-applicable', registrable: null, registered: null, source: null, reason };
  }
  let url: string | null = null;
  try {
    url = `${rdapBase(await fetch(BOOTSTRAP_URL, MAX_BOOTSTRAP), registrable)}domain/${registrable}`;
    const registered = registrationTime(await fetch(url, MAX_RESPONSE), registrable, now);
    return { domain, status: 'found', registrable, registered, source: url, reason: null };
  } catch (error) {
    return { domain, status: 'unavailable', registrable, registered: null, source: url, reason: reasonOf(error) };
  }
}

/** How long ago, in words, for an age in seconds: days up to two years, then whole years; null if negative. */
export function ageText(seconds: number): string | null {
  if (seconds < 0) return null;
  const days = Math.floor(seconds / 86400);
  if (days === 0) return 'less than a day ago';
  if (days === 1) return '1 day ago';
  if (days <= 730) return `${days} days ago`;
  return `${Math.floor((days * 4) / 1461)} years ago`;
}

/** Warnings about a found registration: it is recent, or the key history was on public record (at `logged`) before it. */
export function findings(registration: Registration, now: number, logged: number | null = null): string[] {
  if (registration.status !== 'found' || registration.registered === null) return [];
  const out: string[] = [];
  if (now - registration.registered < RECENT_DAYS * 86400) out.push(RECENT_FINDING);
  if (logged !== null && logged < registration.registered) out.push(EARLIER_FINDING);
  return out;
}
