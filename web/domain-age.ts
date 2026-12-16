// The domain age in the browser: when each signing domain's registrable domain was registered, from its registry's
// RDAP service (web/rdap.ts). Loaded on demand: it bundles the Public Suffix List, the same file as
// python/sdpp/public_suffix_list.dat. Informational: it never changes a verification result.
import suffixListText from '../python/sdpp/public_suffix_list.dat?raw';
import { fetchPublicUrl } from './network';
import { BOOTSTRAP_URL, checkRegistration, parseSuffixList, type Registration, type SuffixList } from './rdap';

let suffixes: SuffixList | null = null;

/** The bundled Public Suffix List, parsed once. */
export const suffixList = (): SuffixList => (suffixes ??= parseSuffixList(suffixListText));

/** A GET of a public HTTPS URL with the given Accept header, at most `limit` octets (as fetchPublicUrl). */
export type RdapFetch = (url: string, limit: number, accept: string) => Promise<Uint8Array>;

/**
 * The registration of each domain, looked up once per domain. IANA's bootstrap registry and each RDAP response are
 * fetched at most once per call.
 */
export async function checkRegistrations(domains: Iterable<string>, now: number,
  fetch: RdapFetch = fetchPublicUrl): Promise<Map<string, Registration>> {
  const fetched = new Map<string, Promise<Uint8Array>>();
  const once = (url: string, limit: number) => {
    let body = fetched.get(url);
    if (body === undefined) {
      body = fetch(url, limit, url === BOOTSTRAP_URL ? 'application/json' : 'application/rdap+json');
      fetched.set(url, body);
    }
    return body;
  };
  const unique = [...new Set(domains)];
  const found = await Promise.all(unique.map(domain => checkRegistration(domain, once, now, suffixList())));
  return new Map(unique.map((domain, i) => [domain, found[i]]));
}
