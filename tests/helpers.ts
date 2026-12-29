// Shared fixtures and helpers for the Playwright suites (not a spec file itself).
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Locator, type Page } from '@playwright/test';
import { AUTHENTIC_DATA, decode, encode, RECURSION_AVAILABLE, type Packet, type SoaAnswer } from '@leichtgewicht/dns-packet';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { delimiter, resolve } from 'node:path';
import { httpsKeyUrl, httpsRecordLine, keyFileStem, parseKeyRecord } from '../web/core';
import vectors from '../fixtures/sdpp-test-vectors-02.json' with { type: 'json' };
import embedded from '../fixtures/sdpp-embedded-vectors-00.json' with { type: 'json' };

export { AUTHENTIC_DATA, decode, encode, RECURSION_AVAILABLE, type Packet };

/** The reference vector (ML-DSA-87, example.org/key1, detached) and the ML-DSA-65 vector (example.org/key2). */
export const ref = vectors.vectors[0];
export const other = vectors.vectors[1];
export const keyFiles = vectors.key_files;
/** A key file: PEM text behind a label, as every SDPP key generator writes it. */
export const labeled = (pem: string, domain = 'example.org', selector = 'key1') =>
  Buffer.from(`SDPP-Domain: ${domain}\nSDPP-Selector: ${selector}\n\n${pem}`);
/** The key file of the reference vector, for key1._sdpp.example.org. */
export const refKeyFile = labeled(ref.private_key_pem);
export const content = Buffer.from(ref.content_hex, 'hex');
export const ACAO = { 'Access-Control-Allow-Origin': '*' };
export const REVOKED_TXT = 'v=SDPP1; a=mldsa87; ph=';
export const relayUrl = 'https://sdpp-witness.ialavista.workers.dev/v2/witnesses';

export const relayRequest = (domain: string, selector: string, ph: string) =>
  `${relayUrl}?${new URLSearchParams({ domain, selector, ph })}`;

function captureBody(domain: string, selector: string, record: string) {
  const key = parseKeyRecord(record);
  const vector = vectors.vectors.find(v => v.key_fingerprint_base64 === key?.fingerprint);
  return httpsRecordLine(domain, selector, record, vector && Buffer.from(vector.public_key_base64, 'base64')) + '\n';
}

export function archiveReply(domain: string, selector: string, record?: string, capturedAt = '2026-01-01T00:00:00.000Z',
  ph = (record && parseKeyRecord(record)?.fingerprint) || ref.key_fingerprint_base64) {
  const url = httpsKeyUrl(domain, selector, ph);
  const stamp = capturedAt.slice(0, 19).replace(/\D/g, '');
  const records = record ? [captureBody(domain, selector, record)] : [];
  const captures = record ? [{ capturedAt, originalUrl: url, originalStatus: 200, recordIndex: 0,
    replayUrl: `https://web.archive.org/web/${stamp}id_/${url}` }] : [];
  return { domain, selector, ph, url, relayed: true, records, witnesses: [
    { id: 'ia', status: record ? 'ok' : 'not_found', captures, links: [] },
    { id: 'arquivo', status: 'not_found', captures: [], links: [] },
    { id: 'perma', status: 'metadata_only', captures: [], links: [{ url: 'https://perma.cc/AB12-CD34', createdAt: capturedAt }] },
  ] };
}

export function permaReply(domain: string, selector: string, record: string, capturedAt: string, createdAt = capturedAt,
  ph = parseKeyRecord(record)?.fingerprint, body = captureBody(domain, selector, record)) {
  const reply = archiveReply(domain, selector, undefined, createdAt, ph);
  const listing = reply.witnesses[2];
  const capture = { originalUrl: reply.url, originalStatus: 200, capturedAt, recordIndex: 0,
    replayUrl: listing.links[0].url, source: 'perma-warc', userUpload: false };
  const perma = { ...listing, status: 'ok', captures: [capture] };
  return { ...reply, records: [body], witnesses: [reply.witnesses[0], reply.witnesses[1], perma] as const };
}

export interface EmbeddedPositive {
  id: string; binding: string; filename: string; content_sha512_base64: string;
  records: string[]; unsigned_base64: string; signed_base64: string;
}
export interface EmbeddedNegative { id: string; binding: string; filename: string; signed_base64: string; expect: string }
export const embeddedPositives = embedded.cases.filter(c => 'records' in c) as unknown as EmbeddedPositive[];
export const embeddedNegatives = embedded.cases.filter(c => !('records' in c)) as unknown as EmbeddedNegative[];
/** The 16 single-record cases, one per binding. */
export const singleFormatCases = embeddedPositives.filter(c => c.id === c.binding);

export const FORMAT_LABEL: Record<string, string> = {
  png: 'PNG', jpeg: 'JPEG', webp: 'WebP', gif: 'GIF', pdf: 'PDF', mov: 'MOV', mp4: 'MP4', webm: 'WebM', mp3: 'MP3',
  docx: 'DOCX', xlsx: 'XLSX', pptx: 'PPTX', html: 'HTML', js: 'JavaScript', css: 'CSS', json: 'JSON',
};

export const sha512b64 = (data: Uint8Array) => createHash('sha512').update(data).digest('base64');

/** A field of a record line, such as `a`, `d`, `s` or `p`. */
export function recordField(record: string, name: string): string | undefined {
  return new RegExp(`(?:^|; )${name}=([^;\\n]*)`).exec(record)?.[1];
}

/** The key record (`v=SDPP1; a=...; ph=...`) that authorizes the key enclosed in a record line. */
export function keyLineFor(record: string): string {
  return `v=SDPP1; a=${recordField(record, 'a')}; ph=${sha512b64(Buffer.from(recordField(record, 'p')!, 'base64'))}`;
}

/** Skips (as fixme) a test whose site sample is not yet signed with a registered ML-DSA algorithm. */
export function requirePostQuantum(...sidecars: string[]) {
  const legacy = sidecars.filter(s => !/^mldsa(?:87|65)$/.test(recordField(s.split('\n')[0], 'a') ?? ''));
  test.fixme(legacy.length > 0, 'The site samples are not ML-DSA-signed yet; re-sign them with the sdpp.net pq1 key');
}

const PYTHON = process.env.SDPP_PYTHON ?? 'python';
const pythonEnv = () => ({
  ...process.env, PYTHONUTF8: '1',
  PYTHONPATH: [resolve('python'), resolve('python', 'tests')].join(delimiter),
});

/** Runs Python code with the reference library on the path; `input` is passed as JSON on stdin. */
export function python(code: string, input?: unknown): string {
  return execFileSync(PYTHON, ['-c', code], {
    encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, env: pythonEnv(),
    input: input === undefined ? undefined : JSON.stringify(input),
  });
}

export interface WireSample { content: string; record: string; txt: string; body: string; proofs: Record<string, [string, string]> }

/** A fresh Python-signed sample (example.org/key1, new key) and DNSSEC opt-out proofs. */
export function wireFixture(): WireSample {
  return JSON.parse(execFileSync(PYTHON, [resolve('python', 'tests', 'wire_fixture.py')], { encoding: 'utf8', env: pythonEnv() }));
}

export const soa = (name: string): SoaAnswer => ({ name, type: 'SOA', class: 'IN',
  data: { mname: `ns.${name}`, rname: `hostmaster.${name}`, serial: 1 } });

/** The DNS query of a DoH GET request, or undefined for any other request. */
export function dohQuery(url: URL): Packet | undefined {
  const dns = url.pathname.endsWith('/dns-query') ? url.searchParams.get('dns') : null;
  return dns ? decode(Buffer.from(dns, 'base64url')) : undefined;
}

export const dnsResponse = (query: Packet, flags: number = RECURSION_AVAILABLE): Packet =>
  ({ id: query.id, type: 'response', questions: query.questions, flags });

export function answerDns(route: HttpsRoute, response: Packet) {
  return route.fulfill({ contentType: 'application/dns-message', headers: ACAO, body: Buffer.from(encode(response)) });
}

/** The parts of Playwright's `Route` that the handlers use; `routeHttps` also provides them on Chromium. */
export interface HttpsRoute {
  request(): { url(): string; method(): string; headers(): Record<string, string>; postData(): string | null };
  abort(): Promise<void>;
  fulfill(response: { status?: number; contentType?: string; headers?: Record<string, string>; body?: string | Buffer }): Promise<void>;
}

/**
 * Routes every HTTPS request to `handler` and returns a function that stops routing. `page.route` sees only the first
 * request of a redirect (the browser then fetches the target from the real network), so on Chromium this uses the
 * DevTools Fetch domain, which also intercepts the request that follows a redirect.
 */
export async function routeHttps(page: Page, handler: (route: HttpsRoute) => unknown): Promise<() => Promise<void>> {
  if (page.context().browser()?.browserType().name() !== 'chromium') {
    await page.route(/^https:\/\//, route => handler(route));
    return () => page.unroute(/^https:\/\//);
  }
  const cdp = await page.context().newCDPSession(page);
  cdp.on('Fetch.requestPaused', ({ requestId, request }) => {
    const route: HttpsRoute = {
      request: () => ({
        url: () => request.url,
        method: () => request.method,
        headers: () => Object.fromEntries(Object.entries(request.headers).map(([name, value]) => [name.toLowerCase(), value])),
        postData: () => request.postData ?? null,
      }),
      abort: async () => { await cdp.send('Fetch.failRequest', { requestId, errorReason: 'Failed' }); },
      fulfill: async ({ status = 200, contentType, headers = {}, body = '' }) => {
        const all = contentType ? { ...headers, 'Content-Type': contentType } : headers;
        await cdp.send('Fetch.fulfillRequest', {
          requestId, responseCode: status, responseHeaders: Object.entries(all).map(([name, value]) => ({ name, value })),
          body: Buffer.from(body).toString('base64'),
        });
      },
    };
    void Promise.resolve(handler(route)).catch(() => undefined);
  });
  await cdp.send('Fetch.enable', { patterns: [{ urlPattern: 'https://*', requestStage: 'Request' }] });
  return async () => {
    await cdp.send('Fetch.disable');
    await cdp.detach();
  };
}

/** DNSSEC-authenticated answers: `state.txt` at key1._sdpp.example.org, nothing elsewhere. Records every lookup. */
export async function secureDns(page: Page, lookups: string[], state: { txt: string } = { txt: ref.dns_txt }) {
  await page.route(/^https:\/\//, async route => {
    const query = dohQuery(new URL(route.request().url()));
    if (!query) {
      lookups.push(`unexpected ${route.request().url()}`);
      return route.abort();
    }
    const { name, type } = query.questions![0];
    lookups.push(`${type} ${name}`);
    const response = dnsResponse(query, RECURSION_AVAILABLE | AUTHENTIC_DATA);
    if (type === 'TXT' && name === 'key1._sdpp.example.org') response.answers = [{ name, type, class: 'IN', data: [state.txt] }];
    await answerDns(route, response);
  });
}

/**
 * Simulate an unsigned zone with matching hash-addressed records. Use the published JSON unless given test keys.
 */
export async function sdppNetInsecure(page: Page, lines: Record<string, string>, unexpected: string[],
  pubs: Record<string, string> = {}) {
  const files = new Map<string, string>();
  for (const [s, line] of Object.entries(lines)) {
    const key = parseKeyRecord(line);
    if (!key?.fingerprint) continue;
    const stem = keyFileStem(key.fingerprint);
    const name = `${stem}.json`;
    files.set(name, pubs[s] ? httpsRecordLine('sdpp.net', s, line, Buffer.from(pubs[s], 'base64')) + '\n' :
      readFileSync(resolve('public', '.well-known', 'sdpp', name), 'utf8'));
  }
  await page.route(/^https:\/\//, async route => {
    const url = new URL(route.request().url());
    const selector = url.searchParams.get('selector');
    const ph = selector && lines[selector] && parseKeyRecord(lines[selector])?.fingerprint;
    if (selector && ph && url.href === relayRequest('sdpp.net', selector, ph)) {
      return route.fulfill({ contentType: 'application/json', headers: ACAO,
        body: JSON.stringify(archiveReply('sdpp.net', selector, undefined, undefined, ph)) });
    }
    // check-domain.html also looks up the domain age, starting at IANA's RDAP bootstrap registry (tests/signals.spec.ts).
    if (url.href === 'https://data.iana.org/rdap/dns.json') {
      return route.fulfill({ status: 404, contentType: 'text/plain', headers: ACAO, body: 'Not found' });
    }
    const file = /^https:\/\/sdpp\.net\/\.well-known\/sdpp\/([a-z2-7]{4}(?:-[a-z2-7]{4}){4}\.json)$/.exec(url.href);
    const body = file ? files.get(file[1]) : undefined;
    if (file && body !== undefined) {
      return route.fulfill({ status: 200, contentType: 'application/json', headers: ACAO, body });
    }
    if (file) return route.fulfill({ status: 404, contentType: 'text/plain', headers: ACAO, body: 'Not found' });
    const query = dohQuery(url);
    if (!query) {
      unexpected.push(url.href);
      return route.abort();
    }
    const { name, type } = query.questions![0];
    const owner = /^([a-z0-9-]+)\._sdpp\.sdpp\.net$/.exec(name);
    const response = dnsResponse(query);
    if (type === 'TXT' && owner && lines[owner[1]] !== undefined) {
      response.answers = [{ name, type, class: 'IN', data: [lines[owner[1]]] }];
    } else if (type === 'SOA' && owner) {
      response.authorities = [soa('sdpp.net')];
    } else if (type === 'DS' && name === 'sdpp.net') {
      response.flags! |= AUTHENTIC_DATA;
      response.authorities = [soa('net')];
    } else if (type === 'SOA' && name === 'sdpp.net') {
      response.answers = [soa('sdpp.net')];
    } else {
      unexpected.push(`${type} ${name}`);
      return route.abort();
    }
    await answerDns(route, response);
  });
}

export async function selectFiles(page: Page, data: Buffer = content, sidecar?: string | Buffer, name = 'file.txt') {
  await page.getByLabel('Content file', { exact: true }).setInputFiles({ name, mimeType: 'application/octet-stream', buffer: data });
  if (sidecar !== undefined) {
    await page.getByLabel('Detached signature').setInputFiles({
      name: `${name}.sdpp`, mimeType: 'application/octet-stream', buffer: Buffer.from(sidecar),
    });
  }
}
export const outcome = (page: Page) => page.locator('#file-result');
export const clickVerify = (page: Page) => page.getByRole('button', { name: 'Verify selected file' }).click();
export async function openAdvanced(page: Page) {
  const details = page.locator('#advanced-options');
  if ((await details.getAttribute('open')) === null) await details.locator('summary').click();
}

export const noOverflow = (page: Page) =>
  page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth);

/** The page as shown passes WCAG 2.2 AA (checked in Chromium, as in demo.spec.ts) and fits 320 px without overflow. */
export async function accessibleAt320(page: Page, browserName: string) {
  if (browserName === 'chromium') {
    const { violations } = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map(v => `${v.id} (${v.impact}) x${v.nodes.length}: ${v.nodes[0]?.target.join(' ')}`)).toEqual([]);
  }
  const size = page.viewportSize();
  await page.setViewportSize({ width: 320, height: 800 });
  expect(await noOverflow(page)).toBe(true);
  if (size) await page.setViewportSize(size);
}

/** Clicks a download link and returns the saved bytes (use only for text, key and PNG files). */
export async function downloadBytes(page: Page, link: Locator, expectedName?: string): Promise<Buffer> {
  const [file] = await Promise.all([page.waitForEvent('download'), link.click()]);
  if (expectedName !== undefined) expect(file.suggestedFilename()).toBe(expectedName);
  const path = await file.path();
  if (!path) throw new Error('Download failed');
  return readFileSync(path);
}

/** Records every Blob behind an object URL so that downloads can be read without writing them to disk. */
export async function captureBlobs(page: Page) {
  await page.addInitScript(() => {
    const createObjectURL = URL.createObjectURL.bind(URL);
    const blobs = new Map<string, Blob>();
    (window as unknown as { __sdppBlobs: Map<string, Blob> }).__sdppBlobs = blobs;
    URL.createObjectURL = (obj: Blob | MediaSource) => {
      const url = createObjectURL(obj);
      if (obj instanceof Blob) blobs.set(url, obj);
      return url;
    };
  });
}

/** The bytes behind a download link's object URL (requires `captureBlobs`). */
export async function readBlob(link: Locator): Promise<Buffer> {
  const b64 = await link.evaluate(async a => {
    const blob = (window as unknown as { __sdppBlobs: Map<string, Blob> }).__sdppBlobs.get((a as HTMLAnchorElement).href);
    if (!blob) throw new Error('Missing download blob');
    const bytes = new Uint8Array(await blob.arrayBuffer());
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(bin);
  });
  return Buffer.from(b64, 'base64');
}
