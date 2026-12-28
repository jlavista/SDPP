// Offline conformance checks over the shared fixtures (libraries/API.md, "Conformance"), run in the browser by
// developers.html#implementers. Every DNS and HTTPS answer is simulated; nothing leaves the page.
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import {
  archivalImprintInput, base64, digest, DiscoveryError, fingerprint, FormatError, from64, httpsKeyUrl, keyRecordLine, octets, owner, parse,
  httpsRecordLine, parseHttpsRecord, parseKeyRecord, publicKeyLine, publicKeyUrl, redirectAllowed, signingInput, splitLines, utf8, verify, verifySignature,
  type Algorithm, type Confirm, type DnssecState, type Resolver, type TimeEvidence,
} from './core';
import { liveResolver, readPacket, readTxt } from './doh';
import { assess, type Witness } from './witness';
import witnessCases from '../fixtures/sdpp-witness-cases-01.json';
import { detect, extract } from './embed';
import { ownerName, referenceVector, testVectors, timestampExample, type TimeEvidenceJson } from './fixtures';
import { KeyFileError, keyFileLabel, loadKeyFile, loadPrivateKey, publicKeyOf, type PrivateKey } from './keyfile';
import { signFile, signRecord } from './sign-core';
import { verifyInput } from './verify-input';

export interface Check { group: string; name: string; expected: string; actual: string; pass: boolean }

interface NegativeCase {
  id: string;
  description: string;
  content_base64: string;
  filename: string;
  sidecar_base64: string | null;
  generate?: { base_record: string; lines: number; tst_fill: number };
  dns?: Record<string, { state: string; txt: string[] }>;
  https?: Record<string, string | null>;
  algorithms: string[] | null;
  expect: string[];
  expect_reason_contains?: string;
  expect_key_lookups?: number;
}

interface KeyFileCase {
  id: string;
  description: string;
  file: string;
  passphrase: string | null;
  expect: 'load' | 'reject';
  domain?: string;
  selector?: string;
  encrypted?: boolean;
  algorithm?: string;
  seed_hex?: string;
  error_contains?: string;
}

interface AssuranceCase {
  id: string;
  description: string;
  dns_state: string;
  dns_txt: string[];
  https_body: string | null;
  content_hex?: string;
  expect: string;
  expect_reason_contains?: string;
  expect_key_lookups: number;
  expect_https_lookups: number;
}

interface RedirectCase { domain: string; selector: string; ph: string; status: number; location: string; expect: 'follow' | 'reject' }

interface EmbeddedCase {
  id: string;
  binding: string;
  filename: string;
  content_sha512_base64?: string;
  records?: string[];
  unsigned_base64?: string;
  signed_base64: string;
  expect?: string;
}

const fixtureFiles = import.meta.glob<unknown>(
  '../fixtures/sdpp-*-00.json',
  { eager: true, import: 'default' },
);
function fixtureFile<T>(name: string): T | undefined {
  return fixtureFiles[`../fixtures/${name}`] as T | undefined;
}

/** Builds a sidecar from a negative case's `generate` recipe. */
export function generatedSidecar(g: { base_record: string; lines: number; tst_fill: number }): Uint8Array {
  const line = g.tst_fill ? `${g.base_record}; tst=${'A'.repeat(g.tst_fill)}` : g.base_record;
  return utf8.encode(`${line}\n`.repeat(g.lines));
}

const short = (text: string) => (text.length > 120 ? `${text.slice(0, 80)}… (${text.length} characters)` : text);
const message = (error: unknown) => (error instanceof Error ? error.message : String(error));
const failDns = (): never => { throw new Error('Simulated DNS failure'); };
const noHttps: Confirm = async () => { throw new Error('No publisher HTTPS line in this simulation'); };
const secureResolver = (txt: string): Resolver => async () => ({ txt: [txt], state: 'secure' });
const statuses = (records: { status: string }[]) => records.map(r => r.status).join(', ');

function evidenceText(e: TimeEvidence | null | undefined, warningsByCount: boolean) {
  if (!e) return 'no time evidence';
  return `${e.status}; ${e.tokens} token(s); trusted ${e.trustedTime} by ${e.authority}; renewed ${e.renewedTime} by ` +
    `${e.renewedAuthority}; renew before ${e.renewBefore}; ` +
    JSON.stringify(e.proofs.map(p => [p.token, p.renewal, p.time, p.authority, p.anchorSha256, p.trustSource, p.trustVersion])) +
    (warningsByCount ? `${e.warnings.length} warning(s)` : JSON.stringify(e.warnings));
}

function expectedEvidenceText(e: TimeEvidenceJson, warningsByCount: boolean) {
  return `${e.status}; ${e.tokens} token(s); trusted ${e.trusted_time} by ${e.authority}; renewed ${e.renewed_time} by ` +
    `${e.renewed_authority}; renew before ${e.renew_before}; ` +
    JSON.stringify(e.proofs.map(p => [p.token, p.renewal, p.time, p.authority, p.anchor_sha256, p.trust_source, p.trust_version])) +
    (warningsByCount ? `${e.warnings.length} warning(s)` : JSON.stringify(e.warnings));
}

export async function runChecks(): Promise<Check[]> {
  const checks: Check[] = [];
  let group = '';
  const add = (name: string, expected: unknown, actual: unknown) => {
    const e = String(expected), a = String(actual);
    checks.push({ group, name, expected: short(e), actual: e === a ? short(a) : short(a) + (short(a) === short(e) ? ' (differs)' : ''), pass: e === a });
  };
  const attempt = async (name: string, expected: unknown, work: () => unknown) => {
    let actual: unknown;
    try { actual = await work(); } catch (error) { actual = `error: ${message(error)}`; }
    add(name, expected, actual);
  };

  let ref;
  try { ref = referenceVector(); } catch (error) {
    group = 'Fixtures';
    add('Fixtures regenerated for ML-DSA', 'yes', `no: ${message(error)}`);
    return checks;
  }
  const refContent = hexToBytes(ref.content_hex);
  const refSidecar = utf8.encode(`${ref.record}\n`);
  const keys = new Map<string, PrivateKey>();
  for (const v of testVectors.vectors ?? []) keys.set(v.public_key_base64, { algorithm: v.algorithm as Algorithm, seed: hexToBytes(v.seed_hex) });

  // 1. Test vectors: keys, key records, signing input and the records themselves.
  group = 'Test vectors';
  for (const v of testVectors.vectors ?? []) {
    const key: PrivateKey = { algorithm: v.algorithm as Algorithm, seed: hexToBytes(v.seed_hex) };
    const content = hexToBytes(v.content_hex);
    const source = v.source ?? undefined;
    const publicKey = from64(v.public_key_base64);
    await attempt(`${v.id}: public key from the seed`, v.public_key_base64, () => base64(publicKeyOf(key)));
    await attempt(`${v.id}: private key PEM loads to the seed`, `${v.algorithm} ${v.seed_hex}`, async () => {
      const loaded = await loadPrivateKey(utf8.encode(v.private_key_pem));
      return `${loaded.algorithm} ${bytesToHex(loaded.seed)}`;
    });
    add(`${v.id}: key fingerprint (ph)`, v.key_fingerprint_base64, fingerprint(publicKey));
    await attempt(`${v.id}: DNS owner name`, ownerName(v.dns_owner), () => owner(v.domain, v.selector));
    add(`${v.id}: DNS key record`, v.dns_txt, keyRecordLine(v.algorithm, publicKey));
    add(`${v.id}: HTTPS key URL and body`, `${v.https_url} ${JSON.stringify(v.https_body)}`,
      `${httpsKeyUrl(v.domain, v.selector, v.key_fingerprint_base64)} ${JSON.stringify(`${httpsRecordLine(v.domain, v.selector, v.dns_txt)}\n`)}`);
    add(`${v.id}: .pub URL and body`, `${v.pub_url} ${JSON.stringify(v.pub_body)}`,
      `${publicKeyUrl(v.domain, v.selector, v.key_fingerprint_base64)} ${JSON.stringify(`${publicKeyLine(v.domain, v.selector, publicKey)}\n`)}`);
    add(`${v.id}: content hash (SHA-512)`, v.content_hash_base64, base64(await digest(content)));
    await attempt(`${v.id}: signing input`, v.signing_input_hex, () => bytesToHex(signingInput(parse(v.record).unsigned, v.binding)));
    const prefix = (line: string) => line.slice(0, line.indexOf('; b=') + 4);
    await attempt(`${v.id}: hedged record matches up to b=`, prefix(v.record), async () =>
      prefix(await signRecord(content, key, v.domain, v.selector, { binding: v.binding, time: v.time, source })));
    await attempt(`${v.id}: deterministic record is byte-identical`, v.record, () =>
      signRecord(content, key, v.domain, v.selector, { binding: v.binding, time: v.time, source, deterministic: true }));
    await attempt(`${v.id}: signature verifies`, true, () => {
      const r = parse(v.record);
      return verifySignature(r, v.binding) && base64(r.signature) === v.signature_base64;
    });
    await attempt(`${v.id}: verify with a DNSSEC answer`, 'Verified (DNSSEC)', async () => statuses((await verify(content,
      utf8.encode(`${v.record}\n`), { binding: v.binding, resolve: secureResolver(v.dns_txt), confirm: noHttps })).records));
  }

  group = 'Key files';
  for (const k of testVectors.key_files ?? []) {
    await attempt(`${k.id}: ${k.description}`, k.expect === 'load' ? `load ${k.algorithm} ${k.seed_hex}` : 'reject', async () => {
      try {
        const key = await loadPrivateKey(utf8.encode(k.pem), k.passphrase ?? undefined);
        return `load ${key.algorithm} ${bytesToHex(key.seed)}`;
      } catch (error) {
        if (k.expect === 'reject') return 'reject';
        throw error;
      }
    });
  }

  group = 'Labeled key files';
  const keyFiles = fixtureFile<{ cases?: KeyFileCase[] }>('sdpp-keyfile-vectors-00.json');
  if (!keyFiles?.cases) add('sdpp-keyfile-vectors-00.json is present', 'yes', 'no');
  for (const c of keyFiles?.cases ?? []) {
    const bytes = utf8.encode(c.file);
    const expected = c.expect === 'reject' ? `reject: ${c.error_contains}; reject: ${c.error_contains}`
      : `${c.selector}._sdpp.${c.domain}, encrypted ${c.encrypted}; ${c.selector}._sdpp.${c.domain}, ${c.algorithm} ${c.seed_hex}`;
    const outcome = async (read: () => string | Promise<string>) => {
      try { return await read(); } catch (error) {
        if (!(error instanceof KeyFileError) || !c.error_contains || !error.message.includes(c.error_contains)) throw error;
        return `reject: ${c.error_contains}`;
      }
    };
    await attempt(`${c.id}: ${c.description}`, expected, async () => [
      await outcome(() => {
        const label = keyFileLabel(bytes);
        return `${label.selector}._sdpp.${label.domain}, encrypted ${label.encrypted}`;
      }),
      await outcome(async () => {
        const { domain, selector, key } = await loadKeyFile(bytes, c.passphrase ?? undefined);
        return `${selector}._sdpp.${domain}, ${key.algorithm} ${bytesToHex(key.seed)}`;
      }),
    ].join('; '));
  }

  group = 'Version envelopes';
  for (const t of testVectors.version_envelopes ?? []) {
    await attempt(short(t.record), t.expect, async () => (await verify(refContent, utf8.encode(`${t.record}\n`),
      { resolve: secureResolver(ref.dns_txt), confirm: noHttps })).records[0].status);
  }

  // 2. Negative vectors.
  group = 'Negative vectors';
  const negative = fixtureFile<{ cases?: NegativeCase[] }>('sdpp-negative-vectors-00.json');
  if (!negative?.cases) add('sdpp-negative-vectors-00.json is present', 'yes', 'no');
  for (const c of negative?.cases ?? []) {
    const dns = new Map(Object.entries(c.dns ?? {}).map(([name, answer]) => [ownerName(name), answer]));
    const resolve: Resolver = async name => {
      const answer = dns.get(ownerName(name));
      if (!answer) return { state: 'secure', txt: [] };
      if (answer.state === 'error') return failDns();
      return { state: answer.state as DnssecState, txt: answer.txt };
    };
    const confirm: Confirm = async (domain, selector) => {
      const body = c.https?.[`${domain}/${selector}`];
      if (body === undefined || body === null) throw new Error('Simulated HTTPS failure');
      return utf8.encode(body);
    };
    const expected = [c.expect.join(', ')];
    if (c.expect_reason_contains !== undefined) expected.push(`reason contains ${JSON.stringify(c.expect_reason_contains)}`);
    if (c.expect_key_lookups !== undefined) expected.push(`${c.expect_key_lookups} key lookup(s)`);
    await attempt(`${c.id}: ${c.description}`, expected.join('; '), async () => {
      const sidecar = c.generate ? generatedSidecar(c.generate) : c.sidecar_base64 === null ? null : from64(c.sidecar_base64);
      const report = await verifyInput(from64(c.content_base64), {
        sidecar, filename: c.filename, resolve, confirm, algorithms: c.algorithms ?? undefined,
      });
      const actual = [statuses(report.records)];
      if (c.expect_reason_contains !== undefined) {
        const reason = report.records[0]?.reason ?? '';
        actual.push(reason.includes(c.expect_reason_contains)
          ? `reason contains ${JSON.stringify(c.expect_reason_contains)}` : `reason ${JSON.stringify(reason)}`);
      }
      if (c.expect_key_lookups !== undefined) actual.push(`${report.keyLookups} key lookup(s)`);
      return actual.join('; ');
    });
  }

  // 3. DNS and HTTPS assurance, and the publisher HTTPS redirect rule.
  group = 'DNS and HTTPS assurance';
  const assurance = fixtureFile<{ cases?: AssuranceCase[]; redirect_cases?: RedirectCase[]; wire_cases: { id: string; wire_base64: string; expect: string }[] }>('sdpp-dns-assurance-cases-00.json');
  if (!assurance?.wire_cases?.length) add('DNS wire cases', 'present', 'missing');
  for (const c of assurance?.wire_cases ?? []) {
    await attempt(`DoH wire: ${c.id}`, c.expect, async () => {
      const bytes = from64(c.wire_base64);
      try {
        const answer = readTxt(ref.dns_owner, readPacket(ref.dns_owner, 'TXT', bytes));
        return answer.txt.length === 1 && answer.txt[0] === ref.dns_txt ? answer.state : 'wrong TXT';
      } catch (error) {
        if (!(error instanceof DiscoveryError)) throw error;
        return 'error';
      }
    });
  }
  for (const c of assurance?.cases ?? []) {
    const resolve = liveResolver('Cloudflare', false, async () =>
      c.dns_state === 'error' ? failDns() : { state: c.dns_state as DnssecState, txt: c.dns_txt });
    const confirm: Confirm = async () => {
      if (c.https_body === null) throw new Error('Simulated HTTPS failure');
      return utf8.encode(c.https_body);
    };
    const expected = [c.expect];
    if (c.expect_reason_contains !== undefined) expected.push(`reason contains ${JSON.stringify(c.expect_reason_contains)}`);
    expected.push(`${c.expect_key_lookups} key and ${c.expect_https_lookups} HTTPS lookup(s)`);
    await attempt(`${c.id}: ${c.description}`, expected.join('; '), async () => {
      const content = c.content_hex === undefined ? refContent : hexToBytes(c.content_hex);
      const report = await verify(content, refSidecar, { resolve, confirm, witness: false });
      const r = report.records[0];
      const actual: string[] = [r.status];
      if (c.expect_reason_contains !== undefined) {
        actual.push(r.reason.includes(c.expect_reason_contains)
          ? `reason contains ${JSON.stringify(c.expect_reason_contains)}` : `reason ${JSON.stringify(r.reason)}`);
      }
      actual.push(`${report.keyLookups} key and ${report.httpsLookups} HTTPS lookup(s)`);
      return actual.join('; ');
    });
  }
  group = 'Key record witnesses';
  for (const tail of testVectors.witness_tails ?? []) {
    await attempt(`Unsigned tail ${tail}`, tail, () =>
      parse(ref.record + tail).evidence.map(f => `; ${f.name}=${f.value}`).join(''));
  }
  for (const c of witnessCases.pointers) {
    const tail = `; wit=${c.values.join('; wit=')}`;
    await attempt(`Pointer ${tail}`, c.valid, () => {
      try { parse(ref.record + tail); return true; }
      catch (e) { if (e instanceof FormatError) return false; throw e; }
    });
  }
  const captures = new Map(Object.entries(witnessCases.captures));
  for (const c of witnessCases.cases) {
    const rows: Witness[] = [];
    for (const name of c.captures) {
      const { id, url, status, body, at } = captures.get(name)!;
      const line = body.endsWith('\n') ? body.slice(0, -1) : body;
      if ((id === 'ia' || id === 'arquivo' || id === 'perma') && url === witnessCases.url && status === 200 && parseHttpsRecord(line)) {
        rows.push({ id, observations: [{ at, match: line === witnessCases.https_record, url }], links: [], note: '' });
      }
    }
    const report = assess(rows, witnessCases.now, c.minWitnesses, witnessCases.threshold);
    add(c.id, `${c.expected} / ${c.onRecordSince} / ${c.recent}`, `${report.conflict !== null ? 'Unable to verify'
      : report.onRecordSince !== null ? 'Verified (DNS + public record)' : 'Verified (DNS, 3 resolvers)'} / ${report.onRecordSince} / ${report.recent}`);
  }
  for (const c of witnessCases.dns) {
    await attempt(c.answers.join(', '), `${c.expected} / ${c.witness}`, async () => {
      let contacted = false;
      const resolve = liveResolver('Cloudflare', false, async (_, id) => {
        const type = c.answers[['Cloudflare', 'Google', 'Quad9', 'DNSSB'].indexOf(id)];
        if (type === 'timeout') return null;
        return { state: type === 'secure' || type === 'indeterminate' ? type : 'insecure',
          txt: [type === 'changed' ? witnessCases.record : type === 'revoked' ? 'v=SDPP1; a=mldsa87; ph=' : ref.dns_txt] };
      });
      const report = await verify(refContent, refSidecar, { resolve,
        witness: { witnesses: ['arquivo'], get: async () => { contacted = true; return new Uint8Array(); } } });
      return `${statuses(report.records)} / ${contacted}`;
    });
  }

  group = 'HTTPS redirects';
  for (const r of assurance?.redirect_cases ?? []) {
    add(`${r.domain}/${r.selector}: HTTP ${r.status} to ${r.location}`, r.expect,
      redirectAllowed(r.domain, r.selector, r.ph, r.status, r.location) ? 'follow' : 'reject');
  }

  // 4. RFC 3161 timestamps: a direct token, its renewal, a backdated renewal and an ML-DSA-signed TSA.
  group = 'Timestamps';
  const t = timestampExample;
  if (typeof t.record_with_tokens !== 'string') {
    add('sdpp-timestamp-example-00.json is regenerated', 'yes', 'no');
  } else {
    const { timestampValidator, publicTimestampValidator } = await import('./timestamps');
    const { PUBLIC_TSA_ROOTS_PEM } = await import('./public-tsa-roots');
    const trust = fixtureFile<{ record: string; expected_public: TimeEvidenceJson['proofs'][number];
      expected_custom: TimeEvidenceJson['proofs'][number] }>('sdpp-timestamp-trust-00.json')!;
    for (const [validate, expected] of [[publicTimestampValidator(), trust.expected_public],
      [timestampValidator(PUBLIC_TSA_ROOTS_PEM), trust.expected_custom]] as const) {
      await attempt(`Timestamp trust: ${expected.trust_source}`,
        [expected.authority, expected.anchor_sha256, expected.trust_source, expected.trust_version], async () => {
          const record = parse(trust.record);
          const p = await validate(from64(record.tokens[0]), record.signature);
          return [p.authority, p.anchorSha256, p.trustSource, p.trustVersion];
        });
    }
    const test = timestampValidator(t.tsa_root_pem);
    const signature = parse(ref.record).signature;
    const direct = from64(t.direct_token_base64);
    await attempt('Joint timestamp and archived DNSSEC chain', 'joint, verified', async () => {
      const report = await verify(refContent, utf8.encode(`${t.record_with_joint_token}\n`), {
        resolve: secureResolver(ref.dns_txt), confirm: noHttps, validateTimestamp: test,
        archiveRootAnchors: [t.test_dns_root],
      });
      const r = report.records[0];
      return `${r.timeEvidence?.imprint}, ${r.archiveEvidence?.status}`;
    });
    await attempt('Direct token with the test root', t.direct_time, async () => (await test(direct, signature)).time);
    await attempt('Direct token without the test root', 'rejected', async () => {
      try { await timestampValidator(PUBLIC_TSA_ROOTS_PEM)(direct, signature); } catch { return 'rejected'; }
      return 'accepted';
    });
    await attempt('Renewal token over the direct token', t.renewal_time, async () =>
      (await test(from64(t.renewal_token_base64), direct)).time);
    await attempt('Backdated renewal token over the direct token', t.backdated_renewal_time, async () =>
      (await test(from64(t.backdated_renewal_token_base64), direct)).time);
    const evidence = async (record: string, pem: string) => (await verify(refContent, utf8.encode(`${record}\n`), {
      resolve: secureResolver(ref.dns_txt), confirm: noHttps, validateTimestamp: timestampValidator(pem),
    })).records[0].timeEvidence;
    await attempt('Time evidence: direct token and renewal', expectedEvidenceText(t.expected_time_evidence, false), async () =>
      evidenceText(await evidence(t.record_with_tokens, t.tsa_root_pem), false));
    await attempt('Time evidence: a backdated renewal is ignored with a warning',
      expectedEvidenceText(t.expected_backdated_time_evidence, true), async () =>
        evidenceText(await evidence(t.record_with_backdated_renewal, t.tsa_root_pem), true));
    const pq = t.pq;
    if (pq) {
      await attempt('ML-DSA-signed TSA token: no trusted time (unsupported token algorithm)', 'no trusted time', async () => {
        const e = await evidence(pq.record_with_token, pq.tsa_root_pem);
        return e && e.status !== 'trusted' && e.trustedTime === null && e.warnings.some(w => w.includes('unsupported token algorithm'))
          ? 'no trusted time' : evidenceText(e, false);
      });
    }
  }

  // 5. Embedded signatures in all 16 formats, JPEG segmentation and malformed blocks.
  group = 'Embedded signatures';
  interface Profile { id: string; filename: string; input_base64: string; detect: string; mode: string }
  const embedded = fixtureFile<{ cases?: EmbeddedCase[]; profiles?: Profile[] }>('sdpp-embedded-vectors-00.json');
  const resolve = secureResolver(ref.dns_txt);
  for (const c of embedded?.profiles ?? []) {
    await attempt(`${c.id}: detection and default signing`, `${c.detect}: ${c.mode}`, async () => {
      const data = from64(c.input_base64);
      const result = await signFile(data, c.filename, keys.get(ref.public_key_base64)!, ref.domain, ref.selector);
      return `${detect(data, c.filename)?.name ?? ''}: ${result.mode}`;
    });
  }
  for (const c of embedded?.cases ?? []) {
    const signed = from64(c.signed_base64);
    if (c.expect) {
      await attempt(`${c.id}: malformed block`, `${c.binding}: ${c.expect}`, async () => {
        const report = await verifyInput(signed, { filename: c.filename, resolve, confirm: noHttps });
        return `${report.binding}: ${statuses(report.records)}`;
      });
      continue;
    }
    const unsigned = from64(c.unsigned_base64 ?? '');
    const records = c.records ?? [];
    await attempt(`${c.id}: extract C and the records`, `${c.binding}; ${c.content_sha512_base64}; ${records.length} record(s); C matches`,
      async () => {
        const found = await extract(signed, c.filename);
        if (!found?.payload) return 'no embedded payload';
        const lines = splitLines(found.payload);
        const same = octets(found.content) === octets(unsigned) && lines.join('\n') === records.join('\n');
        return `${found.binding}; ${base64(await digest(found.content))}; ${lines.length} record(s); ${same ? 'C matches' : 'C or records differ'}`;
      });
    await attempt(`${c.id}: records verify offline`, records.map(() => 'valid').join(', '), () =>
      records.map(line => (verifySignature(parse(line), c.binding) ? 'valid' : 'invalid')).join(', '));
    await attempt(`${c.id}: verify with a DNSSEC answer`, records.map(() => 'Verified (DNSSEC)').join(', '), async () =>
      statuses((await verifyInput(signed, { filename: c.filename, resolve, confirm: noHttps })).records));
    await attempt(`${c.id}: deterministic re-signing reproduces the file`, 'identical', async () => {
      let file = unsigned;
      for (const line of records) {
        const r = parse(line);
        const key = keys.get(base64(r.publicKey));
        if (!key) return `no vector key for record ${r.domain}/${r.selector}`;
        file = (await signFile(file, c.filename, key, r.domain, r.selector,
          { time: r.time, source: r.source ?? undefined, deterministic: true, requireEmbed: true })).file;
      }
      return octets(file) === octets(signed) ? 'identical' : `differs (${file.length} vs ${signed.length} octets)`;
    });
    await attempt(`${c.id}: one changed byte of C is Invalid`, records.map(() => 'Invalid').join(', '), async () => {
      const found = await extract(signed, c.filename);
      if (!found?.payload) return 'no embedded payload';
      const content = found.content.slice();
      content[content.length >> 1] ^= 1;
      return statuses((await verify(content, found.payload, { binding: found.binding, resolve, confirm: noHttps })).records);
    });
  }
  const office = embedded?.cases?.find(c => c.binding === 'docx' && c.unsigned_base64);
  if (office) {
    await attempt('DOCX ZIP comment over 65,535 octets: error, then sidecar fallback', 'error; detached', async () => {
      const key = keys.get(ref.public_key_base64)!;
      let file = from64(office.unsigned_base64!);
      for (let i = 0; i < 16; i++) {
        try {
          file = (await signFile(file, office.filename, key, ref.domain, ref.selector, { requireEmbed: true, time: ref.time })).file;
        } catch {
          const fallback = await signFile(file, office.filename, key, ref.domain, ref.selector, { time: ref.time });
          return `error; ${fallback.mode}${fallback.file === file ? '' : ' (input changed)'}`;
        }
      }
      return 'no error after 16 records';
    });
  }

  // 6. Extensible unsigned evidence tail, key retirement (na=), RFC 4998 §5.3 renewal and offline archive-only guardrails.
  group = 'Evidence tail, key retirement (na=) & archival rules';
  const refPub = from64(ref.public_key_base64);
  const refParsed = parse(ref.record);
  await attempt('Extensible tail: unknown evidence field ignored without changing signing input', 'identical', () => {
    const ext = parse(`${ref.record}; x-future=ABC123; dns=AAAA`);
    return ext.unsigned === refParsed.unsigned && ext.dns === 'AAAA' && ext.evidence.length === 2 ? 'identical' : 'changed';
  });
  await attempt('Extensible tail: more than 8 evidence fields rejected', 'rejected', () => {
    try { parse(`${ref.record}${'; x-k=1'.repeat(9)}`); return 'accepted'; } catch { return 'rejected'; }
  });
  await attempt('Extensible tail: duplicate dns= field rejected', 'rejected', () => {
    try { parse(`${ref.record}; dns=AAAA; dns=BBBB`); return 'accepted'; } catch { return 'rejected'; }
  });
  await attempt('Extensible tail: signed field name in tail rejected', 'rejected', () => {
    try { parse(`${ref.record}; d=evil.example`); return 'accepted'; } catch { return 'rejected'; }
  });
  add('Key record na=<unix>: formats and parses cleanly', 1800000000,
    parseKeyRecord(keyRecordLine(ref.algorithm, refPub, 1800000000))?.notAfter ?? 'null');
  add('Key record na=<unix>: rejected on revoked record (empty ph=)', 'undefined',
    String(parseKeyRecord(`v=SDPP1; a=${ref.algorithm}; ph=; na=1800000000`)));
  await attempt('Key retirement na=: fails closed without trusted timestamp', 'Unable to verify', async () => {
    const retiredTxt = keyRecordLine(ref.algorithm, refPub, 1800000000);
    return (await verify(refContent, refSidecar, { resolve: secureResolver(retiredTxt), confirm: noHttps })).records[0].status;
  });
  if (typeof t.record_with_tokens === 'string') {
    const { timestampValidator } = await import('./timestamps');
    const validator = timestampValidator(t.tsa_root_pem);
    const retiredBefore = keyRecordLine(ref.algorithm, refPub, t.direct_time - 10);
    const retiredAfter = keyRecordLine(ref.algorithm, refPub, t.direct_time + 10);
    await attempt('Key retirement na=: passes when T_high <= na', 'Verified (DNSSEC)', async () => (await verify(
      refContent, utf8.encode(`${t.record_with_tokens}\n`),
      { resolve: secureResolver(retiredAfter), confirm: noHttps, validateTimestamp: validator },
    )).records[0].status);
    await attempt('Key retirement na=: fails when T_high > na', 'Unable to verify', async () => (await verify(
      refContent, utf8.encode(`${t.record_with_tokens}\n`),
      { resolve: secureResolver(retiredBefore), confirm: noHttps, validateTimestamp: validator },
    )).records[0].status);
    await attempt('Archival joint imprint domain separation prefix', 'SDPP-DNSSEC1', () => {
      const preimage = archivalImprintInput(signingInput(refParsed.unsigned, 'detached'), refParsed.signature, Uint8Array.of(1, 2, 3));
      return octets(preimage.subarray(0, 12));
    });
  }
  await attempt('Offline archive-only mode: zero lookups and revocationChecked=false', 'Unable to verify; 0/0; revocationChecked=false', async () => {
    const r = await verify(refContent, refSidecar, { offlineArchiveOnly: true });
    return `${r.records[0].status}; ${r.keyLookups}/${r.httpsLookups}; revocationChecked=${r.records[0].archiveEvidence?.revocationChecked}`;
  });

  return checks;
}
