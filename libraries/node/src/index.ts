/**
 * SDPP (Simple Domain Provenance Protocol) for Node.js — the public library API of libraries/API.md (version 0.1.0).
 *
 * The protocol logic is the browser reference implementation in web/*.ts, bundled into this package at build time.
 */
import {
  createCipheriv, createHash, createPrivateKey, createPublicKey, generateKeyPairSync, pbkdf2Sync, randomBytes,
  sign as nodeSign, type KeyObject,
} from 'node:crypto';
import { promises as dnsPromises } from 'node:dns';
import { existsSync, promises as fs } from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { BlockList, isIP } from 'node:net';
import { join, relative, sep } from 'node:path';
import { Boolean as Asn1Boolean, fromBER, Integer, Null, ObjectIdentifier, OctetString, Sequence, type BaseBlock } from 'asn1js';
import { ContentInfo, SignedData, TimeStampReq, TimeStampResp, TSTInfo } from 'pkijs';
import * as core from '../../../web/core';
import * as embed from '../../../web/embed';
import { endpoints, liveResolver } from '../../../web/doh';
import { PUBLIC_TSA_ROOTS_PEM as PUBLIC_ROOTS } from '../../../web/public-tsa-roots';
import { timestampValidator } from '../../../web/timestamps';

// --- Types and constants --------------------------------------------------------------------------------------

/** An Ed25519 private key (a Node.js `KeyObject` of type `private`). */
export type PrivateKey = KeyObject;
export type Status = 'Verified (DNSSEC)' | 'Verified (DNS + HTTPS)' | 'Invalid' | 'Revoked' | 'Unable to verify' | 'Unsigned';
export type ResolverName = 'cloudflare' | 'google' | 'quad9';
export type DnssecState = 'secure' | 'insecure' | 'indeterminate';

export interface Answer { txt: readonly string[]; state: DnssecState }
export interface SignResult { mode: 'embedded' | 'detached'; format: string | null; file: Uint8Array; sidecar: Uint8Array | null }
export interface Extracted { format: string; content: Uint8Array; payload: Uint8Array | null }
export interface SdppRecord {
  domain: string; selector: string; publicKey: Uint8Array; time: number; digest: Uint8Array; signature: Uint8Array;
  source: string | null; timestampTokens: string[]; unsigned: string;
}
export interface OfflineResult { domain: string | null; selector: string | null; time: number | null; valid: boolean; reason: string }
export interface TimeEvidence {
  status: 'absent' | 'not checked' | 'untrusted' | 'trusted'; tokens: number; trustedTime: number | null; authority: string | null;
}
export interface Result {
  status: Status; reason: string; domain: string | null; selector: string | null; time: number | null; timeEvidence: TimeEvidence | null;
}
export interface Report { binding: string; records: Result[]; keyLookups: number; httpsLookups: number }
export interface TimestampProof { time: number; authority: string }

export interface SignOptions { source?: string | null; time?: number | null }
export interface SignDetachedOptions extends SignOptions { existingSidecar?: Uint8Array | null }
export interface SignEmbeddedOptions extends SignOptions { filename?: string | null }
export interface SignFileOptions extends SignEmbeddedOptions { embed?: boolean }
export interface SignFolderOptions { embed?: boolean }
export interface FileOptions { sidecar?: Uint8Array | null; filename?: string | null }
export type TsaRootsInput = 'public' | string | Uint8Array | TsaRoots;
export interface VerifyOptions extends FileOptions {
  resolver?: ResolverName;
  tsaRoots?: TsaRootsInput | null;
  lookupTxt?: (name: string) => Answer | Promise<Answer>;
  fetchHttpsKey?: (domain: string, selector: string) => Uint8Array | Promise<Uint8Array>;
}
export interface TimestampTargetOptions { record?: number | 'last'; filename?: string | null }

interface ErrorClass<T extends Error = Error> { new (message?: string): T; readonly prototype: T }

export const VERSION = '0.1.0';
export const SUPPORTED_FORMATS: readonly string[] = Object.freeze(embed.BINDINGS.map(b => b.name));
export const RESOLVERS: Readonly<Record<ResolverName, string>> = Object.freeze({
  cloudflare: 'https://cloudflare-dns.com/dns-query',
  google: 'https://dns.google/dns-query',
  quad9: 'https://dns.quad9.net/dns-query',
});
export const PUBLIC_TSA_ROOTS_PEM: string = PUBLIC_ROOTS;

export const VERIFIED_DNSSEC = 'Verified (DNSSEC)';
export const VERIFIED_DNS_HTTPS = 'Verified (DNS + HTTPS)';
export const INVALID = 'Invalid';
export const REVOKED = 'Revoked';
export const UNABLE_TO_VERIFY = 'Unable to verify';
export const UNSIGNED = 'Unsigned';
export const STATUSES: readonly Status[] = Object.freeze([
  VERIFIED_DNSSEC, VERIFIED_DNS_HTTPS, INVALID, REVOKED, UNABLE_TO_VERIFY, UNSIGNED,
] as const);

/** Malformed record, sidecar, file structure or signing input (verification result `Invalid`). */
export const FormatError: ErrorClass = core.FormatError;
/** Key discovery failed (verification result `Unable to verify`). */
export const DiscoveryError: ErrorClass = core.DiscoveryError;
/** The DNS key record revokes the selector (a `DiscoveryError`; verification result `Revoked`). */
export const Revoked: ErrorClass = core.Revoked;
/** Invalid or untrusted RFC 3161 timestamp evidence. */
export const EvidenceError: ErrorClass = core.EvidenceError;
/** Malformed, duplicated or misplaced embedded SDPP block (a `FormatError`). */
export const EmbedError: ErrorClass = embed.EmbedError;
/** The bytes are not a supported container, or are outside its structure profile (a `FormatError`). */
export const UnsupportedContainer: ErrorClass = embed.UnsupportedContainer;
/** A signed file is outside its format's profile (an `EmbedError`; verification result `Unable to verify`). */
export const UnsupportedProfile: ErrorClass = embed.UnsupportedProfile;
/** A well-framed record of a future SDPP version (verification result `Unable to verify`). */
export class Unsupported extends Error {}

const LF = 0x0a;
const SHA256_OID = '2.16.840.1.101.3.4.2.1';
const PBKDF2_ITERATIONS = 600_000;
const PKCS8_SEED_PREFIX = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
const PROVIDERS: Record<ResolverName, string> = { cloudflare: 'Cloudflare', google: 'Google', quad9: 'Quad9' };
// The bundled web/doh.ts knows Cloudflare and Google; the library also offers Quad9 (as python/sdpp/doh.py does).
(endpoints as Record<string, string>).Quad9 = RESOLVERS.quad9;

const ascii = new TextEncoder();
const latin1 = (bytes: Uint8Array) => Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('latin1');
const b64 = (bytes: Uint8Array) => Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64');
const sha256 = (data: Uint8Array) => new Uint8Array(createHash('sha256').update(data).digest());
const plain = (data: Uint8Array) => new Uint8Array(data);
function equal(a: Uint8Array, b: Uint8Array) {
  return a.length === b.length && Buffer.compare(a, b) === 0;
}
function concat(...parts: Uint8Array[]) {
  return new Uint8Array(Buffer.concat(parts));
}
function bytesArg(value: Uint8Array, name: string): Uint8Array<ArrayBuffer> {
  if (!(value instanceof Uint8Array)) throw new TypeError(`${name} must be a Uint8Array`);
  return new Uint8Array(value);
}

// --- 1. Keys ---------------------------------------------------------------------------------------------------

function checkPrivate(key: PrivateKey): KeyObject {
  if (!key || key.type !== 'private' || key.asymmetricKeyType !== 'ed25519') throw new TypeError('Expected an Ed25519 private key');
  return key;
}

function secret(passphrase: string | Uint8Array): Buffer {
  const value = typeof passphrase === 'string' ? Buffer.from(passphrase, 'utf8') : Buffer.from(passphrase);
  if (!value.length) throw new Error('Passphrase must be nonempty');
  return value;
}

/** A new random Ed25519 private key. */
export function generateKey(): PrivateKey {
  return generateKeyPairSync('ed25519').privateKey;
}

/** Load a raw 32-byte seed, an unencrypted PKCS#8 PEM or an encrypted (PBES2) PKCS#8 PEM. */
export function loadPrivateKey(data: Uint8Array | string, passphrase?: string | Uint8Array | null): PrivateKey {
  const raw = typeof data === 'string' ? Buffer.from(data, 'latin1') : Buffer.from(data);
  if (raw.length === 32 && !raw.subarray(0, 5).equals(Buffer.from('-----'))) {
    return createPrivateKey({ key: Buffer.concat([PKCS8_SEED_PREFIX, raw]), format: 'der', type: 'pkcs8' });
  }
  const encrypted = raw.includes('-----BEGIN ENCRYPTED PRIVATE KEY-----');
  if (encrypted && passphrase == null) throw new Error('This private key is encrypted; a passphrase is required');
  let key: KeyObject;
  try {
    key = createPrivateKey({ key: raw, format: 'pem', ...(encrypted ? { passphrase: secret(passphrase!) } : {}) });
  } catch (error) {
    throw new Error(`Cannot load private key (wrong passphrase or unsupported key file): ${(error as Error).message}`);
  }
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('Expected an Ed25519 private key');
  return key;
}

function der(block: BaseBlock): Uint8Array {
  return new Uint8Array(block.toBER(false));
}

/** PKCS#8 PEM; encrypted with PBES2 / PBKDF2-HMAC-SHA256 (600,000 iterations) / AES-256-CBC if a passphrase is given. */
export function exportPrivateKey(key: PrivateKey, passphrase?: string | Uint8Array | null): string {
  checkPrivate(key);
  if (passphrase == null) return key.export({ type: 'pkcs8', format: 'pem' }) as string;
  const salt = randomBytes(16), iv = randomBytes(16);
  const aesKey = pbkdf2Sync(secret(passphrase), salt, PBKDF2_ITERATIONS, 32, 'sha256');
  const cipher = createCipheriv('aes-256-cbc', aesKey, iv);
  const plaintext = key.export({ type: 'pkcs8', format: 'der' });
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const info = new Sequence({ value: [
    new Sequence({ value: [
      new ObjectIdentifier({ value: '1.2.840.113549.1.5.13' }), // PBES2
      new Sequence({ value: [
        new Sequence({ value: [
          new ObjectIdentifier({ value: '1.2.840.113549.1.5.12' }), // PBKDF2
          new Sequence({ value: [
            new OctetString({ valueHex: salt }),
            new Integer({ value: PBKDF2_ITERATIONS }),
            new Sequence({ value: [new ObjectIdentifier({ value: '1.2.840.113549.2.9' }), new Null()] }), // HMAC-SHA256
          ] }),
        ] }),
        new Sequence({ value: [new ObjectIdentifier({ value: '2.16.840.1.101.3.4.1.42' }), new OctetString({ valueHex: iv })] }),
      ] }),
    ] }),
    new OctetString({ valueHex: encrypted }),
  ] });
  const body = b64(der(info)).replace(/.{1,64}/g, '$&\n');
  return `-----BEGIN ENCRYPTED PRIVATE KEY-----\n${body}-----END ENCRYPTED PRIVATE KEY-----\n`;
}

/** The raw 32-byte Ed25519 public key. */
export function publicKey(key: PrivateKey): Uint8Array {
  const spki = createPublicKey(checkPrivate(key)).export({ type: 'spki', format: 'der' });
  return new Uint8Array(spki.subarray(spki.length - 32));
}

/** `<selector>._sdpp.<domain>`, validated like core.owner. */
export function dnsName(domain: string, selector: string): string {
  return core.owner(domain, selector);
}

function keyBytes(publicKeyBytes: Uint8Array) {
  if (!(publicKeyBytes instanceof Uint8Array) || publicKeyBytes.length !== 32) throw new TypeError('Expected a 32-byte Ed25519 public key');
  return publicKeyBytes;
}

/** `v=SDPP1; k=ed25519; p=<Base64>`. */
export function dnsTxtRecord(publicKeyBytes: Uint8Array): string {
  return core.keyPrefix + b64(keyBytes(publicKeyBytes));
}

/** `v=SDPP1; k=ed25519; p=` (full revocation of a selector). */
export function revocationTxtRecord(): string {
  return core.keyPrefix;
}

/** `https://<domain>/.well-known/sdpp/<selector>.txt`. */
export function httpsKeyUrl(domain: string, selector: string): string {
  core.owner(domain, selector);
  return `https://${domain}/.well-known/sdpp/${selector}.txt`;
}

/** The body to serve at httpsKeyUrl: Base64 key + LF. */
export function httpsKeyFile(publicKeyBytes: Uint8Array): string {
  return b64(keyBytes(publicKeyBytes)) + '\n';
}

// --- 2. Signing ------------------------------------------------------------------------------------------------

function when(time?: number | null): number {
  if (time == null) return Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(time)) throw new TypeError('time must be an integer number of Unix seconds');
  return time;
}

function splitSidecar(sidecar: Uint8Array): string[] {
  if (!sidecar.length || sidecar.length > core.MAX_SIDECAR || sidecar[sidecar.length - 1] !== LF) {
    throw new core.FormatError('Invalid detached framing');
  }
  const lines = latin1(sidecar.subarray(0, -1)).split('\n');
  if (lines.length > 32 || lines.some(line => !line.length || line.length > core.MAX_RECORD || /[^ -~]/.test(line))) {
    throw new core.FormatError('Invalid detached framing');
  }
  return lines;
}

/** One canonical record line (without LF), byte-identical to python core.sign_line. */
function signLine(digest: Uint8Array, key: PrivateKey, domain: string, selector: string, time: number,
                  source: string | null | undefined, binding: string): string {
  checkPrivate(key);
  core.owner(domain, selector);
  let url = '';
  if (source != null) {
    if (/[^\x00-\x7f]/.test(source)) throw new core.FormatError('Invalid HTTP(S) source URI');
    const encoded = Buffer.from(source, 'latin1').toString('base64url');
    core.checkSource(encoded);
    url = `; u=${encoded}`;
  }
  const unsigned = `v=1; a=ed25519-sha256; d=${domain}; s=${selector}; p=${b64(publicKey(key))}; t=${time}${url}; bh=${b64(digest)}; b=`;
  const line = unsigned + b64(nodeSign(null, core.signingMessage(unsigned, binding), key));
  core.parse(line);
  return line;
}

/** A detached sidecar (record + LF); `existingSidecar` lines are kept and the new record appended. */
export function signDetached(content: Uint8Array, domain: string, selector: string, key: PrivateKey,
                             options: SignDetachedOptions = {}): Uint8Array {
  const lines = options.existingSidecar != null ? splitSidecar(bytesArg(options.existingSidecar, 'existingSidecar')) : [];
  const line = signLine(sha256(bytesArg(content, 'content')), key, domain, selector, when(options.time), options.source, 'detached');
  const sidecar = ascii.encode([...lines, line].join('\n') + '\n');
  splitSidecar(sidecar);
  return sidecar;
}

/** The file with the record embedded (appended to any existing embedded payload). */
export async function signEmbedded(data: Uint8Array, domain: string, selector: string, key: PrivateKey,
                                   options: SignEmbeddedOptions = {}): Promise<Uint8Array> {
  const input = bytesArg(data, 'data'), filename = options.filename ?? undefined;
  const found = await embed.prepareForSigning(input, filename);
  if (!found) throw new embed.UnsupportedContainer(`Embedding supports ${embed.SUPPORTED_FORMATS} files`);
  const binding = embed.BINDINGS.find(b => b.name === found.binding)!;
  const line = signLine(sha256(found.content), key, domain, selector, when(options.time), options.source, found.binding);
  const payload = concat(found.payload ?? new Uint8Array(), ascii.encode(line + '\n'));
  splitSidecar(payload);
  const signed = binding.insert(found.content, payload);
  const check = await embed.extract(signed, filename);
  if (!check || !check.payload || !equal(check.content, found.content) || !equal(check.payload, payload)) {
    throw new embed.EmbedError('Embedded signature did not round-trip');
  }
  return plain(signed);
}

/** Embed when possible (default), otherwise produce a detached sidecar. */
export async function signFile(data: Uint8Array, domain: string, selector: string, key: PrivateKey,
                               options: SignFileOptions = {}): Promise<SignResult> {
  const time = when(options.time), input = bytesArg(data, 'data');
  if (options.embed ?? true) {
    try {
      const file = await signEmbedded(input, domain, selector, key, { ...options, time });
      return { mode: 'embedded', format: detectFormat(input, options.filename), file, sidecar: null };
    } catch (error) {
      if (!(error instanceof core.FormatError)) throw error;
    }
  }
  const sidecar = signDetached(input, domain, selector, key, { source: options.source, time });
  return { mode: 'detached', format: null, file: input, sidecar };
}

/** Records whose digest still matches the content; undefined if the payload is missing or any record is stale. */
function currentRecords(payload: Uint8Array | null | undefined, digest: Uint8Array): string[] | undefined {
  if (payload == null) return undefined;
  try {
    const lines = splitSidecar(payload);
    return lines.every(line => equal(core.parse(line).digest, digest)) ? lines : undefined;
  } catch (error) {
    if (error instanceof Error) return undefined;
    throw error;
  }
}

async function listFiles(folder: string): Promise<string[]> {
  const out: string[] = [];
  for (const entry of await fs.readdir(folder, { withFileTypes: true })) {
    const full = join(folder, entry.name);
    if (entry.isDirectory()) out.push(...await listFiles(full));
    else if (entry.isFile() || (entry.isSymbolicLink() && (await fs.stat(full).catch(() => undefined))?.isFile())) out.push(full);
  }
  return out;
}

const warn = (message: string) => process.stderr.write(`warning: ${message}\n`);

/** Sign every file in a folder that lacks a current signature (same as `sdpp sign-folder`); returns written paths. */
export async function signFolder(folder: string, domain: string, selector: string, key: PrivateKey,
                                 options: SignFolderOptions = {}): Promise<string[]> {
  if (!(await fs.stat(folder).catch(() => undefined))?.isDirectory()) throw new Error(`${folder} is not a folder`);
  const embedFiles = options.embed ?? true;
  const mine = `; d=${domain}; s=${selector}; `;
  const now = when();
  const written: string[] = [];
  const files = (await listFiles(folder)).sort();
  for (const path of files) {
    if (path.endsWith('.sdpp') || relative(folder, path).split(sep).some(part => part.startsWith('.'))) continue;
    const data = new Uint8Array(await fs.readFile(path));
    const name = path.slice(path.lastIndexOf(sep) + 1);
    const sidecarPath = `${path}.sdpp`;
    let found: Awaited<ReturnType<typeof embed.extract>>;
    if (embedFiles) {
      try { found = await embed.extract(data, name); } catch (error) {
        if (!(error instanceof core.FormatError)) throw error;
        warn(`${path}: ${error.message}; using a .sdpp sidecar instead`);
      }
    }
    if (found) {
      const digest = sha256(found.content);
      const lines = currentRecords(found.payload, digest) ?? [];
      if (lines.some(line => line.includes(mine))) continue;
      const binding = embed.BINDINGS.find(b => b.name === found.binding)!;
      const line = signLine(digest, key, domain, selector, now, undefined, found.binding);
      let signed: Uint8Array | undefined, check: Awaited<ReturnType<typeof embed.extract>>;
      try {
        signed = binding.insert(found.content, ascii.encode([...lines, line].join('\n') + '\n'));
        check = await embed.extract(signed, name);
      } catch (error) {
        if (!(error instanceof core.FormatError)) throw error;
        warn(`${path}: ${error.message}; using a .sdpp sidecar instead`);
        signed = undefined;
      }
      if (signed) {
        if (!check || !equal(check.content, found.content)) throw new Error(`${path}: embedded signature did not round-trip`);
        await fs.writeFile(path, signed);
        if (existsSync(sidecarPath)) {
          const prior = currentRecords(new Uint8Array(await fs.readFile(sidecarPath)), digest);
          if (!prior || prior.every(record => record.includes(mine))) await fs.unlink(sidecarPath);
          else warn(`${sidecarPath} has other domains' signatures; keeping it alongside embedded ${path}`);
        }
        written.push(path);
        continue;
      }
    }
    const digest = sha256(data);
    const existing = existsSync(sidecarPath) ? new Uint8Array(await fs.readFile(sidecarPath)) : undefined;
    const lines = currentRecords(existing, digest) ?? [];
    if (lines.some(line => line.includes(mine))) continue;
    const record = signLine(digest, key, domain, selector, now, undefined, 'detached');
    await fs.writeFile(sidecarPath, [...lines, record].join('\n') + '\n', 'latin1');
    written.push(sidecarPath);
  }
  return written;
}

// --- 3. Inspecting ---------------------------------------------------------------------------------------------

/** The embedded binding identifier for a file, or null. */
export function detectFormat(data: Uint8Array, filename?: string | null): string | null {
  return embed.detect(bytesArg(data, 'data'), filename ?? undefined)?.name ?? null;
}

/** C and the embedded payload, or null if the file is not a supported container. */
export async function extractEmbedded(data: Uint8Array, filename?: string | null): Promise<Extracted | null> {
  const found = await embed.extract(bytesArg(data, 'data'), filename ?? undefined);
  return found ? { format: found.binding, content: plain(found.content), payload: found.payload ? plain(found.payload) : null } : null;
}

/** The exact signed bytes C (the file without its SDPP block). */
export async function stripEmbedded(data: Uint8Array, filename?: string | null): Promise<Uint8Array> {
  const found = await embed.extract(bytesArg(data, 'data'), filename ?? undefined);
  if (!found?.payload) throw new core.FormatError('No embedded SDPP signature found');
  return plain(found.content);
}

function parseLine(line: string): ReturnType<typeof core.parse> {
  try { return core.parse(line); } catch (error) {
    if (error instanceof Error && !(error instanceof core.FormatError) && error.message === 'Unsupported SDPP version') {
      throw new Unsupported(error.message);
    }
    throw error;
  }
}

/** Parse one record line with the strict SDPP grammar. */
export function parseRecord(line: string | Uint8Array): SdppRecord {
  const text = typeof line === 'string' ? line : latin1(line);
  const record = parseLine(text);
  const u = /; u=([A-Za-z0-9_-]+); bh=/.exec(record.unsigned);
  return {
    domain: record.domain, selector: record.selector, publicKey: plain(record.publicKey), time: record.timestamp,
    digest: plain(record.digest), signature: plain(record.signature),
    source: u ? Buffer.from(u[1], 'base64url').toString('latin1') : null,
    timestampTokens: [...record.tokens], unsigned: record.unsigned,
  };
}

/** The record lines of a detached sidecar (strict framing). */
export function parseSidecar(data: Uint8Array): string[] {
  return splitSidecar(bytesArg(data, 'data'));
}

// --- 4. Verifying ----------------------------------------------------------------------------------------------

/** (binding, C, payload) as `sdpp verify` selects them; payload undefined means unsigned. */
async function signedTarget(data: Uint8Array, sidecar: Uint8Array | null | undefined, filename: string | null | undefined):
    Promise<[string, Uint8Array, Uint8Array | undefined]> {
  if (sidecar != null) return ['detached', data, bytesArg(sidecar, 'sidecar')];
  const found = await embed.extract(data, filename ?? undefined);
  if (found?.payload) return [found.binding, found.content, found.payload];
  return ['detached', data, undefined];
}

/** Check digests and strict Ed25519 signatures without any network access (no domain authorization). */
export async function verifyOffline(data: Uint8Array, options: FileOptions = {}): Promise<OfflineResult[]> {
  const [binding, content, payload] = await signedTarget(bytesArg(data, 'data'), options.sidecar, options.filename);
  if (!payload) return [];
  const digest = sha256(content);
  return splitSidecar(payload).map((line): OfflineResult => {
    let record;
    try { record = parseLine(line); } catch (error) {
      if (!(error instanceof core.FormatError || error instanceof Unsupported)) throw error;
      return { domain: null, selector: null, time: null, valid: false, reason: error.message };
    }
    const meta = { domain: record.domain, selector: record.selector, time: record.timestamp };
    if (!equal(record.digest, digest)) return { ...meta, valid: false, reason: 'Content digest mismatch' };
    if (!core.strictVerify(record.publicKey, record.signature, core.signingMessage(record.unsigned, binding))) {
      return { ...meta, valid: false, reason: 'Signature does not match the enclosed key' };
    }
    return { ...meta, valid: true, reason: 'Signature verifies with the enclosed key' };
  });
}

function resolverName(name: string | undefined): ResolverName {
  const value = name ?? 'cloudflare';
  if (!Object.hasOwn(RESOLVERS, value)) throw new Error(`Unknown resolver '${value}'; expected one of ${Object.keys(RESOLVERS).join(', ')}`);
  return value as ResolverName;
}

/** Parsed TSA trust anchors (from loadTsaRoots). */
export class TsaRoots {
  /** The PEM bundle these roots were loaded from. */
  readonly pem: string;
  /** The number of root certificates. */
  readonly count: number;
  readonly #validate: core.TimestampValidator;
  constructor(pem: string | Uint8Array) {
    const text = typeof pem === 'string' ? pem : latin1(pem);
    this.#validate = timestampValidator(text);
    this.pem = text;
    this.count = text.match(/-----BEGIN CERTIFICATE-----/g)?.length ?? 0;
  }
  /** @internal */
  validate(token: Uint8Array, signature: Uint8Array): Promise<{ trusted_time: number; authority: string }> {
    return this.#validate(token, signature);
  }
}

function roots(input: TsaRootsInput): TsaRoots {
  if (input instanceof TsaRoots) return input;
  return loadTsaRoots(input === 'public' ? PUBLIC_TSA_ROOTS_PEM : input);
}

function evidence(value: core.Result['time_evidence']): TimeEvidence | null {
  if (!value) return null;
  const proof = value.status === 'trusted' ? value : undefined;
  return { status: value.status, tokens: value.tokens, trustedTime: proof?.trusted_time ?? null, authority: proof?.authority ?? null };
}

/** The full SDPP verification procedure, like `sdpp verify`. */
export async function verify(data: Uint8Array, options: VerifyOptions = {}): Promise<Report> {
  const provider = resolverName(options.resolver);
  const anchors = options.tsaRoots != null ? roots(options.tsaRoots) : undefined;
  const validate: core.TimestampValidator | undefined = anchors && ((token, signature) => anchors.validate(token, signature));
  const lookupTxt = options.lookupTxt, fetchKey = options.fetchHttpsKey;
  const resolve: core.Resolver = lookupTxt ? async name => lookupTxt(name) : liveResolver(PROVIDERS[provider] as keyof typeof endpoints);
  const confirm: core.Confirm = fetchKey ? async (domain, selector) => fetchKey(domain, selector) : fetchHttpsKey;
  const input = bytesArg(data, 'data');
  let binding = 'detached', report: core.Report;
  try {
    const [name, content, payload] = await signedTarget(input, options.sidecar, options.filename);
    binding = name;
    report = await core.verify(content, payload, resolve, confirm, validate, binding);
  } catch (error) {
    if (!(error instanceof core.FormatError)) throw error;
    const status: Status = error instanceof embed.UnsupportedProfile ? 'Unable to verify' : 'Invalid';
    report = { records: [{ status, reason: error.message }], key_lookups: 0, https_lookups: 0 };
  }
  const records = report.records.map((r): Result => ({
    status: r.status, reason: r.reason, domain: r.domain ?? null, selector: r.selector ?? null, time: r.timestamp ?? null,
    timeEvidence: evidence(r.time_evidence),
  }));
  return { binding, records, keyLookups: report.key_lookups, httpsLookups: report.https_lookups };
}

/** DNS-over-HTTPS TXT lookup at dnsName(domain, selector) with DNSSEC state. */
export async function lookupKey(domain: string, selector: string, options: { resolver?: ResolverName } = {}): Promise<Answer> {
  const provider = resolverName(options.resolver);
  const answer = await liveResolver(PROVIDERS[provider] as keyof typeof endpoints)(core.owner(domain, selector));
  return { txt: [...answer.txt], state: answer.state };
}

const nonPublic = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
] as const) nonPublic.addSubnet(net, prefix, 'ipv4');
for (const [net, prefix] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]] as const) {
  nonPublic.addSubnet(net, prefix, 'ipv6');
}
const globalUnicast6 = new BlockList();
globalUnicast6.addSubnet('2000::', 3, 'ipv6');

function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return !nonPublic.check(address, 'ipv4');
  return family === 6 && globalUnicast6.check(address, 'ipv6') && !nonPublic.check(address, 'ipv6');
}

function httpsGet(domain: string, address: string, family: number, path: string, timeout: number): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const req = httpsRequest({
      host: domain, servername: domain, path, method: 'GET', agent: false, timeout,
      headers: { Accept: 'text/plain', 'Accept-Encoding': 'identity' },
      // Pin the connection to the address checked above; TLS still authenticates the signing domain.
      lookup: ((_host: string, opts: { all?: boolean }, callback: (...args: unknown[]) => void) => {
        if (opts?.all) callback(null, [{ address, family }]);
        else callback(null, address, family);
      }) as never,
    }, res => {
      const type = (res.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
      const encoding = res.headers['content-encoding'] ?? 'identity';
      if (res.statusCode !== 200 || type !== 'text/plain' || encoding !== 'identity') {
        res.destroy();
        reject(new core.DiscoveryError(`Unexpected response (HTTP ${res.statusCode}; expected text/plain)`));
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      res.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > 46) { res.destroy(); reject(new core.DiscoveryError('Response exceeds size or time limit')); return; }
        chunks.push(chunk);
      });
      res.on('end', () => resolve(new Uint8Array(Buffer.concat(chunks))));
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(Object.assign(new Error('Publisher HTTPS deadline exceeded'), { code: 'ETIMEDOUT' })));
    req.on('error', reject);
    req.end();
  });
}

const connectErrors = new Set(['ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH', 'EADDRNOTAVAIL']);

/** The 32-byte key served at httpsKeyUrl (no redirects, size-bounded, public destinations only). */
export async function fetchHttpsKey(domain: string, selector: string): Promise<Uint8Array> {
  core.owner(domain, selector);
  if (/(?:^|\.)(?:localhost|local|internal|home\.arpa)$/.test(domain)) {
    throw new core.DiscoveryError('Publisher key requires a public DNS hostname');
  }
  const deadline = Date.now() + 6000;
  try {
    const found = await dnsPromises.lookup(`${domain}.`, { all: true, verbatim: true });
    if (!found.length || found.some(a => !isPublicAddress(a.address))) {
      throw new core.DiscoveryError('Publisher HTTPS destination is not public');
    }
    const addresses = [...new Map(found.map(a => [a.address, a])).values()];
    for (const [i, { address, family }] of addresses.entries()) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw new core.DiscoveryError('Publisher HTTPS deadline exceeded');
      try {
        const body = await httpsGet(domain, address, family, `/.well-known/sdpp/${selector}.txt`, Math.min(remaining, 3000));
        return plain(core.keyFromHttps(body));
      } catch (error) {
        const code = (error as { code?: string }).code;
        if (!(code && connectErrors.has(code)) || i === addresses.length - 1) throw error;
      }
    }
    throw new core.DiscoveryError('Publisher HTTPS could not connect');
  } catch (error) {
    if (error instanceof core.DiscoveryError) throw error;
    throw new core.DiscoveryError(`Publisher HTTPS key unavailable or invalid: ${(error as Error).message}`);
  }
}

/** True when every record (at least one) is Verified (DNSSEC) or Verified (DNS + HTTPS). */
export function isVerified(report: Report): boolean {
  return report.records.length > 0 && report.records.every(r => r.status === VERIFIED_DNSSEC || r.status === VERIFIED_DNS_HTTPS);
}

/** SDPP's strict Ed25519 check (canonical, non-small-order A and R; S < L) of a raw message (extension). */
export function strictVerify(publicKeyBytes: Uint8Array, signature: Uint8Array, message: Uint8Array): boolean {
  return core.strictVerify(bytesArg(publicKeyBytes, 'publicKey'), bytesArg(signature, 'signature'), bytesArg(message, 'message'));
}

// --- 5. RFC 3161 timestamps ------------------------------------------------------------------------------------

function selectRecord(spec: number | string, count: number): number {
  if (spec === 'last') return count - 1;
  const n = typeof spec === 'number' ? spec : /^[0-9]+$/.test(spec) ? Number(spec) : NaN;
  if (!Number.isInteger(n)) throw new Error("record must be a positive integer or 'last'");
  if (n < 1 || n > count) throw new Error('record must identify a line in the supplied signature (starting at 1)');
  return n - 1;
}

interface Target { lines: string[]; index: number; record: ReturnType<typeof core.parse>; embedded?: embed.Extracted }

/** Lines, selected index and parsed record of a sidecar or embedded-signature file, checking its signature. */
async function timestampTarget(target: Uint8Array, options: TimestampTargetOptions): Promise<Target> {
  const filename = options.filename ?? undefined;
  let lines: string[], binding = 'detached', embedded: embed.Extracted | undefined;
  if (!(filename ?? '').toLowerCase().endsWith('.sdpp') && embed.detect(target, filename)) {
    const found = await embed.extract(target, filename);
    if (!found?.payload) throw new Error('No embedded SDPP signature found');
    lines = splitSidecar(found.payload);
    binding = found.binding;
    embedded = found;
  } else {
    lines = splitSidecar(target);
  }
  const index = selectRecord(options.record ?? 1, lines.length);
  const record = parseLine(lines[index]);
  if (embedded && !equal(record.digest, sha256(embedded.content))) {
    throw new Error('Selected record digest does not match embedded file content');
  }
  if (!core.strictVerify(record.publicKey, record.signature, core.signingMessage(record.unsigned, binding))) {
    throw new Error('Selected record has an invalid signature');
  }
  return { lines, index, record, embedded };
}

/** A DER RFC 3161 TimeStampReq over the selected record's 64 signature bytes. */
export async function timestampRequest(target: Uint8Array, options: TimestampTargetOptions = {}): Promise<Uint8Array> {
  const { record } = await timestampTarget(bytesArg(target, 'target'), options);
  const nonce = randomBytes(16);
  if (nonce[0] === 0) nonce[0] = 1;
  const request = new Sequence({ value: [
    new Integer({ value: 1 }),
    new Sequence({ value: [
      new Sequence({ value: [new ObjectIdentifier({ value: SHA256_OID })] }),
      new OctetString({ valueHex: sha256(record.signature) }),
    ] }),
    new Integer({ valueHex: nonce[0] & 0x80 ? concat(Uint8Array.of(0), nonce) : nonce }),
    new Asn1Boolean({ value: true }),
  ] });
  return der(request);
}

async function readLimited(res: Response, limit: number): Promise<Uint8Array> {
  if (!res.body) return new Uint8Array();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
    size += chunk.length;
    if (size > limit) throw new core.EvidenceError(`TSA response exceeds ${limit} bytes`);
    chunks.push(chunk);
  }
  return concat(...chunks);
}

/** POST a TimeStampReq to a TSA and return its TimeStampResp bytes (`timeout` in seconds, default 30). */
export async function fetchTimestamp(url: string, request: Uint8Array, options: { timeout?: number } = {}): Promise<Uint8Array> {
  if (!/^https?:\/\//.test(url)) throw new Error('Expected an HTTP(S) TSA URL');
  const res = await fetch(url, {
    method: 'POST', body: bytesArg(request, 'request'), redirect: 'manual',
    headers: { 'Content-Type': 'application/timestamp-query', Accept: 'application/timestamp-reply' },
    signal: AbortSignal.timeout((options.timeout ?? 30) * 1000),
  });
  if (res.status !== 200) throw new core.EvidenceError(`TSA returned HTTP ${res.status}`);
  return readLimited(res, core.MAX_RECORD);
}

function strictSchema(bytes: Uint8Array) {
  const parsed = fromBER(bytes);
  if (parsed.offset === -1 || parsed.offset !== bytes.length) throw new Error('Invalid or trailing ASN.1 data');
  return parsed.result;
}

function intBytes(value: Integer | undefined) {
  return value ? new Uint8Array(value.valueBlock.valueHexView) : undefined;
}

/** The exact TimeStampToken bytes of a granted response that matches the request and the selected signature. */
function responseToken(response: Uint8Array, query: Uint8Array, signature: Uint8Array): Uint8Array {
  try {
    const req = new TimeStampReq({ schema: strictSchema(query) });
    const respSchema = strictSchema(response);
    const resp = new TimeStampResp({ schema: respSchema });
    if (resp.status.status !== 0 && resp.status.status !== 1) {
      throw new core.EvidenceError('The authority did not grant the timestamp request');
    }
    if (!resp.timeStampToken) throw new Error('Missing timeStampToken');
    const tokenBlock = (respSchema as Sequence).valueBlock.value[1];
    const token = new Uint8Array(tokenBlock.valueBeforeDecodeView);
    const ci = new ContentInfo({ schema: strictSchema(token) });
    const sd = new SignedData({ schema: ci.content });
    const eContent = sd.encapContentInfo.eContent;
    if (!eContent) throw new Error('Missing TSTInfo');
    const info = new TSTInfo({ schema: strictSchema(new Uint8Array(eContent.getValue())) });
    const reqNonce = intBytes(req.nonce), infoNonce = intBytes(info.nonce);
    if (req.version !== 1 || req.certReq !== true || !reqNonce || !infoNonce || !equal(reqNonce, infoNonce) ||
        req.messageImprint.hashAlgorithm.algorithmId !== SHA256_OID ||
        !equal(new Uint8Array(req.messageImprint.hashedMessage.valueBlock.valueHexView), sha256(signature)) ||
        (req.reqPolicy !== undefined && req.reqPolicy !== info.policy)) {
      throw new core.EvidenceError('Timestamp request, response nonce, policy or selected signature does not match');
    }
    return token;
  } catch (error) {
    if (error instanceof core.EvidenceError || !(error instanceof Error)) throw error;
    throw new core.EvidenceError(`Invalid timestamp exchange: ${error.message}`);
  }
}

/** Validate a TSA response and append `; tst=<token>` to the selected record (sidecar or embedded file). */
export async function timestampAttach(target: Uint8Array, request: Uint8Array, response: Uint8Array, tsaRoots: TsaRootsInput,
                                      options: TimestampTargetOptions = {}): Promise<Uint8Array> {
  const input = bytesArg(target, 'target');
  const { lines, index, record, embedded } = await timestampTarget(input, options);
  const token = responseToken(bytesArg(response, 'response'), bytesArg(request, 'request'), record.signature);
  await roots(tsaRoots).validate(token, record.signature);
  const updated = [...lines];
  updated[index] += `; tst=${b64(token)}`;
  if (updated[index].length > core.MAX_RECORD) throw new Error('Timestamp would exceed the 32768-byte record limit');
  core.parse(updated[index]);
  const payload = ascii.encode(updated.join('\n') + '\n');
  if (!embedded) return payload;
  const binding = embed.BINDINGS.find(b => b.name === embedded.binding)!;
  const data = binding.insert(embedded.content, payload);
  const check = await embed.extract(data, options.filename ?? undefined);
  if (!check?.payload || !equal(check.content, embedded.content) || !equal(check.payload, payload)) {
    throw new Error('Timestamped embedded signature did not round-trip');
  }
  return plain(data);
}

/** Validate one RFC 3161 token for one 64-byte SDPP signature against TSA roots. */
export async function verifyTimestamp(token: Uint8Array, signature: Uint8Array, tsaRoots: TsaRootsInput): Promise<TimestampProof> {
  const proof = await roots(tsaRoots).validate(bytesArg(token, 'token'), bytesArg(signature, 'signature'));
  return { time: proof.trusted_time, authority: proof.authority };
}

/** Parse a PEM bundle of TSA root certificates (error if empty). */
export function loadTsaRoots(pem: string | Uint8Array): TsaRoots {
  return new TsaRoots(pem);
}
