/**
 * SDPP (Simple Domain Provenance Protocol) for Node.js — the public library API of libraries/API.md (version 0.2.0).
 *
 * Signatures are pure ML-DSA (FIPS 204, `@noble/post-quantum`) and every hash is SHA-512. The protocol logic is the
 * browser reference implementation in web/*.ts, bundled into this package at build time.
 */
import { promises as dnsPromises } from 'node:dns';
import { promises as fs } from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { BlockList, isIP } from 'node:net';
import { join, relative, sep } from 'node:path';
import { Boolean as Asn1Boolean, fromBER, Integer, ObjectIdentifier, OctetString, Sequence } from 'asn1js';
import { ContentInfo, SignedData, TimeStampReq, TimeStampResp, TSTInfo } from 'pkijs';
import * as core from '../../../web/core';
import * as embed from '../../../web/embed';
import * as keyfile from '../../../web/keyfile';
import { liveResolver, type Provider } from '../../../web/doh';
import { archivalImprintInput as rawArchivalImprintInput, DEFAULT_ROOT_ANCHORS as DEFAULT_ARCHIVE_ROOT_ANCHORS } from '../../../web/dnssec-archive';
import { PUBLIC_TSA_ROOTS_PEM as PUBLIC_ROOTS } from '../../../web/public-tsa-roots';
import { signRecord } from '../../../web/sign-core';
import { timestampValidator } from '../../../web/timestamps';
import { verifyInput } from '../../../web/verify-input';

// --- Types and constants --------------------------------------------------------------------------------------

/** A registry name: `mldsa87` (ML-DSA-87, the default) or `mldsa65` (ML-DSA-65). */
export type Algorithm = 'mldsa87' | 'mldsa65';
/** An ML-DSA private key: the algorithm and the 32-byte FIPS 204 seed ξ. */
export interface PrivateKey { readonly algorithm: Algorithm; readonly seed: Uint8Array }
export type Status = 'Verified (DNSSEC)' | 'Verified (DNS + HTTPS)' | 'Invalid' | 'Revoked' | 'Unable to verify' | 'Unsigned';
export type AuthorizationPath = 'dnssec' | 'dns+https';
export type ResolverName = 'cloudflare' | 'google' | 'quad9';
export type DnssecState = 'secure' | 'insecure' | 'indeterminate';

export interface Answer { txt: readonly string[]; state: DnssecState }
export interface SignResult { mode: 'embedded' | 'detached'; format: string | null; file: Uint8Array; sidecar: Uint8Array | null }
export interface Extracted { format: string; content: Uint8Array; payload: Uint8Array | null }
/** A parsed signature record (`Record` in libraries/API.md). */
export interface SdppRecord {
  algorithm: Algorithm; domain: string; selector: string; publicKey: Uint8Array; time: number; digest: Uint8Array;
  signature: Uint8Array; source: string | null; timestampTokens: string[]; dnsArchive: string | null; unsigned: string;
}
export interface OfflineResult {
  domain: string | null; selector: string | null; time: number | null; algorithm: string | null; valid: boolean; reason: string;
}
export interface TimeEvidence {
  status: 'absent' | 'not checked' | 'untrusted' | 'trusted';
  tokens: number;
  /** Original time: the earliest passing direct token (Unix seconds). */
  trustedTime: number | null;
  authority: string | null;
  /** The latest passing renewal (Unix seconds). */
  renewedTime: number | null;
  renewedAuthority: string | null;
  /** Earliest certificate notAfter in the latest passing token's path (advisory, Unix seconds). */
  renewBefore: number | null;
  /** Exact TSTInfo.accuracy in ms of the earliest passing direct token, or null when omitted. */
  accuracyMs?: number | null;
  /** Direct imprint type ('bare' or 'joint'). */
  imprint?: 'bare' | 'joint' | null;
  warnings: string[];
}
export interface ArchiveEvidence {
  status: 'absent' | 'not checked' | 'verified' | 'revoked' | 'unverified';
  reason: string;
  attestedTime: number | null;
  accuracyMs: number | null;
  authority: string | null;
  renewedTime: number | null;
  renewedAuthority: string | null;
  chainDepth: number | null;
  cnameHops: number | null;
  algorithmsUsed: string[];
  rootAnchorId: string | null;
  revocationChecked: boolean;
  warnings: string[];
}
export interface RootTrustAnchor {
  id: string;
  keyTag: number;
  algorithm: number;
  digestType: number;
  digest: string;
  validFrom: number;
  validUntil: number | null;
}
export interface TimestampValidateOptions {
  policyTime?: number;
}
export interface TimeProof {
  time: number;
  exactTime: number;
  accuracyMs?: number | null;
  authority: string;
  notAfter: number;
}
export interface Result {
  status: Status; reason: string; domain: string | null; selector: string | null; algorithm: string | null;
  time: number | null; timeEvidence: TimeEvidence | null; archiveEvidence?: ArchiveEvidence | null;
  path?: AuthorizationPath; keyNotAfter?: number | null;
}
export interface Report { binding: string; records: Result[]; keyLookups: number; httpsLookups: number }
export interface TimestampProof {
  time: number;
  exactTime?: number;
  accuracyMs?: number | null;
  authority: string;
  notAfter: number;
}
/** The fields of a well-formed `v=1` record whose algorithm is not implemented. */
export interface UnsupportedFields { algorithm: string; domain: string; selector: string; time: number }

export interface SignOptions {
  /** Absolute HTTP(S) URI (≤ 2048 octets), stored as `u=`. */
  source?: string | null;
  /** Unix seconds (default now). */
  time?: number | null;
  /** FIPS 204 deterministic signing (test vectors); hedged by default. */
  deterministic?: boolean;
}
export interface SignDetachedOptions extends SignOptions { existingSidecar?: Uint8Array | null }
export interface SignEmbeddedOptions extends SignOptions { filename?: string | null }
export interface SignFileOptions extends SignEmbeddedOptions { embed?: boolean }
export interface SignFolderOptions {
  embed?: boolean;
  time?: number | null;
  deterministic?: boolean;
  /** Receives warnings such as a sidecar fallback (default: `warning: …` on stderr). */
  warn?: (message: string) => void;
}
export interface FileOptions { sidecar?: Uint8Array | null; filename?: string | null }
export type TsaRootsInput = 'public' | string | Uint8Array | TsaRoots;
export interface VerifyOptions extends FileOptions {
  resolver?: ResolverName;
  /** TSA trust anchors (`public`, PEM text or bytes, or loadTsaRoots output); null or absent skips timestamps. */
  tsaRoots?: TsaRootsInput | null;
  /** Local policy: the accepted algorithm names (default both). */
  algorithms?: readonly string[] | null;
  /** Explicit opt-in offline archive-only mode (0 network lookups; live revocation NOT checked). */
  offlineArchiveOnly?: boolean;
  /** Pinned RFC 9718 DNS root trust anchors for archived DNSSEC chains (defaults to official IANA Root KSKs). */
  archiveRootAnchors?: readonly RootTrustAnchor[];
  /** Uppercase hex DS digests of distrusted DNS root trust anchors. */
  distrustedRootDigests?: readonly string[];
  /** Optional uncertainty bound (ms) when TSA omits TSTInfo.accuracy; default null (fail closed). */
  unknownAccuracyMs?: number | null;
  /** Minimum independent TSAs required for na= cutoffs and archived DNSSEC chains (default 1). */
  minArchiveTsas?: number;
  /** Minimum RSA modulus bits permitted in archived DNSSEC chains (default 1024). */
  archiveMinRsaBits?: number;
  /** Testing hook replacing DNS: receives the owner name without a trailing dot. */
  lookupTxt?: (name: string) => Answer | Promise<Answer>;
  /** Testing hook replacing the publisher HTTPS GET: returns the body (a string is encoded as UTF-8) or throws. */
  fetchHttpsKey?: (domain: string, selector: string) => Uint8Array | string | Promise<Uint8Array | string>;
}
export interface TimestampTargetOptions {
  /** 1-based record number or `last` (default 1). */
  record?: number | string;
  filename?: string | null;
}
export interface TimestampRequestOptions extends TimestampTargetOptions {
  /** Cover the record's last `tst` (a renewal) instead of its signature. */
  renew?: boolean;
}
export interface TimestampAttachOptions extends TimestampTargetOptions {
  /** Whether the request is a renewal; undefined detects it from the request imprint. */
  renew?: boolean | null;
}

interface ErrorClass<T extends Error = Error> { new (message?: string): T; readonly prototype: T }

export const VERSION = '0.2.0';
export const ALGORITHMS: readonly Algorithm[] = Object.freeze(['mldsa87', 'mldsa65'] as const);
export const DEFAULT_ALGORITHM: Algorithm = 'mldsa87';
export const SUPPORTED_FORMATS: readonly string[] = Object.freeze(embed.BINDINGS.map(b => b.name));
export const RESOLVERS: Readonly<Record<ResolverName, string>> = Object.freeze({
  cloudflare: 'https://cloudflare-dns.com/dns-query',
  google: 'https://dns.google/dns-query',
  quad9: 'https://dns.quad9.net/dns-query',
});
/** Tool default authorities, tried in this order (the protocol names no TSA). */
export const DEFAULT_TSA_URLS: readonly string[] = Object.freeze(['http://timestamp.digicert.com', 'https://timestamp.sectigo.com']);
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
/** A well-framed future version, or a `v=1` record with an unknown algorithm (result `Unable to verify`). */
export const Unsupported = core.Unsupported as unknown as ErrorClass<Error & { readonly fields?: UnsupportedFields }>;
/** Key discovery failed (verification result `Unable to verify`). */
export const DiscoveryError: ErrorClass = core.DiscoveryError;
/** The key record revokes the selector (a `DiscoveryError`; verification result `Revoked`). */
export const Revoked: ErrorClass = core.Revoked;
/** Invalid or untrusted RFC 3161 timestamp evidence, or a failed TSA exchange. */
export const EvidenceError: ErrorClass = core.EvidenceError;
/** Malformed, duplicated or misplaced embedded SDPP block (a `FormatError`). */
export const EmbedError: ErrorClass = embed.EmbedError;
/** The bytes are not a supported container, or the payload does not fit it (a `FormatError`). */
export const UnsupportedContainer: ErrorClass = embed.UnsupportedContainer;
/** A signed file is outside its format's profile (an `EmbedError`; verification result `Unable to verify`). */
export const UnsupportedProfile: ErrorClass = embed.UnsupportedProfile;
/** A key file that is not a supported ML-DSA private key, or malformed DER. */
export const KeyFileError: ErrorClass = keyfile.KeyFileError;
/** A key file needs a passphrase (`needed` true) or the passphrase is wrong (`needed` false); a `KeyFileError`. */
export const PassphraseError = keyfile.PassphraseError as unknown as ErrorClass<Error & { readonly needed: boolean }>;

for (const [name, error] of Object.entries({
  FormatError, Unsupported, DiscoveryError, Revoked, EvidenceError, ImprintMismatch: core.ImprintMismatch, EmbedError,
  UnsupportedContainer, UnsupportedProfile, KeyFileError, PassphraseError,
})) Object.defineProperty(error.prototype, 'name', { value: name, writable: true, configurable: true });

const SHA512_OID = '2.16.840.1.101.3.4.2.3';
const HTTPS_DEADLINE_MS = 8000;
const PROVIDERS: Readonly<Record<ResolverName, Provider>> = { cloudflare: 'Cloudflare', google: 'Google', quad9: 'Quad9' };

const latin1 = (bytes: Uint8Array) => Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('latin1');
const fromLatin1 = (text: string) => new Uint8Array(Buffer.from(text, 'latin1'));
const plain = (data: Uint8Array) => new Uint8Array(data);
const lines = (records: readonly string[]) => fromLatin1(records.map(line => line + '\n').join(''));

function bytesArg(value: Uint8Array, name: string): Uint8Array {
  if (!(value instanceof Uint8Array)) throw new TypeError(`${name} must be a Uint8Array`);
  return value;
}

function concat(...parts: Uint8Array[]) {
  return new Uint8Array(Buffer.concat(parts));
}

// --- 1. Keys ---------------------------------------------------------------------------------------------------

function algorithmArg(algorithm: string): Algorithm {
  if (!ALGORITHMS.includes(algorithm as Algorithm)) {
    throw new Error(`Unknown algorithm '${algorithm}'; expected one of ${ALGORITHMS.join(', ')}`);
  }
  return algorithm as Algorithm;
}

function checkKey(key: PrivateKey): keyfile.PrivateKey {
  if (!key || typeof key !== 'object' || !(key.seed instanceof Uint8Array) || key.seed.length !== 32 ||
      !ALGORITHMS.includes(key.algorithm)) {
    throw new TypeError('Expected an ML-DSA private key ({ algorithm, seed } from generateKey or loadPrivateKey)');
  }
  return { algorithm: key.algorithm, seed: key.seed };
}

function passphraseArg(passphrase: string | Uint8Array | null | undefined): string | undefined {
  if (passphrase == null) return undefined;
  if (typeof passphrase === 'string') return passphrase;
  if (passphrase instanceof Uint8Array) {
    try { return new TextDecoder('utf-8', { fatal: true }).decode(passphrase); } catch {
      throw new TypeError('A passphrase given as bytes must be UTF-8');
    }
  }
  throw new TypeError('passphrase must be a string or a Uint8Array');
}

/** Raw public key bytes of a private key, or a raw public key validated by its length. */
function rawPublicKey(key: PrivateKey | Uint8Array): Uint8Array {
  if (key instanceof Uint8Array) {
    keyAlgorithm(key);
    return key;
  }
  return publicKey(key);
}

/** A new random private key (`mldsa87` by default). */
export function generateKey(algorithm: Algorithm | string = DEFAULT_ALGORITHM): PrivateKey {
  return keyfile.generateKey(algorithmArg(algorithm));
}

/** Load a PEM `PRIVATE KEY` (RFC 9881 seed or both form) or `ENCRYPTED PRIVATE KEY` (PBES2). */
export async function loadPrivateKey(data: Uint8Array | string, passphrase?: string | Uint8Array | null): Promise<PrivateKey> {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : bytesArg(data, 'data');
  return keyfile.loadPrivateKey(bytes, passphraseArg(passphrase));
}

/**
 * Seed-only PKCS#8 PEM. With a passphrase: `ENCRYPTED PRIVATE KEY`, PBES2 / PBKDF2-HMAC-SHA256 (600,000 iterations)
 * / AES-256-CBC. Without one the PEM is unencrypted.
 */
export async function exportPrivateKey(key: PrivateKey, passphrase?: string | Uint8Array | null): Promise<string> {
  return keyfile.exportPrivateKey(checkKey(key), passphraseArg(passphrase));
}

/** `mldsa65` or `mldsa87` for a private key, or for a raw public key (from its length). */
export function keyAlgorithm(key: PrivateKey | Uint8Array): Algorithm {
  if (key instanceof Uint8Array) {
    const algorithm = core.publicKeyAlgorithm(key);
    if (!algorithm) throw new TypeError('Expected a raw ML-DSA-65 (1952-octet) or ML-DSA-87 (2592-octet) public key');
    return algorithm;
  }
  return checkKey(key).algorithm;
}

/** The raw ML-DSA public key (1952 or 2592 octets). */
export function publicKey(key: PrivateKey): Uint8Array {
  return plain(keyfile.publicKeyOf(checkKey(key)));
}

/** `Base64(SHA-512(publicKey))`, the `ph` value of the key record (88 characters). */
export function keyFingerprint(key: Uint8Array | PrivateKey): string {
  return core.fingerprint(rawPublicKey(key));
}

/** `<selector>._sdpp.<domain>` (a FormatError for an invalid domain or selector). */
export function dnsName(domain: string, selector: string): string {
  return core.owner(domain, selector);
}

/** `v=SDPP1; a=<algorithm>; ph=<keyFingerprint>[; na=<unix>]`. */
export function dnsTxtRecord(key: Uint8Array | PrivateKey, notAfter?: number): string {
  const raw = rawPublicKey(key);
  return core.keyRecordLine(keyAlgorithm(raw), raw, notAfter);
}

/** `v=SDPP1; a=<algorithm>; ph=` (an empty `ph` revokes the selector). */
export function revocationTxtRecord(algorithm: Algorithm | string = DEFAULT_ALGORITHM): string {
  return core.revocationLine(algorithmArg(algorithm));
}

/** `https://<domain>/.well-known/sdpp/<selector>.txt`. */
export function httpsKeyUrl(domain: string, selector: string): string {
  core.owner(domain, selector);
  return core.httpsKeyUrl(domain, selector);
}

/** The body to serve at httpsKeyUrl: the DNS line plus LF. */
export function httpsKeyFile(key: Uint8Array | PrivateKey, notAfter?: number): string {
  return dnsTxtRecord(key, notAfter) + '\n';
}

/** Pinned IANA DNSSEC Root Trust Anchors used for archived `dns=` chain validation. */
export const DEFAULT_ROOT_ANCHORS: readonly RootTrustAnchor[] = DEFAULT_ARCHIVE_ROOT_ANCHORS;

/** Joint archival timestamp imprint input: `"SDPP-DNSSEC1" || 0x00 || I || 0x00 || decoded_b || 0x00 || decoded_dns`. */
export function archivalImprintInput(record: SdppRecord, binding = 'detached'): Uint8Array {
  if (record.dnsArchive === null) throw new core.FormatError('Record does not contain a dns= archive field');
  return plain(rawArchivalImprintInput(core.signingInput(record.unsigned, binding), record.signature, core.from64(record.dnsArchive)));
}

/** `https://<domain>/.well-known/sdpp/<selector>.pub`. */
export function publicKeyUrl(domain: string, selector: string): string {
  core.owner(domain, selector);
  return core.publicKeyUrl(domain, selector);
}

/** `Base64(publicKey)` plus LF: the optional discovery file at publicKeyUrl (verifiers never use it). */
export function publicKeyFile(key: Uint8Array | PrivateKey): string {
  return core.base64(rawPublicKey(key)) + '\n';
}

// --- 2. Signing ------------------------------------------------------------------------------------------------

function when(time?: number | null): number {
  if (time == null) return Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(time) || time < 0) throw new TypeError('time must be a nonnegative integer number of Unix seconds');
  return time;
}

/** One canonical record line (without LF) over `content` with binding F. */
function signLine(content: Uint8Array, key: PrivateKey, domain: string, selector: string, binding: string,
                  options: SignOptions): Promise<string> {
  if (options.source != null && typeof options.source !== 'string') throw new TypeError('source must be a string');
  return signRecord(content, checkKey(key), domain, selector, {
    binding, source: options.source ?? undefined, time: when(options.time), deterministic: options.deterministic === true,
  });
}

/** One record line + LF over SHA-512 of `content` (binding `detached`); `existingSidecar` lines are kept first. */
export async function signDetached(content: Uint8Array, domain: string, selector: string, key: PrivateKey,
                                   options: SignDetachedOptions = {}): Promise<Uint8Array> {
  const existing = options.existingSidecar != null ? core.splitLines(bytesArg(options.existingSidecar, 'existingSidecar')) : [];
  const line = await signLine(bytesArg(content, 'content'), key, domain, selector, 'detached', options);
  const sidecar = lines([...existing, line]);
  core.splitLines(sidecar);
  return sidecar;
}

/** A copy of the file with a new record embedded (appended to any existing embedded payload). */
export async function signEmbedded(data: Uint8Array, domain: string, selector: string, key: PrivateKey,
                                   options: SignEmbeddedOptions = {}): Promise<Uint8Array> {
  const found = await embed.prepareForSigning(bytesArg(data, 'data'), options.filename ?? undefined);
  if (!found) throw new embed.UnsupportedContainer(`Embedding supports ${SUPPORTED_FORMATS.join(', ')} files`);
  let existingLines: string[] = [];
  if (found.payload) {
    try { existingLines = core.splitLines(found.payload); } catch (error) {
      if (error instanceof core.FormatError) throw new embed.EmbedError(`Malformed existing embedded SDPP payload: ${error.message}`);
      throw error;
    }
  }
  const line = await signLine(found.content, key, domain, selector, found.binding, options);
  const payload = lines([...existingLines, line]);
  if (existingLines.length >= core.MAX_RECORDS) {
    throw new embed.UnsupportedContainer(`Embedded SDPP block already holds ${core.MAX_RECORDS} records`);
  }
  if (payload.length > core.MAX_SDPP) {
    throw new embed.UnsupportedContainer(`Embedded SDPP data would exceed ${core.MAX_SDPP} octets`);
  }
  core.splitLines(payload);
  return plain(await embed.embedPayload(found.binding, found.content, payload));
}

/** Embed when possible (default); otherwise, or when the payload does not fit, a detached sidecar. */
export async function signFile(data: Uint8Array, domain: string, selector: string, key: PrivateKey,
                               options: SignFileOptions = {}): Promise<SignResult> {
  const input = bytesArg(data, 'data');
  const signing = { ...options, time: when(options.time) };
  if (options.embed ?? true) {
    try {
      const file = await signEmbedded(input, domain, selector, key, signing);
      return { mode: 'embedded', format: detectFormat(input, options.filename), file, sidecar: null };
    } catch (error) {
      if (!(error instanceof embed.UnsupportedContainer || error instanceof embed.UnsupportedProfile)) throw error;
    }
  }
  const sidecar = await signDetached(input, domain, selector, key, { source: signing.source, time: signing.time,
    deterministic: signing.deterministic });
  return { mode: 'detached', format: null, file: plain(input), sidecar };
}

interface CurrentRecord { line: string; record: core.SdppRecord }

/**
 * The payload's parsed records when every record parses, covers `digest`, and verifies cryptographically under its
 * enclosed public key for `binding`; otherwise none (stale or forged records are dropped).
 */
function currentRecords(payload: Uint8Array | null | undefined, digest: Uint8Array, binding: string): CurrentRecord[] {
  if (payload == null) return [];
  try {
    const parsed = core.splitLines(payload).map(line => ({ line, record: core.parse(line) }));
    return parsed.every(({ record }) => core.equalBytes(record.digest, digest) && core.verifySignature(record, binding))
      ? parsed
      : [];
  } catch (error) {
    if (error instanceof core.FormatError || error instanceof core.Unsupported) return [];
    throw error;
  }
}

async function isSymlinkPath(path: string): Promise<boolean> {
  try { return (await fs.lstat(path)).isSymbolicLink(); } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false;
    throw error;
  }
}

async function folderFiles(folder: string): Promise<string[]> {
  const out: string[] = [];
  const walk = async (dir: string) => {
    for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
      if (entry.name.startsWith('.') || entry.isSymbolicLink()) continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) await walk(full);
      else if (entry.isFile() && !entry.name.endsWith('.sdpp')) out.push(full);
    }
  };
  await walk(folder);
  const key = (path: string) => relative(folder, path).split(sep).map(part => process.platform === 'win32' ? part.toLowerCase() : part);
  const order = (a: string[], b: string[]) => {
    for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
    return a.length - b.length;
  };
  return out.map(path => ({ path, key: key(path) })).sort((a, b) => order(a.key, b.key)).map(item => item.path);
}

async function readOptional(path: string): Promise<Uint8Array | null> {
  try { return new Uint8Array(await fs.readFile(path)); } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw error;
  }
}

/**
 * Sign every file in `folder` (recursively) that lacks a current record from `domain`/`selector` under `key`; returns
 * the written paths (the signed file when embedded in place, otherwise its `.sdpp` sidecar). Dot-paths, symbolic links
 * and `.sdpp` files are skipped. A sidecar set or embedded set counts only when every record in it parses, covers the
 * current content and verifies cryptographically for the binding; otherwise it is replaced as a whole. Supported
 * formats are embedded in place (unless `embed` is false) and a now-redundant sidecar is deleted; a file whose sidecar
 * holds another signer's current record is co-signed in the sidecar instead, because embedding would change the file
 * and invalidate that record.
 */
export async function signFolder(folder: string, domain: string, selector: string, key: PrivateKey,
                                 options: SignFolderOptions = {}): Promise<string[]> {
  if (!(await fs.stat(folder).catch(() => undefined))?.isDirectory()) throw new Error(`${folder} is not a folder`);
  core.owner(domain, selector);
  const pub = keyfile.publicKeyOf(checkKey(key));
  const embedding = options.embed ?? true;
  const warn = options.warn ?? ((message: string) => { process.stderr.write(`warning: ${message}\n`); });
  const signing: SignOptions = { time: when(options.time), deterministic: options.deterministic };
  const isMine = (r: core.SdppRecord) => r.domain === domain && r.selector === selector && core.equalBytes(r.publicKey, pub);
  const written: string[] = [];
  for (const path of await folderFiles(folder)) {
    if (await isSymlinkPath(path)) continue;
    const name = path.slice(path.lastIndexOf(sep) + 1);
    const sidecarPath = `${path}.sdpp`;
    if (await isSymlinkPath(sidecarPath)) {
      warn(`${sidecarPath}: refusing to follow symbolic link; skipping ${name}`);
      continue;
    }
    const data = new Uint8Array(await fs.readFile(path));
    const existing = await readOptional(sidecarPath);
    const detached = currentRecords(existing, await core.digest(data), 'detached');
    // Why a file that could carry an embedded signature gets a sidecar instead.
    let fallback: string | undefined;
    let found: embed.Extracted | undefined;
    try {
      found = await (embedding ? embed.prepareForSigning(data, name) : embed.extract(data, name));
    } catch (error) {
      if (!(error instanceof core.FormatError)) throw error;
      fallback = error.message;
    }
    const embedded = found ? currentRecords(found.payload, await core.digest(found.content), found.binding) : [];
    if (embedded.some(item => isMine(item.record))) continue;
    if (embedding && found && detached.some(item => !isMine(item.record))) {
      found = undefined;
      fallback = `${name}.sdpp holds other signers' signatures, which embedding would invalidate by changing the file`;
    }
    if (embedding && found) {
      let signed: Uint8Array | undefined;
      try {
        const payload = lines([...embedded.map(item => item.line), await signLine(found.content, key, domain, selector, found.binding, signing)]);
        core.splitLines(payload);
        signed = await embed.embedPayload(found.binding, found.content, payload);
      } catch (error) {
        if (!(error instanceof core.FormatError)) throw error;
        fallback = error.message;
      }
      if (signed) {
        if (await isSymlinkPath(path)) {
          warn(`${path}: refusing to overwrite symbolic link`);
          continue;
        }
        await fs.writeFile(path, signed);
        if (existing !== null && !(await isSymlinkPath(sidecarPath))) await fs.unlink(sidecarPath);
        written.push(path);
        continue;
      }
    }
    if (detached.some(item => isMine(item.record))) continue;
    if (embedding && fallback !== undefined) warn(`${path}: ${fallback}; signing in ${name}.sdpp instead`);
    const out = lines([...detached.map(item => item.line), await signLine(data, key, domain, selector, 'detached', signing)]);
    try { core.splitLines(out); } catch (error) {
      if (error instanceof core.FormatError) throw new core.FormatError(`${sidecarPath}: ${error.message}`);
      throw error;
    }
    if (await isSymlinkPath(sidecarPath)) {
      warn(`${sidecarPath}: refusing to overwrite symbolic link`);
      continue;
    }
    await fs.writeFile(sidecarPath, out);
    written.push(sidecarPath);
  }
  return written;
}

// --- 3. Inspecting ---------------------------------------------------------------------------------------------

/** The embedded binding identifier for a file, or null. */
export function detectFormat(data: Uint8Array, filename?: string | null): string | null {
  return embed.detect(bytesArg(data, 'data'), filename ?? undefined)?.name ?? null;
}

/** `C` and the embedded payload, or null when the file is not a supported container. */
export async function extractEmbedded(data: Uint8Array, filename?: string | null): Promise<Extracted | null> {
  const found = await embed.extract(bytesArg(data, 'data'), filename ?? undefined);
  return found ? { format: found.binding, content: plain(found.content), payload: found.payload ? plain(found.payload) : null } : null;
}

/** `C`, the exact signed bytes (an error if no embedded signature is present). */
export async function stripEmbedded(data: Uint8Array, filename?: string | null): Promise<Uint8Array> {
  const found = await embed.extract(bytesArg(data, 'data'), filename ?? undefined);
  if (!found?.payload) throw new core.FormatError('No embedded SDPP signature found');
  return plain(found.content);
}

/** Parse one record line with the strict version 1 grammar and limits (`Unsupported` for a future version or algorithm). */
export function parseRecord(line: string | Uint8Array): SdppRecord {
  const record = core.parse(typeof line === 'string' ? line : latin1(bytesArg(line, 'line')));
  return {
    algorithm: record.algorithm, domain: record.domain, selector: record.selector, publicKey: plain(record.publicKey),
    time: record.time, digest: plain(record.digest), signature: plain(record.signature), source: record.source,
    timestampTokens: [...record.tokens], dnsArchive: record.dns, unsigned: record.unsigned,
  };
}

/** The record lines of a detached sidecar (strict framing). */
export function parseSidecar(data: Uint8Array): string[] {
  return core.splitLines(bytesArg(data, 'data'));
}

// --- 4. Verifying ----------------------------------------------------------------------------------------------

/** (binding, C, payload) as verify selects them; payload undefined means unsigned. */
async function signedTarget(data: Uint8Array, sidecar: Uint8Array | null | undefined, filename: string | null | undefined):
    Promise<[string, Uint8Array, Uint8Array | undefined]> {
  if (sidecar != null) return ['detached', data, bytesArg(sidecar, 'sidecar')];
  const found = await embed.extract(data, filename ?? undefined);
  if (found?.payload) return [found.binding, found.content, found.payload];
  return ['detached', data, undefined];
}

/**
 * Check digests and ML-DSA signatures with the enclosed keys, without network access (no domain authorization).
 * An unsigned file gives an empty list; malformed framing throws a FormatError.
 */
export async function verifyOffline(data: Uint8Array, options: FileOptions = {}): Promise<OfflineResult[]> {
  const [binding, content, payload] = await signedTarget(bytesArg(data, 'data'), options.sidecar, options.filename);
  if (!payload) return [];
  const records = core.splitLines(payload);
  const digest = await core.digest(content);
  return records.map((line): OfflineResult => {
    let record: core.SdppRecord;
    try { record = core.parse(line); } catch (error) {
      if (error instanceof core.Unsupported) {
        const f = error.fields;
        return { domain: f?.domain ?? null, selector: f?.selector ?? null, time: f?.time ?? null, algorithm: f?.algorithm ?? null,
          valid: false, reason: error.message };
      }
      if (!(error instanceof core.FormatError)) throw error;
      return { domain: null, selector: null, time: null, algorithm: null, valid: false, reason: error.message };
    }
    const meta = { domain: record.domain, selector: record.selector, time: record.time, algorithm: record.algorithm };
    if (!core.equalBytes(record.digest, digest)) return { ...meta, valid: false, reason: 'Content digest mismatch' };
    if (!core.verifySignature(record, binding)) return { ...meta, valid: false, reason: 'Signature does not match the enclosed key' };
    return { ...meta, valid: true, reason: `Signature verifies with the enclosed ${record.algorithm} key` };
  });
}

function resolverName(name: string | null | undefined): ResolverName {
  const value = name || 'cloudflare';
  if (!Object.hasOwn(RESOLVERS, value)) throw new Error(`Unknown resolver '${value}'; expected one of ${Object.keys(RESOLVERS).join(', ')}`);
  return value as ResolverName;
}

function policy(algorithms: readonly string[] | null | undefined): readonly string[] | undefined {
  if (algorithms == null || !algorithms.length) return undefined;
  if (typeof algorithms === 'string' || !Array.isArray(algorithms)) throw new TypeError('algorithms must be an array of algorithm names');
  return [...new Set(algorithms.map(name => algorithmArg(name)))];
}

/** Parsed TSA trust anchors (from loadTsaRoots). */
export class TsaRoots {
  /** The PEM bundle these roots were loaded from. */
  readonly pem: string;
  /** The number of root certificates. */
  readonly count: number;
  readonly #validate: core.TimestampValidator;
  constructor(pem: string | Uint8Array) {
    const text = typeof pem === 'string' ? pem : latin1(bytesArg(pem, 'pem'));
    this.#validate = timestampValidator(text);
    this.pem = text;
    this.count = text.match(/-----BEGIN CERTIFICATE-----/g)?.length ?? 0;
  }
  /** @internal Validates one token whose imprint must be SHA-512(target). */
  validate(
    token: Uint8Array,
    target: Uint8Array,
    options?: TimestampValidateOptions,
  ): Promise<TimeProof> {
    return this.#validate(token, target, options);
  }
}

function roots(input: TsaRootsInput): TsaRoots {
  if (input instanceof TsaRoots) return input;
  if (input == null) throw new TypeError('No TSA trust anchors supplied');
  return loadTsaRoots(input === 'public' ? PUBLIC_TSA_ROOTS_PEM : input);
}

function evidence(value: core.TimeEvidence | null): TimeEvidence | null {
  return value && { ...value, warnings: [...value.warnings] };
}

function archiveEvidenceCopy(value: core.ArchiveEvidence | null | undefined): ArchiveEvidence | null | undefined {
  if (value === undefined) return undefined;
  return value && { ...value, algorithmsUsed: [...value.algorithmsUsed], warnings: [...value.warnings] };
}

function report(value: core.Report): Report {
  const records = value.records.map((r): Result => ({
    status: r.status, reason: r.reason, domain: r.domain, selector: r.selector, algorithm: r.algorithm, time: r.time,
    timeEvidence: evidence(r.timeEvidence),
    ...(r.archiveEvidence !== undefined ? { archiveEvidence: archiveEvidenceCopy(r.archiveEvidence) } : {}),
    ...(r.path !== undefined ? { path: r.path } : {}),
    ...(r.keyNotAfter !== undefined ? { keyNotAfter: r.keyNotAfter } : {}),
  }));
  return { binding: value.binding, records, keyLookups: value.keyLookups, httpsLookups: value.httpsLookups };
}

/** The draft's full verification procedure: `sidecar` if given, otherwise the embedded signature, otherwise `Unsigned`. */
export async function verify(data: Uint8Array, options: VerifyOptions = {}): Promise<Report> {
  const input = bytesArg(data, 'data');
  const provider = resolverName(options.resolver);
  const accepted = policy(options.algorithms);
  const anchors = options.tsaRoots != null ? roots(options.tsaRoots) : undefined;
  const lookupTxt = options.lookupTxt, fetchKey = options.fetchHttpsKey;
  const resolve: core.Resolver | undefined = options.offlineArchiveOnly
    ? undefined
    : lookupTxt
      ? async name => { const answer = await lookupTxt(name); return { txt: [...answer.txt], state: answer.state }; }
      : liveResolver(PROVIDERS[provider]);
  const confirm: core.Confirm | undefined = options.offlineArchiveOnly
    ? undefined
    : fetchKey
      ? async (domain, selector) => {
        const body = await fetchKey(domain, selector);
        return typeof body === 'string' ? new TextEncoder().encode(body) : bytesArg(body, 'body');
      }
      : fetchHttpsKey;
  return report(await verifyInput(input, {
    sidecar: options.sidecar != null ? bytesArg(options.sidecar, 'sidecar') : undefined, filename: options.filename ?? undefined,
    resolve, confirm, algorithms: accepted,
    offlineArchiveOnly: options.offlineArchiveOnly,
    archiveRootAnchors: options.archiveRootAnchors,
    distrustedRootDigests: options.distrustedRootDigests,
    unknownAccuracyMs: options.unknownAccuracyMs,
    minArchiveTsas: options.minArchiveTsas,
    archiveMinRsaBits: options.archiveMinRsaBits,
    validateTimestamp: anchors && ((token, target, opts) => anchors.validate(token, target, opts)),
  }));
}

/** DNS-over-HTTPS (RFC 8484, DO bit) TXT lookup at dnsName(domain, selector) with its DNSSEC state. */
export async function lookupKey(domain: string, selector: string, options: { resolver?: ResolverName } = {}): Promise<Answer> {
  const provider = resolverName(options.resolver);
  const answer = await liveResolver(PROVIDERS[provider])(core.owner(domain, selector));
  return { txt: [...answer.txt], state: answer.state };
}

/**
 * Whether a redirect from httpsKeyUrl(domain, selector) may be followed: status 301, 302, 307 or 308 to the same path
 * on the alternate host (`www.<domain>`, or `<domain>` without its leading `www.`), default port, no userinfo, query or
 * fragment. A relative Location is resolved against the request URL first.
 */
export function redirectAllowed(domain: string, selector: string, status: number, location: string): boolean {
  return core.redirectAllowed(domain, selector, status, location);
}

/** True when the report has at least one record and every record is Verified (DNSSEC or DNS + HTTPS). */
export function isVerified(value: Report): boolean {
  return value.records.length > 0 && value.records.every(r => r.status === VERIFIED_DNSSEC || r.status === VERIFIED_DNS_HTTPS);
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

interface HttpsReply { status: number; location?: string; body?: Uint8Array }

/** One GET pinned to a checked address; the body is read only for HTTP 200 (text/plain, identity, ≤ 256 octets). */
function httpsGet(host: string, address: string, family: number, path: string, timeout: number): Promise<HttpsReply> {
  return new Promise((resolve, reject) => {
    const req = httpsRequest({
      host, servername: host, path, method: 'GET', agent: false,
      headers: { Accept: 'text/plain', 'Accept-Encoding': 'identity' },
      // Pin the connection to the address checked by publicGet; TLS still authenticates the host name.
      lookup: ((_host: string, opts: { all?: boolean }, callback: (...args: unknown[]) => void) => {
        if (opts?.all) callback(null, [{ address, family }]);
        else callback(null, address, family);
      }) as never,
    }, res => {
      const status = res.statusCode ?? 0;
      if (status !== 200) {
        const location = res.headers.location;
        res.destroy();
        resolve({ status, location: typeof location === 'string' ? location : undefined });
        return;
      }
      const type = (res.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
      const encoding = (res.headers['content-encoding'] ?? 'identity').trim().toLowerCase();
      if (type !== 'text/plain' || encoding !== 'identity') {
        res.destroy();
        reject(new core.DiscoveryError(`Publisher HTTPS response is not identity-encoded text/plain (${type || 'no media type'})`));
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      res.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > core.MAX_HTTPS_LINE) {
          res.destroy();
          reject(new core.DiscoveryError(`Publisher HTTPS response exceeds ${core.MAX_HTTPS_LINE} octets`));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => resolve({ status, body: new Uint8Array(Buffer.concat(chunks)) }));
      res.on('error', reject);
    });
    const timer = setTimeout(() => req.destroy(Object.assign(new Error('Publisher HTTPS deadline exceeded'), { code: 'ETIMEDOUT' })), timeout);
    req.on('close', () => clearTimeout(timer));
    req.on('error', reject);
    req.end();
  });
}

const connectErrors = new Set(['ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH', 'EADDRNOTAVAIL']);

async function lookupWithDeadline(host: string, deadline: number) {
  const remaining = deadline - Date.now();
  if (remaining <= 0) throw new core.DiscoveryError('Publisher HTTPS deadline exceeded');
  let timer: ReturnType<typeof setTimeout> | undefined;
  const lookup = dnsPromises.lookup(`${host}.`, { all: true, verbatim: true });
  // Prevent an unhandled rejection if the deadline fires before lookup fails.
  lookup.catch(() => {});
  try {
    return await Promise.race([
      lookup,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new core.DiscoveryError('Publisher HTTPS deadline exceeded')), remaining);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** GET https://<host><path> on port 443, only when every address of the host is public. */
async function publicGet(host: string, path: string, deadline: number): Promise<HttpsReply> {
  if (/(?:^|\.)(?:localhost|local|internal|home\.arpa)$/.test(host)) {
    throw new core.DiscoveryError('Publisher HTTPS requires a public DNS hostname');
  }
  const found = await lookupWithDeadline(host, deadline);
  if (!found.length || found.some(a => !isPublicAddress(a.address))) {
    throw new core.DiscoveryError('Publisher HTTPS destination is not public');
  }
  const addresses = [...new Map(found.map(a => [a.address, a])).values()];
  for (const [i, { address, family }] of addresses.entries()) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) break;
    try {
      return await httpsGet(host, address, family, path, Math.min(remaining, 4000));
    } catch (error) {
      const code = (error as { code?: string }).code;
      if (!(code && connectErrors.has(code)) || i === addresses.length - 1) throw error;
    }
  }
  throw new core.DiscoveryError('Publisher HTTPS deadline exceeded');
}

/**
 * GET httpsKeyUrl(domain, selector): HTTPS only, no credentials, query or referrer, ≤ 256 octets, HTTP 200 and
 * `text/plain`, public destinations only, at most one redirect allowed by redirectAllowed. Returns the body.
 */
export async function fetchHttpsKey(domain: string, selector: string): Promise<Uint8Array> {
  core.owner(domain, selector);
  const deadline = Date.now() + HTTPS_DEADLINE_MS;
  const path = `/.well-known/sdpp/${selector}.txt`;
  const redirect = (status: number) => [301, 302, 303, 307, 308].includes(status) || (status >= 300 && status < 400);
  try {
    let reply = await publicGet(domain, path, deadline);
    if (!reply.body) {
      if (!redirect(reply.status)) throw new core.DiscoveryError(`Publisher HTTPS returned HTTP ${reply.status}`);
      if (!core.redirectAllowed(domain, selector, reply.status, reply.location ?? '')) {
        throw new core.DiscoveryError(`Publisher HTTPS redirect is not allowed (HTTP ${reply.status})`);
      }
      reply = await publicGet(core.alternateHost(domain)!, path, deadline);
      if (!reply.body) {
        throw new core.DiscoveryError(redirect(reply.status) ? 'Publisher HTTPS redirected more than once'
          : `Publisher HTTPS returned HTTP ${reply.status}`);
      }
    }
    return reply.body;
  } catch (error) {
    if (error instanceof core.DiscoveryError) throw error;
    throw new core.DiscoveryError(`Publisher HTTPS key line unavailable: ${(error as Error).message}`);
  }
}

// --- 5. RFC 3161 timestamps ------------------------------------------------------------------------------------

function selectRecord(spec: number | string | undefined, count: number): number {
  const value = spec ?? 1;
  if (value === 'last') return count - 1;
  const n = typeof value === 'number' ? value : /^\s*[0-9]+\s*$/.test(value) ? Number(value) : NaN;
  if (!Number.isInteger(n)) throw new Error("record must be a positive integer or 'last'");
  if (n < 1 || n > count) throw new Error('record must identify a line in the supplied signature (starting at 1)');
  return n - 1;
}

interface Target { lines: string[]; index: number; record: core.SdppRecord; embedded?: embed.Extracted }

/** Lines, selected index and parsed record of a sidecar or embedded-signature file, after checking that record. */
async function timestampTarget(target: Uint8Array, options: TimestampTargetOptions): Promise<Target> {
  const filename = options.filename ?? undefined;
  let records: string[], binding = 'detached', embedded: embed.Extracted | undefined;
  if (!(filename ?? '').toLowerCase().endsWith('.sdpp') && embed.detect(target, filename)) {
    const found = await embed.extract(target, filename);
    if (!found?.payload) throw new core.FormatError('No embedded SDPP signature found');
    records = core.splitLines(found.payload);
    binding = found.binding;
    embedded = found;
  } else {
    records = core.splitLines(target);
  }
  const index = selectRecord(options.record, records.length);
  const record = core.parse(records[index]);
  if (embedded && !core.equalBytes(record.digest, await core.digest(embedded.content))) {
    throw new Error('Selected record digest does not match embedded file content');
  }
  if (!core.verifySignature(record, binding)) throw new Error('Selected record has an invalid signature');
  if (record.tokens.length >= core.MAX_TIMESTAMPS) throw new Error(`Selected record already has ${core.MAX_TIMESTAMPS} timestamps`);
  return { lines: records, index, record, embedded };
}

/** The bytes a new token covers: the decoded signature, or for a renewal the record's last decoded `tst`. */
function covered(record: core.SdppRecord, renew: boolean): Uint8Array {
  if (!renew) return record.signature;
  const last = record.tokens.at(-1);
  if (last === undefined) throw new Error('Selected record has no timestamp to renew');
  try { return core.from64(last); } catch {
    throw new Error("Selected record's last timestamp is not canonical Base64");
  }
}

/**
 * A DER TimeStampReq (v1, SHA-512 imprint, 128-bit random nonce, certReq) over the selected record's decoded
 * signature, or with `renew` over its last decoded `tst`.
 */
export async function timestampRequest(target: Uint8Array, options: TimestampRequestOptions = {}): Promise<Uint8Array> {
  const { record } = await timestampTarget(bytesArg(target, 'target'), options);
  const nonce = crypto.getRandomValues(new Uint8Array(16));
  if (nonce[0] === 0) nonce[0] = 1;
  const request = new Sequence({ value: [
    new Integer({ value: 1 }),
    new Sequence({ value: [
      new Sequence({ value: [new ObjectIdentifier({ value: SHA512_OID })] }),
      new OctetString({ valueHex: core.sha512(covered(record, options.renew === true)) }),
    ] }),
    new Integer({ valueHex: nonce[0] & 0x80 ? concat(Uint8Array.of(0), nonce) : nonce }),
    new Asn1Boolean({ value: true }),
  ] });
  return new Uint8Array(request.toBER(false));
}

async function readLimited(res: Response, limit: number): Promise<Uint8Array> {
  if (!res.body) return new Uint8Array();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
    size += chunk.length;
    if (size > limit) throw new core.EvidenceError(`TSA response exceeds ${limit} octets`);
    chunks.push(chunk);
  }
  return concat(...chunks);
}

/** POST a TimeStampReq to an HTTP(S) TSA (no redirects) and return its TimeStampResp (≤ 131,072 octets; `timeout` in seconds). */
export async function fetchTimestamp(url: string, request: Uint8Array, options: { timeout?: number } = {}): Promise<Uint8Array> {
  let host: string;
  try {
    const parsed = new URL(url);
    if (!/^https?:$/.test(parsed.protocol) || !parsed.hostname) throw new Error();
    host = parsed.hostname;
  } catch {
    throw new TypeError('Expected an HTTP(S) TSA URL');
  }
  let res: Response;
  try {
    res = await fetch(url, {
      method: 'POST', body: plain(bytesArg(request, 'request')), redirect: 'manual',
      headers: { 'Content-Type': 'application/timestamp-query', Accept: 'application/timestamp-reply' },
      signal: AbortSignal.timeout((options.timeout ?? 30) * 1000),
    });
  } catch (error) {
    const cause = (error as { cause?: { message?: string } }).cause?.message ?? (error as Error).message;
    throw new core.EvidenceError(`TSA request to ${host} failed: ${cause}`);
  }
  if (res.status !== 200) {
    await res.body?.cancel();
    throw new core.EvidenceError(`TSA returned HTTP ${res.status}`);
  }
  return readLimited(res, core.MAX_LINE);
}

function strictSchema(bytes: Uint8Array) {
  const parsed = fromBER(bytes);
  if (parsed.offset === -1 || parsed.offset !== bytes.length) throw new Error('Invalid or trailing ASN.1 data');
  return parsed.result;
}

function intBytes(value: Integer | undefined) {
  return value ? new Uint8Array(value.valueBlock.valueHexView) : undefined;
}

/** A version 1 TimeStampReq with a SHA-512 imprint, a nonce and certReq (anything else is an EvidenceError). */
function parseRequest(query: Uint8Array): TimeStampReq {
  let req: TimeStampReq;
  try { req = new TimeStampReq({ schema: strictSchema(query) }); } catch (error) {
    throw new core.EvidenceError(`Invalid timestamp request: ${(error as Error).message}`);
  }
  if (req.version !== 1 || req.certReq !== true || !req.nonce || req.messageImprint.hashAlgorithm.algorithmId !== SHA512_OID ||
      req.messageImprint.hashedMessage.valueBlock.valueHexView.length !== 64) {
    throw new core.EvidenceError('Expected a version 1 TimeStampReq with a SHA-512 imprint, a nonce and certReq');
  }
  return req;
}

/** The exact TimeStampToken bytes of a granted response that answers `query` for `target`. */
function responseToken(response: Uint8Array, query: Uint8Array, target: Uint8Array): Uint8Array {
  const req = parseRequest(query);
  try {
    const respSchema = strictSchema(response);
    const resp = new TimeStampResp({ schema: respSchema });
    if (resp.status.status !== 0 && resp.status.status !== 1) {
      throw new core.EvidenceError('The authority did not grant the timestamp request');
    }
    if (!resp.timeStampToken) throw new core.EvidenceError('The response carries no timestamp token');
    const tokenBlock = (respSchema as Sequence).valueBlock.value[1];
    const token = new Uint8Array(tokenBlock.valueBeforeDecodeView);
    const ci = new ContentInfo({ schema: strictSchema(token) });
    const sd = new SignedData({ schema: ci.content });
    const eContent = sd.encapContentInfo.eContent;
    if (!eContent) throw new core.EvidenceError('Token does not contain TSTInfo');
    const info = new TSTInfo({ schema: strictSchema(new Uint8Array(eContent.getValue())) });
    const imprint = core.sha512(target);
    const reqNonce = intBytes(req.nonce), infoNonce = intBytes(info.nonce);
    if (!reqNonce || !infoNonce || !core.equalBytes(reqNonce, infoNonce) ||
        !core.equalBytes(new Uint8Array(req.messageImprint.hashedMessage.valueBlock.valueHexView), imprint) ||
        info.messageImprint.hashAlgorithm.algorithmId !== SHA512_OID ||
        !core.equalBytes(new Uint8Array(info.messageImprint.hashedMessage.valueBlock.valueHexView), imprint) ||
        (req.reqPolicy !== undefined && req.reqPolicy !== info.policy)) {
      throw new core.EvidenceError('Timestamp request, response nonce, imprint or policy does not match');
    }
    if (token.length > core.MAX_LINE) throw new core.EvidenceError('Timestamp token is too large');
    return token;
  } catch (error) {
    if (error instanceof core.EvidenceError || !(error instanceof Error)) throw error;
    throw new core.EvidenceError(`Invalid timestamp exchange: ${error.message}`);
  }
}

/**
 * Check a TSA response against its request (status, nonce, imprint, policy), validate the token against `tsaRoots`,
 * append `; tst=<Base64 token>` to the selected record and return the new sidecar or file. `renew` undefined detects
 * a renewal request from its imprint. The input is never modified; a broken limit or a payload that does not fit the
 * container is an error.
 */
export async function timestampAttach(target: Uint8Array, request: Uint8Array, response: Uint8Array, tsaRoots: TsaRootsInput,
                                      options: TimestampAttachOptions = {}): Promise<Uint8Array> {
  const t = await timestampTarget(bytesArg(target, 'target'), options);
  const anchors = roots(tsaRoots);
  const query = bytesArg(request, 'request');
  let renew = options.renew;
  if (renew == null) {
    const imprint = new Uint8Array(parseRequest(query).messageImprint.hashedMessage.valueBlock.valueHexView);
    renew = !core.equalBytes(imprint, core.sha512(t.record.signature)) && t.record.tokens.length > 0 &&
      core.equalBytes(imprint, core.sha512(covered(t.record, true)));
  }
  const target64 = covered(t.record, renew);
  const token = responseToken(bytesArg(response, 'response'), query, target64);
  await anchors.validate(token, target64);
  const updated = [...t.lines];
  updated[t.index] += `; tst=${core.base64(token)}`;
  if (updated[t.index].length > core.MAX_LINE) throw new core.FormatError(`Timestamp would exceed the ${core.MAX_LINE}-octet record line limit`);
  core.parse(updated[t.index]);
  const payload = lines(updated);
  core.splitLines(payload);
  if (!t.embedded) return payload;
  return plain(await embed.embedPayload(t.embedded.binding, t.embedded.content, payload));
}

/**
 * Validate one token whose imprint must be SHA-512(`target`) — the decoded signature for a direct token, the decoded
 * preceding token for a renewal — against TSA roots.
 */
export async function verifyTimestamp(token: Uint8Array, target: Uint8Array, tsaRoots: TsaRootsInput): Promise<TimestampProof> {
  const proof = await roots(tsaRoots).validate(bytesArg(token, 'token'), bytesArg(target, 'target'));
  return {
    time: proof.time,
    exactTime: proof.exactTime,
    accuracyMs: proof.accuracyMs ?? null,
    authority: proof.authority,
    notAfter: proof.notAfter,
  };
}

/** Parse a PEM bundle of TSA root certificates (an EvidenceError if it holds none). */
export function loadTsaRoots(pem: string | Uint8Array): TsaRoots {
  return new TsaRoots(pem);
}
