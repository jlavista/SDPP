/**
 * SDPP (Simple Domain Provenance Protocol) for Node.js — the public library API of libraries/API.md (version 0.3.0).
 *
 * Signatures are pure ML-DSA (FIPS 204, `@noble/post-quantum`) and every hash is SHA-512. The protocol logic is the
 * browser reference implementation in web/*.ts, bundled into this package at build time.
 */
import { promises as fs } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { dirname, join, relative, sep } from 'node:path';
import { Boolean as Asn1Boolean, fromBER, Integer, ObjectIdentifier, OctetString, Sequence } from 'asn1js';
import { ContentInfo, SignedData, TimeStampReq, TimeStampResp, TSTInfo } from 'pkijs';
import * as core from '../../../web/core';
import * as embed from '../../../web/embed';
import * as keyfile from '../../../web/keyfile';
import * as keyhistory from '../../../web/keyhistory';
import { liveResolver, singleResolver, type Provider } from '../../../web/doh';
import { policy as witnessPolicy } from '../../../web/witness';
import { summarize as summarizeRecords, inputDomain as mapDomain } from '../../../web/results';
import { archivalImprintInput as rawArchivalImprintInput, DEFAULT_ROOT_ANCHORS as DEFAULT_ARCHIVE_ROOT_ANCHORS } from '../../../web/dnssec-archive';
import { PUBLIC_TSA_ROOTS_PEM as PUBLIC_ROOTS, PUBLIC_TSA_ROOTS_VERSION as ROOTS_VERSION } from '../../../web/public-tsa-roots';
import { signRecord } from '../../../web/sign-core';
import { publicTimestampValidator, timestampValidator } from '../../../web/timestamps';
import { verifyInput } from '../../../web/verify-input';
import { fetchHistory as fetchHistoryBytes, publisherGet } from './node-network';

// --- Types and constants --------------------------------------------------------------------------------------

/** A registry name: `mldsa87` (ML-DSA-87, the default) or `mldsa65` (ML-DSA-65). */
export type Algorithm = 'mldsa87' | 'mldsa65';
/** An ML-DSA private key: the algorithm and the 32-byte FIPS 204 seed ξ. */
export interface PrivateKey { readonly algorithm: Algorithm; readonly seed: Uint8Array }
export type Status = 'Verified (DNSSEC)' | 'Verified (DNS + HTTPS)' | 'Verified (DNS, 3 resolvers)' |
  'Verified (DNS + public record)' | 'Invalid' | 'Revoked' | 'Unable to verify' | 'Unsigned';
export type AuthorizationPath = 'dnssec' | 'dns+https' | 'dns' | 'dns+public-record';
export type ResolverName = 'cloudflare' | 'google' | 'quad9' | 'dnssb';
export type WitnessId = 'ia' | 'arquivo' | 'perma';
export interface Witness {
  id: WitnessId;
  observations: { at: number; match: boolean; url: string }[];
  links: string[];
  note: string;
}
export type DnssecState = 'secure' | 'insecure' | 'indeterminate';

export interface Answer { txt: readonly string[]; state: DnssecState }
export interface SignResult { mode: 'embedded' | 'detached'; format: string | null; file: Uint8Array; sidecar: Uint8Array | null }
export interface Extracted { format: string; content: Uint8Array; payload: Uint8Array | null }
/** A parsed signature record (`Record` in libraries/API.md). */
export interface SdppRecord {
  algorithm: Algorithm; domain: string; selector: string; publicKey: Uint8Array; time: number; digest: Uint8Array;
  signature: Uint8Array; source: string | null; timestampTokens: string[]; dnsArchive: string | null; unsigned: string;
  /** Every unsigned evidence field after `b`, as [name, value] pairs in wire order (`tst`, `dns`, `kh`, unknown names). */
  evidence: [string, string][];
}
export interface OfflineResult {
  domain: string | null; selector: string | null; time: number | null; algorithm: string | null; valid: boolean; reason: string;
}
export interface TimestampTrust {
  anchorSha256: string;
  trustSource: 'built-in' | 'user-supplied';
  trustVersion: string | null;
}
export interface TimeEvidence {
  status: 'absent' | 'not checked' | 'untrusted' | 'trusted';
  tokens: number;
  proofs: (TimestampTrust & { token: number; renewal: boolean; time: number; authority: string })[];
  /** Original time: the earliest passing direct token (Unix seconds). */
  trustedTime: number | null;
  authority: string | null;
  /** The latest passing renewal (Unix seconds). */
  renewedTime: number | null;
  renewedAuthority: string | null;
  /** Earliest certificate notAfter in the latest passing token's path (advisory, Unix seconds). */
  renewBefore: number | null;
  chains?: { direct: number; authority: string; renewed: number | null; renewedAuthority: string | null }[];
  /** Exact TSTInfo.accuracy in ms of the earliest passing direct token, or null when omitted. */
  accuracyMs?: number | null;
  /** Direct imprint type ('bare' or 'joint'). */
  imprint?: 'bare' | 'joint' | null;
  warnings: string[];
}
export interface ArchiveEvidence {
  proofs: TimeEvidence['proofs'];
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
export interface TimeProof extends TimestampTrust {
  time: number;
  exactTime: number;
  accuracyMs?: number | null;
  authority: string;
  notAfter: number;
}
export interface Result {
  resolvers?: readonly string[];
  witnesses?: Witness[];
  threshold?: number;
  minWitnesses?: number;
  conflict?: number | null;
  firstSeen?: number | null;
  onRecordSince?: number | null;
  publisherConsentRequired?: boolean;
  status: Status; reason: string; domain: string | null; selector: string | null; algorithm: string | null;
  time: number | null; timeEvidence: TimeEvidence | null; archiveEvidence?: ArchiveEvidence | null;
  path?: AuthorizationPath; keyNotAfter?: number | null;
}
export interface Report {
  binding: string; records: Result[]; keyLookups: number; httpsLookups: number;
  dnssecValidation?: 'local' | 'resolver' | 'caller';
  resolver?: ResolverName;
}

export function inputDomain(text: string): string { return mapDomain(text); }

export function summarize(value: Report, expectedDomain?: string) {
  return summarizeRecords(value, expectedDomain);
}
export interface TimestampProof extends TimestampTrust {
  time: number;
  exactTime?: number;
  accuracyMs?: number | null;
  authority: string;
  notAfter: number;
}
/** The fields of a well-formed `v=1` record whose algorithm is not implemented. */
export interface UnsupportedFields { algorithm: string; domain: string; selector: string; time: number }

/** A key history event (section 6). */
export type HistoryEvent = 'add' | 'retire' | 'revoke';
export type HistoryLevel = 'error' | 'warning' | 'note';
/** One parsed key history entry. `keyFingerprint` is the decoded `ph`; `publicKey` (`p`) is present on `add` only. */
export interface HistoryEntry {
  line: string;
  /** `U`: the line up to `; pb=`, else up to `; ob=`, else the whole line. */
  unsigned: string;
  event: HistoryEvent; domain: string; selector: string; algorithm: Algorithm; keyFingerprint: Uint8Array; time: number;
  notAfter: number | null; root: boolean; prev: Uint8Array | null; endorser: string | null; publicKey: Uint8Array | null;
  endorsement: Uint8Array | null;
  /** SHA-512 of `line`: what the next entry's `prev` and a record's `kh` commit to. */
  digest: Uint8Array;
}
/**
 * A selector's key as the history records it. `added` and `revoked` are entry indexes; `anchor` is the unendorsed entry
 * its endorsements trace back to.
 */
export interface HistoryKey {
  selector: string; algorithm: Algorithm; keyFingerprint: Uint8Array; publicKey: Uint8Array; root: boolean; added: number;
  endorsedBy: string | null; anchor: number; notAfter: number | null; revoked: number | null;
}
/** A chain error, warning or note (`index` is the entry, or null), or a DNS comparison warning (`selector`). */
export interface HistoryFinding { index: number | null; level: HistoryLevel; code: string; text: string; selector: string | null }
/** The accepted entries, the keys they define (by selector, in order of addition) and the findings (in order). */
export interface HistoryReport {
  readonly domain: string;
  readonly entries: HistoryEntry[];
  readonly keys: Map<string, HistoryKey>;
  readonly findings: HistoryFinding[];
  /** True when no finding is an error. */
  readonly valid: boolean;
  /** The first error finding, or null. */
  readonly error: HistoryFinding | null;
}
/** An active key that endorses a change: its selector and private key, as an object or a `[selector, key]` pair. */
export type HistoryEndorser = { selector: string; key: PrivateKey } | readonly [selector: string, key: PrivateKey];
export interface HistoryAddOptions {
  /** Unix seconds (default now). */
  time?: number | null;
  /** Without it, every entry after the first is an unendorsed change. */
  endorser?: HistoryEndorser | null;
  /** A root key (`r=root`) only endorses and never signs content (default false). */
  root?: boolean;
  /** Retirement cutoff (`na`, Unix seconds) recorded with the key. */
  notAfter?: number | null;
}
export interface HistoryChangeOptions {
  /** Unix seconds (default now). */
  time?: number | null;
  endorser?: HistoryEndorser | null;
}
/** Each selector's single SDPP key record TXT string, or null when it has none. */
export type HistoryDnsRecords =
  ReadonlyMap<string, string | null | undefined> | Readonly<Record<string, string | null | undefined>>;

export interface SignOptions {
  /** Absolute HTTP(S) URI (≤ 2048 octets), stored as `u=`. */
  source?: string | null;
  /** Unix seconds (default now). */
  time?: number | null;
  /** FIPS 204 deterministic signing (test vectors); hedged by default. */
  deterministic?: boolean;
  /** `historyPointer(lines)` of the publisher's key history: appended after `b=` as the unsigned evidence field `kh=`. */
  historyPointer?: string | null;
  witnessPointers?: readonly string[];
}
export interface SignDetachedOptions extends SignOptions { existingSidecar?: Uint8Array | null }
export interface SignEmbeddedOptions extends SignOptions { filename?: string | null }
export interface SignFileOptions extends SignEmbeddedOptions { embed?: boolean }
export interface SignFolderOptions {
  embed?: boolean;
  time?: number | null;
  deterministic?: boolean;
  /** Adds `kh=` to every new record (see SignOptions.historyPointer). */
  historyPointer?: string | null;
  witnessPointers?: readonly string[];
  /** Receives warnings such as a sidecar fallback (default: `warning: …` on stderr). */
  warn?: (message: string) => void;
}
export interface FileOptions { sidecar?: Uint8Array | null; filename?: string | null }
export type TsaRootsInput = 'public' | string | Uint8Array | TsaRoots;
export interface VerifyOptions extends FileOptions {
  /** Verify DNSSEC proofs against pinned IANA roots rather than trusting AD. */
  localDnssec?: boolean;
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
  /** Independent classified answers. Return null only for an unavailable transport. */
  lookupProvider?: (name: string, provider: ResolverName) => Answer | null | Promise<Answer | null>;
  witnesses?: readonly WitnessId[];
  threshold?: number;
  minWitnesses?: number;
  witnessGet?: (url: string, limit: number, signal: AbortSignal, at?: number) => Promise<Uint8Array>;
  /** Explicitly authorize publisher contact. Pass fetchHttpsKey or a callback returning the key body. */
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

export const VERSION = '0.3.0';
export const ALGORITHMS: readonly Algorithm[] = Object.freeze(['mldsa87', 'mldsa65'] as const);
export const DEFAULT_ALGORITHM: Algorithm = 'mldsa87';
export const SUPPORTED_FORMATS: readonly string[] = Object.freeze(embed.BINDINGS.map(b => b.name));
export const RESOLVERS: Readonly<Record<ResolverName, string>> = Object.freeze({
  cloudflare: 'https://cloudflare-dns.com/dns-query',
  google: 'https://dns.google/dns-query',
  quad9: 'https://dns.quad9.net/dns-query',
  dnssb: 'https://doh.dns.sb/dns-query',
});
/** Tool default authorities, tried in this order (the protocol names no TSA). */
export const DEFAULT_TSA_URLS: readonly string[] = Object.freeze(['http://timestamp.digicert.com', 'https://timestamp.sectigo.com']);
export const PUBLIC_TSA_ROOTS_PEM: string = PUBLIC_ROOTS;
export const PUBLIC_TSA_ROOTS_VERSION: string = ROOTS_VERSION;

export const VERIFIED_DNSSEC = 'Verified (DNSSEC)';
export const VERIFIED_DNS_HTTPS = 'Verified (DNS + HTTPS)';
export const VERIFIED_DNS = 'Verified (DNS, 3 resolvers)';
export const VERIFIED_PUBLIC_RECORD = 'Verified (DNS + public record)';
export const INVALID = 'Invalid';
export const REVOKED = 'Revoked';
export const UNABLE_TO_VERIFY = 'Unable to verify';
export const UNSIGNED = 'Unsigned';
export const STATUSES: readonly Status[] = Object.freeze([
  VERIFIED_DNSSEC, VERIFIED_DNS_HTTPS, VERIFIED_DNS, VERIFIED_PUBLIC_RECORD, INVALID, REVOKED, UNABLE_TO_VERIFY, UNSIGNED,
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
/**
 * A malformed key history entry or history, or a broken chain rule (a `FormatError`): `code` names the rule
 * (`malformed`, `broken-chain`, ...) and `index` is the 0-based entry index, or null.
 */
export const HistoryError = keyhistory.HistoryError as unknown as
  ErrorClass<Error & { readonly code: string; readonly index: number | null }>;

for (const [name, error] of Object.entries({
  FormatError, Unsupported, DiscoveryError, Revoked, EvidenceError, ImprintMismatch: core.ImprintMismatch, EmbedError,
  UnsupportedContainer, UnsupportedProfile, KeyFileError, PassphraseError, HistoryError,
})) Object.defineProperty(error.prototype, 'name', { value: name, writable: true, configurable: true });

const SHA512_OID = '2.16.840.1.101.3.4.2.3';
const HTTPS_DEADLINE_MS = 8000;
const PROVIDERS: Readonly<Record<ResolverName, Provider>> = { cloudflare: 'Cloudflare', google: 'Google', quad9: 'Quad9', dnssb: 'DNSSB' };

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

/** Joint archival timestamp imprint input: `"SDPP-DNSSEC1" || 0x00 || SHA-512(I) || SHA-512(decoded_b) || SHA-512(decoded_dns)`. */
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

/** One canonical record line (without LF) over `content` with binding F, ending in `; kh=` with a history pointer. */
function signLine(content: Uint8Array, key: PrivateKey, domain: string, selector: string, binding: string,
                  options: SignOptions): Promise<string> {
  if (options.source != null && typeof options.source !== 'string') throw new TypeError('source must be a string');
  return signRecord(content, checkKey(key), domain, selector, {
    binding, source: options.source ?? undefined, time: when(options.time), deterministic: options.deterministic === true,
    historyPointer: options.historyPointer ?? null, witnessPointers: options.witnessPointers,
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

/** Embed when possible (JS, CSS and JSON require explicit `embed: true`); otherwise a detached sidecar. */
export async function signFile(data: Uint8Array, domain: string, selector: string, key: PrivateKey,
                               options: SignFileOptions = {}): Promise<SignResult> {
  const input = bytesArg(data, 'data');
  if (options.historyPointer != null) keyhistory.checkHistoryPointerValue(options.historyPointer);
  const signing = { ...options, time: when(options.time) };
  if (options.embed ?? !embed.preferSidecar(embed.detect(input, options.filename ?? undefined)?.name)) {
    try {
      const file = await signEmbedded(input, domain, selector, key, signing);
      return { mode: 'embedded', format: detectFormat(input, options.filename), file, sidecar: null };
    } catch (error) {
      if (!(error instanceof embed.UnsupportedContainer || error instanceof embed.UnsupportedProfile)) throw error;
    }
  }
  const sidecar = await signDetached(input, domain, selector, key, { source: signing.source, time: signing.time,
    deterministic: signing.deterministic, historyPointer: signing.historyPointer, witnessPointers: signing.witnessPointers });
  return { mode: 'detached', format: null, file: plain(input), sidecar };
}

interface CurrentRecord { line: string; record: core.SdppRecord }

function currentRecords(payload: Uint8Array | null | undefined, digest: Uint8Array, binding: string): CurrentRecord[] | null {
  if (payload == null) return [];
  let lines;
  try { lines = core.splitLines(payload); } catch (error) {
    if (error instanceof core.FormatError) return [];
    throw error;
  }
  const current: CurrentRecord[] = [];
  for (const line of lines) {
    try {
      const record = core.parse(line);
      if (core.equalBytes(record.digest, digest) && core.verifySignature(record, binding)) current.push({ line, record });
    } catch (error) {
      if (error instanceof core.Unsupported) return null;
      if (!(error instanceof core.FormatError)) throw error;
    }
  }
  return current;
}

async function replaceFile(path: string, data: Uint8Array): Promise<void> {
  let mode;
  try { mode = (await fs.stat(path)).mode; } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }
  const tmp = join(dirname(path), `.sdpp-${randomUUID()}`);
  const handle = await fs.open(tmp, 'wx', mode === undefined ? 0o666 : 0o600);
  try {
    try {
      await handle.writeFile(data);
      if (mode !== undefined) await handle.chmod(mode & 0o777);
    } finally { await handle.close(); }
    await fs.rename(tmp, path);
  } finally { await fs.rm(tmp, { force: true }); }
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
 * and `.sdpp` files are skipped. Keep each record that independently verifies for the content and binding. Supported
 * formats are embedded in place (JS/CSS/JSON require explicit `embed: true`) and a now-redundant sidecar is deleted; a file whose sidecar
 * holds another signer's current record is co-signed in the sidecar instead, because embedding would change the file
 * and invalidate that record.
 */
export async function signFolder(folder: string, domain: string, selector: string, key: PrivateKey,
                                 options: SignFolderOptions = {}): Promise<string[]> {
  if (!(await fs.stat(folder).catch(() => undefined))?.isDirectory()) throw new Error(`${folder} is not a folder`);
  core.owner(domain, selector);
  if (options.historyPointer != null) keyhistory.checkHistoryPointerValue(options.historyPointer);
  const pub = keyfile.publicKeyOf(checkKey(key));
  const warn = options.warn ?? ((message: string) => { process.stderr.write(`warning: ${message}\n`); });
  const signing: SignOptions = { time: when(options.time), deterministic: options.deterministic,
    historyPointer: options.historyPointer, witnessPointers: options.witnessPointers };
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
    const embedding = options.embed ?? !embed.preferSidecar(embed.detect(data, name)?.name);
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
    if (detached === null || embedded === null) {
      warn(`${path}: unsupported record; leaving file and sidecar unchanged`);
      continue;
    }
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
        await replaceFile(path, signed);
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
    await replaceFile(sidecarPath, out);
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
    evidence: record.evidence.map(field => [field.name, field.value]),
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

function roots(input: TsaRootsInput): Pick<TsaRoots, 'validate'> {
  if (input instanceof TsaRoots) return input;
  if (input == null) throw new TypeError('No TSA trust anchors supplied');
  return input === 'public' ? { validate: publicTimestampValidator() } : loadTsaRoots(input);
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
    ...(r.resolvers ? { resolvers: r.resolvers.map(p => p.toLowerCase()) } : {}),
    ...(r.witnesses ? { witnesses: r.witnesses, threshold: r.threshold, minWitnesses: r.minWitnesses,
      firstSeen: r.firstSeen, onRecordSince: r.onRecordSince, conflict: r.conflict } : {}),
    ...(r.publisherConsentRequired ? { publisherConsentRequired: true } : {}),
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
  const lookupProvider = options.lookupProvider;
  if (lookupProvider && (lookupTxt || options.localDnssec)) throw new Error('lookupProvider requires independent classified answers');
  const witness = { browser: false, witnesses: options.witnesses, minWitnesses: options.minWitnesses,
    threshold: options.threshold, get: options.witnessGet };
  const { ids } = witnessPolicy(witness);
  if (lookupTxt && options.localDnssec) throw new Error('localDnssec cannot use a preclassified lookupTxt callback');
  const resolve: core.Resolver | undefined = options.offlineArchiveOnly
    ? undefined
    : lookupTxt
      ? async name => { const answer = await lookupTxt(name); return { txt: [...answer.txt], state: answer.state }; }
      : liveResolver(PROVIDERS[provider], options.localDnssec, lookupProvider ?
        async (name, p) => lookupProvider(name, resolverName(p.toLowerCase())) : undefined);
  const confirm: core.Confirm | undefined = options.offlineArchiveOnly
    ? undefined
    : fetchKey
      ? async (domain, selector) => {
        const body = await fetchKey(domain, selector);
        return typeof body === 'string' ? new TextEncoder().encode(body) : bytesArg(body, 'body');
      }
      : undefined;
  const result = report(await verifyInput(input, {
    sidecar: options.sidecar != null ? bytesArg(options.sidecar, 'sidecar') : undefined, filename: options.filename ?? undefined,
    resolve, confirm, algorithms: accepted, witness: ids.length ? witness : false,
    offlineArchiveOnly: options.offlineArchiveOnly,
    archiveRootAnchors: options.archiveRootAnchors,
    distrustedRootDigests: options.distrustedRootDigests,
    unknownAccuracyMs: options.unknownAccuracyMs,
    minArchiveTsas: options.minArchiveTsas,
    archiveMinRsaBits: options.archiveMinRsaBits,
    validateTimestamp: anchors && ((token, target, opts) => anchors.validate(token, target, opts)),
  }));
  if (result.keyLookups) {
    result.dnssecValidation = lookupTxt || lookupProvider ? 'caller' : options.localDnssec ? 'local' : 'resolver';
    if (!lookupTxt && !lookupProvider) result.resolver = provider;
  }
  return result;
}

/** DNS-over-HTTPS (RFC 8484, DO bit) TXT lookup at dnsName(domain, selector) with its DNSSEC state. */
export async function lookupKey(domain: string, selector: string, options: { resolver?: ResolverName } = {}): Promise<Answer> {
  const provider = resolverName(options.resolver);
  const answer = await singleResolver(PROVIDERS[provider])(core.owner(domain, selector));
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

/** True when the report has at least one record and every record is Verified. */
export function isVerified(value: Report): boolean {
  return value.records.length > 0 && value.records.every(r => [VERIFIED_DNSSEC, VERIFIED_DNS_HTTPS,
    VERIFIED_DNS, VERIFIED_PUBLIC_RECORD].includes(r.status));
}

/**
 * GET httpsKeyUrl(domain, selector): HTTPS only, no credentials, query or referrer, ≤ 256 octets, HTTP 200 and
 * `text/plain`, public destinations only, at most one redirect allowed by redirectAllowed. Returns the body.
 */
export async function fetchHttpsKey(domain: string, selector: string): Promise<Uint8Array> {
  core.owner(domain, selector);
  return publisherGet(domain, `/.well-known/sdpp/${selector}.txt`, core.MAX_HTTPS_LINE, HTTPS_DEADLINE_MS,
    'Publisher HTTPS key line');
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
    anchorSha256: proof.anchorSha256,
    trustSource: proof.trustSource,
    trustVersion: proof.trustVersion,
    notAfter: proof.notAfter,
  };
}

/** Parse a PEM bundle of TSA root certificates (an EvidenceError if it holds none). */
export function loadTsaRoots(pem: string | Uint8Array): TsaRoots {
  return new TsaRoots(pem);
}

// --- 6. Key history ------------------------------------------------------------------------------------------------

function endorserArg(endorser: HistoryEndorser | null | undefined): keyhistory.HistoryEndorser | null {
  if (endorser == null) return null;
  const pair = endorser as unknown as readonly [unknown, unknown];
  const [selector, key] = Array.isArray(pair) ? pair
    : [(endorser as { selector?: unknown }).selector, (endorser as { key?: unknown }).key];
  if (typeof selector !== 'string') throw new TypeError('An endorser is the selector and private key of an active key');
  return { selector, key: checkKey(key as PrivateKey) };
}

/** `https://<domain>/.well-known/sdpp/history/entries.txt` (the domain validates like dnsName). */
export function historyUrl(domain: string): string {
  return keyhistory.historyUrl(domain);
}

/** `https://<domain>/.well-known/sdpp/history/submitter.pub`: the log submitter's public key (OpenSSH ssh-ed25519). */
export function historySubmitterUrl(domain: string): string {
  return keyhistory.historySubmitterUrl(domain);
}

/** `https://<domain>/.well-known/sdpp/history/<index>.proof`: the log proof of entry `index` (0 to 2047). */
export function historyProofUrl(domain: string, index: number): string {
  return keyhistory.historyProofUrl(domain, index);
}

/**
 * GET historyUrl(domain) under the rules of fetchHttpsKey (HTTPS only; no credentials, query or referrer; public
 * destinations; HTTP 200 and `text/plain`; at most one redirect, to the same path on the alternate host), at most
 * 16,777,216 octets within 60 seconds. A failure is a DiscoveryError. It contacts the publisher even on the DNSSEC
 * path, so file verifiers call it only after the user opts in.
 */
export async function fetchHistory(domain: string): Promise<Uint8Array> {
  return fetchHistoryBytes(domain);
}

/**
 * The entries of `entries.txt`: empty input has none; otherwise at most 16,777,216 octets ending in LF and at most
 * 2,048 non-empty printable ASCII lines of at most 131,072 octets. A HistoryError (`malformed`, null index) otherwise.
 */
export function splitHistory(data: Uint8Array | string): string[] {
  return keyhistory.splitHistory(data);
}

/** One entry on its own: grammar, the entry rules and `pb` (every failure is a HistoryError `malformed`). */
export function parseHistoryEntry(line: string): HistoryEntry {
  return keyhistory.parseHistoryEntry(line);
}

/** The chain rules over a domain's whole history, in order; checking stops at the first error. */
export function verifyHistory(lines: Iterable<string>, domain: string): HistoryReport {
  return keyhistory.verifyHistory(lines, domain);
}

/** splitHistory then verifyHistory; a framing error becomes a report with one `malformed` error (null index). */
export function readHistory(data: Uint8Array | string, domain: string): HistoryReport {
  return keyhistory.readHistory(data, domain);
}

/** The one line a verifier shows beside, never instead of, the result of a record signed by `selector` with that key. */
export function historyKeySummary(report: HistoryReport, selector: string, publicKey: Uint8Array): string {
  return keyhistory.historyKeySummary(report, selector, bytesArg(publicKey, 'publicKey'));
}

/** For monitors: warnings from comparing a valid history with live key records (selector → TXT or null), by selector. */
export function compareHistoryDns(report: HistoryReport, dns: HistoryDnsRecords): HistoryFinding[] {
  return keyhistory.compareHistoryDns(report, dns);
}

/** Groups of different entries for the same domain with the same `prev` (an honest publisher never produces one). */
export function findHistoryForks(lines: Iterable<string>): string[][] {
  return keyhistory.findHistoryForks(lines);
}

/** Null when `current` keeps every entry of `pinned` (it may append); otherwise the first rewritten or removed index. */
export function historyDivergence(pinned: readonly string[], current: readonly string[]): number | null {
  return keyhistory.historyDivergence([...pinned], [...current]);
}

/** SHA-256 of an entry line without its LF: the 32-octet message logged in Sigsum. */
export function historyLogMessage(line: string): Uint8Array {
  return keyhistory.historyLogMessage(line);
}

/** The signing input KI(role) of `U` for `pop` (the new key) or `endorse` (the endorser), for external signers. */
export function historySigningInput(role: 'pop' | 'endorse', unsigned: string): Uint8Array {
  return keyhistory.historySigningInput(role, unsigned);
}

/** The `kh` value for records signed now: canonical Base64 SHA-512 of the last line (an error for an empty history). */
export function historyPointer(lines: readonly string[]): string {
  return keyhistory.historyPointer([...lines]);
}

/**
 * Where a record's `kh` places its signing in a valid history of the record's domain (a `pointer-found` note and any
 * `pointer-before-added` or `pointer-after-revoked` warning, or one `pointer-ambiguous`, `pointer-malformed` or
 * `pointer-not-found` warning). Empty without `kh`, for an invalid history or when the domains differ.
 */
export function checkHistoryPointer(report: HistoryReport, record: SdppRecord): HistoryFinding[] {
  const evidence = record.evidence.map(field => {
    if (Array.isArray(field)) return { name: String(field[0]), value: String(field[1]) };
    const named = field as unknown as core.EvidenceField;
    return { name: named.name, value: named.value };
  });
  return keyhistory.checkHistoryPointer(report, { domain: record.domain, selector: record.selector, evidence });
}

/**
 * The `add` entry (without LF) that appends the key under `selector` to the valid history `lines` (empty to start
 * one), signed by the key (`pb`) and, with an endorser, by the endorser (`ob`). A HistoryError rather than an entry
 * that breaks a chain rule.
 */
export function historyAdd(lines: readonly string[], domain: string, selector: string, key: PrivateKey,
                           options: HistoryAddOptions = {}): string {
  return keyhistory.historyAdd([...lines], domain, selector, checkKey(key), {
    time: options.time, root: options.root === true, notAfter: options.notAfter, endorser: endorserArg(options.endorser),
  });
}

/** The `retire` entry setting the retirement cutoff `notAfter` (the key record's `na`) of an active key. */
export function historyRetire(lines: readonly string[], domain: string, selector: string, notAfter: number,
                              options: HistoryChangeOptions = {}): string {
  return keyhistory.historyRetire([...lines], domain, selector, notAfter, {
    time: options.time, endorser: endorserArg(options.endorser),
  });
}

/** The `revoke` entry for an active key (revoke its DNS key record first). */
export function historyRevoke(lines: readonly string[], domain: string, selector: string,
                              options: HistoryChangeOptions = {}): string {
  return keyhistory.historyRevoke([...lines], domain, selector, { time: options.time, endorser: endorserArg(options.endorser) });
}
