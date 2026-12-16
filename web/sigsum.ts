// Sigsum proofs for the key history (draft-lavista-sdpp-00, "Transparency logging"): a port of python/sdpp/sigsum.py,
// which checks proofs as sigsum-verify from sigsum-go v1.0.0 does. A domain that logs its key history publishes, next
// to entries.txt, the submitter's public key (submitter.pub) and one proof per entry (<n>.proof). The leaf is signed
// by a key in submitter.pub over the entry's 32-octet log message, the tree head is signed by a log in the trust
// policy and cosigned by the policy's quorum of witnesses, and the leaf is included in that tree. A verifier shows
// since when the entry has been on public record: the earliest time at which the verified cosignatures meet the quorum.
//
// Witness cosignatures carry each witness's own clock, so the time is evidence, not proof. Logs and witnesses use
// Ed25519, which is not post-quantum: a log proof is public-record evidence, never a substitute for the ML-DSA
// signatures of the entries. Signatures are checked strictly (canonical encodings only). Nothing here changes an SDPP
// verification result. Pure: the caller supplies the fetch and the policy texts (web/public-log.ts has the built-in
// policies).
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ascii, base64, equalBytes, octets, utf8 } from './core';

export const DEFAULT_POLICY = 'sigsum-generic-2025-1';
export const MAX_PROOF = 65536;
export const MAX_SUBMITTER = 65536;
export const MAX_POLICY = 65536;
/** 9999-12-31T23:59:59Z: later cosignature times are malformed (sigsum-go accepts them). */
export const MAX_TIME = 253402300799;
const MAX_NODE_HASHES = 63;
const POLICY_NAME = /^[a-z0-9][a-z0-9-]+$/;
const LEAF_NAMESPACE = ascii('sigsum.org/v1/tree-leaf\0');
const CHECKPOINT_PREFIX = 'sigsum.org/v1/tree/';
const SSH_ED25519_PREFIX = ascii('\0\0\0\x0bssh-ed25519\0\0\0\x20');
/** Proofs fetched at a time by checkLog. */
const PROOF_FETCHES = 4;

/** The first check that failed, in sigsum-verify's order. */
export type SigsumCode = 'malformed' | 'unknown-submitter' | 'leaf-signature' | 'unknown-log' | 'log-signature' |
  'quorum' | 'inclusion';

/** A proof, submitter.pub or policy that does not parse, or a proof that does not verify. */
export class SigsumError extends Error {
  constructor(message: string, readonly code: SigsumCode = 'malformed') {
    super(message);
    this.name = 'SigsumError';
  }
}

/** A parsed submitter.pub: public keys by key hash (hex SHA-256 of the key), in file order, and its sigsum-policy. */
export interface SubmitterKeys {
  readonly keys: ReadonlyMap<string, Uint8Array>;
  readonly policy: string | null;
}

/** A quorum: one witness (by hex key hash), or a group met when `threshold` of its members are (`none` is 0 of 0). */
export type Quorum = { readonly kind: 'witness'; readonly keyHash: string } |
  { readonly kind: 'group'; readonly threshold: number; readonly members: readonly Quorum[] };

/** A Sigsum trust policy: log keys and witnesses by hex key hash, and the quorum. */
export interface Policy {
  readonly logs: ReadonlyMap<string, Uint8Array>;
  readonly witnesses: ReadonlyMap<string, { readonly name: string; readonly key: Uint8Array }>;
  readonly quorum: Quorum;
}

/** A parsed proof. Version 1 proofs also carried two octets of the leaf checksum, which are not kept. */
export interface Proof {
  readonly version: number;
  readonly logKeyHash: Uint8Array;
  readonly submitterKeyHash: Uint8Array;
  readonly leafSignature: Uint8Array;
  readonly size: bigint;
  readonly rootHash: Uint8Array;
  readonly signature: Uint8Array;
  /** Each witness's cosignature by hex key hash, in file order. */
  readonly cosignatures: ReadonlyMap<string, { readonly time: number; readonly signature: Uint8Array }>;
  readonly leafIndex: bigint;
  readonly path: readonly Uint8Array[];
}

/** A witness whose cosignature verified: its name in the policy and its cosignature time. */
export type Witness = readonly [name: string, time: number];

/**
 * A proof that verifies. `time` is the earliest cosignature time at which the verified cosignatures meet the quorum
 * (null when the quorum needs no witness); `witnesses` lists each policy witness whose cosignature verified, by time
 * and then name.
 */
export interface ProofResult {
  readonly time: number | null;
  readonly witnesses: readonly Witness[];
}

/** The log check of one entry: verified, missing (no proof could be fetched) or invalid, with the reason. */
export interface LogEntry {
  readonly index: number;
  readonly status: 'verified' | 'missing' | 'invalid';
  readonly time: number | null;
  readonly witnesses: readonly Witness[];
  readonly reason: string | null;
}

/**
 * The log check of a key history: `checked`, with an entry per requested index, or `unavailable` (no submitter.pub),
 * `invalid` (submitter.pub does not parse) or `unknown-policy` (its sigsum-policy is not a known policy).
 */
export interface LogCheck {
  readonly status: 'checked' | 'unavailable' | 'invalid' | 'unknown-policy';
  readonly policy: string | null;
  readonly entries: ReadonlyMap<number, LogEntry>;
  readonly reason: string | null;
}

/** Policy texts by name. */
export type PolicyTexts = ReadonlyMap<string, Uint8Array | string>;

const hex = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** The input as one character per octet (latin-1), which keeps sigsum-go's byte-level rules exact. */
function text(data: Uint8Array | string, limit: number, what: string): string {
  const raw = typeof data === 'string' ? utf8.encode(data) : data;
  if (raw.length > limit) throw new SigsumError(`The ${what} exceeds ${limit} octets`);
  return octets(raw);
}

/** A latin-1 name as text: its octets decoded as UTF-8, invalid sequences replaced. */
const display = (name: string) => new TextDecoder('utf-8', { ignoreBOM: true }).decode(ascii(name));

const NON_PRINTABLE = /^[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Zs}]$/u;

/** A string quoted as Python's repr() quotes it, as the Python implementation's messages show names. */
export function quote(value: string): string {
  const mark = value.includes("'") && !value.includes('"') ? '"' : "'";
  let out = mark;
  for (const ch of value) {
    const cp = ch.codePointAt(0)!;
    if (ch === mark || ch === '\\') out += `\\${ch}`;
    else if (ch === '\t') out += '\\t';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (cp >= 0x20 && cp < 0x7f) out += ch;
    else if (cp >= 0x7f && !NON_PRINTABLE.test(ch)) out += ch;
    else if (cp < 0x100) out += `\\x${cp.toString(16).padStart(2, '0')}`;
    else if (cp < 0x10000) out += `\\u${cp.toString(16).padStart(4, '0')}`;
    else out += `\\U${cp.toString(16).padStart(8, '0')}`;
  }
  return out + mark;
}

function fromHex(value: string, size: number, what: string): Uint8Array {
  if (value.length !== 2 * size || !/^[0-9A-Fa-f]*$/.test(value)) {
    throw new SigsumError(`Invalid ${what}: expected ${2 * size} hex digits`);
  }
  return Uint8Array.from({ length: size }, (_, i) => parseInt(value.slice(2 * i, 2 * i + 2), 16));
}

/** sigsum-go's IntFromDecimal: digits only, no leading zero, at most 2^63 - 1. */
function decimal(value: string, what: string): bigint {
  if (!/^[0-9]+$/.test(value) || (value.length > 1 && value[0] === '0') || BigInt(value) >= 1n << 63n) {
    throw new SigsumError(`Invalid ${what}: expected a decimal number without leading zeros`);
  }
  return BigInt(value);
}

function verifies(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  try {
    return ed25519.verify(signature, message, publicKey, { zip215: false });
  } catch {
    return false;
  }
}

/** bufio.ScanLines: lines split at LF, one trailing CR dropped, and a last line without LF kept. */
function scanLines(value: string): string[] {
  const lines = value.split('\n');
  if (lines[lines.length - 1] === '') lines.pop();
  return lines.map(line => (line.endsWith('\r') ? line.slice(0, -1) : line));
}

const fields = (line: string) => line.split(/[ \t]+/).filter(Boolean);

const reasonOf = (error: unknown) => (error instanceof Error ? error.message || error.name : String(error));

/** Compares by code point, as Python orders strings. */
function compareText(a: string, b: string): number {
  const x = [...a];
  const y = [...b];
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const d = x[i].codePointAt(0)! - y[i].codePointAt(0)!;
    if (d) return d;
  }
  return x.length - y.length;
}

// --- submitter.pub -------------------------------------------------------------------------------------------------

function policyOption(field: string): string | null {
  if (!field.startsWith('sigsum-policy=')) return null;
  const quoted = field.slice('sigsum-policy='.length);
  if (quoted.length < 3 || !quoted.startsWith('"') || !quoted.slice(1).endsWith('"')) {
    throw new SigsumError(`Invalid sigsum-policy option ${quote(display(field))}: expected a quoted name`);
  }
  const name = quoted.slice(1, -1);
  if (/["'\\ \n]/.test(name)) {
    throw new SigsumError(`Invalid sigsum-policy option ${quote(display(field))}: forbidden character in the name`);
  }
  return name;
}

/**
 * Parses submitter.pub as sigsum-go does: OpenSSH public key lines (ssh-ed25519 only), each optionally preceded by
 * sigsum-policy="NAME"; lines that start with # and empty lines are skipped. Duplicate keys, no key, or keys that
 * disagree on the policy name are errors.
 */
export function parseSubmitterKeys(data: Uint8Array | string): SubmitterKeys {
  const keys = new Map<string, Uint8Array>();
  const names: (string | null)[] = [];
  for (const [i, line] of scanLines(text(data, MAX_SUBMITTER, 'submitter key file')).entries()) {
    const n = i + 1;
    if (line.startsWith('#') || line === '') continue;
    let f = fields(line);
    if (f.length < 2) throw new SigsumError(`Line ${n} of the submitter key file is not a public key line`);
    const name = policyOption(f[0]);
    if (name !== null) {
      f = f.slice(1);
      if (f.length < 2) {
        throw new SigsumError(`Line ${n} of the submitter key file has no key after its sigsum-policy option`);
      }
    }
    if (f[0] !== 'ssh-ed25519') throw new SigsumError(`Line ${n} of the submitter key file is not an ssh-ed25519 key`);
    const blobText = f[1].replaceAll('\r', '');
    const blob = /^[A-Za-z0-9+/]{68}$/.test(blobText) ? ascii(atob(blobText)) : new Uint8Array();
    if (blob.length !== 51 || !equalBytes(blob.subarray(0, SSH_ED25519_PREFIX.length), SSH_ED25519_PREFIX)) {
      throw new SigsumError(`Line ${n} of the submitter key file does not hold an Ed25519 public key`);
    }
    const key = blob.slice(SSH_ED25519_PREFIX.length);
    const keyHash = hex(sha256(key));
    if (keys.has(keyHash)) throw new SigsumError(`Line ${n} of the submitter key file repeats a key`);
    keys.set(keyHash, key);
    names.push(name);
  }
  if (!keys.size) throw new SigsumError('The submitter key file has no public key');
  if (names.some(name => name !== names[0])) {
    throw new SigsumError('The keys of the submitter key file give different sigsum-policy names');
  }
  return { keys, policy: names[0] === null ? null : display(names[0]) };
}

// --- Trust policies ------------------------------------------------------------------------------------------------

const NONE: Quorum = { kind: 'group', threshold: 0, members: [] };

/**
 * Parses a Sigsum trust policy file as sigsum-go does: `log KEY [URL]`, `witness NAME KEY [URL]`,
 * `group NAME any|all|K MEMBER...` and `quorum NAME` lines, fields separated by spaces or tabs, and lines whose first
 * field starts with # are comments. `none` is a predefined empty group.
 */
export function parsePolicy(data: Uint8Array | string): Policy {
  const names = new Map<string, Quorum>([['none', NONE]]);
  const used = new Set<string>(['none']);
  const logs = new Map<string, Uint8Array>();
  const witnesses = new Map<string, { name: string; key: Uint8Array }>();
  let quorum: Quorum | null = null;
  for (const [i, line] of scanLines(text(data, MAX_POLICY, 'policy')).entries()) {
    const n = i + 1;
    const bad = [...line].find(c => !(c >= '\x80' || c === '\t' || (c >= ' ' && c < '\x7f')));
    if (bad !== undefined) {
      throw new SigsumError(`Policy line ${n}: invalid control character 0x${bad.charCodeAt(0).toString(16).padStart(2, '0')}`);
    }
    const f = fields(line);
    if (!f.length || f[0].startsWith('#')) continue;
    const [keyword, ...args] = f;
    const where = `Policy line ${n}`;
    if (keyword === 'log') {
      if (args.length < 1 || args.length > 2) throw new SigsumError(`${where}: a log line has a key and an optional URL`);
      const key = fromHex(args[0], 32, `log key on policy line ${n}`);
      const keyHash = hex(sha256(key));
      if (logs.has(keyHash)) throw new SigsumError(`${where}: duplicate log`);
      logs.set(keyHash, key);
    } else if (keyword === 'witness') {
      if (args.length < 2 || args.length > 3) {
        throw new SigsumError(`${where}: a witness line has a name, a key and an optional URL`);
      }
      const [name] = args;
      const key = fromHex(args[1], 32, `witness key on policy line ${n}`);
      if (names.has(name)) throw new SigsumError(`${where}: duplicate name ${quote(display(name))}`);
      const keyHash = hex(sha256(key));
      if (witnesses.has(keyHash)) throw new SigsumError(`${where}: duplicate witness`);
      witnesses.set(keyHash, { name: display(name), key });
      names.set(name, { kind: 'witness', keyHash });
    } else if (keyword === 'group') {
      if (args.length < 3) {
        throw new SigsumError(`${where}: a group line has a name, a threshold and at least one member`);
      }
      const [name, threshold, ...members] = args;
      let k: number;
      if (threshold === 'any') k = 1;
      else if (threshold === 'all') k = members.length;
      else if (/^[+-]?[0-9]+$/.test(threshold)) k = Number(threshold);
      else throw new SigsumError(`${where}: invalid threshold ${quote(display(threshold))}`);
      if (!(k >= 1 && k <= members.length)) throw new SigsumError(`${where}: threshold out of range`);
      if (names.has(name)) throw new SigsumError(`${where}: duplicate name ${quote(display(name))}`);
      const tree: Quorum[] = [];
      for (const member of members) {
        if (used.has(member)) throw new SigsumError(`${where}: ${quote(display(member))} cannot be a member here`);
        const node = names.get(member);
        if (node === undefined) throw new SigsumError(`${where}: undefined name ${quote(display(member))}`);
        used.add(member);
        tree.push(node);
      }
      names.set(name, { kind: 'group', threshold: k, members: tree });
    } else if (keyword === 'quorum') {
      if (args.length !== 1) throw new SigsumError(`${where}: a quorum line names one group or witness`);
      if (quorum !== null) throw new SigsumError(`${where}: the quorum can only be set once`);
      const node = names.get(args[0]);
      if (node === undefined) throw new SigsumError(`${where}: undefined name ${quote(display(args[0]))}`);
      quorum = node;
    } else {
      throw new SigsumError(`${where}: unknown keyword ${quote(display(keyword))}`);
    }
  }
  if (quorum === null) throw new SigsumError('The policy defines no quorum');
  return { logs, witnesses, quorum };
}

/** The policy called `name` (lowercase letters, digits and hyphens) among `policies`, or null when there is none. */
export function namedPolicy(name: string, policies: PolicyTexts): Policy | null {
  const policy = POLICY_NAME.test(name) ? policies.get(name) : undefined;
  return policy === undefined ? null : parsePolicy(policy);
}

function satisfied(quorum: Quorum, verified: ReadonlySet<string>): boolean {
  if (quorum.kind === 'witness') return verified.has(quorum.keyHash);
  return quorum.members.filter(member => satisfied(member, verified)).length >= quorum.threshold;
}

function quorumTime(quorum: Quorum, verified: ReadonlyMap<string, number>): number | null {
  if (satisfied(quorum, new Set())) return null;
  for (const when of [...new Set(verified.values())].sort((a, b) => a - b)) {
    if (satisfied(quorum, new Set([...verified].filter(([, t]) => t <= when).map(([keyHash]) => keyHash)))) return when;
  }
  throw new SigsumError('Not enough cosignatures', 'quorum');
}

// --- Proofs --------------------------------------------------------------------------------------------------------

/** sigsum-go's line reader: LF-terminated lines, CR kept; an unterminated last line is an error. */
class Lines {
  private readonly lines: string[];
  private pos = 0;

  constructor(value: string) {
    if (value && !value.endsWith('\n')) throw new SigsumError('The proof does not end with a line feed');
    this.lines = value ? value.split('\n').slice(0, -1) : [];
  }

  line(): string | null {
    return this.pos === this.lines.length ? null : this.lines[this.pos++];
  }

  value(name: string): string {
    return valueOf(name, this.line());
  }

  empty(what: string): void {
    if (this.line() !== '') throw new SigsumError(`Expected an empty line ${what} in the proof`);
  }
}

function valueOf(name: string, line: string | null): string {
  if (line === null) throw new SigsumError(`The proof ends where ${name}= was expected`);
  const at = line.indexOf('=');
  if (at < 0 || line.slice(0, at) !== name) throw new SigsumError(`Expected ${name}= in the proof`);
  return line.slice(at + 1);
}

function valuesOf(name: string, count: number, line: string | null): string[] {
  const values = valueOf(name, line).split(' ');
  if (values.length !== count) throw new SigsumError(`Expected ${count} values for ${name}= in the proof`);
  return values;
}

/** Parses a proof as sigsum-go v1.0.0 does (version 2, or version 1 with its short checksum). */
export function parseProof(data: Uint8Array | string): Proof {
  const lines = new Lines(text(data, MAX_PROOF, 'proof'));
  const version = decimal(lines.value('version'), 'version');
  if (version !== 1n && version !== 2n) throw new SigsumError(`Unknown proof version ${version}`);
  const logKeyHash = fromHex(lines.value('log'), 32, 'log key hash');
  const leaf = valuesOf('leaf', version === 1n ? 3 : 2, lines.line());
  if (version === 1n) fromHex(leaf.shift()!, 2, 'version 1 short checksum');
  const submitterKeyHash = fromHex(leaf[0], 32, 'submitter key hash');
  const leafSignature = fromHex(leaf[1], 64, 'leaf signature');
  lines.empty('after the leaf');
  const size = decimal(lines.value('size'), 'tree size');
  const rootHash = fromHex(lines.value('root_hash'), 32, 'root hash');
  const signature = fromHex(lines.value('signature'), 64, 'tree head signature');
  const cosignatures = new Map<string, { time: number; signature: Uint8Array }>();
  let line: string | null;
  for (;;) {
    line = lines.line();
    if (line === null || line === '') break;
    const [witness, when, cosignature] = valuesOf('cosignature', 3, line);
    const keyHash = hex(fromHex(witness, 32, 'witness key hash'));
    const time = decimal(when, 'cosignature time');
    if (time > BigInt(MAX_TIME)) throw new SigsumError('Cosignature time after the year 9999');
    if (cosignatures.has(keyHash)) throw new SigsumError('Duplicate cosignature key hash');
    cosignatures.set(keyHash, { time: Number(time), signature: fromHex(cosignature, 64, 'cosignature') });
  }
  const proof = {
    version: Number(version), logKeyHash, submitterKeyHash, leafSignature, size, rootHash, signature, cosignatures,
  };
  if (size === 0n) throw new SigsumError('Invalid tree: empty');
  if (size === 1n) {
    if (line !== null) throw new SigsumError('A proof in a tree of one leaf ends after the cosignatures');
    return { ...proof, leafIndex: 0n, path: [] };
  }
  if (line === null) throw new SigsumError('Missing inclusion proof');
  const leafIndex = decimal(lines.value('leaf_index'), 'leaf index');
  const path: Uint8Array[] = [];
  while ((line = lines.line()) !== null) {
    if (line === '') throw new SigsumError('Unexpected empty line in the inclusion path');
    const nodeHash = fromHex(valueOf('node_hash', line), 32, 'node hash');
    if (path.length >= MAX_NODE_HASHES) throw new SigsumError('Too many node hashes');
    path.push(nodeHash);
  }
  if (!path.length) throw new SigsumError('Invalid path, empty');
  return { ...proof, leafIndex, path };
}

const node = (left: Uint8Array, right: Uint8Array) => sha256(concat(Uint8Array.of(1), left, right));
const bitLength = (value: bigint) => (value === 0n ? 0 : value.toString(2).length);
const bitCount = (value: bigint) => value.toString(2).split('1').length - 1;

/** RFC 9162, section 2.1.3.2, as sigsum-go's merkle.VerifyInclusion. */
function verifyInclusion(leaf: Uint8Array, index: bigint, size: bigint, root: Uint8Array,
  path: readonly Uint8Array[]): void {
  if (index >= size) throw new SigsumError('The leaf index is outside the tree', 'inclusion');
  const k = bitLength(index ^ (size - 1n));
  if (path.length !== k + bitCount(index >> BigInt(k))) {
    throw new SigsumError('The inclusion path has the wrong length', 'inclusion');
  }
  let hash = leaf;
  let next = 0;
  for (let fn = index, sn = size - 1n; sn > 0n; fn >>= 1n, sn >>= 1n) {
    if (fn & 1n) hash = node(path[next++], hash);
    else if (fn < sn) hash = node(hash, path[next++]);
  }
  if (!equalBytes(hash, root)) {
    throw new SigsumError('The inclusion proof does not lead to the root hash', 'inclusion');
  }
}

/** The signed checkpoint body of a tree head: origin, size and Base64 root hash, each on its own line. */
export function checkpoint(logKeyHash: Uint8Array, size: bigint, rootHash: Uint8Array): Uint8Array {
  return ascii(`${CHECKPOINT_PREFIX}${hex(logKeyHash)}\n${size}\n${base64(rootHash)}\n`);
}

/**
 * Verifies `proof` for the 32-octet log `message` (for an entry, keyhistory.historyLogMessage), as
 * sigsum-verify --raw-hash does with the submitter `keys` (SubmitterKeys.keys) and `policy`. Throws a SigsumError
 * with the first check that fails.
 */
export function verifyProof(proof: Uint8Array | string | Proof, message: Uint8Array,
  keys: ReadonlyMap<string, Uint8Array>, policy: Policy): ProofResult {
  const parsed = typeof proof === 'string' || proof instanceof Uint8Array ? parseProof(proof) : proof;
  if (message.length !== 32) throw new RangeError('A Sigsum log message is 32 octets');
  const checksum = sha256(message);
  const key = keys.get(hex(parsed.submitterKeyHash));
  if (key === undefined) {
    throw new SigsumError('The leaf was signed by a key that is not in submitter.pub', 'unknown-submitter');
  }
  if (!verifies(key, concat(LEAF_NAMESPACE, checksum), parsed.leafSignature)) {
    throw new SigsumError('The leaf signature does not verify for this entry', 'leaf-signature');
  }
  const log = policy.logs.get(hex(parsed.logKeyHash));
  if (log === undefined) throw new SigsumError('The proof is from a log that the policy does not trust', 'unknown-log');
  const body = checkpoint(parsed.logKeyHash, parsed.size, parsed.rootHash);
  if (!verifies(log, body, parsed.signature)) {
    throw new SigsumError("The log's tree head signature does not verify", 'log-signature');
  }
  const verified = new Map<string, number>();
  for (const [keyHash, { time, signature }] of parsed.cosignatures) {
    const witness = policy.witnesses.get(keyHash);
    if (witness && verifies(witness.key, concat(ascii(`cosignature/v1\ntime ${time}\n`), body), signature)) {
      verified.set(keyHash, time);
    }
  }
  if (!satisfied(policy.quorum, new Set(verified.keys()))) {
    throw new SigsumError("Not enough witness cosignatures for the policy's quorum", 'quorum');
  }
  const leaf = sha256(concat(Uint8Array.of(0), checksum, parsed.leafSignature, parsed.submitterKeyHash));
  verifyInclusion(leaf, parsed.leafIndex, parsed.size, parsed.rootHash, parsed.path);
  const witnesses = [...verified]
    .map(([keyHash, time]): Witness => [policy.witnesses.get(keyHash)!.name, time])
    .sort((a, b) => a[1] - b[1] || compareText(a[0], b[0]));
  return { time: quorumTime(policy.quorum, verified), witnesses };
}

// --- Checking a key history ----------------------------------------------------------------------------------------

async function eachLimited<T, R>(items: readonly T[], limit: number, work: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await work(items[i]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

/**
 * Checks the proofs of the entries in `messages` (entry index -> log message). `fetch(name)` returns the file `name`
 * from the history folder (`submitter.pub`, `<n>.proof`) or rejects. The policy is the sigsum-policy of
 * submitter.pub, else sigsum-generic-2025-1, from `policies`.
 */
export async function checkLog(messages: ReadonlyMap<number, Uint8Array>,
  fetch: (name: string) => Promise<Uint8Array | string>, policies: PolicyTexts): Promise<LogCheck> {
  const none = new Map<number, LogEntry>();
  let submitter: SubmitterKeys;
  try {
    submitter = parseSubmitterKeys(await fetch('submitter.pub'));
  } catch (error) {
    return { status: error instanceof SigsumError ? 'invalid' : 'unavailable', policy: null, entries: none, reason: reasonOf(error) };
  }
  const name = submitter.policy || DEFAULT_POLICY;
  let policy: Policy | null;
  try {
    policy = namedPolicy(name, policies);
  } catch (error) {
    if (!(error instanceof SigsumError)) throw error;
    return { status: 'unknown-policy', policy: name, entries: none, reason: `the Sigsum policy ${name} is invalid: ${error.message}` };
  }
  if (policy === null) {
    return { status: 'unknown-policy', policy: name, entries: none, reason: `unknown Sigsum policy ${quote(name)}` };
  }
  const trusted = policy;
  const indexes = [...messages.keys()].sort((a, b) => a - b);
  const checked = await eachLimited(indexes, PROOF_FETCHES, async (index): Promise<LogEntry> => {
    let data: Uint8Array | string;
    try {
      data = await fetch(`${index}.proof`);
    } catch (error) {
      return { index, status: 'missing', time: null, witnesses: [], reason: reasonOf(error) };
    }
    try {
      const result = verifyProof(data, messages.get(index)!, submitter.keys, trusted);
      return { index, status: 'verified', time: result.time, witnesses: result.witnesses, reason: null };
    } catch (error) {
      if (!(error instanceof SigsumError)) throw error;
      return { index, status: 'invalid', time: null, witnesses: [], reason: reasonOf(error) };
    }
  });
  return { status: 'checked', policy: name, entries: new Map(indexes.map((index, i) => [index, checked[i]])), reason: null };
}
