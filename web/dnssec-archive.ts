import { sha512 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import {
  computeDsDigest,
  computeKeyTag,
  DNSSEC_ALGORITHMS,
  serialLeq,
  SUPPORTED_DS_DIGEST_TYPES,
  verifyDnssecSignature,
} from './dnssec-crypto';

export const MAX_DNS_ARCHIVE_BYTES = 16_384;
export const MAX_DNS_ARCHIVE_RRS = 64;
export const MAX_ARCHIVE_ZONE_CUTS = 8;
export const MAX_ARCHIVE_CNAME_HOPS = 8;
export const MAX_ARCHIVE_VERIFICATIONS_PER_RECORD = 32;
export const MAX_ARCHIVE_VERIFICATIONS_PER_FILE = 128;

export const RR_TYPE_CNAME = 5;
export const RR_TYPE_TXT = 16;
export const RR_TYPE_DS = 43;
export const RR_TYPE_RRSIG = 46;
export const RR_TYPE_DNSKEY = 48;

const PERMITTED_ARCHIVE_TYPES = new Set([RR_TYPE_CNAME, RR_TYPE_TXT, RR_TYPE_DS, RR_TYPE_RRSIG, RR_TYPE_DNSKEY]);

export interface RootTrustAnchor {
  id: string;
  keyTag: number;
  algorithm: number;
  digestType: number;
  /** Uppercase hex DS digest over root canonical wire name (0x00) || DNSKEY RDATA. */
  digest: string;
  /** Inclusive UTC validity start in ms since epoch (RFC 9718 validFrom). */
  validFrom: number;
  /** Inclusive UTC validity end in ms since epoch, or null if still active (RFC 9718 validUntil). */
  validUntil: number | null;
}

/**
 * Official IANA DNS Root Zone Trust Anchors (RFC 9718, https://data.iana.org/root-anchors/root-anchors.xml).
 * Pinned by full SHA-256 DS digest and explicit validity intervals; never matched by 16-bit key tag alone.
 */
export const DEFAULT_ROOT_ANCHORS: readonly RootTrustAnchor[] = [
  {
    id: 'Kjqmt7v', // KSK-2010
    keyTag: 19036,
    algorithm: 8,
    digestType: 2,
    digest: '49AAC11D7B6F6446702E54A1607371607A1A41855200FD2CE1CDDE32F24E8FB5',
    validFrom: Date.UTC(2010, 6, 15, 0, 0, 0),
    validUntil: Date.UTC(2019, 0, 11, 0, 0, 0),
  },
  {
    id: 'Klajeyz', // KSK-2017
    keyTag: 20326,
    algorithm: 8,
    digestType: 2,
    digest: 'E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D',
    validFrom: Date.UTC(2017, 1, 2, 0, 0, 0),
    validUntil: null,
  },
  {
    id: 'Kmyv6jo', // KSK-2024
    keyTag: 38696,
    algorithm: 8,
    digestType: 2,
    digest: '683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16',
    validFrom: Date.UTC(2024, 6, 18, 0, 0, 0),
    validUntil: null,
  },
];

export interface VerificationBudget {
  used: number;
  readonly limit: number;
}

export interface ArchiveChainOptions {
  rootAnchors?: readonly RootTrustAnchor[];
  distrustedRootDigests?: readonly string[];
  /** Minimum RSA modulus bits allowed in archived DNSSEC signatures (default 1024 for historical TLD ZSKs). */
  minRsaBits?: number;
  /** Shared file-level verification budget (max 128 across all records in a file). */
  fileBudget?: VerificationBudget;
  /** Per-record verification budget override (default 32). */
  recordVerificationLimit?: number;
}

export type ArchiveChainResult =
  | {
      ok: true;
      txtRecords: string[];
      finalOwner: string;
      chainDepth: number;
      cnameHops: number;
      algorithmsUsed: string[];
      rootAnchorId: string;
      verificationsUsed: number;
    }
  | {
      ok: false;
      reason: string;
      verificationsUsed: number;
    };

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: false });

/**
 * Joint archival timestamp imprint pre-image:
 * ASCII("SDPP-DNSSEC1") || 0x00 || SHA-512(I) || SHA-512(raw_b) || SHA-512(raw_dns).
 * The RFC 3161 TSTInfo.messageImprint.hashedMessage MUST be SHA-512 of these bytes.
 */
export function archivalImprintInput(
  signingInputBytes: Uint8Array,
  rawSignature: Uint8Array,
  rawDns: Uint8Array,
): Uint8Array {
  return concatBytes(
    encoder.encode('SDPP-DNSSEC1'),
    Uint8Array.of(0),
    sha512(signingInputBytes),
    sha512(rawSignature),
    sha512(rawDns),
  );
}

function u16(buf: Uint8Array, off: number): number {
  return (buf[off] << 8) | buf[off + 1];
}
function u32(buf: Uint8Array, off: number): number {
  return ((buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3]) >>> 0;
}
function bytesHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0').toUpperCase();
  return out;
}
function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}
function equalWire(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export interface DecodedWireName {
  name: string;
  canonicalWire: Uint8Array;
  nextOffset: number;
  labelCount: number;
  isWildcard: boolean;
}

/**
 * Decodes an uncompressed DNS wire-format domain name and produces its RFC 4034 Section 6.2
 * canonical lowercase wire form. Rejects any compression pointer or extended label type.
 */
export function decodeUncompressedWireName(buf: Uint8Array, offset: number): DecodedWireName {
  let pos = offset;
  const start = offset;
  const labels: string[] = [];
  const wireParts: number[] = [];
  let isWildcard = false;

  while (true) {
    if (pos >= buf.length) throw new Error('Truncated DNS name in archived chain');
    const len = buf[pos++];
    // Reject DNS name compression pointers (0xC0) and extended/reserved label types (0x40, 0x80).
    if ((len & 0xc0) !== 0) throw new Error('DNS name compression is prohibited in archived chain');
    if (len === 0) {
      wireParts.push(0);
      break;
    }
    if (pos + len > buf.length) throw new Error('Truncated DNS label in archived chain');
    if (wireParts.length + 1 + len + 1 > 255) throw new Error('DNS name exceeds 255 octets');
    if (labels.length === 0 && len === 1 && buf[pos] === 0x2a) isWildcard = true;
    wireParts.push(len);
    let labelStr = '';
    for (let i = 0; i < len; i++) {
      let ch = buf[pos + i];
      if (ch >= 0x41 && ch <= 0x5a) ch += 0x20; // RFC 4034 §6.2 ASCII lowercase
      wireParts.push(ch);
      labelStr += String.fromCharCode(ch);
    }
    labels.push(labelStr);
    pos += len;
    if (pos - start > 255) throw new Error('DNS name exceeds 255 octets');
  }

  return {
    name: labels.length ? labels.join('.') : '.',
    canonicalWire: Uint8Array.from(wireParts),
    nextOffset: pos,
    labelCount: labels.length,
    isWildcard,
  };
}

/** Encodes a dotted lowercase ASCII domain name (or "." for root) into canonical uncompressed wire form. */
export function encodeCanonicalWireName(domain: string): Uint8Array {
  const clean = domain.replace(/\.$/, '').toLowerCase();
  if (!clean) return Uint8Array.of(0);
  const labels = clean.split('.');
  const out: number[] = [];
  for (const label of labels) {
    if (!label.length || label.length > 63) throw new Error('Invalid DNS label length');
    out.push(label.length);
    for (let i = 0; i < label.length; i++) {
      const code = label.charCodeAt(i);
      if (code > 0x7f) throw new Error('Non-ASCII DNS label');
      out.push(code);
    }
  }
  out.push(0);
  if (out.length > 255) throw new Error('DNS name exceeds 255 octets');
  return Uint8Array.from(out);
}

interface ParsedDnskey {
  owner: DecodedWireName;
  rdata: Uint8Array;
  flags: number;
  protocol: number;
  algorithm: number;
  keyTag: number;
}
interface ParsedDs {
  owner: DecodedWireName;
  rdata: Uint8Array;
  keyTag: number;
  algorithm: number;
  digestType: number;
  digestHex: string;
}
interface ParsedRrsig {
  owner: DecodedWireName;
  typeCovered: number;
  algorithm: number;
  labels: number;
  originalTTL: number;
  expiration: number;
  inception: number;
  keyTag: number;
  signer: DecodedWireName;
  canonicalPrefix: Uint8Array;
  signature: Uint8Array;
}
interface ParsedTxt {
  owner: DecodedWireName;
  rdata: Uint8Array;
  text: string;
}
interface ParsedCname {
  owner: DecodedWireName;
  target: DecodedWireName;
  canonicalRdata: Uint8Array;
}

interface ParsedArchiveBag {
  dnskeys: Map<string, ParsedDnskey[]>;
  ds: Map<string, ParsedDs[]>;
  rrsigs: Map<string, ParsedRrsig[]>;
  txts: Map<string, ParsedTxt[]>;
  cnames: Map<string, ParsedCname[]>;
  rrCount: number;
}

function ownerKey(wire: Uint8Array): string {
  return bytesHex(wire);
}
function pushMap<T>(map: Map<string, T[]>, key: string, item: T) {
  const list = map.get(key);
  if (list) list.push(item);
  else map.set(key, [item]);
}

function parseTxtRdata(rdata: Uint8Array): string {
  if (!rdata.length) throw new Error('Empty TXT RDATA in archived chain');
  const chunks: Uint8Array[] = [];
  let pos = 0;
  while (pos < rdata.length) {
    const len = rdata[pos++];
    if (pos + len > rdata.length) throw new Error('Truncated TXT character-string in archived chain');
    chunks.push(rdata.subarray(pos, pos + len));
    pos += len;
  }
  return decoder.decode(concatBytes(...chunks));
}

/** Parses a flat uncompressed wire-format DNS resource record sequence with strict bounds. */
export function parseDnssecArchiveBag(raw: Uint8Array): ParsedArchiveBag {
  if (!raw.length) throw new Error('Archived DNSSEC payload is empty');
  if (raw.length > MAX_DNS_ARCHIVE_BYTES) {
    throw new Error(`Archived DNSSEC payload exceeds ${MAX_DNS_ARCHIVE_BYTES} octets`);
  }

  const bag: ParsedArchiveBag = {
    dnskeys: new Map(),
    ds: new Map(),
    rrsigs: new Map(),
    txts: new Map(),
    cnames: new Map(),
    rrCount: 0,
  };

  const seenDnskeys = new Set<string>();
  const seenRrsigs = new Set<string>();
  const seenTxts = new Set<string>();
  let offset = 0;
  while (offset < raw.length) {
    bag.rrCount++;
    if (bag.rrCount > MAX_DNS_ARCHIVE_RRS) {
      throw new Error(`Archived DNSSEC payload exceeds ${MAX_DNS_ARCHIVE_RRS} resource records`);
    }
    const owner = decodeUncompressedWireName(raw, offset);
    if (owner.nextOffset + 10 > raw.length) throw new Error('Truncated DNS RR header in archived chain');
    const type = u16(raw, owner.nextOffset);
    const rclass = u16(raw, owner.nextOffset + 2);
    const rdlength = u16(raw, owner.nextOffset + 8);
    if (rclass !== 1) throw new Error('Archived DNSSEC chain contains non-IN class resource record');
    if (!PERMITTED_ARCHIVE_TYPES.has(type)) {
      throw new Error(`Disallowed DNS RR type ${type} in archived DNSSEC chain`);
    }
    const rdataStart = owner.nextOffset + 10;
    const rdataEnd = rdataStart + rdlength;
    if (rdataEnd > raw.length) throw new Error('Truncated DNS RDATA in archived chain');
    const rdata = raw.subarray(rdataStart, rdataEnd);
    const key = ownerKey(owner.canonicalWire);
    const rdataDedup = `${key}\0${bytesHex(rdata)}`;

    if (type === RR_TYPE_DNSKEY) {
      if (rdata.length < 5) throw new Error('Truncated DNSKEY RDATA in archived chain');
      if (!seenDnskeys.has(rdataDedup)) {
        seenDnskeys.add(rdataDedup);
        pushMap(bag.dnskeys, key, {
          owner,
          rdata,
          flags: u16(rdata, 0),
          protocol: rdata[2],
          algorithm: rdata[3],
          keyTag: computeKeyTag(rdata),
        });
      }
    } else if (type === RR_TYPE_DS) {
      if (rdata.length < 5) throw new Error('Truncated DS RDATA in archived chain');
      const digest = rdata.subarray(4);
      pushMap(bag.ds, key, {
        owner,
        rdata,
        keyTag: u16(rdata, 0),
        algorithm: rdata[2],
        digestType: rdata[3],
        digestHex: bytesHex(digest),
      });
    } else if (type === RR_TYPE_RRSIG) {
      if (rdata.length <= 18) throw new Error('Truncated RRSIG RDATA in archived chain');
      const signer = decodeUncompressedWireName(rdata, 18);
      const signature = rdata.subarray(signer.nextOffset);
      if (!signature.length) throw new Error('Empty RRSIG signature in archived chain');
      if (!seenRrsigs.has(rdataDedup)) {
        seenRrsigs.add(rdataDedup);
        pushMap(bag.rrsigs, key, {
          owner,
          typeCovered: u16(rdata, 0),
          algorithm: rdata[2],
          labels: rdata[3],
          originalTTL: u32(rdata, 4),
          expiration: u32(rdata, 8),
          inception: u32(rdata, 12),
          keyTag: u16(rdata, 16),
          signer,
          canonicalPrefix: concatBytes(rdata.subarray(0, 18), signer.canonicalWire),
          signature,
        });
      }
    } else if (type === RR_TYPE_TXT) {
      if (!seenTxts.has(rdataDedup)) {
        seenTxts.add(rdataDedup);
        pushMap(bag.txts, key, {
          owner,
          rdata,
          text: parseTxtRdata(rdata),
        });
      }
    } else if (type === RR_TYPE_CNAME) {
      const target = decodeUncompressedWireName(rdata, 0);
      if (target.nextOffset !== rdata.length) throw new Error('Trailing bytes in CNAME RDATA');
      pushMap(bag.cnames, key, {
        owner,
        target,
        canonicalRdata: target.canonicalWire,
      });
    }

    offset = rdataEnd;
  }

  return bag;
}

/** Builds RFC 4034 Section 6.3 canonical signed bytes over a deduplicated, sorted RRset. */
function buildCanonicalRrsetSignedData(
  sig: ParsedRrsig,
  ownerCanonicalWire: Uint8Array,
  rrType: number,
  canonicalRdatas: Uint8Array[],
): Uint8Array {
  const sorted = [...canonicalRdatas].sort(compareBytes);
  const unique: Uint8Array[] = [];
  for (const rd of sorted) {
    if (!unique.length || !equalWire(unique[unique.length - 1], rd)) unique.push(rd);
  }
  const parts: Uint8Array[] = [sig.canonicalPrefix];
  const hdr = new Uint8Array(10);
  hdr[0] = (rrType >>> 8) & 0xff;
  hdr[1] = rrType & 0xff;
  hdr[2] = 0;
  hdr[3] = 1; // CLASS IN
  hdr[4] = (sig.originalTTL >>> 24) & 0xff;
  hdr[5] = (sig.originalTTL >>> 16) & 0xff;
  hdr[6] = (sig.originalTTL >>> 8) & 0xff;
  hdr[7] = sig.originalTTL & 0xff;
  for (const rd of unique) {
    const fixed = hdr.slice();
    fixed[8] = (rd.length >>> 8) & 0xff;
    fixed[9] = rd.length & 0xff;
    parts.push(ownerCanonicalWire, fixed, rd);
  }
  return concatBytes(...parts);
}

function ancestorsTopDown(name: string): string[] {
  const clean = name.replace(/\.$/, '').toLowerCase();
  if (!clean) return ['.'];
  const labels = clean.split('.');
  const out = ['.'];
  for (let i = labels.length - 1; i >= 0; i--) out.push(labels.slice(i).join('.'));
  return out;
}

function isUsableZoneKey(key: ParsedDnskey): boolean {
  return key.protocol === 3 && (key.flags & 0x0180) === 0x0100;
}

/**
 * Validates a self-contained historical DNSSEC chain from a pinned RFC 9718 Root KSK anchor
 * down to `targetOwner` across the full unrounded TSA uncertainty interval `[tLowMs, tHighMs]`.
 */
export async function validateDnssecArchiveChain(
  raw: Uint8Array,
  targetOwner: string,
  tLowMs: number,
  tHighMs: number,
  options: ArchiveChainOptions = {},
): Promise<ArchiveChainResult> {
  return validateChain(raw, targetOwner, tLowMs, tHighMs, options, false);
}

/** Authenticate the exact parent DNSKEY RRset before checking live denial-of-DS evidence. */
export async function validateZoneKeys(raw: Uint8Array, zone: string, now: number, options: ArchiveChainOptions) {
  return validateChain(raw, zone, now, now, options, true);
}

async function validateChain(
  raw: Uint8Array, targetOwner: string, tLowMs: number, tHighMs: number, options: ArchiveChainOptions, keysOnly: boolean,
): Promise<ArchiveChainResult> {
  const recordLimit = options.recordVerificationLimit ?? MAX_ARCHIVE_VERIFICATIONS_PER_RECORD;
  let recordUsed = 0;
  const fileBudget = options.fileBudget;
  const minRsaBits = options.minRsaBits ?? 1024;
  const anchors = options.rootAnchors ?? DEFAULT_ROOT_ANCHORS;
  const distrusted = new Set((options.distrustedRootDigests ?? []).map(d => d.toUpperCase()));

  if (!Number.isFinite(tLowMs) || !Number.isFinite(tHighMs) || tLowMs < 0 || tHighMs < tLowMs) {
    return { ok: false, reason: 'Invalid timestamp interval for archived DNSSEC validation', verificationsUsed: 0 };
  }
  if (tHighMs - tLowMs >= 0x80000000 * 1000) {
    return { ok: false, reason: 'Timestamp uncertainty interval exceeds DNSSEC serial window', verificationsUsed: 0 };
  }
  const tLowSec = Math.floor(tLowMs / 1000) >>> 0;
  const tHighSec = Math.ceil(tHighMs / 1000) >>> 0;

  let bag: ParsedArchiveBag;
  try {
    bag = parseDnssecArchiveBag(raw);
  } catch (error) {
    return { ok: false, reason: error instanceof Error ? error.message : String(error), verificationsUsed: 0 };
  }

  const algorithmsUsed = new Set<string>();
  let budgetExceeded = false;

  const verifyRrset = async (
    ownerWire: Uint8Array,
    ownerLabelCount: number,
    ownerIsWildcard: boolean,
    rrType: number,
    canonicalRdatas: Uint8Array[],
    signerZoneWire: Uint8Array,
    candidateKeys: ParsedDnskey[],
  ): Promise<{ ok: boolean; sawUnsupportedAlg: boolean; sawTimeFailure: boolean; sawWildcard: boolean }> => {
    if (ownerIsWildcard) {
      return { ok: false, sawUnsupportedAlg: false, sawTimeFailure: false, sawWildcard: true };
    }
    const sigs = (bag.rrsigs.get(ownerKey(ownerWire)) ?? []).filter(
      s => s.typeCovered === rrType && equalWire(s.signer.canonicalWire, signerZoneWire),
    );
    let sawUnsupportedAlg = false;
    let sawTimeFailure = false;
    let sawWildcard = false;

    for (const sig of sigs) {
      // Wildcards explicitly declined in v1: RRSIG.labels must equal exact owner label count.
      if (sig.labels !== ownerLabelCount) {
        sawWildcard = true;
        continue;
      }
      if (!DNSSEC_ALGORITHMS[sig.algorithm]) {
        sawUnsupportedAlg = true;
        continue;
      }
      // Strict RFC 1982 full-interval containment: inception <= floor(T_low) <= ceil(T_high) <= expiration.
      if (
        !serialLeq(sig.inception, sig.expiration) ||
        !serialLeq(sig.inception, tLowSec) ||
        !serialLeq(tHighSec, sig.expiration)
      ) {
        sawTimeFailure = true;
        continue;
      }

      const matchingKeys = candidateKeys.filter(
        k => isUsableZoneKey(k) && k.algorithm === sig.algorithm && k.keyTag === sig.keyTag,
      );
      if (!matchingKeys.length) continue;

      const signedData = buildCanonicalRrsetSignedData(sig, ownerWire, rrType, canonicalRdatas);
      for (const key of matchingKeys) {
        if (recordUsed >= recordLimit || (fileBudget && fileBudget.used >= fileBudget.limit)) {
          budgetExceeded = true;
          return { ok: false, sawUnsupportedAlg, sawTimeFailure, sawWildcard };
        }
        recordUsed++;
        if (fileBudget) fileBudget.used++;
        const verified = await verifyDnssecSignature(
          key.rdata,
          sig.algorithm,
          sig.keyTag,
          sig.signature,
          signedData,
          minRsaBits,
        );
        if (verified) {
          algorithmsUsed.add(DNSSEC_ALGORITHMS[sig.algorithm]);
          return { ok: true, sawUnsupportedAlg, sawTimeFailure, sawWildcard };
        }
      }
    }
    return { ok: false, sawUnsupportedAlg, sawTimeFailure, sawWildcard };
  };

  const explainFailure = (
    context: string,
    res: { sawUnsupportedAlg: boolean; sawTimeFailure: boolean; sawWildcard: boolean },
  ): Extract<ArchiveChainResult, { ok: false }> => {
    if (budgetExceeded) {
      return {
        ok: false,
        reason: 'Archived DNSSEC verification budget exceeded (KeyTrap protection)',
        verificationsUsed: recordUsed,
      };
    }
    if (res.sawWildcard) {
      return { ok: false, reason: `Wildcard DNSSEC signatures are not supported in archived evidence (${context})`, verificationsUsed: recordUsed };
    }
    if (res.sawTimeFailure) {
      return { ok: false, reason: `Archived DNSSEC RRSIG validity window does not cover the full timestamp uncertainty interval (${context})`, verificationsUsed: recordUsed };
    }
    if (res.sawUnsupportedAlg) {
      return { ok: false, reason: `Archived DNSSEC chain uses an unsupported or disallowed algorithm (${context})`, verificationsUsed: recordUsed };
    }
    return { ok: false, reason: `Archived DNSSEC signature verification failed (${context})`, verificationsUsed: recordUsed };
  };

  // Step 1: Validate Root Zone (".") DNSKEY RRset against pinned active RFC 9718 root trust anchor(s).
  const rootWire = Uint8Array.of(0);
  const rootKey = ownerKey(rootWire);
  const rootDnskeys = bag.dnskeys.get(rootKey) ?? [];
  if (!rootDnskeys.length) {
    return { ok: false, reason: 'Archived DNSSEC chain is missing root DNSKEY records', verificationsUsed: recordUsed };
  }

  const activeAnchors = anchors.filter(
    a =>
      SUPPORTED_DS_DIGEST_TYPES.has(a.digestType) &&
      !distrusted.has(a.digest.toUpperCase()) &&
      a.validFrom <= tLowMs &&
      (a.validUntil === null || tHighMs <= a.validUntil),
  );
  if (!activeAnchors.length) {
    return {
      ok: false,
      reason: 'No pinned DNS root trust anchor was active across the full timestamp interval',
      verificationsUsed: recordUsed,
    };
  }

  const matchedRootKeys: { key: ParsedDnskey; anchorId: string }[] = [];
  for (const key of rootDnskeys) {
    if (!isUsableZoneKey(key)) continue;
    for (const anchor of activeAnchors) {
      if (key.algorithm !== anchor.algorithm || key.keyTag !== anchor.keyTag) continue;
      const digest = computeDsDigest(rootWire, key.rdata, anchor.digestType);
      if (digest && bytesHex(digest) === anchor.digest.toUpperCase()) {
        matchedRootKeys.push({ key, anchorId: anchor.id });
        break;
      }
    }
  }
  if (!matchedRootKeys.length) {
    return {
      ok: false,
      reason: 'Archived root DNSKEY does not match any active pinned root trust anchor digest',
      verificationsUsed: recordUsed,
    };
  }

  let verifiedRootAnchorId: string | null = null;
  let lastRootRes = { ok: false, sawUnsupportedAlg: false, sawTimeFailure: false, sawWildcard: false };
  for (const { key, anchorId } of matchedRootKeys) {
    const res = await verifyRrset(
      rootWire,
      0,
      false,
      RR_TYPE_DNSKEY,
      rootDnskeys.map(k => k.rdata),
      rootWire,
      [key],
    );
    lastRootRes = res;
    if (res.ok) {
      verifiedRootAnchorId = anchorId;
      break;
    }
    if (budgetExceeded) return explainFailure('root DNSKEY', res);
  }
  if (!verifiedRootAnchorId) return explainFailure('root DNSKEY', lastRootRes);

  const validatedZones = new Map<string, { wire: Uint8Array; keys: ParsedDnskey[]; cutDepth: number }>();
  validatedZones.set('.', {
    wire: rootWire,
    keys: rootDnskeys.filter(isUsableZoneKey),
    cutDepth: 0,
  });

  // Walk downward from "." to the deepest authenticated enclosing zone for a given owner name.
  const resolveEnclosingZone = async (
    ownerName: string,
  ): Promise<
    | { ok: true; zoneName: string; zoneWire: Uint8Array; keys: ParsedDnskey[]; cutDepth: number }
    | Extract<ArchiveChainResult, { ok: false }>
  > => {
    const chain = ancestorsTopDown(ownerName);
    let currentZoneName = '.';
    let current = validatedZones.get('.')!;

    for (let i = 1; i < chain.length; i++) {
      const cand = chain[i];
      const cached = validatedZones.get(cand);
      if (cached) {
        currentZoneName = cand;
        current = cached;
        continue;
      }

      let candWire: Uint8Array;
      try {
        candWire = encodeCanonicalWireName(cand);
      } catch {
        return { ok: false, reason: `Invalid zone name "${cand}" in archived chain`, verificationsUsed: recordUsed };
      }
      const candKey = ownerKey(candWire);
      const dsList = bag.ds.get(candKey);
      if (!dsList?.length) continue;

      if (current.cutDepth + 1 > MAX_ARCHIVE_ZONE_CUTS) {
        return {
          ok: false,
          reason: `Archived DNSSEC chain exceeds maximum zone-cut depth (${MAX_ARCHIVE_ZONE_CUTS})`,
          verificationsUsed: recordUsed,
        };
      }

      // 1. Authenticate the DS RRset at `cand` under `current`.
      const candLabels = cand.split('.').length;
      const dsRes = await verifyRrset(
        candWire,
        candLabels,
        cand.startsWith('*.') || cand === '*',
        RR_TYPE_DS,
        dsList.map(d => d.rdata),
        current.wire,
        current.keys,
      );
      if (!dsRes.ok) return explainFailure(`DS ${cand}`, dsRes);

      // 2. Match child DNSKEYs against any supported DS digest in the authenticated DS RRset.
      const childDnskeys = bag.dnskeys.get(candKey) ?? [];
      if (!childDnskeys.length) {
        return { ok: false, reason: `Archived DNSSEC chain is missing DNSKEY for ${cand}`, verificationsUsed: recordUsed };
      }
      const dsMatchedKeys: ParsedDnskey[] = [];
      let sawOnlyUnsupportedDs = true;
      for (const ds of dsList) {
        if (!SUPPORTED_DS_DIGEST_TYPES.has(ds.digestType)) continue;
        sawOnlyUnsupportedDs = false;
        for (const k of childDnskeys) {
          if (!isUsableZoneKey(k) || k.algorithm !== ds.algorithm || k.keyTag !== ds.keyTag) continue;
          const digest = computeDsDigest(candWire, k.rdata, ds.digestType);
          if (digest && bytesHex(digest) === ds.digestHex) {
            if (!dsMatchedKeys.includes(k)) dsMatchedKeys.push(k);
          }
        }
      }
      if (!dsMatchedKeys.length) {
        return {
          ok: false,
          reason: sawOnlyUnsupportedDs
            ? `Archived DS records for ${cand} use unsupported digest type`
            : `No child DNSKEY at ${cand} matches its authenticated DS digest`,
          verificationsUsed: recordUsed,
        };
      }

      // 3. Authenticate child DNSKEY RRset with a DS-matched key (RFC 6840 §5.11 coherent rollover chain).
      const keyRes = await verifyRrset(
        candWire,
        candLabels,
        cand.startsWith('*.') || cand === '*',
        RR_TYPE_DNSKEY,
        childDnskeys.map(k => k.rdata),
        candWire,
        dsMatchedKeys,
      );
      if (!keyRes.ok) return explainFailure(`DNSKEY ${cand}`, keyRes);

      const nextZone = {
        wire: candWire,
        keys: childDnskeys.filter(isUsableZoneKey),
        cutDepth: current.cutDepth + 1,
      };
      validatedZones.set(cand, nextZone);
      currentZoneName = cand;
      current = nextZone;
    }

    return {
      ok: true,
      zoneName: currentZoneName,
      zoneWire: current.wire,
      keys: current.keys,
      cutDepth: current.cutDepth,
    };
  };

  if (keysOnly) {
    const zone = await resolveEnclosingZone(targetOwner);
    if (!zone.ok) return zone;
    if (zone.zoneName !== targetOwner) {
      return { ok: false, reason: 'Parent DNSKEY was not authenticated', verificationsUsed: recordUsed };
    }
    return { ok: true, txtRecords: [], finalOwner: targetOwner, chainDepth: zone.cutDepth, cnameHops: 0,
      algorithmsUsed: [...algorithmsUsed], rootAnchorId: verifiedRootAnchorId, verificationsUsed: recordUsed };
  }

  // Step 2: Follow targetOwner (and bounded CNAME chain up to 8 hops) to authenticated TXT RRset.
  let currentName = targetOwner.replace(/\.$/, '').toLowerCase();
  const visited = new Set<string>([currentName]);
  let cnameHops = 0;
  let maxDepth = 0;

  while (true) {
    let targetWire: Uint8Array;
    try {
      targetWire = encodeCanonicalWireName(currentName);
    } catch {
      return { ok: false, reason: `Invalid target owner "${currentName}"`, verificationsUsed: recordUsed };
    }
    const targetKey = ownerKey(targetWire);
    const targetLabels = currentName === '.' ? 0 : currentName.split('.').length;
    const targetIsWildcard = currentName === '*' || currentName.startsWith('*.');

    const zone = await resolveEnclosingZone(currentName);
    if (!zone.ok) return zone;
    if (zone.cutDepth > maxDepth) maxDepth = zone.cutDepth;

    const cnames = bag.cnames.get(targetKey) ?? [];
    const txts = bag.txts.get(targetKey) ?? [];

    if (cnames.length && txts.length) {
      return {
        ok: false,
        reason: `Archived chain contains both CNAME and TXT at ${currentName}`,
        verificationsUsed: recordUsed,
      };
    }

    if (cnames.length) {
      const cnameRes = await verifyRrset(
        targetWire,
        targetLabels,
        targetIsWildcard,
        RR_TYPE_CNAME,
        cnames.map(c => c.canonicalRdata),
        zone.zoneWire,
        zone.keys,
      );
      if (!cnameRes.ok) return explainFailure(`CNAME ${currentName}`, cnameRes);

      const uniqueTargets = [...new Set(cnames.map(c => c.target.name))];
      if (uniqueTargets.length !== 1) {
        return { ok: false, reason: `Ambiguous CNAME targets at ${currentName}`, verificationsUsed: recordUsed };
      }
      const nextTarget = uniqueTargets[0];
      if (nextTarget === '.' || visited.has(nextTarget)) {
        return { ok: false, reason: 'CNAME loop or root target in archived DNSSEC chain', verificationsUsed: recordUsed };
      }
      cnameHops++;
      if (cnameHops > MAX_ARCHIVE_CNAME_HOPS) {
        return {
          ok: false,
          reason: `Archived DNSSEC CNAME chain exceeds maximum hops (${MAX_ARCHIVE_CNAME_HOPS})`,
          verificationsUsed: recordUsed,
        };
      }
      visited.add(nextTarget);
      currentName = nextTarget;
      continue;
    }

    if (!txts.length) {
      return {
        ok: false,
        reason: `Archived DNSSEC chain has no TXT record for ${currentName}`,
        verificationsUsed: recordUsed,
      };
    }

    const txtRes = await verifyRrset(
      targetWire,
      targetLabels,
      targetIsWildcard,
      RR_TYPE_TXT,
      txts.map(t => t.rdata),
      zone.zoneWire,
      zone.keys,
    );
    if (!txtRes.ok) return explainFailure(`TXT ${currentName}`, txtRes);

    return {
      ok: true,
      txtRecords: txts.map(t => t.text),
      finalOwner: currentName,
      chainDepth: maxDepth,
      cnameHops,
      algorithmsUsed: [...algorithmsUsed],
      rootAnchorId: verifiedRootAnchorId,
      verificationsUsed: recordUsed,
    };
  }
}
