// In-memory ML-DSA signing shared by the signing pages and the Node.js library.
import {
  ALGORITHM_SPECS, base64, digest, encodeSource, FormatError, MAX_RECORDS, MAX_SDPP, octets, owner, parse,
  signingInput, splitLines, utf8,
} from './core';
import { detect, embedPayload, preferSidecar, prepareForSigning, UnsupportedContainer, UnsupportedProfile } from './embed';
import type { PrivateKey } from './keyfile';
import { checkHistoryPointerValue } from './keyhistory';
import { checkPointer } from './witness';

export interface RecordOptions {
  /** Binding identifier F (default `detached`). */
  binding?: string;
  /** Optional publisher-declared HTTP(S) URI (u=). */
  source?: string;
  /** Unix seconds; defaults to now. */
  time?: number;
  /** FIPS 204 deterministic signing (test vectors); hedged by default. */
  deterministic?: boolean;
  /** Key history pointer (`historyPointer`), appended after `b=` as the unsigned evidence field `kh=`. */
  historyPointer?: string | null;
  witnessPointers?: readonly string[];
}

export interface SignOptions extends Omit<RecordOptions, 'binding'> {
  /** Embed inside supported formats (default true except JS, CSS and JSON); otherwise write a .sdpp sidecar. */
  embed?: boolean;
  /** Fail instead of falling back to a sidecar when embedding is requested but unsupported. */
  requireEmbed?: boolean;
  /** Existing sidecar to append a co-signature to (detached mode only). */
  existingSidecar?: Uint8Array;
}

export interface SignResult {
  mode: 'embedded' | 'detached';
  /** Binding identifier, or 'detached'. */
  binding: string;
  /** The signed copy (embedded) or the unchanged original (detached). */
  file: Uint8Array;
  fileName: string;
  /** The .sdpp sidecar (detached only). */
  sidecar?: Uint8Array;
  sidecarName?: string;
  /** Every record line now carried by the file or sidecar, LF-terminated. */
  records: string;
  /** Bytes covered by the signature (C for embedded). */
  signedBytes: number;
  /** True when embedding was requested but the file needs a sidecar instead. */
  fellBack: boolean;
  /** Why embedding was not possible, when it fell back. */
  fallbackReason?: string;
}

/** Signs `content` with binding F and returns one record line (without LF), ending in `; kh=` when a pointer is given. */
export async function signRecord(content: Uint8Array, key: PrivateKey, domain: string, selector: string,
  options: RecordOptions = {}): Promise<string> {
  const pointer = options.historyPointer ?? null;
  if (pointer !== null) checkHistoryPointerValue(pointer);
  owner(domain, selector);
  const spec = ALGORITHM_SPECS[key.algorithm];
  if (!spec) throw new Error(`Unknown algorithm ${key.algorithm}`);
  const time = options.time ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(time) || time < 0 || time > 253402300799) throw new Error('Signing time out of range');
  const source = options.source?.trim();
  const u = source ? `; u=${encodeSource(source)}` : '';
  const { publicKey, secretKey } = spec.dsa.keygen(key.seed);
  const unsigned = `v=1; a=${key.algorithm}; d=${domain}; s=${selector}; p=${base64(publicKey)}; t=${time}${u}; ` +
    `bh=${base64(await digest(content))}; b=`;
  const message = signingInput(unsigned, options.binding ?? 'detached');
  const signature = options.deterministic ? spec.dsa.sign(message, secretKey, { extraEntropy: false }) : spec.dsa.sign(message, secretKey);
  const line = unsigned + base64(signature) + (pointer === null ? '' : `; kh=${pointer}`) +
    (options.witnessPointers ?? []).map(p => `; wit=${checkPointer(p)}`).join('');
  parse(line);
  return line;
}

/** Appends one record line to existing record lines (sidecar framing), enforcing the per-file limits. */
export function appendRecord(existing: Uint8Array | string | undefined, line: string): string {
  const text = typeof existing === 'string' ? existing : existing?.length ? octets(existing) : '';
  let count = 0;
  if (text) {
    try { count = splitLines(utf8.encode(text)).length; } catch (error) {
      if (error instanceof FormatError) throw new Error(`Existing signature records are malformed: ${error.message}`);
      throw error;
    }
  }
  if (count >= MAX_RECORDS) throw new Error(`The file already carries the maximum of ${MAX_RECORDS} records`);
  const records = text + line + '\n';
  if (records.length > MAX_SDPP) throw new Error(`The signature records would exceed ${MAX_SDPP} octets`);
  return records;
}

export function signedName(name: string) {
  const dot = name.lastIndexOf('.');
  return dot > 0 ? `${name.slice(0, dot)}-signed${name.slice(dot)}` : `${name}-signed`;
}

/** Signs a file entirely in memory, returning one output (embedded) or two (original + .sdpp). */
export async function signFile(data: Uint8Array, name: string, key: PrivateKey, domain: string, selector: string,
  options: SignOptions = {}): Promise<SignResult> {
  if (options.historyPointer != null) checkHistoryPointerValue(options.historyPointer);
  owner(domain, selector);
  const wantEmbed = options.embed ?? (options.requireEmbed || !preferSidecar(detect(data, name)?.name));
  let fallbackReason: string | undefined;
  if (wantEmbed) {
    try {
      const found = await prepareForSigning(data, name);
      if (!found) throw new UnsupportedContainer('This file type cannot carry an embedded signature');
      const line = await signRecord(found.content, key, domain, selector, { ...options, binding: found.binding });
      const records = appendRecord(found.payload, line);
      return {
        mode: 'embedded', binding: found.binding, records, signedBytes: found.content.length, fellBack: false,
        file: await embedPayload(found.binding, found.content, utf8.encode(records)), fileName: signedName(name),
      };
    } catch (error) {
      // An unsupported type, a structure outside the profile or a payload that does not fit gets a sidecar instead.
      if (!(error instanceof UnsupportedContainer || error instanceof UnsupportedProfile) || options.requireEmbed) throw error;
      fallbackReason = error.message;
    }
  }
  const line = await signRecord(data, key, domain, selector, options);
  const records = appendRecord(options.existingSidecar, line);
  return {
    mode: 'detached', binding: 'detached', records, signedBytes: data.length, fellBack: wantEmbed, fallbackReason,
    file: data, fileName: name, sidecar: utf8.encode(records), sidecarName: `${name}.sdpp`,
  };
}
