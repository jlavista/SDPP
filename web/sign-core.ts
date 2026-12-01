import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64, checkSource, MAX_RECORD, MAX_SIDECAR, octets, owner, parse, signingMessage, utf8 } from './core';
import { embedPayload, prepareForSigning, UnsupportedContainer } from './embed';

export interface SignOptions {
  /** Embed inside supported formats (default true); otherwise, or if unsupported, write a .sdpp sidecar. */
  embed?: boolean;
  /** Fail instead of falling back to a sidecar when embedding is requested but unsupported. */
  requireEmbed?: boolean;
  /** Optional publisher-declared HTTP(S) URI (u=). */
  source?: string;
  /** Unix seconds; defaults to now. */
  time?: number;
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
  /** True when embedding was requested but the file type needs a sidecar instead. */
  fellBack: boolean;
}

function urlBase64(text: string): string {
  return base64(utf8.encode(text)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function checkExisting(payload: string) {
  if (!payload) return;
  if (!payload.endsWith('\n')) throw new Error('Existing .sdpp file must end with a single LF newline');
  const lines = payload.slice(0, -1).split('\n');
  if (lines.length >= 32) throw new Error('The signature already has the maximum 32 records');
  if (lines.some(s => !s.length || s.length > MAX_RECORD || /[^ -~]/.test(s))) {
    throw new Error('Existing signature records have invalid framing');
  }
}

export function signedName(name: string) {
  const dot = name.lastIndexOf('.');
  return dot > 0 ? `${name.slice(0, dot)}-signed${name.slice(dot)}` : `${name}-signed`;
}

/** Signs a file entirely in memory, returning one output (embedded) or two (original + .sdpp). */
export async function signFile(data: Uint8Array, name: string, seed: Uint8Array, domain: string, selector: string,
  options: SignOptions = {}): Promise<SignResult> {
  owner(domain, selector);
  const wantEmbed = options.embed ?? true;
  let found: Awaited<ReturnType<typeof prepareForSigning>>;
  if (wantEmbed) {
    try {
      found = await prepareForSigning(data, name);
    } catch (error) {
      // A supported type whose structure is outside the embedding profile still gets a sidecar.
      if (!(error instanceof UnsupportedContainer) || options.requireEmbed) throw error;
    }
  }
  if (wantEmbed && !found && options.requireEmbed) throw new Error('This file type cannot carry an embedded signature; use a .sdpp file');
  const embedded = !!found;
  const binding = found?.binding ?? 'detached';
  const content = found?.content ?? data;
  let existing = found?.payload ? octets(found.payload) : '';
  if (!embedded && options.existingSidecar) {
    if (options.existingSidecar.length > MAX_SIDECAR) throw new Error('Existing .sdpp file exceeds sidecar limit');
    existing = new TextDecoder('ascii', { fatal: false }).decode(options.existingSidecar);
  }
  checkExisting(existing);

  const pub = base64(ed25519.getPublicKey(seed));
  const time = options.time ?? Math.floor(Date.now() / 1000);
  let urlField = '';
  const rawUrl = options.source?.trim();
  if (rawUrl) {
    const encoded = urlBase64(rawUrl);
    checkSource(encoded);
    urlField = `; u=${encoded}`;
  }
  const unsigned = `v=1; a=ed25519-sha256; d=${domain}; s=${selector}; p=${pub}; t=${time}${urlField}; bh=${base64(sha256(content))}; b=`;
  const line = unsigned + base64(ed25519.sign(signingMessage(unsigned, binding), seed));
  parse(line);
  const records = existing + line + '\n';
  if (records.length > MAX_SIDECAR) throw new Error('Combined signature exceeds maximum size');

  if (embedded) {
    return {
      mode: 'embedded', binding, records, signedBytes: content.length, fellBack: false,
      file: await embedPayload(binding, content, utf8.encode(records)), fileName: signedName(name),
    };
  }
  return {
    mode: 'detached', binding, records, signedBytes: data.length, fellBack: wantEmbed,
    file: data, fileName: name, sidecar: utf8.encode(records), sidecarName: `${name}.sdpp`,
  };
}
