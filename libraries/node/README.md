# sdpp — Simple Domain Provenance Protocol for Node.js

Sign files with your domain's Ed25519 key and verify signed files through DNS (DNSSEC, or DNS plus publisher
HTTPS), with optional RFC 3161 trusted timestamps. This package implements the common SDPP library API
(`libraries/API.md`, version 0.1.0). It has the same functions and behavior as the Python reference (`python/sdpp`)
and the Go, Rust, C# and Java libraries, with names in camelCase.

- ESM only, Node.js 20 or later (24 recommended), no runtime dependencies. The protocol code is the browser
  reference implementation in `web/*.ts`, bundled into `dist/`.
- Signing never touches the network. Verifying looks up DNS over HTTPS (Cloudflare, Google or Quad9) and, for unsigned
  DNS delegations, the publisher's `/.well-known/sdpp/<selector>.txt`.
- 16 embedded formats: png, jpeg, webp, gif, pdf, mov, mp4, webm, mp3, docx, xlsx, pptx, html, js, css and json. Any
  other file is signed with a detached `<file>.sdpp` sidecar.

## Install

```sh
npm install ./sdpp-0.1.0.tgz
```

To build the tarball from a checkout of the repository, run this inside `libraries/node`. It builds `dist/` with
rolldown and TypeScript, resolving them from the repository's `node_modules`:

```sh
npm pack
```

## Quick start

```js
import { readFile, writeFile } from 'node:fs/promises';
import * as sdpp from 'sdpp';

// 1. Once: create a key and publish it.
const key = sdpp.generateKey();
await writeFile('sdpp-key.pem', sdpp.exportPrivateKey(key, process.env.SDPP_PASSPHRASE));
const pub = sdpp.publicKey(key);
console.log(`${sdpp.dnsName('example.com', 'key1')}. TXT "${sdpp.dnsTxtRecord(pub)}"`);
// Without DNSSEC, also serve sdpp.httpsKeyFile(pub) at sdpp.httpsKeyUrl('example.com', 'key1').

// 2. Sign (offline). Embeds in supported formats, otherwise returns a detached sidecar.
const signer = sdpp.loadPrivateKey(await readFile('sdpp-key.pem'), process.env.SDPP_PASSPHRASE);
const result = await sdpp.signFile(await readFile('photo.png'), 'example.com', 'key1', signer, { filename: 'photo.png' });
await writeFile('photo-signed.png', result.file);
if (result.sidecar) await writeFile('photo.png.sdpp', result.sidecar);

// 3. Verify (DNS over HTTPS; publisher HTTPS when DNS is unsigned).
const report = await sdpp.verify(await readFile('photo-signed.png'));
for (const r of report.records) console.log(r.status, r.domain, r.selector, r.reason);
console.log(sdpp.isVerified(report)); // true when every record is Verified (DNSSEC) or Verified (DNS + HTTPS)
```

Bytes are `Uint8Array` (a `Buffer` works too). Functions that parse containers or use the network return Promises.
Errors are thrown as exceptions. Check them with `instanceof` against the exported error classes.

## API reference

### Constants

| Name | Value |
|---|---|
| `VERSION` | `'0.1.0'` |
| `SUPPORTED_FORMATS` | `['png', 'jpeg', 'webp', 'gif', 'pdf', 'mov', 'mp4', 'webm', 'mp3', 'docx', 'xlsx', 'pptx', 'html', 'js', 'css', 'json']` |
| `RESOLVERS` | `{ cloudflare, google, quad9 }`: the DNS-over-HTTPS endpoint URLs |
| `PUBLIC_TSA_ROOTS_PEM` | The built-in public RFC 3161 TSA roots, as used by `verify-file.html` |
| `VERIFIED_DNSSEC`, `VERIFIED_DNS_HTTPS`, `INVALID`, `REVOKED`, `UNABLE_TO_VERIFY`, `UNSIGNED` | `'Verified (DNSSEC)'`, `'Verified (DNS + HTTPS)'`, `'Invalid'`, `'Revoked'`, `'Unable to verify'`, `'Unsigned'` |
| `STATUSES` | All six status strings, in that order |

Error classes:

| Class | Meaning |
|---|---|
| `FormatError` | Malformed record, sidecar or file structure |
| `EmbedError` | Embedded block is malformed, duplicated or misplaced (a `FormatError`) |
| `UnsupportedContainer` | Not a supported container (a `FormatError`) |
| `UnsupportedProfile` | Signed file is outside its profile (an `EmbedError`) |
| `Unsupported` | Future SDPP record version |
| `DiscoveryError` | Key discovery failed |
| `Revoked` | The selector is revoked (a `DiscoveryError`) |
| `EvidenceError` | Invalid timestamp evidence |

### 1. Keys

| Signature | Description |
|---|---|
| `generateKey(): PrivateKey` | A new random Ed25519 private key (a `node:crypto` `KeyObject`). |
| `loadPrivateKey(data: Uint8Array \| string, passphrase?: string \| Uint8Array): PrivateKey` | Loads a raw 32-byte seed, an unencrypted PKCS#8 PEM, or an encrypted PBES2 PKCS#8 PEM (the format `sdpp keygen` writes). A missing or wrong passphrase, or a non-Ed25519 key, throws. |
| `exportPrivateKey(key: PrivateKey, passphrase?: string \| Uint8Array): string` | Returns PKCS#8 PEM. With a passphrase it uses PBES2, PBKDF2-HMAC-SHA256 (600,000 iterations, 16-byte salt) and AES-256-CBC. |
| `publicKey(key: PrivateKey): Uint8Array` | The raw 32-byte public key. |
| `dnsName(domain: string, selector: string): string` | Returns `<selector>._sdpp.<domain>` after strict label validation. |
| `dnsTxtRecord(publicKey: Uint8Array): string` | Returns `v=SDPP1; k=ed25519; p=<Base64>`. |
| `revocationTxtRecord(): string` | Returns `v=SDPP1; k=ed25519; p=`, which fully revokes a selector. |
| `httpsKeyUrl(domain: string, selector: string): string` | Returns `https://<domain>/.well-known/sdpp/<selector>.txt`. |
| `httpsKeyFile(publicKey: Uint8Array): string` | The Base64 key followed by LF: the body to serve at `httpsKeyUrl`. |

### 2. Signing (offline)

Options: `source` is an absolute HTTP(S) URI stored as `u=`. `time` is in Unix seconds and defaults to now.
`filename` is used only to route the text formats `.html`, `.js`, `.css` and `.json`.

| Signature | Description |
|---|---|
| `signDetached(content, domain, selector, key, { source?, time?, existingSidecar? }): Uint8Array` | A sidecar of one record plus LF over SHA-256 of the content. With `existingSidecar`, its lines are kept and the new record is appended (co-signing). |
| `signEmbedded(data, domain, selector, key, { source?, time?, filename? }): Promise<Uint8Array>` | The file with the record embedded in its format's one allowed position. Records already embedded are kept. Throws if the format is unsupported or outside its profile. |
| `signFile(data, domain, selector, key, { embed = true, source?, time?, filename? }): Promise<SignResult>` | Embeds when possible, otherwise falls back to a detached sidecar. Returns `{ mode, format, file, sidecar }`. |
| `signFolder(folder, domain, selector, key, { embed = true }): Promise<string[]>` | Like `sdpp sign-folder`: signs, recursively, every file that lacks a current record for this domain and selector. Returns the written paths. |

### 3. Inspecting files

| Signature | Description |
|---|---|
| `detectFormat(data, filename?): string \| null` | The embedded binding identifier, or `null`. |
| `extractEmbedded(data, filename?): Promise<Extracted \| null>` | Returns `{ format, content, payload }`, where `content` is C (the exact signed bytes). Returns `null` for unsupported files and throws for a malformed or misplaced block. |
| `stripEmbedded(data, filename?): Promise<Uint8Array>` | C, the file without its SDPP block. Throws if the file has no embedded signature. |
| `parseRecord(line: string \| Uint8Array): SdppRecord` | Parses with the strict grammar. Returns `{ domain, selector, publicKey, time, digest, signature, source, timestampTokens, unsigned }`. A future version throws `Unsupported`. |
| `parseSidecar(data): string[]` | The record lines of a detached sidecar, with strict framing. |

### 4. Verifying

| Signature | Description |
|---|---|
| `verifyOffline(data, { sidecar?, filename? }): Promise<OfflineResult[]>` | Checks digests and strict Ed25519 signatures with the enclosed keys, offline. Says nothing about domain authorization. |
| `verify(data, { sidecar?, filename?, resolver = 'cloudflare', tsaRoots?, lookupTxt?, fetchHttpsKey? }): Promise<Report>` | The full SDPP procedure: uses the sidecar if given, otherwise the embedded signature, otherwise reports `Unsigned`. `tsaRoots` is `'public'`, a PEM bundle or `TsaRoots`. The hooks `lookupTxt(name) → Answer` and `fetchHttpsKey(domain, selector) → bytes` replace the network. |
| `lookupKey(domain, selector, { resolver? }): Promise<Answer>` | DNS-over-HTTPS TXT lookup with DNSSEC state (`secure`, `insecure` or `indeterminate`). |
| `fetchHttpsKey(domain, selector): Promise<Uint8Array>` | The 32-byte key at `httpsKeyUrl`. Uses public destinations only, with no redirects, `text/plain` and a bounded size. |
| `isVerified(report): boolean` | True when the report has at least one record and every record is `Verified (DNSSEC)` or `Verified (DNS + HTTPS)`. |
| `strictVerify(publicKey, signature, message): boolean` | Extension: the strict Ed25519 check over a raw message. |

The result objects:

- **`Report`**: `{ binding, records: Result[], keyLookups, httpsLookups }`.
- **`Result`**: `{ status, reason, domain, selector, time, timeEvidence }`.
- **`TimeEvidence`**: `{ status: 'absent' | 'not checked' | 'untrusted' | 'trusted', tokens, trustedTime, authority }`.
- **`Answer`**: `{ txt: string[], state }`.

### 5. RFC 3161 timestamps

| Signature | Description |
|---|---|
| `timestampRequest(target, { record = 1, filename? }): Promise<Uint8Array>` | A DER `TimeStampReq` over the selected record's 64 signature bytes (SHA-256, random nonce, `certReq`), built after checking that record. `target` is a sidecar or an embedded-signature file; `record` can be a number or `'last'`. |
| `fetchTimestamp(url, request, { timeout = 30 }): Promise<Uint8Array>` | POSTs the request to a TSA (`application/timestamp-query`) and returns the response bytes. `timeout` is in seconds. |
| `timestampAttach(target, request, response, tsaRoots, { record = 1, filename? }): Promise<Uint8Array>` | Checks the response against the request and validates the token. Then appends `; tst=<token>` to the record and returns the new sidecar or file. |
| `verifyTimestamp(token, signature, tsaRoots): Promise<TimestampProof>` | Validates one token for one signature. Returns `{ time, authority }`. |
| `loadTsaRoots(pem: string \| Uint8Array): TsaRoots` | Parses a PEM bundle of TSA root certificates. Throws if the bundle is empty. |

## Tests

These commands run in `libraries/node`:

```sh
npm run build
SDPP_PYTHON=/path/to/python npm test   # Python interop tests need python/sdpp's dependencies
SDPP_LIVE=1 npm test                   # also verify the live example on sdpp.net
```

## License

BSD-3-Clause. See `LICENSE`.
