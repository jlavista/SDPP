# sdpp — Simple Domain Provenance Protocol for Node.js

**Source preview:** Build from this checkout for key record witnesses and three-resolver agreement. The published 0.3.0 package predates both changes.

Sign files with your domain's post-quantum ML-DSA key (FIPS 204: ML-DSA-87 by default, ML-DSA-65 also supported)
and verify signed files through DNS (DNSSEC, or three agreeing operators with optional witnesses), with optional RFC 3161 trusted
timestamps. Every hash is SHA-512. This package implements the common SDPP library API (`libraries/API.md`, version
0.3.0, for draft-lavista-sdpp-01). It has the same functions and behavior as the Go reference and the Python, Rust, C#
and Java libraries, with names in camelCase.

- ESM only, Node.js 24 or later, no runtime dependencies. The protocol code is the site's browser verifier in
  `web/*.ts` with `@noble/post-quantum` (ML-DSA), `@noble/hashes`, `pkijs` and `asn1js`, bundled into `dist/`: one
  code path for the browser and Node.js, including deterministic signing for the test vectors.
- Signing never touches the network. Verifying looks up DNS over HTTPS (Cloudflare, Google, Quad9 or DNS.SB). Use
  `localDnssec: true` to validate on this device instead of relying on the trusted resolver. Both modes
  disclose the query to the resolver. Only pass `fetchHttpsKey: sdpp.fetchHttpsKey` with permission to
  disclose the reader's IP address, selector and request time to the publisher. `verify` never
  retrieves a publisher's key history; only `fetchHistory` does (section 6).
- 16 embedded formats: png, jpeg, webp, gif, pdf, mov, mp4, webm, mp3, docx, xlsx, pptx, html, js, css and json. Any
  other file is signed with a detached `<file>.sdpp` sidecar.
- Limits: at most 16 records per file and 1 MiB of signature data, record lines of at most 131,072 octets (signed part
  at most 65,536), at most four `tst` timestamps per record, `u=` of at most 2,048 octets. An ML-DSA-87 record is
  about 9,800 octets, so an Office file's ZIP comment (at most 65,535 octets) holds six; `signFile` then falls back to
  a sidecar. A JPEG payload larger than one APP15 segment spans consecutive segments.

## Install

```sh
npm install ./sdpp-0.3.0.tgz
```

The published tarball above does not include the witness preview. To build the preview, start at
the root of the extracted `sdpp-node-witness-preview-src.tar` or full checkout. The shared
`web/` sources and the bundler resolve dependencies from the root `node_modules`:

```sh
npm ci
cd libraries/node
npm run build
```

Use `dist/index.js` and `dist/index.d.ts` for the preview. Use the full checkout for tests.

## Quick start

```js
import { readFile, writeFile } from 'node:fs/promises';
import * as sdpp from 'sdpp';

// 1. Once: create a key (ML-DSA-87; generateKey('mldsa65') for ML-DSA-65) and publish its fingerprint.
const key = sdpp.generateKey();
await writeFile('key1.pem', await sdpp.exportPrivateKey(key, process.env.SDPP_PASSPHRASE), { mode: 0o600 });
console.log(`${sdpp.dnsName('example.com', 'key1')}. TXT "${sdpp.dnsTxtRecord(key)}"`);
// → key1._sdpp.example.com. TXT "v=SDPP1; a=mldsa87; ph=<Base64 SHA-512 of the public key>"
// For key record witnesses, serve the identical line at sdpp.httpsKeyUrl('example.com', 'key1'):
await writeFile('key1.txt', sdpp.httpsKeyFile(key));
// Optional discovery file (verifiers never need it), served at sdpp.publicKeyUrl('example.com', 'key1'):
await writeFile('key1.pub', sdpp.publicKeyFile(key));

// 2. Sign (offline). Embeds in supported formats, otherwise returns a detached sidecar.
const signer = await sdpp.loadPrivateKey(await readFile('key1.pem'), process.env.SDPP_PASSPHRASE);
const result = await sdpp.signFile(await readFile('photo.png'), 'example.com', 'key1', signer, { filename: 'photo.png' });
await writeFile('photo-signed.png', result.file);
if (result.sidecar) await writeFile('photo.png.sdpp', result.sidecar);

// 3. Optional: an RFC 3161 timestamp (only the signature's hash is sent to the authority).
const request = await sdpp.timestampRequest(result.file, { filename: 'photo-signed.png' });
const response = await sdpp.fetchTimestamp(sdpp.DEFAULT_TSA_URLS[0], request);
const stamped = await sdpp.timestampAttach(result.file, request, response, 'public', { filename: 'photo-signed.png' });

// 4. Verify over DNS over HTTPS without contacting the publisher.
const report = await sdpp.verify(stamped, { filename: 'photo-signed.png', tsaRoots: 'public' });
for (const r of report.records) {
  console.log(r.status, r.algorithm, r.domain, r.selector, r.reason, r.timeEvidence?.trustedTime);
}
console.log(sdpp.isVerified(report)); // true when every record has a Verified status
```

Bytes are `Uint8Array` (a `Buffer` works too). Key loading and export, signing, container parsing, timestamps and
network functions return Promises. Errors are thrown as exceptions; check them with `instanceof` against the exported
error classes. Signatures are hedged (randomized, as FIPS 204 recommends) unless `deterministic: true` is given; both
verify the same way.

## API reference

### Constants

| Name | Value |
|---|---|
| `VERSION` | `'0.3.0'` |
| `ALGORITHMS` | `['mldsa87', 'mldsa65']` |
| `DEFAULT_ALGORITHM` | `'mldsa87'` |
| `SUPPORTED_FORMATS` | `['png', 'jpeg', 'webp', 'gif', 'pdf', 'mov', 'mp4', 'webm', 'mp3', 'docx', 'xlsx', 'pptx', 'html', 'js', 'css', 'json']` |
| `RESOLVERS` | `{ cloudflare, google, quad9, dnssb }`: the DNS-over-HTTPS endpoint URLs |
| `DEFAULT_TSA_URLS` | `['http://timestamp.digicert.com', 'https://timestamp.sectigo.com']`: tool defaults, tried in this order (the protocol names no authority) |
| `PUBLIC_TSA_ROOTS_PEM` | The built-in public RFC 3161 TSA roots, as used by `verify-file.html` |
| `VERIFIED_DNSSEC`, `VERIFIED_DNS_HTTPS`, `VERIFIED_DNS`, `VERIFIED_PUBLIC_RECORD`, `INVALID`, `REVOKED`, `UNABLE_TO_VERIFY`, `UNSIGNED` | `'Verified (DNSSEC)'`, `'Verified (DNS + HTTPS)'`, `'Verified (DNS, 3 resolvers)'`, `'Verified (DNS + public record)'`, `'Invalid'`, `'Revoked'`, `'Unable to verify'`, `'Unsigned'` |
| `STATUSES` | All eight status strings |

Error classes:

| Class | Meaning |
|---|---|
| `FormatError` | Malformed record, sidecar, file structure or signing input |
| `EmbedError` | Embedded block is malformed, duplicated or misplaced (a `FormatError`) |
| `UnsupportedContainer` | Not a supported container, or the payload does not fit it (a `FormatError`) |
| `UnsupportedProfile` | Signed file is outside its format's profile (an `EmbedError`) |
| `Unsupported` | A future record version, or a `v=1` record with an algorithm this library does not implement (`.fields` then holds its `algorithm`, `domain`, `selector` and `time`) |
| `DiscoveryError` | Key discovery failed |
| `Revoked` | The selector is revoked (a `DiscoveryError`) |
| `EvidenceError` | Invalid or untrusted timestamp evidence, or a failed TSA exchange |
| `KeyFileError` | Not a supported ML-DSA private key file |
| `PassphraseError` | An encrypted key file without a passphrase (`.needed` true) or with a wrong one (`.needed` false); a `KeyFileError` |
| `HistoryError` | A key history entry or history that breaks a rule (`.code`, and `.index`: the 0-based entry or `null`); a `FormatError` |

### 1. Keys

A private key is `{ algorithm, seed }`: the registry name and the 32-byte FIPS 204 seed ξ. Functions that need only the
public key also accept the raw public key bytes.

| Signature | Description |
|---|---|
| `generateKey(algorithm = 'mldsa87'): PrivateKey` | A new random key. |
| `loadPrivateKey(data: Uint8Array \| string, passphrase?: string \| Uint8Array): Promise<PrivateKey>` | PEM `PRIVATE KEY` (PKCS#8 per RFC 9881, the `seed` or `both` form; `both` must match its seed, the expanded-only form is refused) or `ENCRYPTED PRIVATE KEY` (PBES2 with PBKDF2-HMAC-SHA256 or -SHA1 and AES-128/192/256-CBC). Byte passphrases must be UTF-8. |
| `exportPrivateKey(key, passphrase?): Promise<string>` | Seed-only PKCS#8 PEM. With a passphrase: PBES2, PBKDF2-HMAC-SHA256 (600,000 iterations, 16-byte salt) and AES-256-CBC, readable by OpenSSL 3.5 and Python `cryptography`. |
| `keyAlgorithm(key \| publicKey): Algorithm` | `'mldsa87'` or `'mldsa65'` (for a raw public key, from its length). |
| `publicKey(key): Uint8Array` | The raw public key: 2,592 octets (ML-DSA-87) or 1,952 (ML-DSA-65). |
| `keyFingerprint(key \| publicKey): string` | `Base64(SHA-512(public key))`, the 88-character `ph` value. |
| `dnsName(domain, selector): string` | `<selector>._sdpp.<domain>`, after strict validation (lowercase A-labels; a `FormatError` otherwise). |
| `dnsTxtRecord(key \| publicKey, notAfter?): string` | `v=SDPP1; a=<algorithm>; ph=<fingerprint>[; na=<notAfter>]`: the TXT record to publish. `notAfter` (Unix seconds, 0 to 253402300799; a `FormatError` otherwise) is the key's retirement cutoff: a record it signs then verifies only with a trusted RFC 3161 time no later than the cutoff. |
| `revocationTxtRecord(algorithm = 'mldsa87'): string` | `v=SDPP1; a=mldsa87; ph=`. Publish in DNS immediately; refresh any website copy and captures. |
| `httpsKeyUrl(domain, selector): string` | `https://<domain>/.well-known/sdpp/<selector>.txt` |
| `httpsKeyFile(key \| publicKey, notAfter?): string` | `dnsTxtRecord(key, notAfter)` plus LF: the body to serve at `httpsKeyUrl`. |
| `publicKeyUrl(domain, selector): string` | `https://<domain>/.well-known/sdpp/<selector>.pub` |
| `publicKeyFile(key \| publicKey): string` | The Base64 public key plus LF: an optional discovery file (verifiers never use it). |

To rotate, create a new key under a new selector and keep the old key record published for as long as files signed
with it should verify.

### 2. Signing (offline)

Options: `source` is an absolute HTTP(S) URI stored as `u=`. `time` is in Unix seconds and defaults to now.
`deterministic` selects FIPS 204 deterministic signing (default hedged). `filename` routes the text formats `.html`,
`.js`, `.css` and `.json`. `historyPointer` (every signing function) is `historyPointer(lines)` of the publisher's key
history (section 6): it appends the unsigned evidence field `; kh=<value>` right after `b=` to every new record, and
is refused with a `RangeError` before anything is signed unless it is canonical padded Base64 of 64 octets. Like all
evidence it is not signed and never changes a verification result.

| Signature | Description |
|---|---|
| `signDetached(content, domain, selector, key, { source?, time?, deterministic?, historyPointer?, witnessPointers?, existingSidecar? }): Promise<Uint8Array>` | A sidecar of one record plus LF over SHA-512 of the content. With `existingSidecar`, its lines are kept and the new record is appended (co-signing); an error beyond 16 records or 1 MiB. |
| `signEmbedded(data, domain, selector, key, { source?, time?, deterministic?, historyPointer?, witnessPointers?, filename? }): Promise<Uint8Array>` | A copy of the file with the record embedded in its format's one allowed position; records already embedded are kept. Throws if the format is unsupported, outside its profile, or the payload does not fit. The input is never modified. |
| `signFile(data, domain, selector, key, { embed?, source?, time?, deterministic?, historyPointer?, witnessPointers?, filename? }): Promise<SignResult>` | Embeds when enabled for the format and possible, otherwise falls back to a detached sidecar. Returns `{ mode, format, file, sidecar }`. |
| `signFolder(folder, domain, selector, key, { embed?, time?, deterministic?, historyPointer?, witnessPointers?, warn? }): Promise<string[]>` | Like `sdpp sign-folder`: signs, recursively and in path order, every file that lacks a current record for this domain and selector (skipping dot-paths and `.sdpp` files). Keep each sidecar and embedded record that independently verifies against the current content and binding. Eligible formats are embedded in place and a redundant sidecar is deleted; a malformed or out-of-profile block, a payload that does not fit, disabled embedding, or another signer's current record in the sidecar (embedding would invalidate it) means a co-signature in `<file>.sdpp` instead. When embedding was requested, `warn` says why a supported file got a sidecar, only when one is written, so a second run is silent. Returns the written paths. |

By default `signFile` and `signFolder` try to embed except for JavaScript, CSS and JSON. Use `embed: true`
to include those formats or `embed: false` for sidecars only.

### 3. Inspecting files

| Signature | Description |
|---|---|
| `detectFormat(data, filename?): string \| null` | The embedded binding identifier, or `null`. |
| `extractEmbedded(data, filename?): Promise<Extracted \| null>` | `{ format, content, payload }`, where `content` is C (the exact signed bytes) and `payload` the record lines (or `null` when unsigned). Returns `null` for unsupported files and throws for a malformed or misplaced block. |
| `stripEmbedded(data, filename?): Promise<Uint8Array>` | C, the file without its SDPP block. Throws if the file has no embedded signature. |
| `parseRecord(line: string \| Uint8Array): SdppRecord` | Parses with the strict grammar and limits. Returns `{ algorithm, domain, selector, publicKey, time, digest, signature, source, timestampTokens, dnsArchive, unsigned, evidence }`, where `evidence` lists every unsigned evidence field after `b=` as `[name, value]` pairs in wire order (`tst`, `dns`, `kh`, `wit` and unknown names; at most eight). A future version or an unknown algorithm throws `Unsupported`. |
| `parseSidecar(data): string[]` | The record lines of a detached sidecar, with strict framing. |

### 4. Verifying

`report.dnssecValidation` identifies `local`, `resolver` or `caller` when discovery ran. Do not combine
`localDnssec` with `lookupTxt` or `lookupProvider`. A single unsigned answer is insufficient.
`sdpp.summarize(report, expectedDomain)` checks the exact identity without hiding other results.

For unsigned DNS, three independent operators must return the same key record. Key record witnesses
are then checked by default; they see the key URL, address and time, not the file or signature.
A matching capture at least 30 days old in the latest matching run earns `Verified (DNS + public record)`.
Otherwise the result remains `Verified (DNS, 3 resolvers)` unless a requested HTTPS check is made.
The newest conflicting capture gives `Unable to verify`; live DNS revocation always wins. DNSSEC
skips witnesses. Internet Archive and Arquivo.pt supply raw copies; Perma.cc is link-only.

`witnesses: []` disables lookups. Set `minWitnesses: 2` to require both archives for the stronger label. Use `lookupProvider` for per-operator tests, `witnessGet` for recorded replies and `witnessPointers` for signing. Results expose `witnesses`, `onRecordSince`, `firstSeen`, `threshold`, `minWitnesses` and `conflict`.
Up to four unsigned `wit=id:locator` fields fit within the eight-field evidence limit.
Unknown IDs are preserved but not contacted. The observation dates are not proof of signing time.
The synthetic `sdpp-witness-cases-00.json` fixture exercises this policy offline.

| Signature | Description |
|---|---|
| `verifyOffline(data, { sidecar?, filename? }): Promise<OfflineResult[]>` | Checks digests and ML-DSA signatures with the enclosed keys, offline. Says nothing about domain authorization. |
| `verify(data, { sidecar?, filename?, resolver = 'cloudflare', localDnssec?, tsaRoots?, algorithms?, lookupTxt?, lookupProvider?, witnesses?, minWitnesses?, threshold?, witnessGet?, fetchHttpsKey? }): Promise<Report>` | The draft's full procedure: the sidecar if given, otherwise the embedded signature, otherwise `Unsigned`. `tsaRoots` is `'public'`, a PEM bundle or `loadTsaRoots` output (absent or `null` skips timestamps). `algorithms` is the local policy (default both). `lookupTxt(name) → Answer` replaces DNS discovery; `fetchHttpsKey(domain, selector) → bytes or text` opts into publisher confirmation. |
| `lookupKey(domain, selector, { resolver? }): Promise<Answer>` | DNS-over-HTTPS TXT lookup with its DNSSEC state (`secure`, `insecure` or `indeterminate`). |
| `fetchHttpsKey(domain, selector): Promise<Uint8Array>` | The body at `httpsKeyUrl`: HTTPS only, public destinations only, at most 256 octets, HTTP 200 and `text/plain`, at most one redirect allowed by `redirectAllowed`. |
| `redirectAllowed(domain, selector, status, location): boolean` | Whether a redirect may be followed: 301, 302, 307 or 308 to the same path on the alternate host (`www.<domain>`, or the domain without its leading `www.`), HTTPS on the default port, no userinfo, query or fragment. |
| `isVerified(report): boolean` | True when the report has at least one record and every record has one of the four `Verified` statuses. |

How a record's key is authorized: exactly one TXT record at `dnsName(d, s)` must begin with `v=SDPP1` and match
`v=SDPP1; a=<the record's algorithm>; ph=<SHA-512 of the record's key>`. With a DNSSEC-secure answer the record is
`Verified (DNSSEC)`. A consented HTTPS check after three matching answers must return identical
bytes with at most one LF or CRLF for `Verified (DNS + HTTPS)`. An empty `ph=` in classified DNS
is `Revoked` without any website request. A record whose algorithm
is unknown or refused by `algorithms` is `Unable to verify` without any lookup. At most 16 distinct owner names are
looked up per file.

The result objects:

- **`Report`**: `{ binding, records: Result[], keyLookups, httpsLookups }`.
- **`Result`**: `{ status, reason, domain, selector, algorithm, time, timeEvidence }`, plus `keyNotAfter` (the key
  record's `na=` retirement cutoff, when present). A key record with `na` verifies a record only when a trusted RFC 3161
  time (which needs `tsaRoots`) is no later than the cutoff; otherwise the result is `Unable to verify`.
- **`TimeEvidence`**: `{ status: 'absent' | 'not checked' | 'untrusted' | 'trusted', tokens, trustedTime, authority,
  renewedTime, renewedAuthority, renewBefore, warnings, proofs }`. `trustedTime` is the earliest passing direct token,
  `renewedTime` the latest passing renewal, `renewBefore` the earliest certificate expiry in the latest passing
  token's path (renew before then).
  `proofs` lists accepted timestamps in order with `token` (one-based), `renewal`, `time`, `authority`, `anchorSha256`
  (lowercase DER fingerprint), `trustSource` and `trustVersion`. Only `'public'` reports `built-in` and
  `PUBLIC_TSA_ROOTS_VERSION`; supplying a PEM copy reports `user-supplied` and null.
- **`Answer`**: `{ txt: string[], state }`.

### 5. RFC 3161 timestamps

A direct token covers SHA-512 of the decoded signature; a renewal covers SHA-512 of the record's previous decoded
`tst`, so evidence can be renewed before its certificates expire or its algorithms weaken. Tokens signed with ML-DSA
(RFC 9882) do not yet establish a trusted time in this library (warning: unsupported token algorithm).

| Signature | Description |
|---|---|
| `timestampRequest(target, { record = 1, filename?, renew = false }): Promise<Uint8Array>` | A DER `TimeStampReq` v1 (SHA-512 imprint, 128-bit random nonce, `certReq`) over the selected record's signature, or with `renew` over its last `tst`, after checking that record. `target` is a sidecar or an embedded-signature file; `record` is a 1-based number or `'last'`. |
| `fetchTimestamp(url, request, { timeout = 30 }): Promise<Uint8Array>` | POSTs the request to a TSA (`application/timestamp-query`, no redirects) and returns the response (at most 131,072 octets). `timeout` is in seconds. The only signing-side network call; it sends only the request. |
| `timestampAttach(target, request, response, tsaRoots, { record = 1, filename?, renew? }): Promise<Uint8Array>` | Checks the response against the request (status, nonce, imprint, policy), validates the token, appends `; tst=<token>` to the record and returns the new sidecar or file. `renew` is detected from the request when omitted. The input is never modified. |
| `verifyTimestamp(token, target, tsaRoots): Promise<TimestampProof>` | Validates one token whose imprint must be SHA-512 of `target` (the decoded signature, or the decoded preceding token for a renewal). Returns `{ time, authority, notAfter, anchorSha256, trustSource, trustVersion }`. |
| `loadTsaRoots(pem: string \| Uint8Array): TsaRoots` | Parses a PEM bundle of TSA root certificates (`{ pem, count }`). Throws if the bundle is empty. |

Browsers cannot fetch timestamps (the public authorities send no CORS headers); use this library or the CLI
(`sdpp timestamp <file>`).

### 6. Key history (optional; informational)

The draft's "Optional Key History": a domain may serve `https://<domain>/.well-known/sdpp/history/entries.txt`, an
append-only list of entries, one per key addition, retirement or revocation. Each entry is signed with ML-DSA by the
key it adds (`pb`, proof of possession) and, when endorsed, by an active key such as an offline root key (`ob`), and
is linked to the previous entry by SHA-512. The publisher records SHA-256 of each entry in the Sigsum transparency log.
Nothing here changes a verification result: `verify` never retrieves a history and ignores `kh`. Show history
information beside, never instead of, the SDPP status.

| Signature | Description |
|---|---|
| `historyUrl(domain): string` | `https://<domain>/.well-known/sdpp/history/entries.txt` (the domain validates like `dnsName`). |
| `historySubmitterUrl(domain): string` | `https://<domain>/.well-known/sdpp/history/submitter.pub`: the log submitter's public key. |
| `historyProofUrl(domain, index): string` | `https://<domain>/.well-known/sdpp/history/<index>.proof`: the log proof of entry `index` (a `RangeError` unless 0 to 2047). |
| `fetchHistory(domain): Promise<Uint8Array>` | GETs `historyUrl` under the rules of `fetchHttpsKey` (HTTPS only, public destinations only, HTTP 200 and `text/plain`, at most one redirect to the same path on the alternate host), at most 16,777,216 octets within 60 seconds. A failure is a `DiscoveryError`. It contacts the publisher even when DNSSEC would suffice, so file verifiers call it only after the user opts in. |
| `splitHistory(data: Uint8Array \| string): string[]` | The `entries.txt` framing: empty input has no entries; otherwise at most 16,777,216 octets ending in LF and at most 2,048 lines, each non-empty printable ASCII of at most 131,072 octets (so CRLF is refused). A `HistoryError` `malformed` (null index) otherwise. |
| `parseHistoryEntry(line): HistoryEntry` | One entry on its own: grammar, entry rules and `pb`. Every failure is a `HistoryError` `malformed`. |
| `verifyHistory(lines, domain): HistoryReport` | The chain rules, in order; checking stops at the first error. An invalid `domain` is a `FormatError`, not a finding. |
| `readHistory(data, domain): HistoryReport` | `splitHistory` then `verifyHistory`; a framing error becomes a report with no entries and one `malformed` error (null index). |
| `historyKeySummary(report, selector, publicKey): string` | The one line to show beside the result of a record signed by `selector` with that key, such as `Key history: key2 added 2026-09-01, endorsed by root; 5 entries`. |
| `compareHistoryDns(report, dns): HistoryFinding[]` | For monitors: warnings (with `selector` set) from comparing a valid history with live key records. `dns` maps each selector to its single key record TXT string, or `null` when it has none (an object or a `Map`). |
| `findHistoryForks(lines): string[][]` | Groups of different entries for the same domain with the same `prev`. An honest publisher never produces one. |
| `historyDivergence(pinned, current): number \| null` | `null` when `current` keeps every pinned entry (it may append); otherwise the first index rewritten or removed. |
| `historyLogMessage(line): Uint8Array` | SHA-256 of the entry line without its LF: the 32-octet message logged in Sigsum (a `RangeError` for an empty or over-long line or a non-printable octet). |
| `historySigningInput(role, unsigned): Uint8Array` | `"SDPP1-KH" \|\| 0x00 \|\| role \|\| 0x00 \|\| U` for role `'pop'` or `'endorse'`, for external signers such as an offline root key. |
| `historyPointer(lines): string` | The `kh` value for records signed now: Base64 SHA-512 of the last line (a `RangeError` for an empty history). |
| `checkHistoryPointer(report, record): HistoryFinding[]` | Where the record's `kh` places its signing in a valid history of its domain: a `pointer-found` note, plus `pointer-before-added` or `pointer-after-revoked` warnings; or one `pointer-ambiguous`, `pointer-malformed` or `pointer-not-found` warning. Empty without `kh`, for an invalid history, or when the domains differ. |
| `historyAdd(lines, domain, selector, key, { time?, endorser?, root?, notAfter? }): string` | The `add` entry (without LF) that appends `key` under `selector` to the valid history `lines` (empty to start one). `endorser` is `{ selector, key }` or `[selector, key]` of an active key; without it, an entry after the first is an unendorsed change. |
| `historyRetire(lines, domain, selector, notAfter, { time?, endorser? }): string` | The `retire` entry that sets the retirement cutoff (the key record's `na`) of an active key. A key may endorse its own retirement. |
| `historyRevoke(lines, domain, selector, { time?, endorser? }): string` | The `revoke` entry for an active key (revoke its DNS key record first). A key may endorse its own revocation. |

The builders never return an entry that breaks a rule: an invalid `lines`, an inactive selector or an entry that would
break a chain rule throws a `HistoryError` with that rule's code. Their signatures are hedged.

Types:

- **`HistoryError`**: a `FormatError` with `code` (`malformed`, `empty`, `wrong-domain`, `bad-genesis`,
  `broken-chain`, `time-reversal`, `bad-endorser`, `needs-root`, `bad-endorsement`, `reused-selector`,
  `not-active`, `wrong-key` or `already-retired`) and `index` (a 0-based entry index, or `null`).
- **`HistoryEntry`**: `{ line, unsigned, event, domain, selector, algorithm, keyFingerprint, time, notAfter, root, prev,
  endorser, publicKey, endorsement, digest }`; `digest` is SHA-512 of `line`, what the next `prev` and a `kh` commit to.
- **`HistoryKey`**: `{ selector, algorithm, keyFingerprint, publicKey, root, added, endorsedBy, anchor, notAfter, revoked }`
  (`added`, `anchor` and `revoked` are entry indexes).
- **`HistoryFinding`**: `{ index, level: 'error' | 'warning' | 'note', code, text, selector }`.
- **`HistoryReport`**: `{ domain, entries, keys: Map<selector, HistoryKey>, findings, valid, error }`.

```js
// A publisher's history: an offline root key endorses each signing key.
const root = sdpp.generateKey(), key1 = sdpp.generateKey();
const lines = [sdpp.historyAdd([], 'example.com', 'root', root, { root: true })];
lines.push(sdpp.historyAdd(lines, 'example.com', 'key1', key1, { endorser: ['root', root] }));
await writeFile('entries.txt', lines.map(line => `${line}\n`).join(''));
// Sign with a pointer to the newest entry.
await sdpp.signFile(data, 'example.com', 'key1', key1, { filename, historyPointer: sdpp.historyPointer(lines) });

// A verifier, after the user opts in (this contacts the publisher): lines to show beside the verification result of
// `record` (a parseRecord result).
const history = sdpp.readHistory(await sdpp.fetchHistory(record.domain), record.domain);
console.log(sdpp.historyKeySummary(history, record.selector, record.publicKey));
for (const finding of sdpp.checkHistoryPointer(history, record)) console.log(finding.level, finding.text);
```

## Tests

These commands run in `libraries/node`:

```sh
npm run build
SDPP_PYTHON=/path/to/python npm test   # the Python interop tests need python/sdpp 0.3.0 with its dependencies
SDPP_LIVE=1 npm test                   # also verify the live example on sdpp.net (selector pq1)
```

`test/api.test.mjs` runs the shared fixtures in `fixtures/` as described in `libraries/API.md`, "Conformance": the
test vectors (keys, key files, version envelopes, deterministic records), the negative vectors, the DNS and HTTPS
assurance and redirect cases, the timestamp example and the embedded vectors (deterministic re-signing reproduces
them byte for byte). `test/keyhistory.test.mjs` runs `fixtures/sdpp-keyhistory-vectors-00.json` (every section, as
`python/tests/test_conformance_keyhistory.py` does) and tests `historyPointer` on every signing function and the
`fetchHistory` rules with stubbed network access. `test/interop.test.mjs` signs, verifies and timestamps across this
library and `python/sdpp`.

## License

BSD-3-Clause. See `LICENSE`.
