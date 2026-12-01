# SDPP library API (version 0.1.0)

Every SDPP library — Python, Node.js, Go, Rust, C# and Java — exposes the **same functions with the same
behavior**, named in each language's normal style. The Python package (`python/sdpp`) and the browser code (`web/*.ts`)
are the reference implementations; the JSON files in `fixtures/` are the conformance tests.

| Language | Package | Naming style | Example |
|---|---|---|---|
| Python 3.11+ | `sdpp` (`python/`) | `snake_case` functions | `sdpp.sign_file(...)` |
| Node.js 24+ | `sdpp` (`libraries/node`) | `camelCase` functions | `signFile(...)` |
| Go 1.22+ | `github.com/jlavista/SDPP/libraries/go` (package `sdpp`) | exported `PascalCase` | `sdpp.SignFile(...)` |
| Rust 1.80+ | crate `sdpp` (`libraries/rust`) | `snake_case` | `sdpp::sign_file(...)` |
| C# (.NET 8+) | `Sdpp` (`libraries/csharp`) | static class `Sdpp`, `PascalCase` | `Sdpp.SignFile(...)` |
| Java 17+ | `net.sdpp:sdpp` (`libraries/java`) | class `net.sdpp.Sdpp`, `camelCase` | `Sdpp.signFile(...)` |

Byte arrays are `bytes` / `Uint8Array` / `[]byte` / `Vec<u8>`/`&[u8]` / `byte[]`. Optional arguments are keyword
arguments (Python), an options object (Node.js), an options struct (Go, Rust), optional parameters or an options record
(C#), or an options builder/record (Java). Errors are exceptions (Python, Node.js, C#, Java) or returned errors
(Go `error`, Rust `Result<_, sdpp::Error>`).

## Constants

| Name | Value |
|---|---|
| `SUPPORTED_FORMATS` | `png, jpeg, webp, gif, pdf, mov, mp4, webm, mp3, docx, xlsx, pptx, html, js, css, json` (binding identifiers, in this order) |
| `RESOLVERS` | `cloudflare` (`https://cloudflare-dns.com/dns-query`), `google` (`https://dns.google/dns-query`), `quad9` (`https://dns.quad9.net/dns-query`) |
| `PUBLIC_TSA_ROOTS_PEM` | The built-in public RFC 3161 TSA roots used by `verify-file.html` (copied from `web/public-tsa-roots.ts`) |
| Status strings | `Verified (DNSSEC)`, `Verified (DNS + HTTPS)`, `Invalid`, `Revoked`, `Unable to verify`, `Unsigned` — exact text |

## 1. Keys

| Canonical name | Inputs → output | Behavior |
|---|---|---|
| `generateKey` | → private key | A new random Ed25519 private key (32-byte seed). |
| `loadPrivateKey` | key file bytes, passphrase? → private key | Accepts a raw 32-byte `.seed`; PEM `PRIVATE KEY` (unencrypted PKCS#8 Ed25519); PEM `ENCRYPTED PRIVATE KEY` (PKCS#8 PBES2 with PBKDF2 using HMAC-SHA256 or HMAC-SHA1, and AES-128/192/256-CBC — the format `sdpp keygen` writes). A missing or wrong passphrase or a non-Ed25519 key is an error. |
| `exportPrivateKey` | private key, passphrase? → PEM text | Without a passphrase: unencrypted PKCS#8 PEM. With one: PBES2 / PBKDF2-HMAC-SHA256 (16-byte random salt, 600,000 iterations) / AES-256-CBC, readable by `loadPrivateKey` and by OpenSSL/Python `cryptography`. |
| `publicKey` | private key → 32 bytes | Raw Ed25519 public key. |
| `dnsName` | domain, selector → text | `<selector>._sdpp.<domain>`; validates labels exactly like `core.owner` (lowercase LDH labels, ≥2 labels, no numeric TLD, canonical IDNA A-labels, ≤253 octets). |
| `dnsTxtRecord` | public key → text | `v=SDPP1; k=ed25519; p=<Base64>` |
| `revocationTxtRecord` | → text | `v=SDPP1; k=ed25519; p=` (full revocation) |
| `httpsKeyUrl` | domain, selector → text | `https://<domain>/.well-known/sdpp/<selector>.txt` |
| `httpsKeyFile` | public key → text | `<Base64>` + LF — the body to serve at `httpsKeyUrl`. |

## 2. Signing (offline, never touches the network)

All signing functions take `domain`, `selector`, the private key, and options `source` (an absolute HTTP(S) URI
stored as `u=`), `time` (Unix seconds; default now) and, where relevant, `filename` (used only to route text formats
such as `.html`, `.js`, `.css`, `.json`). Records are byte-identical to the Python reference for the same inputs.

| Canonical name | Output | Behavior |
|---|---|---|
| `signDetached` | sidecar bytes | One record line + LF over SHA-256 of the exact content bytes, binding `detached`. Option `existingSidecar` keeps its lines and appends the new record (co-signature). |
| `signEmbedded` | signed file bytes | Same as `embed.sign_embedded`: extracts `C`, signs it with the format's binding identifier, and writes the payload into the one allowed position; an existing embedded payload is kept and the new record appended. Error if the format is unsupported or outside its strict profile. |
| `signFile` | `SignResult` | Convenience: option `embed` (default **true**). Tries `signEmbedded`; if the file is not a supported format or is outside a profile, falls back to `signDetached`. Returns `mode` (`embedded` or `detached`), `format` (binding or null), `file` (the signed copy, or the unchanged original) and `sidecar` (bytes or null). |
| `signFolder` | list of written paths | Same as `cli.sign_folder`: recursive, skips dot-paths and `.sdpp` files, skips files that already carry a current record for this domain+selector, drops stale records, keeps other domains' current records, embeds in place when `embed` is true with sidecar fallback, and removes a now-redundant sidecar. |

## 3. Inspecting files

| Canonical name | Output | Behavior |
|---|---|---|
| `detectFormat` | binding identifier or null | Same routing as `embed.detect` (binary magic first, then signed text blocks, then filename extension, then HTML/JSON sniffing). |
| `extractEmbedded` | `Extracted` or null | `format`, `content` (`C`, the exact signed bytes) and `payload` (record lines, or null if the file has no SDPP block). Null when the file is not a supported container. Error for a malformed, duplicated or misplaced block (`Invalid`), or a signed file outside the profile (`Unable to verify`). |
| `stripEmbedded` | bytes | `C` — error if no embedded signature is present. |
| `parseRecord` | `Record` | `domain`, `selector`, `publicKey`, `time`, `digest`, `signature`, `source` (decoded URI or null), `timestampTokens` (list of Base64 strings), `unsigned` (signing input text through `b=`). Strict grammar of `core.parse`; a well-framed future version raises an *unsupported* error distinct from a *format* error. |
| `parseSidecar` | list of record lines | Strict detached framing of `core.split_sidecar` (1–32 printable-ASCII lines, each ≤32,768 octets, final LF). |

## 4. Verifying

| Canonical name | Output | Behavior |
|---|---|---|
| `verifyOffline` | list of `OfflineResult` | No network. For each record: `domain`, `selector`, `time`, `valid` (digest matches and strict Ed25519 signature verifies with the enclosed key) and `reason`. Says nothing about domain authorization. |
| `verify` | `Report` | The full procedure of `core.verify` + `cli` verify: uses `sidecar` if given, otherwise the embedded signature, otherwise `Unsigned`. Options: `sidecar`, `filename`, `resolver` (default `cloudflare`), `tsaRoots` (PEM bytes, the string `public` for `PUBLIC_TSA_ROOTS_PEM`, or null to skip timestamps), and two hooks for testing — `lookupTxt(name) → Answer` and `fetchHttpsKey(domain, selector) → bytes` — that replace the network. |
| `lookupKey` | `Answer` | DNS-over-HTTPS (RFC 8484 wire format, DO bit set) TXT lookup at `dnsName`. `state` is `secure` (AD set), `insecure` (only for a *proven* unsigned delegation, as in `doh.unsigned_delegation`, including authenticated NSEC3 opt-out) or `indeterminate`. |
| `fetchHttpsKey` | 32 bytes | GET `httpsKeyUrl` with no redirects, `text/plain`, size-bounded; parses like `core.key_from_https`. |
| `isVerified` | bool | True when the report has at least one record and every record is `Verified (DNSSEC)` or `Verified (DNS + HTTPS)`. |

`Report` = `binding` (`detached` or a format), `records` (list of `Result`), `keyLookups`, `httpsLookups`.
`Result` = `status`, `reason`, `domain`, `selector`, `time`, `timeEvidence`.
`TimeEvidence` = `status` (`absent`, `not checked`, `untrusted`, `trusted`), `tokens`, `trustedTime`, `authority`.
`Answer` = `txt` (list of strings), `state`.

## 5. RFC 3161 timestamps

| Canonical name | Output | Behavior |
|---|---|---|
| `timestampRequest` | TSQ bytes | For a sidecar or an embedded-signature file (option `record`: 1-based number or `last`, default 1; option `filename`). Checks the selected record's signature first. DER `TimeStampReq` v1, SHA-256 imprint of the **64 decoded signature bytes**, 128-bit random nonce, `certReq` true. |
| `fetchTimestamp` | TSR bytes | POSTs a request to a TSA URL with `Content-Type: application/timestamp-query`. The only signing-side function that uses the network; it sends only the request. |
| `timestampAttach` | new sidecar or file bytes | Like `cli timestamp-attach`: checks status, nonce, imprint and policy against the request, validates the token against the supplied TSA roots, appends `; tst=<Base64 token>` to the selected record and rewrites the sidecar or embedded block. |
| `verifyTimestamp` | `{time, authority}` | Validates one token for one 64-byte signature against TSA roots, with the checks in `timestamps.validator` (imprint, ESS signing-certificate v1/v2, critical exclusive timeStamping EKU, path valid at genTime, TSA name). |
| `loadTsaRoots` | roots | Parses a PEM bundle; error if empty. |

## Conformance (every library)

1. `fixtures/sdpp-test-vectors-00.json` — reproduce the positive vector byte for byte; reject every strict-Ed25519, protocol and version-envelope negative case with the expected result.
2. `fixtures/ed25519-boundaries.json` — accept/reject exactly as listed.
3. `fixtures/sdpp-dns-assurance-cases-00.json` — `verify` with the hooks returns the expected status for every case.
4. `fixtures/sdpp-timestamp-example-00.json` — `verifyTimestamp` returns `trusted_time` with the test root, and fails without it.
5. `fixtures/sdpp-embedded-vectors-00.json` — for all 16 formats: `extractEmbedded(signed).content == unsigned`, `stripEmbedded` matches, the record verifies, re-signing `unsigned` with the vector key and time reproduces `signed` byte for byte, and flipping one byte of `C` is `Invalid`.
6. Interoperability with the Python reference: files signed by the library verify with Python, and the other way round.
7. Live: `https://sdpp.net/examples/dispatch.txt` with `https://sdpp.net/examples/dispatch.txt.sdpp` verifies as `Verified (DNS + HTTPS)` for `sdpp.net` / `demo1`.
