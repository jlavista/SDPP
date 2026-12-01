# SDPP for Go

Go implementation of the **Simple Domain Provenance Protocol** (SDPP v1) library API
([`libraries/API.md`](../API.md), version 0.1.0). It produces byte-identical records to the Python
reference (`python/sdpp`) and implements every API function: keys, detached and embedded signing for all
16 embedded formats, folder signing, offline and full verification (DNS-over-HTTPS with DNSSEC, proven
unsigned delegations including NSEC3 opt-out, publisher HTTPS keys) and RFC 3161 timestamps.

## Install

```sh
go get github.com/jlavista/SDPP/libraries/go
```

```go
import sdpp "github.com/jlavista/SDPP/libraries/go"
```

Requires Go 1.22+. Dependencies: `filippo.io/edwards25519` (strict Ed25519 checks), `github.com/miekg/dns`
(DNS wire format and DNSSEC), `golang.org/x/net/idna` and `golang.org/x/text` (domain validation).

## Quick start

```go
key, err := sdpp.LoadPrivateKey(pemBytes, []byte("passphrase")) // or sdpp.GenerateKey()

// Sign: embeds into PNG/JPEG/…/JSON, otherwise returns a detached sidecar.
res, err := sdpp.SignFile(data, "example.org", "key1", key, &sdpp.SignOptions{Filename: "photo.png"})
// res.Mode == "embedded": write res.File; res.Mode == "detached": write res.Sidecar to photo.png.sdpp

// Publish the key: TXT at key1._sdpp.example.org and/or https://example.org/.well-known/sdpp/key1.txt
txt, _ := sdpp.DNSTxtRecord(sdpp.PublicKey(key))

// Verify (network: DNS-over-HTTPS and, for unsigned zones, the publisher HTTPS key).
report, err := sdpp.Verify(res.File, &sdpp.VerifyOptions{Sidecar: res.Sidecar, TSARoots: []byte(sdpp.PublicRoots)})
if sdpp.IsVerified(report) {
	fmt.Println(report.Records[0].Status, report.Records[0].Domain) // Verified (DNSSEC) example.org
}
```

## API reference

Errors are returned as `error`. Every SDPP error is an `*sdpp.Error` whose message equals the Python
reference's exception text and that matches one or more sentinels with `errors.Is`:
`ErrFormat`, `ErrUnsupportedVersion`, `ErrEmbed`, `ErrUnsupportedProfile`, `ErrUnsupportedContainer`,
`ErrDiscovery`, `ErrRevoked`, `ErrEvidence` (the Python `FormatError`, `Unsupported`, `EmbedError`,
`UnsupportedProfile`, `UnsupportedContainer`, `DiscoveryError`, `Revoked`, `EvidenceError`). Optional
arguments are passed in an options struct; a nil pointer means all defaults.

### Constants and variables

| Name | Value |
|---|---|
| `Version` | `"0.1.0"` |
| `SupportedFormats []string` | `png, jpeg, webp, gif, pdf, mov, mp4, webm, mp3, docx, xlsx, pptx, html, js, css, json` |
| `Resolvers map[string]string`, `ResolverNames []string` | `cloudflare`, `google`, `quad9` DoH endpoints |
| `PublicTSARootsPEM` | Built-in public RFC 3161 TSA roots (copied from `web/public-tsa-roots.ts`) |
| `PublicRoots` | `"public"`: pass `[]byte(PublicRoots)` as `VerifyOptions.TSARoots` to use `PublicTSARootsPEM` |
| `StatusVerifiedDNSSEC`, `StatusVerifiedDNSHTTPS`, `StatusInvalid`, `StatusRevoked`, `StatusUnableToVerify`, `StatusUnsigned`; `Statuses` | `Verified (DNSSEC)`, `Verified (DNS + HTTPS)`, `Invalid`, `Revoked`, `Unable to verify`, `Unsigned` |
| `MaxRecord`, `MaxSidecar`, `MaxLookups`, `KeyPrefix`, `PBKDF2Iterations` | 32768, 1048608, 8, `v=SDPP1; k=ed25519; p=`, 600000 |
| `LastRecord` | `"last"`, for `TimestampOptions.Record` |

### 1. Keys

| Signature | Description |
|---|---|
| `func GenerateKey() (ed25519.PrivateKey, error)` | A new random Ed25519 private key. |
| `func LoadPrivateKey(data, passphrase []byte) (ed25519.PrivateKey, error)` | Load a raw 32-byte seed, an unencrypted PKCS#8 PEM, or an encrypted PBES2 PKCS#8 PEM (PBKDF2-HMAC-SHA256/SHA1, AES-128/192/256-CBC — the `sdpp keygen` format). |
| `func ExportPrivateKey(key ed25519.PrivateKey, passphrase []byte) (string, error)` | PKCS#8 PEM; with a passphrase, encrypted with PBES2 / PBKDF2-HMAC-SHA256 (600,000 iterations, 16-byte salt) / AES-256-CBC. |
| `func PublicKey(key ed25519.PrivateKey) []byte` | The raw 32-byte public key. |
| `func DNSName(domain, selector string) (string, error)` | `<selector>._sdpp.<domain>`, validated like `core.owner`. |
| `func DNSTxtRecord(public []byte) (string, error)` | `v=SDPP1; k=ed25519; p=<Base64>`. |
| `func RevocationTxtRecord() string` | `v=SDPP1; k=ed25519; p=` (full revocation). |
| `func HTTPSKeyURL(domain, selector string) (string, error)` | `https://<domain>/.well-known/sdpp/<selector>.txt`. |
| `func HTTPSKeyFile(public []byte) (string, error)` | The body to serve at `HTTPSKeyURL`: Base64 key + LF. |

### 2. Signing (offline)

`SignOptions{Source string; Time *int64; Filename string; ExistingSidecar []byte; Detached bool}` —
`Source` is an absolute HTTP(S) URI stored as `u=`; `Time` is Unix seconds (nil = now; use `sdpp.Int64(t)`);
`Filename` routes text formats; `ExistingSidecar` applies to `SignDetached`; `Detached` disables embedding
in `SignFile`.

| Signature | Description |
|---|---|
| `func SignDetached(content []byte, domain, selector string, key ed25519.PrivateKey, opts *SignOptions) ([]byte, error)` | A detached sidecar (record + LF); lines of `ExistingSidecar` are kept and the new record appended. |
| `func SignEmbedded(data []byte, domain, selector string, key ed25519.PrivateKey, opts *SignOptions) ([]byte, error)` | The file with a record embedded in its format's one allowed position (appended to any existing payload). |
| `func SignFile(data []byte, domain, selector string, key ed25519.PrivateKey, opts *SignOptions) (*SignResult, error)` | Embeds when possible (default), otherwise falls back to a detached sidecar. |
| `func SignFolder(folder, domain, selector string, key ed25519.PrivateKey, opts *SignFolderOptions) ([]string, error)` | Like `sdpp sign-folder`: signs every file lacking a current record from domain/selector; returns written paths. |
| `func Int64(v int64) *int64` | Helper for `SignOptions.Time` / `SignFolderOptions.Time`. |

`SignResult{Mode, Format string; File, Sidecar []byte}` — `Mode` is `embedded` or `detached`; `Format` is
`""` and `Sidecar` nil when not applicable. `SignFolderOptions{Detached bool; Time *int64; Warn func(string)}`
— `Warn` receives warnings (default: `warning: …` on standard error).

### 3. Inspecting files

| Signature | Description |
|---|---|
| `func DetectFormat(data []byte, filename string) string` | The embedded binding identifier, or `""`. |
| `func ExtractEmbedded(data []byte, filename string) (*Extracted, error)` | `C` and the embedded payload; nil when not a supported container; an error for a malformed, duplicated or misplaced block or a profile violation. |
| `func StripEmbedded(data []byte, filename string) ([]byte, error)` | `C`, the exact signed bytes; error if no embedded signature is present. |
| `func ParseRecord(line string) (*Record, error)` | Parse one record with the strict grammar; a well-framed future version matches `ErrUnsupportedVersion`, anything else `ErrFormat`. |
| `func ParseSidecar(sidecar []byte) ([]string, error)` | The record lines of a detached sidecar (strict framing). |

`Extracted{Format string; Content, Payload []byte}` (`Payload` nil when unsigned).
`Record{Domain, Selector string; PublicKey []byte; Time int64; Digest, Signature []byte; Source string; TimestampTokens []string; Unsigned string}`
(`Source` is `""` when absent).

### 4. Verifying

`VerifyOptions{Sidecar []byte; Filename, Resolver string; TSARoots []byte; LookupTXT func(name string) (Answer, error); FetchHTTPSKey func(domain, selector string) ([]byte, error)}`
— `Resolver` defaults to `cloudflare`; `TSARoots` is a PEM bundle, `[]byte(sdpp.PublicRoots)`, or nil to
skip timestamp validation; the two hooks replace the network (for tests).

| Signature | Description |
|---|---|
| `func VerifyOffline(data, sidecar []byte, filename string) ([]OfflineResult, error)` | Digest and strict Ed25519 check of every record with no network access (no domain authorization). |
| `func Verify(data []byte, opts *VerifyOptions) (*Report, error)` | The full SDPP procedure, like `sdpp verify`; the error is only for invalid options (unknown resolver, unusable TSA roots). |
| `func LookupKey(domain, selector, resolver string) (Answer, error)` | DNS-over-HTTPS TXT lookup at `DNSName` with DNSSEC state (`secure`, `insecure` for a proven unsigned delegation, or `indeterminate`). |
| `func FetchHTTPSKey(domain, selector string) ([]byte, error)` | The 32-byte key served at `HTTPSKeyURL` (pinned public IP, no redirects, `text/plain`, size-bounded). |
| `func IsVerified(report *Report) bool` | True when every record (at least one) is `Verified (DNSSEC)` or `Verified (DNS + HTTPS)`. |
| `func StrictVerify(publicKey, signature, msg []byte) bool` | SDPP's strict Ed25519 check (canonical, non-small-order A and R; S < L) of a raw message. |

`Report{Binding string; Records []Result; KeyLookups, HTTPSLookups int}`;
`Result{Status, Reason, Domain, Selector string; Time *int64; TimeEvidence *TimeEvidence}`;
`TimeEvidence{Status string; Tokens int; TrustedTime *int64; Authority string}` (status `absent`,
`not checked`, `untrusted` or `trusted`); `Answer{TXT []string; State string}`;
`OfflineResult{Domain, Selector string; Time *int64; Valid bool; Reason string}`.

### 5. RFC 3161 timestamps

`TimestampOptions{Record string; Filename string}` — `Record` is a 1-based number or `sdpp.LastRecord`
(`""` = `"1"`); a `Filename` ending in `.sdpp` forces sidecar handling.

| Signature | Description |
|---|---|
| `func TimestampRequest(target []byte, opts *TimestampOptions) ([]byte, error)` | DER `TimeStampReq` v1 (SHA-256 of the selected record's 64 signature bytes, 128-bit nonce, `certReq`) for a sidecar or embedded-signature file, after checking that record's signature. |
| `func FetchTimestamp(url string, request []byte) ([]byte, error)` | POSTs the request to an HTTP(S) TSA (`application/timestamp-query`, no redirects, 30 s, ≤32768-byte reply). |
| `func TimestampAttach(target, request, response []byte, roots []*x509.Certificate, opts *TimestampOptions) ([]byte, error)` | Checks the response against the request, validates the token, appends `; tst=<token>` and returns the new sidecar or file. |
| `func VerifyTimestamp(token, signature []byte, roots []*x509.Certificate) (*TimestampProof, error)` | Validates one token for one 64-byte signature (imprint, ESS signing-certificate v1/v2, critical exclusive timeStamping EKU, path valid at genTime, TSA name). |
| `func LoadTSARoots(pem []byte) ([]*x509.Certificate, error)` | Parses a PEM bundle of TSA roots (error if empty). |

`TimestampProof{Time int64; Authority string}` — `Authority` is the TSA subject formatted like
asn1crypto's `Name.human_friendly`.

## Tests

```sh
go test ./...                                   # fixtures from ../../fixtures (override: SDPP_FIXTURES)
SDPP_PYTHON=/path/to/python go test ./...       # + interoperability with python/sdpp (override: SDPP_PYTHON_SRC)
SDPP_LIVE=1 go test -run Live ./...             # + live check of https://sdpp.net/examples/dispatch.txt
```

The suite covers the conformance list of `API.md`: the positive and negative vectors, Ed25519
boundaries, DNS assurance cases, the published timestamp example, all 16 embedded vectors (extract,
strip, verify, byte-identical re-signing, one-byte tamper), Python interoperability in both directions
(keys, signatures for every format, timestamp requests/tokens/authorities, NSEC3 opt-out proofs) and the
live sdpp.net example.

## Notes

- Certificate path building for RFC 3161 tokens uses Go's `crypto/x509` with the token's certificates as
  intermediates and only the supplied roots as anchors, checked at the token's genTime; pyhanko and Go may
  differ on unusual certificate profiles.
- Unicode classification used by the HTML/JS/CSS profile checks follows Python 3.12 (Unicode 15.0).

## License

See [LICENSE](LICENSE).
