# SDPP for Go

**Preview:** Capture a DNSSEC chain for a joint timestamp, or check unsigned DNS with three resolvers and key record witnesses.

Go implementation of the **Simple Domain Provenance Protocol**
([`draft-lavista-sdpp-02`](../../public/drafts/draft-lavista-sdpp-02.md)) library API
([`libraries/API.md`](../API.md), version 0.4.0-preview.4). Version 0.4.0-preview.4 is post-quantum: records are signed with pure ML-DSA
(FIPS 204), ML-DSA-87 (`mldsa87`) by default or ML-DSA-65 (`mldsa65`), and every SDPP hash is SHA-512. SDPP keys and
records have no Ed25519 support.

The package covers the whole API.md contract: keys, detached and embedded signing for all 16 embedded formats, folder
signing, offline and full verification (DNS-over-HTTPS with DNSSEC, proven unsigned delegations including NSEC3
opt-out, resolver agreement and public records), RFC 3161 timestamps, including ML-DSA-signed tokens (RFC 9882), the key record's
optional `na=` retirement cutoff, and the signed key history (section 6: entries, chain checks, summaries, DNS
comparison, `kh` pointers and the history fetch). Its generator writes the shared conformance fixtures in
[`fixtures/`](../../fixtures) (`go run ./cmd/sdpp-vectors`). The Python reference is
[`python/sdpp`](../../python/sdpp).

## Install

```sh
go get github.com/jlavista/SDPP/libraries/go
```

```go
import sdpp "github.com/jlavista/SDPP/libraries/go"
```

Requires Go 1.27 or later (`go 1.27` in `go.mod`) for `crypto/mldsa` and ML-DSA certificates in `crypto/x509`.
ML-DSA, SHA-512, PBES2 and the CMS/X.509 checks use only the standard library. Dependencies:
`github.com/miekg/dns` (DNS wire format and the RRSIG check of NSEC3 opt-out proofs), `golang.org/x/net/idna`
(IDNA A-labels) and `golang.org/x/text` (Unicode normalization in the source-URI check).

## Quick start

```go
// A new ML-DSA-87 key, saved encrypted; later: sdpp.LoadPrivateKey(pemBytes, passphrase).
key, err := sdpp.GenerateKey("")
pemText, err := sdpp.ExportPrivateKey(key, []byte("passphrase"))

// Publish this TXT record at key1._sdpp.example.org (sdpp.DNSName), preferably with DNSSEC.
// For unsigned DNS, publish the signed history first. Serve the same line at sdpp.HTTPSKeyURL
// and confirm a matching witness capture before signing.
txt, err := sdpp.DNSTXTRecord(key.PublicKey())  // v=SDPP1; a=mldsa87; ph=<Base64 SHA-512 of the key>
body, err := sdpp.HTTPSKeyFile(key.PublicKey()) // the same line + LF

// Sign: embeds into PNG, JPEG, ..., JSON; otherwise returns a detached sidecar.
res, err := sdpp.SignFile(data, "example.org", "key1", key, &sdpp.SignOptions{Filename: "photo.png"})
// res.Mode == "embedded": write res.File; res.Mode == "detached": write res.Sidecar to photo.png.sdpp

// Verify using a trusted validating DoH resolver. No publisher contact by default.
report, err := sdpp.Verify(res.File, &sdpp.VerifyOptions{Sidecar: res.Sidecar, Filename: "photo.png",
	TSARoots: []byte(sdpp.PublicRoots)})
if err == nil && sdpp.IsVerified(report) {
	fmt.Println(report.Records[0].Status, report.Records[0].Domain) // for example: Verified (DNSSEC) example.org
}
```

Timestamping a signed file or sidecar; the library has no built-in fallback, so the caller tries the default TSAs in
order:

```go
opts := &sdpp.TimestampOptions{Filename: "photo.png"} // the first record; Record: sdpp.LastRecord for the last
req, err := sdpp.TimestampRequest(signed, opts)
roots, err := sdpp.LoadTSARoots([]byte(sdpp.PublicTSARootsPEM))
for _, url := range sdpp.DefaultTSAURLs { // DigiCert, then Sectigo
	resp, err := sdpp.FetchTimestamp(url, req)
	if err != nil {
		continue
	}
	if stamped, err := sdpp.TimestampAttach(signed, req, resp, roots, opts); err == nil {
		signed = stamped
		break
	}
}
```

## API reference

Errors are returned as `error`. Protocol-level errors are `*sdpp.Error` values that match one or more sentinels with
`errors.Is`:

| Sentinel | Meaning | Also matches |
|---|---|---|
| `ErrFormat` | Malformed input: record, sidecar, key, domain, embedded block, ... (status `Invalid`) | |
| `ErrUnsupported` | A well-framed record this library cannot evaluate (status `Unable to verify`, no lookup) | |
| `ErrUnsupportedVersion` | A well-framed record with a future version (`v=2`, ...) | `ErrUnsupported` |
| `ErrUnsupportedAlgorithm` | A well-formed `v=1` record whose `a=` this library does not implement | `ErrUnsupported` |
| `ErrEmbed` | A malformed, duplicated or misplaced embedded block (status `Invalid`) | `ErrFormat` |
| `ErrUnsupportedProfile` | A signed file whose content is outside its binding profile (status `Unable to verify`) | `ErrEmbed`, `ErrFormat` |
| `ErrUnsupportedContainer` | Not a supported container, or outside its structural profile | `ErrFormat` |
| `ErrDiscovery` | DNS or HTTPS key discovery failed, or the key history could not be fetched | |
| `ErrRevoked` | DNS revokes the selector | `ErrDiscovery` |
| `ErrEvidence` | An unusable RFC 3161 token or TSA exchange | |
| `ErrHistory` | A malformed key history entry or history, or a broken chain rule (a `*HistoryError`) | `ErrFormat` |

Some usage errors are plain errors: an unknown resolver or algorithm name in `VerifyOptions`, the checks of the
selected record in `TimestampRequest` and `TimestampAttach` (record number, digest, signature, four `tst` fields,
nothing to renew), an empty or unparsable TSA root bundle, a TSA URL that is not `http://` or `https://`, an `na`
cutoff out of range or given twice, a `HistoryPointer` that is not canonical Base64 of 64 octets, and invalid key
history arguments (an empty history for `HistoryPointer`, an unknown signing role, a time or entry index out of range).
Optional arguments are passed in an options struct; a nil pointer means all defaults.

### Constants and variables

| Name | Value |
|---|---|
| `Version` | `"0.4.0-preview.4"` |
| `AlgorithmMLDSA87`, `AlgorithmMLDSA65` | `"mldsa87"` (ML-DSA-87: 2592-octet public key, 4627-octet signature), `"mldsa65"` (ML-DSA-65: 1952, 3309) |
| `DefaultAlgorithm` | `AlgorithmMLDSA87` |
| `Algorithms []string` | `mldsa87, mldsa65` (default first) |
| `SupportedFormats []string` | `png, jpeg, webp, gif, pdf, mov, mp4, webm, mp3, docx, xlsx, pptx, html, js, css, json` |
| `Resolvers map[string]string`, `ResolverNames []string` | `cloudflare` (`https://cloudflare-dns.com/dns-query`), `google` (`https://dns.google/dns-query`), `quad9` (`https://dns.quad9.net/dns-query`), `dnssb` (`https://doh.dns.sb/dns-query`) |
| `DefaultTSAURLs []string` | `http://timestamp.digicert.com`, then `https://timestamp.sectigo.com` (tool default; the protocol names no TSA) |
| `PublicTSARootsPEM` | Built-in public RFC 3161 TSA roots, copied from `web/public-tsa-roots.ts`: 16 RSA and ECDSA roots (USERTrust, DigiCert, GlobalSign, Certum, SSL.com, QuoVadis) |
| `PublicRoots` | `"public"`: `[]byte(PublicRoots)` as `VerifyOptions.TSARoots` selects `PublicTSARootsPEM` |
| `StatusVerifiedDNSSEC`, `StatusVerifiedDNSHTTPS`, `StatusVerifiedDNS`, `StatusVerifiedPublicRecord`, `StatusInvalid`, `StatusRevoked`, `StatusUnableToVerify`, `StatusUnsigned`; `Statuses []string` | `Verified (DNSSEC)`, `Verified (DNS + HTTPS)`, `Verified (DNS, 3 resolvers)`, `Verified (DNS + public record)`, `Invalid`, `Revoked`, `Unable to verify`, `Unsigned` |
| `MaxSignedPart`, `MaxRecordLine`, `MaxTimestamps`, `MaxRecords`, `MaxSDPPData`, `MaxSourceURI` | 65536 (signed part, `v=` through the end of `b`), 131072 (record line including `tst` fields), 4 (`tst` per record), 16 (records per file), 1048576 (SDPP data per file: lines, line ends and framing), 2048 (decoded `u`). Exceeding one is `Invalid`. |
| `MaxLookups`, `MaxHTTPSKeyFile` | 16 (distinct DNS owner names looked up per file), 256 (octets of the publisher HTTPS key file) |
| `PBKDF2Iterations` | 600000 (`ExportPrivateKey`) |
| `LastRecord` | `"last"`, for `TimestampOptions.Record` |
| `HistoryVersion`, `MaxHistoryEntries`, `MaxHistorySize`, `HistoryDirectory` | `"SDPPKH1"` (the `v=` of key history entries), 2048 (entries per history), 16777216 (octets of `entries.txt`), `"/.well-known/sdpp/history/"` |
| `HistoryRolePOP`, `HistoryRoleEndorse` | `"pop"` (`pb`, the added key's proof of possession), `"endorse"` (`ob`, the endorsement by the key named in `es`) |
| `HistoryEventAdd`, `HistoryEventRetire`, `HistoryEventRevoke`; `HistoryLevelError`, `HistoryLevelWarning`, `HistoryLevelNote` | `add`, `retire`, `revoke`; `error`, `warning`, `note` |

### 1. Keys

A `*PrivateKey` is an algorithm name plus a 32-byte ML-DSA seed (FIPS 204 ξ); it has no exported fields.

| Signature | Description |
|---|---|
| `func GenerateKey(algorithm string) (*PrivateKey, error)` | A new random key; `""` means `mldsa87`; an unknown name is an error. |
| `func NewPrivateKey(algorithm string, seed []byte) (*PrivateKey, error)` | The key for a 32-byte seed; `""` means `mldsa87`. |
| `func LoadPrivateKey(data, passphrase []byte) (*PrivateKey, error)` | PEM only. `PRIVATE KEY`: PKCS#8 (RFC 9881) with id-ml-dsa-65 or id-ml-dsa-87, in the seed form or the `both` form; for `both`, the expanded key must have the parameter set's length and start with the `ρ ‖ K ‖ tr` derived from the seed (Go cannot expand a full private key, so only those 128 octets are compared). `ENCRYPTED PRIVATE KEY`: the same inside PBES2 / PBKDF2 (HMAC-SHA256 or HMAC-SHA1) / AES-128/192/256-CBC; the passphrase is required there and ignored for an unencrypted key. Every failure matches `ErrFormat`: the expanded-only form, other algorithms (ML-DSA-44, Ed25519, ...), a missing or wrong passphrase, malformed DER, and raw seeds or bare DER (use `NewPrivateKey` for a raw seed). |
| `func ExportPrivateKey(key *PrivateKey, passphrase []byte) (string, error)` | Seed-only PKCS#8 PEM. A nil passphrase gives an unencrypted `PRIVATE KEY`; otherwise an `ENCRYPTED PRIVATE KEY` with PBES2 / PBKDF2-HMAC-SHA256 (16-byte random salt, 600,000 iterations) / AES-256-CBC (16-byte random IV). An empty passphrase is an error. |
| `func (k *PrivateKey) Algorithm() string` | `mldsa65` or `mldsa87`. |
| `func (k *PrivateKey) PublicKey() []byte`, `func PublicKey(key *PrivateKey) []byte` | The raw public key (1952 or 2592 octets). |
| `func (k *PrivateKey) Seed() []byte` | A copy of the 32-byte seed. |
| `func KeyAlgorithm(publicKey []byte) (string, error)` | The algorithm of a raw public key, from its length. |
| `func KeyFingerprint(publicKey []byte) (string, error)` | `Base64(SHA-512(publicKey))`, the `ph` value (88 characters). |
| `func DNSName(domain, selector string) (string, error)` | `<selector>._sdpp.<domain>`, validated like record parsing: lowercase LDH labels, at least two domain labels, no numeric top-level label, canonical IDNA2008 A-labels, the whole name at most 253 octets. |
| `func DNSTXTRecord(publicKey []byte, notAfter ...int64) (string, error)` | The key record `v=SDPP1; a=<algorithm>; ph=<KeyFingerprint>`, followed by `; na=<notAfter>` when a retirement cutoff is given: at most one, a Unix time from 0 to 253402300799 (otherwise a plain error). |
| `func RevocationTXTRecord(algorithm string) (string, error)` | The revocation record `v=SDPP1; a=<algorithm>; ph=`; `""` means `mldsa87`. |
| `func HTTPSKeyURL(domain, selector string) (string, error)` | `https://<domain>/.well-known/sdpp/<selector>.txt` |
| `func HTTPSKeyFile(publicKey []byte, notAfter ...int64) (string, error)` | `DNSTXTRecord(publicKey, notAfter...)` + LF: the body to serve at `HTTPSKeyURL`. |
| `func PublicKeyURL(domain, selector string) (string, error)` | `https://<domain>/.well-known/sdpp/<selector>.pub` |
| `func PublicKeyFile(publicKey []byte) (string, error)` | `Base64(publicKey)` + LF: the optional discovery file at `PublicKeyURL`. Verifiers never use it. |

### 2. Signing (offline)

A record is signed with pure ML-DSA and an empty context over `"SDPP1" || 0x00 || binding || 0x00 || R`, where `R`
is the record text through `"; b="` and `binding` is `detached` or the format identifier; the content digest `bh` is
SHA-512. Signing is hedged (randomized) unless `Deterministic` is set (FIPS 204 deterministic signing, used for the
test vectors). The algorithm comes from the key. Signing never uses the network.

`SignOptions{Source string; Time *int64; Deterministic bool; Filename string; ExistingSidecar []byte; Detached bool; EmbedText bool; HistoryPointer string}`:
`Source` is an absolute HTTP(S) URI of at most 2048 octets stored as `u=` (`""` for none); `Time` is Unix seconds
(nil means now; use `sdpp.Int64(t)`); `Filename` routes text formats (`.html`, `.js`, `.css`, `.json`);
`ExistingSidecar` applies to `SignDetached`. `SignFile` and `SignFolder` use sidecars for JavaScript, CSS and JSON
unless `EmbedText` is true. `Detached` disables all embedding, even with `EmbedText`.
`HistoryPointer`, when not `""`, is appended to the new record as the unsigned evidence field
`; kh=<value>` (use `sdpp.HistoryPointer(lines)` of the domain's current key history). It must be canonical padded
Base64 of 64 octets, otherwise every signing function returns an error; earlier records are never changed.

| Signature | Description |
|---|---|
| `func SignDetached(content []byte, domain, selector string, key *PrivateKey, opts *SignOptions) ([]byte, error)` | A sidecar: one record line + LF over SHA-512 of `content`, binding `detached`. The lines of `ExistingSidecar` are kept and the new record appended (co-signature). An error if the result would exceed 16 records or 1,048,576 octets. |
| `func SignEmbedded(data []byte, domain, selector string, key *PrivateKey, opts *SignOptions) ([]byte, error)` | A copy of `data` with a record over `C` (signed with the format's binding) in the format's one allowed position; an existing embedded payload is kept and the new record appended. An error matching `ErrFormat` if the format is unsupported, the file is outside its profile, or the payload does not fit. The input is never modified. |
| `func SignFile(data []byte, domain, selector string, key *PrivateKey, opts *SignOptions) (*SignResult, error)` | Embeds when enabled for the format; when `SignEmbedded` fails with an `ErrFormat` error (unsupported format, outside a profile, payload does not fit), returns a new detached sidecar instead (`ExistingSidecar` is not used). |
| `func SignFolder(folder, domain, selector string, key *PrivateKey, opts *SignFolderOptions) ([]string, error)` | Signs every file of a folder that lacks a current record from this domain and selector (below) and returns the written paths (signed files and sidecars). |
| `func Int64(v int64) *int64` | A pointer to `v`, for the `Time` options. |

`SignResult{Mode, Format string; File, Sidecar []byte}`: `Mode` is `embedded` or `detached`; `Format` is the binding
identifier, or `""` in detached mode; `File` is the signed copy, or the unchanged original in detached mode; `Sidecar`
is nil in embedded mode.

Containers: a JPEG payload larger than one APP15 segment is split across adjacent segments, each but the last
carrying exactly 65,526 payload octets (API.md "JPEG segmentation"). DOCX, XLSX and PPTX carry the payload in the ZIP
comment, which holds at most 65,535 octets. PDF carries a `%SDPP-BEGIN` ... `%SDPP-END` comment block with one
`%SDPP <record>` line per record. See the [embedded bindings](../../public/drafts/draft-lavista-sdpp-embedded-02.md)
for all 16 formats.

`SignFolderOptions{Detached bool; EmbedText bool; Time *int64; Deterministic bool; Warn func(message string); HistoryPointer string}`:
`Detached` writes sidecars instead of embedding; `Warn` receives warnings (nil writes `warning: ...` lines to standard
error); `HistoryPointer` is appended to every new record, as in `SignOptions`.

`SignFolder` walks `folder` recursively in path order (case-insensitive on Windows), skipping every name that starts
with `.` (files and folders) and `.sdpp` files. Its records carry no `u=`. For each file:

1. Keep each sidecar and embedded record that independently verifies against the current content and binding.
2. If the embedded set holds a record for this domain and selector, the file is skipped.
3. When embedding is enabled for the format, a file whose block is well formed and inside the profile, and whose sidecar set holds
   no other signer's record, gets the new record appended to its embedded set, and its `<file>.sdpp`, if any, is
   deleted.
4. Otherwise the file is skipped if its sidecar set holds a record for this domain and selector; else the new detached
   record is appended to the sidecar set. When embedding was requested and the file is a supported format, `Warn`
   receives `<path>: <reason>; signing in <file>.sdpp instead`, where the reason is the format error, the payload
   that does not fit, or `<file>.sdpp holds other signers' signatures, which embedding would invalidate by changing
   the file`.

Running it again with the same options on unchanged files writes nothing and warns nothing. Any other error (reading
or writing a file, a sidecar that would exceed the limits) stops the walk; `SignFolder` returns it with the paths
written so far.

### 3. Inspecting files

| Signature | Description |
|---|---|
| `func DetectFormat(data []byte, filename string) string` | The embedded binding identifier, or `""`. Binary signatures first (a ZIP is DOCX, XLSX or PPTX by its main part), then signed HTML/JS/CSS/JSON blocks, then the filename extension (`.html`, `.htm`, `.js`, `.mjs`, `.cjs`, `.css`, `.json`), then SDPP block markers and, without a filename, HTML/JSON sniffing. |
| `func ExtractEmbedded(data []byte, filename string) (*Extracted, error)` | `C` and the embedded payload; nil when the file is not a supported format. An `ErrFormat` error for a malformed container or a malformed, duplicated, misplaced or (JPEG) out-of-sequence SDPP block, and `ErrUnsupportedProfile` for a signed file outside its profile. |
| `func StripEmbedded(data []byte, filename string) ([]byte, error)` | `C`, the exact signed bytes; an error if no embedded signature is present. |
| `func ParseRecord(line string) (*Record, error)` | One record line with the strict version 1 grammar and limits; for `mldsa65` and `mldsa87`, `p` and `b` must decode to the exact lengths, and `bh` must decode to 64 octets. A well-framed future version gives `ErrUnsupportedVersion`, a well-formed record with another algorithm `ErrUnsupportedAlgorithm`, anything else `ErrFormat`. |
| `func ParseSidecar(sidecar []byte) ([]string, error)` | Strict detached framing: 1 to 16 printable-ASCII lines, each at most 131,072 octets and ending in LF, at most 1,048,576 octets in total. Returns the lines without LF. |

`Extracted{Format string; Content, Payload []byte}`: `Payload` is nil when the file has no SDPP block.

`Record{Algorithm, Domain, Selector string; PublicKey []byte; Time int64; Digest, Signature []byte; Source string; TimestampTokens []string; Evidence []EvidenceField; Unsigned string}`:
`Digest` is the 64-octet SHA-512 `bh`; `Source` is the decoded `u=`, or `""` when absent; `TimestampTokens` are the
Base64 `tst` values; `Evidence` lists every unsigned evidence field after `b`, in order, as
`EvidenceField{Name, Value string}`: at most 8 fields `; name=value`, where `name` is 1 to 16 lowercase letters,
digits or hyphens starting with a letter (never a signed field's name) and `value` is printable ASCII without spaces or
`;`, with at most 4 `tst` and one `dns`. `tst` and `kh` are interpreted; other names are kept and ignored, so records
with future evidence still verify. `Unsigned` is `R`, the record text through `"; b="`.

### 4. Verifying

`VerifyOptions{Sidecar []byte; Filename, Resolver string; LocalDNSSEC bool; TSARoots []byte; Algorithms []string; LookupProvider ProviderLookup; Witness WitnessOptions; LookupTXT func(name string) (Answer, error); FetchHTTPSKey func(domain, selector string) ([]byte, error)}`:
`Sidecar` selects detached verification (nil: the embedded signature); `Resolver` defaults to `cloudflare`;
`TSARoots` is a PEM bundle, `[]byte(sdpp.PublicRoots)`, or nil to skip timestamp validation; `Algorithms` is the local
policy (nil or empty accepts both; an unknown name is an error; a refused record is `Unable to verify` with a reason
containing `policy`, and causes no lookup); hooks replace network calls in tests (`LookupTXT` receives the
owner name without a trailing dot). Set `LocalDNSSEC: true` for local validation instead of trusting the resolver
or providing `LookupTXT`. `report.DNSSECValidation` identifies `local`, `resolver` or `caller` when discovery ran.
Only set `FetchHTTPSKey: sdpp.FetchHTTPSKey` with consent to reveal the reader's IP address, selector and time to
the publisher. A direct confirmation cannot replace the three-resolver check or override a conflict.

For unsigned DNS, three independent operators must return the same key record. Key record witnesses
are then checked by default; they see the key URL, address and time, not the file or signature.
A matching capture at least 30 days old in the latest matching run earns `Verified (DNS + public record)`.
Otherwise the result remains `Verified (DNS, 3 resolvers)` unless a requested HTTPS check is made.
The newest conflicting capture gives `Unable to verify`; live DNS revocation always wins. DNSSEC
skips witnesses. Internet Archive and Arquivo.pt supply raw copies; Perma.cc is link-only.

`VerifyOptions.Witness` accepts `WitnessOptions{IDs: []string{}}` to disable lookups or `WitnessOptions{MinWitnesses: 2}` to require both archives for the stronger label. Use `LookupProvider` for independent test answers and `WitnessOptions.Get` for recorded replies. Check `Result.WitnessReport`; sign with `WitnessPointers`.
Up to four unsigned `wit=id:locator` fields fit within the eight-field evidence limit.
Unknown IDs are preserved but not contacted. The observation dates are not proof of signing time.
The synthetic `sdpp-witness-cases-00.json` fixture exercises this policy offline.

| Signature | Description |
|---|---|
| `func VerifyOffline(data, sidecar []byte, filename string) ([]OfflineResult, error)` | Checks the digest and the ML-DSA signature of every record with the enclosed key, without network access; says nothing about domain authorization. An unsigned file gives an empty list; malformed framing (sidecar or embedded block) is an `ErrFormat` error. |
| `func Verify(data []byte, opts *VerifyOptions) (*Report, error)` | The draft's full verification procedure. The error is only for invalid options (unknown resolver or algorithm, unusable TSA roots); every verification outcome is a status. |
| `func LookupKey(domain, selector, resolver string) (Answer, error)` | The DNS-over-HTTPS TXT lookup at `DNSName(domain, selector)` with its DNSSEC state: `secure`, `insecure` (only for a proven unsigned delegation) or `indeterminate`. `""` means `cloudflare`. |
| `func FetchHTTPSKey(domain, selector string) ([]byte, error)` | GETs `HTTPSKeyURL` and returns the body, the key-record line: HTTPS only, no credentials, query or referrer, HTTP 200 `text/plain` of at most 256 octets, following at most one redirect and only one that `RedirectAllowed` accepts. |
| `func RedirectAllowed(domain, selector string, status int, location string) bool` | True only for status 301, 302, 307 or 308 to `https://<alternate>/.well-known/sdpp/<selector>.txt` on the default port (absent or `:443`), without userinfo, query or fragment, where the alternate is `www.<domain>`, or `<domain>` without its leading `www.` label when the rest still has at least two labels. A relative `Location` is resolved against the request URL first. |
| `func IsVerified(report *Report) bool` | True when the report has at least one record and every record has one of the four `Verified` statuses. |

`Report{Binding string; Records []Result; KeyLookups, HTTPSLookups int}`: `Binding` is `detached` when a sidecar is
given or `DetectFormat` finds no supported format, and otherwise the detected format, also when the file is unsigned,
its block is malformed, or it is a signed file outside the profile. `KeyLookups` counts the DNS owner names looked up
(deduplicated, at most 16 per file) and `HTTPSLookups` the publisher HTTPS fetches (at most one per owner name).

`Result{Status, Reason, Domain, Selector, Algorithm string; Time *int64; TimeEvidence *TimeEvidence; KeyNotAfter *int64; Resolvers []string; Path string; *WitnessReport}`:
`Time` is the publisher's `t`; `Algorithm` is `""` and `Time` nil when the record could not be parsed; `KeyNotAfter`
is the `na=` retirement cutoff of the key record that names the record's key (JSON `key_not_after`, omitted when
nil), set once the fingerprint matches, whatever the status. A file-level failure is one
`Result` with empty fields: `Invalid` for a malformed sidecar, container or block, `Unable to verify` for a signed
file outside its profile. An unsigned file gives one `Unsigned` result with the reason `No embedded signature found`
for a supported format, or `No detached signature supplied` otherwise.

`TimeEvidence{Status string; Tokens int; Proofs []TimestampEvidence; TrustedTime *int64; AccuracyMs *float64; Authority string; RenewedTime *int64; RenewedAuthority string; RenewBefore *int64; Warnings []string}`:
`Status` is `absent`, `not checked` (nil `TSARoots`), `untrusted` or `trusted` (at least one direct token passes);
`Tokens` counts the `tst` fields; `TrustedTime` is the earliest passing direct token and `RenewedTime` the latest
passing renewal; `AccuracyMs` is the earliest direct token's uncertainty in milliseconds (nil if omitted);
`RenewBefore` is the earliest certificate `notAfter` in the validated path of the latest passing
token (advisory); `Warnings` lists ignored tokens, such as a renewal earlier than the token it covers. Times are Unix
seconds; `Authority` and `RenewedAuthority` name the TSA, formatted like asn1crypto's `Name.human_friendly`.
`Proofs` lists each accepted direct token and renewal (`Token` starts at 1), with `Time`, `Authority`, `Renewal`
and `TimestampTrust`: `AnchorSHA256` (lowercase DER fingerprint), `TrustSource` and `TrustVersion`. Only the
`PublicRoots` selector reports `built-in` with `PublicTSARootsVersion`; explicit roots report `user-supplied` and nil.

`Answer{TXT []string; State string}`;
`OfflineResult{Domain, Selector, Algorithm string; Time *int64; Valid bool; Reason string}` (`Valid`: the digest
matches and the signature verifies with the enclosed key).

Per record, `Verify` follows the draft's order: parse (a future version, an unknown algorithm or a policy refusal is
`Unable to verify` with no lookup; any other defect is `Invalid`) → SHA-512 digest (`Invalid`, no lookup) → ML-DSA
signature (`Invalid`, no lookup) → timestamps (checked against any retirement cutoff) → key record:

| DNS | Key record | Corroboration or optional check | Result |
|---|---|---|---|
| `secure` | matching | none needed | `Verified (DNSSEC)` |
| `insecure` | three matching answers | matching public record meets policy | `Verified (DNS + public record)` |
| `insecure` | three matching answers | missing, young, disabled or unavailable; no publisher request | `Verified (DNS, 3 resolvers)` |
| `insecure` | three matching answers | insufficient archive evidence, consent and identical HTTPS line (optional LF or CRLF) | `Verified (DNS + HTTPS)` |
| `insecure` | three matching answers | newest usable indexed copy differs, or requested HTTPS check fails | `Unable to verify` |
| `secure` or `insecure` | revoked (`ph=` empty) | never wait for a copy | `Revoked` |
| `insecure` | disagreement or fewer than three independent answers without a revocation | no fallback | `Unable to verify` |
| any | missing, ambiguous, malformed, or algorithm or fingerprint mismatch | no fallback | `Unable to verify` |
| indeterminate or failed validation | any | no fallback | `Unable to verify` |

A candidate is a TXT value that starts with `v=SDPP1` followed by `;` or the end of the value; other values (an
unrelated TXT record, `v=SDPP10...`) are ignored, and exactly one candidate must remain.

A matching key record may end with `; na=<cutoff>` (Unix seconds, at most 253402300799; a larger value makes the
record malformed): the publisher retired the key at that time. Where the table says `Verified`, the record then also
needs a direct RFC 3161 token over its signature that passes validation (`TSARoots` set) and whose genTime plus its
accuracy is at or before the cutoff; renewals and tokens without accuracy never qualify. Otherwise it is
`Unable to verify` with the reason `Key record retired at <YYYY-MM-DDThh:mm:ssZ> (na=<cutoff>); <problem>`, where the
problem is `verification requires a trusted RFC 3161 timestamp before cutoff`, `trusted timestamp exceeds retirement
cutoff` or `the RFC 3161 timestamp omits accuracy (unknown uncertainty)`. On the DNS + HTTPS path the HTTPS line must
still be identical, `na=` included. Revocation is unaffected.

Network behavior:

- DNS: RFC 8484 GET requests to the chosen resolver with AD, DO and zero-prefix ECS (EDNS0, 1232 octets), no redirects,
  5 s per query and 10 s per lookup, responses up to 65,535 octets. In trusted-resolver mode `secure` means the resolver set AD; a CNAME
  chain in the answer is accepted only with AD set. When the answer is not authenticated but holds a candidate,
  `insecure` requires proof of an unsigned delegation of the zone that holds the name or of an ancestor zone
  (walking up at most 8 zone cuts): an authenticated denial of the zone's DS record, or an NSEC3 opt-out record (hash
  algorithm 1, at most 50 iterations) covering the zone whose RRSIG this package verifies with `miekg/dns` against
  the parent's authenticated DNSKEY set within its validity period, plus an unauthenticated SOA answer confirming the
  zone cut. Everything else is `indeterminate`.
- Publisher HTTPS (only after consent and uncorroborated resolver agreement): hosts ending in `.localhost`, `.local`, `.internal` or `.home.arpa`,
  and `home.arpa` itself, are refused; the host is resolved with the system resolver and every address must be
  public; the request goes only to those addresses on port 443 (no proxy, TLS 1.2 or later with SNI, 3 s per address,
  8 s in total).
- Key history (`FetchHistory`, never called by `Verify`): the same rules for
  `/.well-known/sdpp/history/entries.txt`, with at most 16,777,216 octets and 60 s in total (3 s each to connect, for
  the TLS handshake and for the response headers).

### 5. RFC 3161 timestamps

Imprints are SHA-512. A direct token covers the decoded `b` or the joint signature and DNSSEC input defined in
the [evidence draft](../../public/drafts/draft-lavista-sdpp-evidence-02.md). A renewal covers SHA-512 of the exact decoded
octets of the preceding `tst`. A renewal passes only when the token it covers passes and its genTime is not earlier;
an earlier renewal is ignored with a warning.

`TimestampOptions{Record string; Filename string; Renew bool; DNSEvidence *DNSSECEvidence}`: `Record` is a 1-based number or `sdpp.LastRecord`
(`""` means `"1"`); a `Filename` ending in `.sdpp` forces sidecar handling; `Renew` covers the record's last `tst`
instead of its signature. Use the same options for `TimestampRequest` and `TimestampAttach`.

For a joint timestamp, call `CollectDNSSECEvidence(target, opts)` before setting `opts.DNSEvidence` to
the returned proof. It checks the selected signature and validates the chain locally over Cloudflare DoH.
For recipient preservation, first obtain consent, check the actual content with `VerifyOffline` and call
`proof.CheckPreservation(target, opts, roots)` before requesting a timestamp. The timestamp must state
its accuracy and fit entirely within the chain's validity window. Attachment adds `dns` and `tst` together.
`TimestampAttachResponses` accepts a pair of `TimestampExchange` values for two direct joint timestamps or
neither on failure. Choose independently operated authorities; different signer names do not prove that.
Verification of the token alone is not validation of an archived DNSSEC chain. For that use the browser or Node.js.

| Signature | Description |
|---|---|
| `func TimestampRequest(target []byte, opts *TimestampOptions) ([]byte, error)` | A DER `TimeStampReq` v1 (SHA-512 imprint, 128-bit random nonce, `certReq` true) for the selected record of a sidecar or embedded-signature file, after checking its digest (embedded) and signature. An error if the record already has four `tst` fields, or with `Renew` if it has none. |
| `func FetchTimestamp(url string, request []byte) ([]byte, error)` | POSTs the request with `Content-Type: application/timestamp-query` and `Accept: application/timestamp-reply` to an `http://` or `https://` TSA URL (no redirects, 30 s timeout) and returns the response; a status other than 200 or a response over 131,072 octets is an `ErrEvidence` error. It sends only the request. |
| `func TimestampAttach(target, request, response []byte, roots []*x509.Certificate, opts *TimestampOptions) ([]byte, error)` | Checks the response against the request (status, nonce, imprint, policy), validates the token against `roots`, appends `; tst=<token>` to the selected record and returns the new sidecar or file. On any error, including a broken limit or a payload that no longer fits the container, nothing is returned and the input is unchanged. |
| `func VerifyTimestamp(token, target []byte, roots []*x509.Certificate) (*TimestampProof, error)` | Validates one token whose imprint must be SHA-512 of `target` (the decoded signature for a direct token, the decoded preceding token for a renewal): imprint, ESS signing-certificate v1/v2, critical and exclusive timeStamping EKU, TSA name, a path to `roots` valid at genTime, acceptable algorithms. |
| `func VerifyPublicTimestamp(token, target []byte) (*TimestampProof, error)` | Like `VerifyTimestamp`, but using the built-in reference list. |
| `func LoadTSARoots(pem []byte) ([]*x509.Certificate, error)` | Parses the `CERTIFICATE` blocks of a PEM bundle of TSA roots; an error if a certificate does not parse or there is none. |

`TimestampProof{Time int64; Authority string; NotAfter int64; TimestampTrust}`: `Time` is genTime in Unix seconds (fraction
discarded), `Authority` names the TSA, and `NotAfter` is the earliest `notAfter` in the validated path.

Token signatures may use RSA (2048 bits or more, PKCS #1 v1.5 or PSS), ECDSA, or ML-DSA-65/ML-DSA-87 per RFC 9882
(`signatureAlgorithm` id-ml-dsa-65 or id-ml-dsa-87 with absent parameters; pure ML-DSA with an empty context over the
DER of the signed attributes). SHA-1 signer digests and signatures, RSA keys under 2048 bits anywhere in the path,
and MD5 or SHA-1 certificate signatures below the root are refused. `PublicTSARootsPEM` holds only RSA and ECDSA
roots.

### 6. Key history

Publishers must maintain a signed history with unsigned DNS. With DNSSEC it is optional.
Serve the append-only history at `https://<domain>/.well-known/sdpp/history/entries.txt`: one
`v=SDPPKH1` entry per line that adds, retires or revokes one selector's key, chained by `prev` (SHA-512 of the
previous line), signed by the added key (`pb`, proof of possession) and endorsed by an active key of the domain (`ob`,
naming it in `es`). A later change without an endorsement raises a warning. The history is informational:
nothing in this section changes a `Verify` result, and only `FetchHistory` uses the network.

| Signature | Description |
|---|---|
| `func HistoryURL(domain string) (string, error)` | `https://<domain>/.well-known/sdpp/history/entries.txt`. |
| `func FetchHistory(domain string) ([]byte, error)` | GETs `HistoryURL` under the rules of `FetchHTTPSKey` (above) and returns the body; a failure matches `ErrDiscovery`. File verifiers call it only when the user opts in, because it contacts the publisher even when DNSSEC alone verifies a record. |
| `func SplitHistory(data []byte) ([]string, error)` | The entries of `entries.txt`: printable-ASCII lines of at most 131,072 octets, each ending in LF, no empty line, at most 2048 entries and 16,777,216 octets. Empty input has no entries. |
| `func ParseHistoryEntry(line string) (*HistoryEntry, error)` | One entry on its own: the grammar, the entry rules and `pb`. |
| `func HistorySigningInput(role, unsigned string) ([]byte, error)` | `"SDPP1-KH" ‖ 0x00 ‖ role ‖ 0x00 ‖ U` for role `pop` or `endorse`. |
| `func VerifyHistory(lines []string, domain string) (*HistoryReport, error)` | Checks the whole history in order. Checking stops at the first broken rule, reported as the only `error` finding with its index and code; unendorsed changes after the first entry are `unendorsed` warnings. Only an invalid domain is returned as an error. |
| `func ReadHistory(data []byte, domain string) (*HistoryReport, error)` | `SplitHistory` then `VerifyHistory`; a framing error gives a report with no entries and one `malformed` error without index. |
| `func HistoryKeySummary(report *HistoryReport, selector string, publicKey []byte) string` | The one-line `Key history: ...` summary shown beside, never instead of, the result of a record signed by `selector` with `publicKey`: `INVALID at entry #i (code)`, a warning when the key is not in the history or differs, or when and how it was added, with root, retirement, revocation and entry-count details. |
| `func CompareHistoryDNS(report *HistoryReport, dns map[string]*string) []HistoryFinding` | Warnings (with `Selector` set) from comparing a valid history with each selector's single live key record TXT string (nil when there is none): `missing-from-dns`, `malformed-dns`, `not-in-history`, `revocation-not-logged`, `revoked-key-in-dns`, `dns-key-changed`, `root-key-in-dns`, `na-mismatch`. |
| `func HistoryPointer(lines []string) (string, error)` | The `kh` value for records signed now: Base64 SHA-512 of the newest entry, for `SignOptions.HistoryPointer`. |
| `func CheckHistoryPointer(report *HistoryReport, record *Record) []HistoryFinding` | Where a record's `kh` places its signing in a valid history of its domain: a `pointer-found` note, with `pointer-before-added` or `pointer-after-revoked` warnings; otherwise one `pointer-ambiguous`, `pointer-malformed` or `pointer-not-found` warning. Empty without `kh`, for an invalid history, or for another domain. |
| `func FindHistoryForks(lines []string) ([][]string, error)` | Groups of different entries for the same domain and `prev` (a monitor's fork check), each sorted, without duplicates. |
| `func HistoryDivergence(pinned, current []string) (index int, ok bool)` | `ok` is true when `current` rewrites or removes a pinned entry; `index` is the first one. Appending is not divergence. |
| `func HistoryAdd(lines []string, domain, selector string, key *PrivateKey, opts *HistoryOptions) (string, error)` | The `add` entry (without LF) appending `key` under `selector` to a valid history (`lines` empty to start one). |
| `func HistoryRetire(lines []string, domain, selector string, notAfter int64, opts *HistoryOptions) (string, error)` | The `retire` entry setting an active key's retirement cutoff (its key record's `na`). |
| `func HistoryRevoke(lines []string, domain, selector string, opts *HistoryOptions) (string, error)` | The `revoke` entry for an active key; revoke its DNS key record first. |

`HistoryOptions{Time *int64; Endorser *HistoryEndorser; Root bool; NotAfter *int64}`: `Time` is the entry's `t` (nil
means now); `Endorser` (`HistoryEndorser{Selector string; Key *PrivateKey}`, an active key, which may endorse its own
retirement or revocation) signs `ob`; without it any entry after the first is an unendorsed change, which verifiers
and monitors flag. `Root` (a root key, which must not sign content) and `NotAfter` apply to `HistoryAdd` only. The
builders return a `*HistoryError` rather than an entry that would break a chain rule, and sign with hedged ML-DSA.

`HistoryReport{Domain string; Entries []*HistoryEntry; Keys []*HistoryKey; Findings []HistoryFinding}` holds the
entries accepted before any error, the keys in order of addition (`Key(selector)` finds one) and every finding in
order; `Valid()` reports that no finding is an error and `Error()` returns that error finding, or nil.
`HistoryFinding{Index *int; Level, Code, Text, Selector string}`: `Level` is `error`, `warning` or `note`; `Text` is
free wording. `HistoryKey{Selector, Algorithm string; KeyFingerprint, PublicKey []byte; Root bool; Added int; EndorsedBy string; Anchor int; NotAfter *int64; Revoked *int}`:
`Anchor` is the unendorsed entry its endorsements trace back to (0 unless continuity broke). `HistoryEntry` holds the
parsed fields of one line (`Line`, `Unsigned`, `Event`, `Domain`, `Selector`, `Algorithm`, `KeyFingerprint`, `Time`,
`NotAfter`, `Root`, `Prev`, `Endorser`, `PublicKey`, `Endorsement`) and `Digest()`, SHA-512 of `Line`.
`*HistoryError{Msg, Code string; Index *int}` matches `ErrHistory` and `ErrFormat`; use `errors.As` for the code.

```go
data, err := sdpp.FetchHistory("example.org") // only after the user opts in
report, err := sdpp.ReadHistory(data, "example.org")
fmt.Println(sdpp.HistoryKeySummary(report, record.Selector, record.PublicKey))
for _, f := range sdpp.CheckHistoryPointer(report, record) {
	fmt.Println(f.Level, f.Text)
}
```

## Tests

```sh
go vet ./...
go test ./...                                       # unit tests, every fixture in ../../fixtures, generator check
go run ./cmd/sdpp-vectors [-root <repository>] [-only <file>[,<file>...]]  # rewrite the fixtures
SDPP_PYTHON=/path/to/python go test -run Interop .  # interoperability with python/sdpp (SDPP_PYTHON_SRC overrides ../../python)
SDPP_LIVE=1 go test -run Live .                     # live check of https://sdpp.net/examples/dispatch.txt
```

`go test ./...` needs no Internet access: it uses the verification hooks and local test servers only. It runs the
conformance list of `API.md`: the test vectors (keys, key files, version envelopes), the negative vectors, the DNS
assurance and redirect cases, the timestamp example (including the ML-DSA-87 token), the embedded vectors
(extract, strip, offline and full verification, byte-identical deterministic re-signing, a one-bit change in `C`,
the JPEG segmentation errors, and the Office capacity limit with the sidecar fallback), and every section of the key
history vectors `sdpp-keyhistory-vectors-00.json` (keys, histories and their reports, invalid entries and histories,
framing, summaries, DNS comparison, pointers, divergence, forks, builders, the evidence tail, the key-record `na`
cutoff, signing with a pointer, the history URL and signing inputs). A missing fixture fails the test. Unit
tests cover key formats, limits at their exact boundaries, the redirect and HTTPS fetch rules (key file and key
history), the `na` builders, `HistoryPointer` on every signing function, DoH responses and DNSSEC opt-out proofs
(DNSSEC algorithms 8, 13 and 15), `SignFolder`, and timestamp chains with RSA and ML-DSA test TSAs. The generator
writes its expectations by hand from the draft, never by running this verifier; `cmd/sdpp-vectors` checks that the
four deterministic fixtures (all but the timestamp example) regenerate byte for byte.

The interoperability tests run `testdata/pyref.py` (key files, files signed by each library in every format,
unsigned and malformed files, timestamp requests and tokens, NSEC3 opt-out proofs) and are skipped unless
`SDPP_PYTHON` names an interpreter with the dependencies of `python/sdpp` and `python/sdpp/__init__.py` declares
`__version__ = "0.4.0-preview.4"`. The live test runs only with `SDPP_LIVE=1`, expects `Verified (DNSSEC)` for
`sdpp.net` / `pq1`, and is skipped until `https://sdpp.net/examples/dispatch.txt.sdpp` holds a post-quantum record.

## Notes

- Certificate paths of RFC 3161 tokens, ML-DSA ones included, are built by `crypto/x509` with the token's
  certificates as intermediates and only the supplied roots as anchors, checked at the token's genTime.
- Local validation checks the chain against software-supplied root DS pins and never falls back to AD. Both
  modes disclose the query to the resolver. An incomplete proof cannot trigger publisher HTTPS.
- The text-format profile checks classify characters like Python's `str` methods but use Go's `unicode` tables
  (Unicode 17.0.0 in Go 1.27), so code points newer than the Python interpreter's Unicode version can classify
  differently.

## License

See [LICENSE](LICENSE).
