# Sdpp for .NET

C# (.NET 8) implementation of the **Simple Domain Provenance Protocol (SDPP) v1**. It signs files offline with
Ed25519, either as a detached `.sdpp` sidecar or embedded in 16 file formats, and verifies them against a
publisher key found through DNS-over-HTTPS. The key is trusted when DNSSEC authenticates it, or when it sits under
a proven-unsigned delegation and matches the key served over HTTPS. Optional RFC 3161 timestamps are supported.

The output is byte-for-byte identical to the Python reference implementation (`python/sdpp`), and the two
implementations verify each other's files. The cross-language API is defined in `libraries/API.md`.

- Package id: `Sdpp` 0.1.0 · Target: `net8.0` · License: BSD-3-Clause
- Dependency: `System.Security.Cryptography.Pkcs` (CMS / RFC 3161). Ed25519, PBES2 key files, DNS wire format and
  DNSSEC validation are implemented in the package.

## Install

From a downloaded `.nupkg` (for example `Sdpp.0.1.0.nupkg` saved in `C:\packages`):

```
dotnet add package Sdpp --version 0.1.0 --source C:\packages
```

Or reference the source project:

```
dotnet add reference path\to\libraries\csharp\src\Sdpp\Sdpp.csproj
```

## Quick start

The static class `Sdpp.Sdpp` has the same name as its namespace. Import it with `using static`. With implicit usings,
`System.Version` hides the `Version` constant, so write it as `Sdpp.Sdpp.Version`:

```csharp
using Sdpp;
using static Sdpp.Sdpp;

// Keys: generate, save encrypted (PBES2), and publish.
PrivateKey key = GenerateKey();
File.WriteAllText("sdpp.key", ExportPrivateKey(key, "passphrase"));
Console.WriteLine($"{DnsName("example.com", "key1")}  TXT  \"{DnsTxtRecord(PublicKey(key))}\"");
// Without DNSSEC, also serve HttpsKeyFile(PublicKey(key)) at HttpsKeyUrl("example.com", "key1").

// Sign inside a file (PNG, JPEG, PDF, MP4, DOCX, HTML, ...); other files fall back to a detached sidecar.
key = LoadPrivateKey(File.ReadAllText("sdpp.key"), "passphrase");
SignResult signed = SignFile(File.ReadAllBytes("photo.jpg"), "example.com", "key1", key, filename: "photo.jpg");
File.WriteAllBytes("photo.jpg", signed.File);
if (signed.Sidecar is not null) File.WriteAllBytes("photo.jpg.sdpp", signed.Sidecar);

// Verify (DNS-over-HTTPS + DNSSEC, HTTPS fallback for unsigned zones).
Report report = Verify(File.ReadAllBytes("photo.jpg"), filename: "photo.jpg");
foreach (Result r in report.Records)
    Console.WriteLine($"{r.Status}: {r.Domain}/{r.Selector} — {r.Reason}");
Console.WriteLine(IsVerified(report) ? "OK" : "NOT VERIFIED");
```

Detached signing: `byte[] sidecar = SignDetached(content, "example.com", "key1", key);`. Verify it with
`Verify(content, sidecar)`.

Timestamps:

```csharp
byte[] query = TimestampRequest(signedFile);                          // RFC 3161 TimeStampReq for record 1
byte[] reply = FetchTimestamp("https://freetsa.org/tsr", query);
byte[] stamped = TimestampAttach(signedFile, query, reply, "public"); // "public" = built-in TSA roots
```

## API reference

All members are on `public static class Sdpp.Sdpp`. Byte arrays are raw bytes. Times are Unix seconds.

### Constants

| Member | Description |
|---|---|
| `const string Version` | `"0.1.0"`. |
| `IReadOnlyList<string> SupportedFormats` | `png, jpeg, webp, gif, pdf, mov, mp4, webm, mp3, docx, xlsx, pptx, html, js, css, json` (routing order). |
| `IReadOnlyDictionary<string,string> Resolvers` | DoH endpoints: `cloudflare`, `google`, `quad9`. |
| `const string PublicTsaRootsPem` | Built-in public RFC 3161 TSA root bundle (PEM). |
| `const string VerifiedDnssec`, `VerifiedDnsHttps`, `Invalid`, `Revoked`, `UnableToVerify`, `Unsigned` | The exact status strings (`"Verified (DNSSEC)"`, `"Verified (DNS + HTTPS)"`, `"Invalid"`, `"Revoked"`, `"Unable to verify"`, `"Unsigned"`). |
| `IReadOnlyList<string> Statuses` | All six status strings. |
| `const int Pbkdf2Iterations` | 600000, the PBKDF2 iteration count for encrypted key export. |

### Keys and publishing

| Signature | Description |
|---|---|
| `PrivateKey GenerateKey()` | New random Ed25519 key. |
| `PrivateKey LoadPrivateKey(byte[] data, string? passphrase = null)` | Load a raw 32-byte seed, a PKCS#8 `PRIVATE KEY` PEM, or an `ENCRYPTED PRIVATE KEY` PEM (PBES2: PBKDF2-HMAC-SHA1/SHA256 with AES-128/192/256-CBC). |
| `PrivateKey LoadPrivateKey(byte[] data, byte[]? passphrase)` | Same, with a binary passphrase. |
| `PrivateKey LoadPrivateKey(string data, string? passphrase = null)` | Same, from PEM text. |
| `string ExportPrivateKey(PrivateKey key, string? passphrase = null)` | Write PKCS#8 PEM. With a passphrase it writes PBES2/PBKDF2-SHA256 (600000 iterations)/AES-256-CBC, which OpenSSL and Python `cryptography` can read. |
| `string ExportPrivateKey(PrivateKey key, byte[]? passphrase)` | Same, with a binary passphrase. |
| `byte[] PublicKey(PrivateKey key)` | The raw 32-byte public key. |
| `string DnsName(string domain, string selector)` | `<selector>._sdpp.<domain>`. Rejects invalid or non-canonical names with `SdppFormatException`. |
| `string DnsTxtRecord(byte[] publicKey)` | `v=SDPP1; k=ed25519; p=<base64>`. |
| `string RevocationTxtRecord()` | `v=SDPP1; k=ed25519; p=`, which revokes a selector. |
| `string HttpsKeyUrl(string domain, string selector)` | `https://<domain>/.well-known/sdpp/<selector>.txt`. |
| `string HttpsKeyFile(byte[] publicKey)` | Body for that URL: base64 key plus LF. |

`PrivateKey` exposes `Seed` (a copy of the 32-byte seed) and `PublicKey`.

### Signing

| Signature | Description |
|---|---|
| `byte[] SignDetached(byte[] content, string domain, string selector, PrivateKey key, string? source = null, long? time = null, byte[]? existingSidecar = null)` | Detached record line plus LF. With `existingSidecar`, the new record is appended after it (co-signing). |
| `byte[] SignEmbedded(byte[] data, string domain, string selector, PrivateKey key, string? source = null, long? time = null, string? filename = null)` | Returns the file with the record embedded (16 formats), appending to any existing records. Throws `SdppUnsupportedContainerException` for other files. |
| `SignResult SignFile(byte[] data, string domain, string selector, PrivateKey key, bool embed = true, string? source = null, long? time = null, string? filename = null)` | Embeds when possible, otherwise returns a detached sidecar. `SignResult(Mode "embedded"/"detached", Format, File, Sidecar)`. |
| `IReadOnlyList<string> SignFolder(string folder, string domain, string selector, PrivateKey key, bool embed = true)` | Signs every non-hidden file under `folder` that is not yet signed by this domain/selector. Returns the paths written. |

`filename` is used to recognize text formats (`.html/.htm`, `.js/.mjs/.cjs`, `.css`, `.json`).

### Inspecting

| Signature | Description |
|---|---|
| `string? DetectFormat(byte[] data, string? filename = null)` | The embedded binding identifier, or `null`. |
| `Extracted? ExtractEmbedded(byte[] data, string? filename = null)` | `Extracted(Format, Content, Payload)`. `Content` is the canonical unsigned bytes and `Payload` is the record lines, or `null` if unsigned. Returns `null` for unsupported files. |
| `byte[] StripEmbedded(byte[] data, string? filename = null)` | Removes the embedded signatures and returns the canonical unsigned file. |
| `Record ParseRecord(string line)` / `ParseRecord(byte[] line)` | Strict parse of one record. Returns `Record(Domain, Selector, PublicKey, Time, Digest, Signature, Source, TimestampTokens, Unsigned)`. Throws `SdppFormatException` for malformed records and `SdppUnsupportedException` for well-framed future versions. |
| `IReadOnlyList<string> ParseSidecar(byte[] data)` | Splits a sidecar into record lines (strict LF framing). |

### Verifying

| Signature | Description |
|---|---|
| `IReadOnlyList<OfflineResult> VerifyOffline(byte[] data, byte[]? sidecar = null, string? filename = null)` | Checks the digest and strict Ed25519 signature only, with no domain authorization. `OfflineResult(Domain, Selector, Time, Valid, Reason)`. |
| `Report Verify(byte[] data, byte[]? sidecar = null, string? filename = null, string resolver = "cloudflare", TsaRoots? tsaRoots = null, Func<string,Answer>? lookupTxt = null, Func<string,string,byte[]>? fetchHttpsKey = null)` | Full verification. Returns `Report(Binding, Records, KeyLookups, HttpsLookups)` where each `Result` is `(Status, Reason, Domain, Selector, Time, TimeEvidence)`. `TimeEvidence(Status "absent"/"not checked"/"untrusted"/"trusted", Tokens, TrustedTime, Authority)`. Timestamp tokens are checked only when `tsaRoots` is given. `lookupTxt` and `fetchHttpsKey` replace DNS and HTTPS discovery, for tests or custom transports. |
| `Answer LookupKey(string domain, string selector, string resolver = "cloudflare")` | DoH TXT lookup. Returns `Answer(Txt, State)` with state `secure` (AD bit), `insecure` (proven unsigned delegation, including NSEC3 opt-out) or `indeterminate`. Throws `SdppDiscoveryException` on failure. |
| `byte[] FetchHttpsKey(string domain, string selector)` | Fetches the HTTPS key file. Public IPs only, connection pinned to the checked address, TLS required, no redirects, size-limited. |
| `bool IsVerified(Report report)` | True when there is at least one record and every record is verified. |
| `bool StrictVerify(byte[] publicKey, byte[] signature, byte[] message)` | Strict RFC 8032 Ed25519 verification. Rejects small-order and non-canonical keys, non-canonical `S`, and non-canonical `R`. |

### RFC 3161 timestamps

| Signature | Description |
|---|---|
| `byte[] TimestampRequest(byte[] target, string record = "1", string? filename = null)` | DER `TimeStampReq` (SHA-256 imprint of the record signature, 128-bit nonce, certReq). `target` is a sidecar or a signed embedded file. `record` is a 1-based index or `"last"`. The record must verify offline. |
| `byte[] TimestampRequest(byte[] target, int record, string? filename = null)` | Same, with an int index. |
| `byte[] FetchTimestamp(string url, byte[] request, double timeoutSeconds = 30)` | POST `application/timestamp-query`. Returns the raw response. |
| `byte[] TimestampAttach(byte[] target, byte[] request, byte[] response, TsaRoots tsaRoots, string record = "1", string? filename = null)` | Validates the response against the request and the roots, then returns `target` with `; tst=<token>` appended to the record. |
| `byte[] TimestampAttach(..., int record, string? filename = null)` | Same, with an int index. |
| `TimestampProof VerifyTimestamp(byte[] token, byte[] signature, TsaRoots tsaRoots)` | Validates a token over a signature. Returns `TimestampProof(Time, Authority)` or throws `SdppEvidenceException`. |
| `TsaRoots LoadTsaRoots(string pem)` / `LoadTsaRoots(byte[] pem)` | Parses a PEM bundle of trust anchors. |

`TsaRoots` converts implicitly from `string` (`"public"` selects the built-in bundle; any other string is parsed as
PEM) and from `byte[]` (PEM). It also has `TsaRoots.Public`, `FromPem` and `FromCertificates`.

### Exceptions

`SdppException` is the base class of every library error, including invalid keys and wrong passphrases.

- `SdppFormatException`: malformed input.
  - `SdppEmbedException`: invalid embedded container.
    - `SdppUnsupportedProfileException`
  - `SdppUnsupportedContainerException`
- `SdppUnsupportedException`: unsupported record version.
- `SdppDiscoveryException`: DNS/HTTPS discovery failed.
  - `SdppRevokedException`
- `SdppEvidenceException`: invalid timestamp evidence.

## Tests

```
dotnet test
```

The xUnit suite in `tests/Sdpp.Tests` covers all conformance items in `libraries/API.md`, using `../../fixtures`.
Set `SDPP_FIXTURES` to use a different fixtures folder.

- Optional Python interop (both directions: byte-identical signing for all 16 formats, cross-verification, key files
  and timestamps from a test TSA): set `SDPP_PYTHON` to a Python interpreter with the reference package's dependencies.
- Optional live check against `https://sdpp.net/examples/dispatch.txt`: set `SDPP_LIVE=1`.

## Differences from the Python reference

- Networking is synchronous (`HttpClient`, HTTP/2 or lower).
- IDNA conversion uses `System.Globalization.IdnMapping`.
- Public-address checks for the HTTPS key fetch use an approximation of Python's `ipaddress.is_global` tables.
- RFC 3161 validation uses `SignedCms` and `X509Chain` with a custom root store instead of pyhanko. The rules are the
  same as the reference (ESS certificate binding, critical timeStamping EKU, nonce/imprint/policy matching, chain
  valid at genTime). The validator also has the TypeScript port's strength floor: RSA ≥ 2048 or P-256/384/521 keys
  and SHA-2. Every chain failure is reported as one message.
- `FetchTimestamp` wraps transport errors in `SdppEvidenceException`.
- Error message text for key loading, DNS parsing and certificate paths can differ from the reference. Status
  strings and verification outcomes do not.
