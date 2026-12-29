# SDPP for Java

**Preview:** This version supports key record witnesses and three-resolver agreement.

Java implementation of the Simple Domain Provenance Protocol (SDPP), library version 0.4.0-preview.10
([`draft-lavista-sdpp-06`](../../public/drafts/draft-lavista-sdpp-06.md)). A domain signs files with a post-quantum
ML-DSA key (FIPS 204: `mldsa87`, the default, or `mldsa65`) and authorizes the key with a DNS TXT record. Verifiers
check that record with DNSSEC or, for proven unsigned delegations, three agreeing DNS resolvers
followed by witness lookups by default. Every hash is SHA-512. Records live in a `.sdpp` sidecar or are embedded in one of 16 file formats, and can
carry RFC 3161 timestamps.

The library implements the cross-language contract in [`../API.md`](../API.md). With the `deterministic` option its
records are byte-identical to the Go reference library, which generates the shared conformance fixtures in
[`fixtures/`](../../fixtures).

- Coordinates: `net.sdpp:sdpp:0.4.0-preview.10`
- License: BSD-3-Clause
- Runtime: Java 25 or newer. ML-DSA comes from the JDK itself (JEP 497, provider `SUN`). The library always uses the
  JDK's implementation, even when another ML-DSA provider such as Bouncy Castle is registered ahead of it.
- Dependencies: Bouncy Castle `bcprov-jdk18on` / `bcpkix-jdk18on` 1.79 (CMS for timestamp tokens, PBKDF2, SHAKE256)
  and dnsjava 3.6.2 (DNS messages and DNSSEC records for DNS-over-HTTPS)

## Install

### Maven

```xml
<dependency>
  <groupId>net.sdpp</groupId>
  <artifactId>sdpp</artifactId>
  <version>0.4.0-preview.10</version>
</dependency>
```

To build and install it into your local repository from this directory, run `mvn install`.

### Downloaded jar

Put `sdpp-0.4.0-preview.10.jar` on the classpath together with its runtime dependencies:

```
sdpp-0.4.0-preview.10.jar
bcprov-jdk18on-1.79.jar
bcpkix-jdk18on-1.79.jar
bcutil-jdk18on-1.79.jar
dnsjava-3.6.2.jar
slf4j-api-1.7.36.jar        (pulled in by dnsjava)
```

The automatic module name is `net.sdpp`.

## Quick start

```java
import net.sdpp.*;
import java.nio.file.*;

// A new ML-DSA-87 key, stored encrypted in a key file that names the domain and selector it signs for.
// Use Sdpp.generateKey("mldsa65") for ML-DSA-65.
SigningKey key = Sdpp.generateKey();
Files.writeString(Path.of("news.key"),
        Sdpp.exportPrivateKey(key, "example.com", "news", "correct horse battery staple"));

// Publish the TXT record, preferably with DNSSEC. Serve the HTTPS file as application/json.
// For unsigned DNS, confirm a matching witness capture before signing.
byte[] publicKey = Sdpp.publicKey(key);
System.out.println(Sdpp.dnsName("example.com", "news"));     // news._sdpp.example.com
System.out.println(Sdpp.dnsTxtRecord(publicKey));            // v=SDPP1; a=mldsa87; ph=<Base64 SHA-512 of the key>
String ph = Sdpp.keyFingerprint(publicKey);
System.out.println(Sdpp.httpsKeyUrl("example.com", "news", ph));
System.out.print(Sdpp.httpsKeyFile(publicKey, "example.com", "news"));

// Sign. The record is embedded when the format allows it; otherwise signFile returns a detached .sdpp sidecar.
byte[] photo = Files.readAllBytes(Path.of("photo.png"));
SignResult signed = Sdpp.signFile(photo, "example.com", "news", key,
        SignOptions.builder().filename("photo.png").source("https://example.com/news/photo").build());
Files.write(Path.of("photo.signed.png"), signed.file());
if (signed.sidecar() != null) {
    Files.write(Path.of("photo.signed.png.sdpp"), signed.sidecar());
}

// Verify.
Report report = Sdpp.verify(signed.file(), VerifyOptions.builder()
        .filename("photo.signed.png")
        .sidecar(signed.sidecar())   // null: use the embedded signature
        .tsaRoots("public")          // check RFC 3161 timestamps against the bundled TSA roots
        .build());
for (Result r : report.records()) {
    System.out.println(r.status() + "  " + r.domain() + "  " + r.algorithm() + "  " + r.reason());
}
boolean ok = Sdpp.isVerified(report);
```

To sign later, load the key file and sign as the domain and selector it names:

```java
KeyFile file = Sdpp.loadKeyFile(Files.readAllBytes(Path.of("news.key")), "correct horse battery staple");
SignResult later = Sdpp.signFile(photo, file.domain(), file.selector(), file.key(),
        SignOptions.builder().filename("photo.png").build());
```

Add an RFC 3161 timestamp, and later a renewal token, to a sidecar (or to a file with an embedded signature):

```java
List<X509Certificate> roots = Sdpp.loadTsaRoots(Sdpp.PUBLIC_TSA_ROOTS_PEM);
byte[] sidecar = Sdpp.signDetached(content, "example.com", "news", key);

byte[] request = Sdpp.timestampRequest(sidecar);           // SHA-512 imprint of record 1's signature
byte[] response = Sdpp.fetchTimestamp(Sdpp.DEFAULT_TSA_URLS.get(0), request);
sidecar = Sdpp.timestampAttach(sidecar, request, response, roots);

// Before Result.timeEvidence().renewBefore(), cover the last token with a renewal token.
TimestampOptions renew = TimestampOptions.builder().renew(true).build();
request = Sdpp.timestampRequest(sidecar, renew);
response = Sdpp.fetchTimestamp(Sdpp.DEFAULT_TSA_URLS.get(0), request);
sidecar = Sdpp.timestampAttach(sidecar, request, response, roots, renew);
```

## API reference

Every method is a static method on `net.sdpp.Sdpp`. Byte data is `byte[]` and times are Unix seconds. Optional
arguments are overloads or an options builder (`SignOptions`, `VerifyOptions`, `TimestampOptions`).

### Constants

| Name | Value |
|---|---|
| `String VERSION` | `"0.4.0-preview.10"` |
| `List<String> ALGORITHMS` | `mldsa87`, `mldsa65` (default first) |
| `String DEFAULT_ALGORITHM` | `mldsa87` |
| `List<String> SUPPORTED_FORMATS` | The 16 embedded bindings: png, jpeg, webp, gif, pdf, mov, mp4, webm, mp3, docx, xlsx, pptx, html, js, css, json |
| `Map<String,String> RESOLVERS` | DoH resolvers `cloudflare` (default), `google`, `quad9` and `dnssb`, mapped to their URLs |
| `List<String> DEFAULT_TSA_URLS` | `http://timestamp.digicert.com`, then `https://timestamp.sectigo.com` |
| `String PUBLIC_TSA_ROOTS_PEM` | The bundled public RFC 3161 TSA roots, including DigiCert Trusted Root G4 and USERTrust RSA |
| `List<DnssecRootAnchor> DNSSEC_ROOT_DS` | IANA root DS SHA-256 digests with validity dates in Unix seconds, including expired anchors. For archival tools; `verify` does not validate saved DNSSEC chains. |
| `VERIFIED_DNSSEC`, `VERIFIED_PUBLIC_RECORD`, `VERIFIED_DNS`, `VERIFIED_DNS_HTTPS`, `INVALID`, `REVOKED`, `UNABLE_TO_VERIFY`, `UNSIGNED` | `Verified (DNSSEC)`, `Verified (DNS + public record)`, `Verified (DNS, 3 resolvers)`, `Verified (DNS + HTTPS)`, `Invalid`, `Revoked`, `Unable to verify`, `Unsigned` |
| `List<String> STATUSES` | All eight status strings |
| `int PBKDF2_ITERATIONS` | 600000, for encrypted key export |
| `int MAX_KEY_FILE` | 16384, the largest private key file in octets that `keyFileLabel` and `loadKeyFile` read |

| Algorithm | Parameter set | Public key | Signature |
|---|---|---|---|
| `mldsa87` | ML-DSA-87 | 2592 octets | 4627 octets |
| `mldsa65` | ML-DSA-65 | 1952 octets | 3309 octets |

Signatures are pure ML-DSA with an empty context over `"SDPP1" || 0x00 || binding || 0x00 || record through "; b="`.
Signing is hedged (randomized) unless the `deterministic` option is set.

### Keys

A `SigningKey` is an algorithm name and a 32-byte ML-DSA seed (FIPS 204 `ξ`). It has `SigningKey.fromSeed(algorithm,
seed)`, `algorithm()`, `seed()` and `publicKey()`, and `toString()` never shows the seed.

| Signature | Description |
|---|---|
| `SigningKey generateKey([String algorithm])` | Creates a new random key, `mldsa87` by default. |
| `KeyLabel keyFileLabel(byte[] data)`, `keyFileLabel(String text)` | Returns the domain and selector a private key file names, and whether its key is encrypted: `KeyLabel(domain, selector, encrypted)`. Needs no passphrase and does not decode the key. See "Key files" below. Text is encoded as UTF-8. |
| `KeyFile loadKeyFile(byte[] data[, String \| byte[] passphrase])`, `loadKeyFile(String text, String passphrase)` | Checks the file like `keyFileLabel`, then loads its key like `loadPrivateKey`: `KeyFile(domain, selector, key)`. A label error comes before a missing passphrase. A passphrase is ignored for an unencrypted key. |
| `SigningKey loadPrivateKey(byte[] pem[, String \| byte[] passphrase])`, `loadPrivateKey(String pem, String passphrase)` | Loads a bare PEM `PRIVATE KEY` (RFC 9881 PKCS#8 in the `seed` form, or the `both` form when its expanded key matches the seed; expanded-only keys are refused) or `ENCRYPTED PRIVATE KEY` (PBES2 with PBKDF2 HMAC-SHA256 or HMAC-SHA1 and AES-128/192/256-CBC). Throws on a missing or wrong passphrase, another algorithm or malformed DER. A passphrase is ignored for an unencrypted key. It ignores a key file's label; `loadKeyFile` says which domain and selector the key signs for. |
| `String exportPrivateKey(SigningKey key, String domain, String selector[, String \| byte[] passphrase])` | Exports the key file for `loadKeyFile`: the `SDPP-Domain` and `SDPP-Selector` lines, an empty line and seed-only PKCS#8 PEM. With a passphrase the key is an `ENCRYPTED PRIVATE KEY` (PBKDF2-HMAC-SHA256, 600,000 iterations, random 16-byte salt, AES-256-CBC, random 16-byte IV). The domain and selector are checked like `dnsName` (`SdppFormatException`). |
| `String keyAlgorithm(SigningKey key)`, `keyAlgorithm(byte[] publicKey)` | Returns `mldsa87` or `mldsa65`. |
| `byte[] publicKey(SigningKey key)` | Returns the raw ML-DSA public key. |
| `String keyFingerprint(byte[] publicKey)` | Returns `Base64(SHA-512(publicKey))`, the `ph` value. |
| `String dnsName(String domain, String selector)` | Returns `<selector>._sdpp.<domain>` after validating both. |
| `String dnsTxtRecord(byte[] publicKey[, Long notAfter])` | Returns `v=SDPP1; a=<algorithm>; ph=<fingerprint>`, then `; na=<notAfter>` when `notAfter` is not null: the key's retirement cutoff in Unix seconds, from 0 to 253402300799 (see "Verifying"). |
| `String revocationTxtRecord([String algorithm])` | Returns `v=SDPP1; a=<algorithm>; ph=`, which revokes the selector. |
| `String keyFileStem(String ph)` | Groups the first 20 lowercase RFC 4648 Base32 symbols of the decoded fingerprint in fours, separated by hyphens. |
| `String httpsKeyUrl(String domain, String selector, String ph)` | Returns `https://<domain>/.well-known/sdpp/<hash-stem>.json`. |
| `String httpsKeyFile(byte[] publicKey, String domain, String selector[, Long notAfter])` | Canonical publisher JSON with the key, full digest, optional cutoff and one LF. |
| `String revocationHttpsKeyFile(String domain, String selector, String originalPh, String algorithm)` | Revocation JSON for the URL derived from the saved original fingerprint. |
| `String publicKeyUrl(String domain, String selector, String ph)` | Alias of `httpsKeyUrl`. |
| `String publicKeyFile(byte[] publicKey, String domain, String selector)` | Alias of `httpsKeyFile` without a cutoff; there is no separate download. |
| `PublishedKey inspectKeyFile(byte[] body)` | Parses JSON offline, even renamed. An active record includes the declared domain, selector, algorithm, `publicKeyBase64`, verified full `ph`, optional `notAfter`, and reconstructed `filename()` and `url()`. Malformed files throw `SdppFormatException`. |
| `PublishedKey validateKeyFile(byte[] body, String domain, String selector, String algorithm, String ph, String filename)` | Also checks the original publisher identity, algorithm, full fingerprint and original filename. `SdppDiscoveryException` distinguishes mismatches. |
| `void checkKeyFiles(Collection<byte[]> bodies)` | Check a publication batch for conflicting selectors or keys at the same domain and stem before writing. |

The DNS selector stays independent of the filename. Use the signing flow's canonical lowercase
ASCII domain (including any subdomain; use IDNA A-labels, no trailing dot) and validated selector. `ph` is
canonical padded Base64 of SHA-512 over only the FIPS 204 `pkEncode` bytes: 1952 for ML-DSA-65 or 2592 for
ML-DSA-87. The stem uses only the first 100 digest bits, never the Base64 text. Never overwrite another
publication at the same URL. Never reuse a selector for a different key.

Serve one file directly (HTTP 200 `application/json`, no redirect). Its exact shape before the LF is
`{"v":"SDPP1","d":"example.org","s":"key1","a":"mldsa87","p":"BASE64","ph":"BASE64"}`.
`p` is the raw key in canonical standard padded Base64; DNS alone cannot reconstruct it. For retirement,
append `,"na":SECONDS` before `}` with the same integer as DNS. All paths require ASCII, exact member
order and exactly one LF (4096 bytes total maximum), with no other whitespace, escapes, BOM or extra members.
Do not reformat or embed a signature in the publisher file. Only direct confirmation permits a narrow
alternate-host redirect. A different valid capture at the exact JSON URL, including a different cutoff,
revocation or well-formed unknown algorithm, conflicts. Malformed captures and legacy files do not count.
For unsigned DNS, request a fresh capture after every change. Revoke in DNS immediately, without waiting
for an archive. Replace the JSON at the original URL; if the prior fingerprint is lost, never guess it.

To inspect a historical key independently of current DNS, use the original signature's `Record r`:

```java
String expectedPh = Sdpp.keyFingerprint(r.publicKey());
byte[] body = Sdpp.fetchHttpsKey(r.domain(), r.selector(), expectedPh); // only with consent
PublishedKey copy = Sdpp.inspectKeyFile(body);
if (copy.revoked()) {
    if (!copy.domain().equals(r.domain()) || !copy.selector().equals(r.selector())
            || !copy.algorithm().equals(r.algorithm())) throw new IllegalArgumentException("Wrong key labels");
    // Unverified revocation marker, not an active key or authenticated revocation.
} else {
    Sdpp.validateKeyFile(body, r.domain(), r.selector(), r.algorithm(),
            expectedPh, Sdpp.keyFileStem(expectedPh) + ".json");
}
```

If only the domain and selector are known, first obtain the current `ph` from DNS. For a labelled
revocation (`"ph":""` with no `p` or `na`), `inspectKeyFile` returns the declared domain, selector and algorithm,
`revoked() == true`, and `null` for `filename()` and `url()`. Only the saved prior digest or key can
recover that location. Active validation and publication checks reject revocations. Neither inspection
nor a consistent copy establishes ownership or past authorization. `verify` still requires DNS,
checks the retirement cutoff and respects revocation.

**Key files.** A private key file names the domain and selector its key signs for. The whole file, at most 16,384
octets (`MAX_KEY_FILE`), is exactly:

```
SDPP-Domain: example.com
SDPP-Selector: news

-----BEGIN ENCRYPTED PRIVATE KEY-----
...
-----END ENCRYPTED PRIVATE KEY-----
```

- The two fields come first, in this order, with one space after the colon, then one empty line and one PEM block:
  `PRIVATE KEY` or `ENCRYPTED PRIVATE KEY`.
- Lines end in LF or CRLF. Only line ends may follow the block.
- The domain and selector must pass the checks of `dnsName`. They are never repaired.
- Anything else throws `IllegalArgumentException`, like `loadPrivateKey`: other lines, a byte order mark, extra spaces,
  a second block or a label below the key. The message says which part is wrong.

The label is not authenticated; only the published key record proves that a key belongs to a domain and selector.

### Signing (offline)

| Signature | Description |
|---|---|
| `byte[] signDetached(byte[] content, String domain, String selector, SigningKey key[, SignOptions o])` | Returns a sidecar: one record + LF over SHA-512 of `content`, binding `detached`. With `existingSidecar`, keeps its lines and appends the new record (co-signature). |
| `byte[] signEmbedded(byte[] data, String domain, String selector, SigningKey key[, SignOptions o])` | Returns the file with the record embedded, appended to any existing payload. JPEG payloads span consecutive APP15 segments. Throws if the format is unsupported, outside its profile, or the payload does not fit (for example, an Office ZIP comment holds at most 65,535 octets). The input is never modified. |
| `SignResult signFile(byte[] data, String domain, String selector, SigningKey key[, SignOptions o])` | Embeds when enabled for the format and possible, otherwise signs detached. Returns `SignResult(mode, format, file, sidecar)`. |
| `List<Path> signFolder(Path folder, String domain, String selector, SigningKey key[, boolean embed \| SignOptions o])` | Recursively signs every file that lacks a current record for this domain and selector, like `sdpp sign-folder`, in path order (case-insensitive on Windows). Skips names starting with `.` and `.sdpp` files. Keep each sidecar and embedded record that independently verifies against the current content and binding. When embedding is enabled for the format, a supported file with a well-formed block is signed in place and its sidecar deleted, unless the sidecar holds another signer's current record (embedding would invalidate it). Otherwise the record is appended to `<file>.sdpp`, unless the sidecar or the embedded block already holds one from this signer. When embedding was requested, each sidecar written for a supported file comes with a warning that says why, so a second run is silent. Returns the files it wrote. |

By default `signFile` and `signFolder` try to embed except for JavaScript, CSS and JSON. Use `.embed(true)`
to include those formats, or `.embed(false)` to request sidecars for all formats.

`SignOptions.builder()` has `.source(String)` (an absolute HTTP(S) URI of at most 2,048 octets, stored as `u=`),
`.time(long)`, `.deterministic(boolean)` (FIPS 204 deterministic signing, for test vectors), `.filename(String)` (routes
text formats such as `.html` and `.json`), `.existingSidecar(byte[])`, `.embed(boolean)`, `.warn(Consumer<String>)`
(receives `signFolder`'s warnings; by default they are printed to standard error as `warning: <message>`),
`.witnessPointers(List<String>)` and `.build()`. `SignOptions.defaults()` returns the defaults.

`witnessPointers` takes up to four `id:locator` hints. Each new record carries them as unsigned `wit=` fields.

### Inspecting

| Signature | Description |
|---|---|
| `String detectFormat(byte[] data[, String filename])` | Returns the binding identifier, or null. |
| `Extracted extractEmbedded(byte[] data[, String filename])` | Returns `Extracted(format, content, payload)`, where `payload` is null for an unsigned file. Returns null for an unsupported container and throws for a malformed block. |
| `byte[] stripEmbedded(byte[] data[, String filename])` | Returns the signed content `C`. Throws when the file has no embedded signature. |
| `Record parseRecord(String line)`, `parseRecord(byte[] line)` | Parses one record under the strict grammar and limits. The tail after `b=` holds up to 8 unsigned evidence fields `; name=value` (at most 4 `tst`, 4 `wit` and 1 `dns`); other names are kept in `Record.evidence()` and otherwise ignored. Throws `SdppUnsupportedException` for a future version or an unimplemented algorithm, and `SdppFormatException` for anything else that is malformed. |
| `List<String> parseSidecar(byte[] data)` | Splits a sidecar into record lines under strict framing: 1–16 printable-ASCII LF-terminated lines, at most 1 MiB. |

### Verifying

| Signature | Description |
|---|---|
| `List<OfflineResult> verifyOffline(byte[] data[, VerifyOptions o])` | Checks each record's digest and signature against the key it encloses, without network access. Throws `SdppFormatException` for malformed framing. |
| `Report verify(byte[] data[, VerifyOptions o])` | Runs the draft's full procedure: parse, policy, digest, signature, timestamps and key record (DNSSEC or three resolvers with witnesses enabled by default), including revocation. |
| `Answer lookupKey(String domain, String selector[, String resolver])` | Looks up the TXT record over DoH (RFC 8484, DO bit set). `state` is `secure`, `insecure` (proven unsigned delegation) or `indeterminate`. |
| `byte[] fetchHttpsKey(String domain, String selector, String ph)` | Fetches the raw HTTPS key file: HTTP 200 `application/json` (parameters allowed), at most 4096 octets, at most one allowed redirect. |
| `boolean redirectAllowed(String domain, String selector, String ph, int status, String location)` | True only for a 301, 302, 307 or 308 redirect between `<domain>` and `www.<domain>` for the same hash path. |
| `boolean isVerified(Report report)` | True when the report has at least one record and every record is verified. |

`VerifyOptions.builder()` has `.sidecar(byte[])`, `.filename(String)`, `.resolver(String)` (a `RESOLVERS` name),
`.tsaRoots(byte[] pem | String pemOrPublic | List<X509Certificate>)` (null skips timestamps; `"public"` uses
`PUBLIC_TSA_ROOTS_PEM`), `.algorithms(Collection<String>)` (local policy; a refused record is `Unable to verify` with
a reason containing `policy`), `.lookupTxt(Function<String,Answer>)`, `.fetchHttpsKey(VerifyOptions.HttpsFetcher)`
and `.build()`. The lookup uses a trusted validating resolver unless the caller supplies `lookupTxt`.
Publisher contact is off by default. Use `.fetchHttpsKey(Sdpp::fetchHttpsKey)` only with permission to share the
reader's IP address, key URL and time. The callback receives `(domain, selector, ph)`. A direct confirmation
cannot replace the three-resolver check or override a conflict.

If the selected resolver is unavailable, identical secure answers from other operators do not
replace it. The result is `Unable to verify` with a primary resolver outage reason, not disagreement.
For unsigned DNS, three independent operators must return the same key record. Key record witnesses
are then checked by default; they see the key URL, address and time, not the file or signature.
A matching capture in the latest matching run earns `Verified (DNS + public record)`, with a new-key
warning (`recent`) while the oldest match is less than 30 days old. Without a match the result remains
`Verified (DNS, 3 resolvers)` unless a requested HTTPS check is made.
The newest conflicting capture gives `Unable to verify`; live DNS revocation always wins. DNSSEC
skips witnesses. Internet Archive and Arquivo.pt supply raw copies; Perma.cc is link-only.
Each index request asks for the newest nine rows. At most eight distinct, valid, nonfuture timestamps
for HTTP 200 at the exact URL are replayed, newest first. `Witness.note()` reports truncation if the
index reaches nine rows, even before filtering. An index over 65,536 bytes is rejected in full.
Replay requests prefer identity encoding but also accept gzip up to 8,192 compressed bytes.
The decoded JSON must still fit in 4,096 bytes, including the required LF. Custom transports return decoded bytes.

Use `VerifyOptions.builder().witness(new Witness.Policy(List.of(), 1, 2592000, null))` to disable lookups. The default IDs are `ia`, `arquivo`, `perma`. Set the minimum to 2 for both readable archives. Use `lookupProvider` for independent test answers and the policy `Get` for recorded replies. Check `Result.publicRecord()`; sign with `SignOptions.Builder.witnessPointers`.
Up to four unsigned `wit=id:locator` fields fit within the eight-field evidence limit.
Unknown IDs are preserved but not contacted. The observation dates are not proof of signing time.
The synthetic `sdpp-witness-cases-03.json` fixture exercises this policy offline.

A key record with a retirement cutoff `na` authorizes a record only when a direct RFC 3161 token over its signature
passes with the configured `tsaRoots` and the token's upper bound (genTime plus accuracy) is at or before `na`. This
applies on every live authorization path. Otherwise the result is `Unable to verify`
with the reason `Key record retired at <YYYY-MM-DDTHH:MM:SSZ> (na=<na>); <why>`. `<why>` is one of:

- `trusted timestamp exceeds retirement cutoff`;
- `verification requires a trusted RFC 3161 timestamp before cutoff` (no TSA roots, or no passing token);
- `the RFC 3161 timestamp omits accuracy (unknown uncertainty)`.

An `na` with a leading zero, after 9999-12-31T23:59:59Z, or on a revocation makes the key record malformed.

### Timestamps (RFC 3161)

| Signature | Description |
|---|---|
| `byte[] timestampRequest(byte[] target[, TimestampOptions o])` | Builds a DER `TimeStampReq` with a SHA-512 imprint of the selected record's signature, or of its last token with `renew`. Checks the record's digest and signature first. Throws if the record already has four `tst` fields. |
| `byte[] fetchTimestamp(String url, byte[] request[, Duration timeout])` | POSTs the request to a TSA and returns the response, at most 131,072 octets. This is the only signing-side network call. |
| `byte[] timestampAttach(byte[] target, byte[] request, byte[] response, List<X509Certificate> tsaRoots[, TimestampOptions o])`, `timestampAttach(..., String tsaRoots, TimestampOptions o)` | Validates the response against the request and the TSA roots, then appends `; tst=` to the selected record. Throws, leaving the input unchanged, if the result breaks a limit or does not fit. |
| `TimestampProof verifyTimestamp(byte[] token, byte[] target, List<X509Certificate> \| String tsaRoots)` | Validates one token over `target` (the decoded signature, or the decoded preceding token for a renewal). |
| `List<X509Certificate> loadTsaRoots(byte[] \| String pem)` | Parses PEM trust roots and throws if there are none. |

`TimestampOptions.builder()` has `.record(int)`, `.record(String)` (a number or `last`), `.last()`, `.filename(String)`,
`.renew(boolean)` and `.build()`.

### Result types (records)

- `Report(binding, records, keyLookups, httpsLookups)`: `binding` is `detached` when a sidecar is given or the file is
  not a supported format. Otherwise it is the detected format, even when the file is unsigned (reason "No embedded
  signature found") or has a file-level failure.
- `Result(status, reason, domain, selector, algorithm, time, timeEvidence)`: a file-level failure is one result with
  null fields: `Invalid` for a malformed sidecar or block, `Unable to verify` for a signed file outside its profile.
- `TimeEvidence(status, tokens, trustedTime, authority, renewedTime, renewedAuthority, renewBefore, warnings, accuracyMs, proofs)`:
  `status` is `absent`, `not checked`, `untrusted` or `trusted`, and it is `trusted` when at least one direct token
  passes. `trustedTime` is the earliest passing direct token. `renewedTime` is the latest passing renewal.
  `renewBefore` is the earliest certificate `notAfter` in the latest passing token's path.
  `proofs` lists each accepted token in order: `token` (one-based), `renewal`, `time`, `authority`, `anchorSha256`
  (lowercase DER fingerprint), `trustSource` and `trustVersion`. Only `"public"` reports `built-in` and
  `PUBLIC_TSA_ROOTS_VERSION`; supplied roots report `user-supplied` and null.
- `OfflineResult(domain, selector, time, algorithm, valid, reason)`
- `Record(algorithm, domain, selector, publicKey, time, digest, signature, source, timestampTokens, unsigned,
  evidence)`: `evidence` lists every unsigned evidence field after `b=` as name/value pairs in wire order, including
  `tst`, `dns`, `wit` and unknown names.
- `Extracted(format, content, payload)`
- `SignResult(mode, format, file, sidecar)`
- `KeyLabel(domain, selector, encrypted)` and `KeyFile(domain, selector, key)`
- `Answer(txt, state)`
- `TimestampProof(time, authority, notAfter, anchorSha256, trustSource, trustVersion)`

### Exceptions

All library exceptions are unchecked and extend `SdppException`:

- `SdppFormatException`: malformed records, sidecars or blocks. Its subclasses are `SdppContainerException`
  and `SdppEmbedException`. The latter has a subclass `SdppProfileException` for signed files outside their profile.
- `SdppUnsupportedException`: a future version, or an algorithm this library does not implement. It carries the parsed
  record when there is one.
- `SdppDiscoveryException`, with the subclass `SdppRevokedException`.
- `SdppEvidenceException`: timestamp responses and tokens.

Invalid arguments throw `IllegalArgumentException`. These include a bad key or key file, a wrong passphrase, a bad
domain or selector, and unknown option values. I/O failures throw `UncheckedIOException`.

## Testing

```
mvn test                                                      # conformance, edge cases, timestamp attach
mvn test -Dtest=PythonInteropTest -Dsdpp.python=<python.exe>  # + interop with the Python 0.4.0-preview.10 library
mvn test -Dtest=LiveTest -Dsdpp.live=true                     # + live DNS/HTTPS check against sdpp.net
mvn test -Dsdpp.fixtures=<path to fixtures>                   # if fixtures/ isn't found by walking up
```

The default run uses no network. `LiveTest` and `PythonInteropTest` are reported as skipped unless enabled:

- `PythonInteropTest` runs with `-Dsdpp.python` or the environment variable `SDPP_PYTHON`. It also needs
  `python/sdpp/__init__.py` at version 0.4.0-preview.10 and an interpreter with that library's dependencies. With
  `SDPP_REQUIRE_FIXTURES=1` it fails instead of being skipped.
- `LiveTest` verifies `https://sdpp.net/examples/dispatch.txt` (selector `pq1`) and needs the published sdpp.net
  records.

`ConformanceTest` runs everything in the "Conformance" section of `API.md` over the shared fixtures:

- `sdpp-test-vectors-02.json`: keys from seeds and PEM files, fingerprints, DNS and HTTPS bodies, content hashes,
  signing inputs and signatures. Deterministic signing reproduces every record byte for byte. It also covers the key
  files that must load or be refused, and the version envelopes.
- `sdpp-keyfile-vectors-00.json`: labeled key files that must load with their domain, selector and key, or that
  `keyFileLabel` and `loadKeyFile` must both refuse with the listed error.
- `sdpp-negative-vectors-00.json`: every case through `verify` with the hooks, checking statuses, reasons and key
  lookups.
- `sdpp-dns-assurance-cases-02.json`: the key-record assurance table with lookup counts, and the `redirectAllowed`
  cases.
- `sdpp-timestamp-example-00.json`: a direct token and its renewal, a backdated renewal (ignored with a warning), and
  an ML-DSA-signed token (no trusted time).
- `sdpp-embedded-vectors-00.json`: all 16 bindings, including multi-segment JPEG and malformed blocks.

`EvidenceConformanceTest` runs `sdpp-evidence-vectors-00.json` for evidence framing, timestamp accuracy
and retirement cutoffs. `EvidenceTest` covers `witnessPointers` on every signing method,
the `notAfter` builders and the `na` cutoff on the DNS + HTTPS path.

`EdgeCaseTest` covers behavior the fixtures don't:

- key export formats
- provider selection
- option validation
- co-signatures
- folder signing
- source URIs
- NSEC3 hashing
- IDNA

`TimestampAttachTest` requests, attaches and renews tokens from a local test TSA, including one that signs with ML-DSA.

## Limitations and deviations

- Timestamp tokens signed with ML-DSA (RFC 9882) are not validated yet. They establish no trusted time and add the
  warning "unsupported token algorithm". Only the Go library supports them.
- Keys from a seed and deterministic signing rely on the `SUN` provider drawing exactly the 32 random octets FIPS 204
  specifies (`ξ`, `rnd`). The library fails loudly if it draws anything else.
- The whole expanded key of a `both` key is compared with the seed's. JDK 25.0.4 and later compare it in their RFC 9881
  parser. On earlier JDK 25 updates, the library compares it with the JDK's own expanded encoding of the key.
- `verifyOffline` throws `SdppFormatException` for malformed framing.
- IDNA uses the shared Unicode 15.0 repertoire with contextual joiner and domain-wide bidi checks.
- The HTTPS key fetch refuses non-global addresses using a table modelled on Python's `ipaddress.is_global`. It uses
  the JDK default trust store.
- dnsjava prints a harmless SLF4J "StaticLoggerBinder" warning unless an SLF4J binding is on the classpath.
- String passphrases are encoded as UTF-8.
- `Result` has no `keyNotAfter` field. It is optional in `API.md`; a retired key's `na` appears in the reason.
