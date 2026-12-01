# SDPP for Java

Java implementation of the Simple Domain Provenance Protocol (SDPP). It signs
files with Ed25519 keys published under a domain, and verifies them through
DNS-over-HTTPS (DNSSEC) or DNS + HTTPS key discovery. RFC 3161 timestamps are
optional. The library follows the cross-language API in `../API.md` and
produces output that is byte-for-byte identical to the Python reference
implementation.

- Coordinates: `net.sdpp:sdpp:0.1.0`
- License: BSD-3-Clause
- Runtime: Java 17 or newer
- Dependencies: BouncyCastle `bcprov-jdk18on` / `bcpkix-jdk18on` 1.79 and dnsjava 3.6.2

## Install

### Maven

```xml
<dependency>
  <groupId>net.sdpp</groupId>
  <artifactId>sdpp</artifactId>
  <version>0.1.0</version>
</dependency>
```

To build and install it into your local repository from this directory, run
`mvn install`.

### Downloaded jar

Put `sdpp-0.1.0.jar` on the classpath together with its runtime dependencies:

```
sdpp-0.1.0.jar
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

SigningKey key = Sdpp.generateKey();
Files.writeString(Path.of("sdpp.key"), Sdpp.exportPrivateKey(key, "correct horse"));

// Publish this TXT record at Sdpp.dnsName("example.com", "news"):
System.out.println(Sdpp.dnsTxtRecord(Sdpp.publicKey(key)));

// Sign a file with an embedded record (PNG, JPEG, PDF, MP4, DOCX, HTML, ...).
byte[] png = Files.readAllBytes(Path.of("photo.png"));
byte[] signed = Sdpp.signEmbedded(png, "example.com", "news", key);
Files.write(Path.of("photo.signed.png"), signed);

// Verify the file.
Report report = Sdpp.verify(signed);
for (Result r : report.records()) {
    System.out.println(r.status() + "  " + r.domain() + "  " + r.reason());
}
boolean ok = Sdpp.isVerified(report);
```

For formats that can't carry an embedded record, use `signFile`. It embeds
when it can and otherwise returns a detached `.sdpp` sidecar. Pass the
sidecar back through `VerifyOptions.builder().sidecar(bytes)`.

## API reference

Every method is a static method on `net.sdpp.Sdpp`. Byte data is `byte[]`.
Times are Unix seconds.

### Constants

| Name | Description |
|---|---|
| `String VERSION` | Library version, `"0.1.0"`. |
| `List<String> SUPPORTED_FORMATS` | The 16 embedded formats: png, jpeg, webp, gif, pdf, mov, mp4, webm, mp3, docx, xlsx, pptx, html, js, css, json. |
| `Map<String,String> RESOLVERS` | Named DoH resolvers (`cloudflare`, `google`, `quad9`) mapped to their URLs. |
| `String PUBLIC_TSA_ROOTS_PEM` | Bundled public RFC 3161 TSA trust roots (PEM). |
| `VERIFIED_DNSSEC`, `VERIFIED_DNS_HTTPS`, `INVALID`, `REVOKED`, `UNABLE_TO_VERIFY`, `UNSIGNED` | Exact status strings: `Verified (DNSSEC)`, `Verified (DNS + HTTPS)`, `Invalid`, `Revoked`, `Unable to verify`, `Unsigned`. |
| `List<String> STATUSES` | All six status strings. |
| `int PBKDF2_ITERATIONS` | PBKDF2 iteration count for encrypted key export (600000). |

### Keys

| Signature | Description |
|---|---|
| `SigningKey generateKey()` | Creates a new random Ed25519 signing key. |
| `SigningKey loadPrivateKey(byte[] pem)` | Loads an unencrypted PKCS#8 PEM Ed25519 key. |
| `SigningKey loadPrivateKey(byte[] pem, String passphrase)` | Loads a PEM key, decrypting PBES2 PKCS#8 with a UTF-8 passphrase. The passphrase is ignored when the key isn't encrypted. |
| `SigningKey loadPrivateKey(byte[] pem, byte[] passphrase)` | Same as above, with a raw passphrase. |
| `SigningKey loadPrivateKey(String pem, String passphrase)` | Same as above, with the PEM as text. `passphrase` may be null. |
| `String exportPrivateKey(SigningKey key)` | Exports an unencrypted PKCS#8 PEM. |
| `String exportPrivateKey(SigningKey key, String passphrase)` | Exports an encrypted PKCS#8 PEM (PBES2, PBKDF2-SHA256, AES-256-CBC). |
| `String exportPrivateKey(SigningKey key, byte[] passphrase)` | Same as above, with a raw passphrase. |
| `byte[] publicKey(SigningKey key)` | Returns the 32-byte raw Ed25519 public key. |
| `String dnsName(String domain, String selector)` | Returns the DNS owner name for the key's TXT record. |
| `String dnsTxtRecord(byte[] publicKey)` | Returns the TXT record value that publishes the key. |
| `String revocationTxtRecord()` | Returns the TXT record value that revokes a selector. |
| `String httpsKeyUrl(String domain, String selector)` | Returns the well-known HTTPS URL for the key file. |
| `String httpsKeyFile(byte[] publicKey)` | Returns the content of the HTTPS key file. |

`SigningKey` also has `fromSeed(byte[] 32)`, `seed()` and `publicKey()`.

### Signing

| Signature | Description |
|---|---|
| `byte[] signDetached(byte[] content, String domain, String selector, SigningKey key[, SignOptions o])` | Returns a detached sidecar. Records are appended when `o.existingSidecar` is set. |
| `byte[] signEmbedded(byte[] data, String domain, String selector, SigningKey key[, SignOptions o])` | Returns the file with an embedded record (co-signs when records already exist). Throws `SdppUnsupportedException` for unsupported formats. |
| `SignResult signFile(byte[] data, String domain, String selector, SigningKey key[, SignOptions o])` | Embeds when supported and `o.embed` is set, otherwise falls back to a detached sidecar. Returns `SignResult(mode, format, file, sidecar)`. |
| `List<Path> signFolder(Path folder, String domain, String selector, SigningKey key[, boolean embed])` | Recursively signs every file that lacks a current signature from domain/selector, like `sdpp sign-folder`. Embeds by default. Returns the written files. |

`SignOptions.builder()` has `.source(String)`, `.time(long)`,
`.filename(String)`, `.existingSidecar(byte[])`, `.embed(boolean)` and
`.build()`. `SignOptions.defaults()` returns the defaults.

### Inspecting

| Signature | Description |
|---|---|
| `String detectFormat(byte[] data[, String filename])` | Detects the embedded format name, or returns `null`. |
| `Extracted extractEmbedded(byte[] data[, String filename])` | Returns `Extracted(format, content, payload)`: the canonical content and the embedded SDPP payload. |
| `byte[] stripEmbedded(byte[] data[, String filename])` | Returns the file with its embedded SDPP payload removed. |
| `Record parseRecord(String line)` / `parseRecord(byte[] line)` | Parses one SDPP record line and validates it strictly. |
| `List<String> parseSidecar(byte[] data)` | Splits a sidecar into its record lines and validates them. |

### Verifying

| Signature | Description |
|---|---|
| `List<OfflineResult> verifyOffline(byte[] data[, VerifyOptions o])` | Checks signatures against the public keys in the records, without network access. |
| `Report verify(byte[] data[, VerifyOptions o])` | Full verification: discovers keys over DoH (DNSSEC) or DNS + HTTPS, checks revocation, and checks timestamps. |
| `Answer lookupKey(String domain, String selector[, String resolver])` | Looks up the key TXT record over DoH. Returns `Answer(txt, state)`, where `state` is `secure`, `insecure` or `indeterminate`. |
| `byte[] fetchHttpsKey(String domain, String selector)` | Fetches the publisher's HTTPS key file. Redirects are never followed and responses are size-limited. |
| `boolean isVerified(Report report)` | True when the report has at least one record and every record is verified. |
| `boolean strictVerify(byte[] publicKey, byte[] signature, byte[] message)` | Strict Ed25519 verification: canonical S, no small-order points, no non-canonical encodings. |

`VerifyOptions.builder()` has `.sidecar(byte[])`, `.filename(String)`,
`.resolver(String name or URL)`, `.tsaRoots(byte[] | String | List<X509Certificate>)`,
`.lookupTxt(Function<String,Answer>)`, `.fetchHttpsKey(BiFunction<String,String,byte[]>)`
and `.build()`. The last two inject discovery, for tests or custom transports.

### Timestamps (RFC 3161)

| Signature | Description |
|---|---|
| `byte[] timestampRequest(byte[] target[, TimestampOptions o])` | Builds a DER TimeStampReq over the selected record's signature. |
| `byte[] fetchTimestamp(String url, byte[] request[, Duration timeout])` | POSTs the request to a TSA and returns the response bytes. |
| `byte[] timestampAttach(byte[] target, byte[] request, byte[] response, List<X509Certificate> \| String tsaRoots[, TimestampOptions o])` | Validates the response and attaches the token to the selected record. |
| `TimestampProof verifyTimestamp(byte[] token, byte[] signature, List<X509Certificate> \| String tsaRoots)` | Validates a token against a signature and returns `TimestampProof(time, authority)`. |
| `List<X509Certificate> loadTsaRoots(byte[] pem)` / `loadTsaRoots(String pem)` | Parses PEM trust roots. |

`TimestampOptions.builder()` has `.record(int)`, `.record("last")`, `.last()`,
`.filename(String)` and `.build()`.

### Result types (records)

- `Report(binding, records, keyLookups, httpsLookups)`
- `Result(status, reason, domain, selector, time, timeEvidence)`
- `TimeEvidence(status, tokens, trustedTime, authority)`
- `OfflineResult(domain, selector, time, valid, reason)`
- `Record(domain, selector, publicKey, time, digest, signature, source, timestampTokens, unsigned)`
- `Extracted(format, content, payload)`
- `SignResult(mode, format, file, sidecar)`
- `Answer(txt, state)`
- `TimestampProof(time, authority)`

### Exceptions

All library exceptions are unchecked and extend `SdppException`:

- `SdppFormatException`, with subclasses `SdppEmbedException`, `SdppProfileException` and `SdppContainerException`
- `SdppUnsupportedException`
- `SdppDiscoveryException`, with subclass `SdppRevokedException`
- `SdppEvidenceException`

Invalid arguments, such as a bad key, wrong passphrase, bad domain or bad
selector, throw `IllegalArgumentException`, matching Python's `ValueError`.
I/O failures throw `UncheckedIOException`.

## Testing

```
mvn test                                              # conformance, edge cases, timestamp attach
mvn test -Dsdpp.python=path\to\python.exe             # + Python interop (needs PYTHONPATH with sdpp)
mvn test -Dsdpp.live=true                             # + live DNS/HTTPS check against sdpp.net
mvn test -Dsdpp.fixtures=path\to\fixtures             # if fixtures/ isn't found by walking up
```

The tests cover all seven conformance items in `API.md`:

- key vectors and strict Ed25519
- envelopes and negatives
- DNS assurance
- timestamps
- all 16 embedded formats, including tamper detection
- sign-file fallback and folder signing
- interop with the Python reference in both directions (identical bytes)
- the live check

## Limitations and deviations

- dnsjava prints a harmless SLF4J "StaticLoggerBinder" warning unless an SLF4J binding is on the classpath.
- IDNA is implemented with JDK Unicode data, which approximates the Python `idna` package tables. CONTEXTJ code points are always rejected.
- CMS checks on timestamp tokens (signing time, weak algorithms) are ported to BouncyCastle and approximate pyHanko's validator.
- Public-address checks for the HTTPS key host approximate Python's `ipaddress.is_global`.
- `fetchHttpsKey` uses the JDK default trust store.
- Some exception messages, including those for wrapped lower-level errors and for unsupported key types, differ in wording from Python. Exception categories and verification statuses and reasons match.
- String passphrases are encoded as UTF-8.
