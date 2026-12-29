# sdpp (Rust)

**Preview:** This version supports key record witnesses and three-resolver agreement.

This is the Rust implementation of the **Simple Domain Provenance Protocol** (SDPP) library API, version 0.4.0-preview.10
(`libraries/API.md`). It implements the protocol defined in `draft-lavista-sdpp-06` (`public/drafts/`).

You sign files offline with a post-quantum **ML-DSA** key (FIPS 204). The default algorithm is `mldsa87`; `mldsa65`
is also supported. Every hash is SHA-512. Verifiers check each signature against the key record published at
`<selector>._sdpp.<domain>`. DNSSEC authenticates a key directly. For a proven unsigned delegation
three independent DNS operators must agree; the default verifier then checks key record witnesses.

Signatures can be embedded in 16 formats: png, jpeg, webp, gif, pdf, mov, mp4, webm, mp3, docx, xlsx, pptx,
html, js, css and json. Any other file gets a detached `.sdpp` sidecar.

Signing uses pure ML-DSA with an empty context. It is hedged (randomized) by default. With the `deterministic`
option, records are byte-identical to the Go reference library, which generates the shared conformance fixtures.

The crate is pure Rust and needs no C compiler. It uses these crates:

- RustCrypto `ml-dsa`, pinned to `=0.1.2`.
- `sha2`.
- `aes`, `cbc` and `pbkdf2` for encrypted keys.
- `rsa` and `p256`/`p384`/`p521` for classical RFC 3161 tokens.
- `ureq` with `rustls`.

DER, CMS/X.509 and DNS wire parsing are written by hand.

## Install

```toml
[dependencies]
sdpp = { git = "https://github.com/jlavista/SDPP", package = "sdpp" }
```

**Minimum supported Rust version: 1.87** (`rust-version`).

- The minimum comes from `ml-dsa` 0.1.2 and its dependencies `module-lattice` 0.2.4 and `ctutils` 0.4.8.
- The committed `Cargo.lock` builds and passes every test with Rust 1.87.0 (`cargo +1.87.0 test --locked`) and with
  current stable (1.100, `x86_64-pc-windows-gnu`).
- The crate uses Cargo's MSRV-aware resolver (`resolver = "3"`), so `cargo update` keeps the lock file buildable on
  1.87.
- An application that builds with Rust 1.87 should use the same resolver (the default for edition 2024).
  Otherwise Cargo may pick the newest `icu_*` crates (pulled in by `idna`), which need Rust 1.88.

`ml-dsa` is pinned to an exact version because it is pre-1.0. Upgrading it is a deliberate change that must pass the
conformance fixtures again.

## Quick start

```rust
use sdpp::{SignOptions, VerifyOptions};

fn main() -> sdpp::Result<()> {
    // One-time setup: create an ML-DSA-87 key, store it encrypted in a key file that names its domain and selector,
    // and publish its key record.
    let key = sdpp::generate_key(None)?; // Some("mldsa65") for smaller signatures
    std::fs::write("sdpp-key.pem", sdpp::export_private_key(&key, "example.com", "s1", Some("passphrase"))?)?;
    let public = sdpp::public_key(&key);
    println!("{} TXT \"{}\"", sdpp::dns_name("example.com", "s1")?, sdpp::dns_txt_record(&public, None)?);
    // Serve as application/json and, for unsigned DNS, confirm a matching witness capture.
    let ph = sdpp::key_fingerprint(&public)?;
    let url = sdpp::https_key_url("example.com", "s1", &ph)?;
    print!("{url}\n{}", sdpp::https_key_file(&public, "example.com", "s1", None)?);

    // Load the key file and sign as the domain and selector it names. The signature is embedded when the format
    // supports it.
    let file = sdpp::load_key_file(&std::fs::read("sdpp-key.pem")?, Some("passphrase"))?;
    let data = std::fs::read("photo.png")?;
    let options = SignOptions { filename: Some("photo.png".into()), ..Default::default() };
    let signed = sdpp::sign_file(&data, &file.domain, &file.selector, &file.key, &options)?;
    std::fs::write("photo.png", &signed.file)?;
    if let Some(sidecar) = &signed.sidecar {
        std::fs::write("photo.png.sdpp", sidecar)?; // detached fallback
    }

    // Verify using a trusted validating DoH resolver. No publisher contact by default.
    let report = sdpp::verify(&std::fs::read("photo.png")?, &VerifyOptions::default())?;
    for record in &report.records {
        println!("{} [{}]: {}", record.status, record.algorithm.as_deref().unwrap_or("?"), record.reason);
    }
    assert!(sdpp::is_verified(&report));
    Ok(())
}
```

The DNS key record looks like `v=SDPP1; a=mldsa87; ph=<Base64 SHA-512 of the public key>`. It is 111 characters,
so it fits in one TXT string. The full public key is carried in every signature record (`p=`).

To revoke a selector, publish `sdpp::revocation_txt_record(Some("mldsa87"))?`, which gives `v=SDPP1; a=mldsa87; ph=`.
DNS revokes immediately on a classified answer. Use `https_record_file` with the **saved original fingerprint**
to label the revocation for the original URL and request new captures. Never derive a filename from empty `ph=`.

To retire a key without revoking it, republish its record with a cutoff:
`sdpp::dns_txt_record(&public, Some(not_after))?` appends `; na=<not_after>` (Unix seconds). Supply the same cutoff
to `https_key_file`; the filename does not change. After that, a signature
verifies only if it has a trusted RFC 3161 timestamp that places it at or before the cutoff.

Before you co-sign a file you received from someone else, you can remove its existing records with
`sdpp::strip_embedded`. To verify a detached file, pass its `.sdpp` sidecar in `VerifyOptions::sidecar`.

## API reference

Every fallible function returns `sdpp::Result<T>` (`Result<T, sdpp::Error>`). Names follow `libraries/API.md` in
`snake_case`.

### Constants

| Name | Description |
|---|---|
| `VERSION: &str` | Library API version (`"0.4.0-preview.10"`). |
| `ALGORITHMS: [&str; 2]` | `["mldsa87", "mldsa65"]`, default first. |
| `DEFAULT_ALGORITHM: &str` | `"mldsa87"`. |
| `SUPPORTED_FORMATS: [&str; 16]` | Embedded binding identifiers, in routing order. |
| `RESOLVERS: [(&str, &str); 4]` | Built-in DoH resolvers as (name, URL): `cloudflare`, `google`, `quad9`, `dnssb`. |
| `DEFAULT_TSA_URLS: [&str; 2]` | `http://timestamp.digicert.com`, then `https://timestamp.sectigo.com`. This is a tool default; the protocol names no TSA. |
| `PUBLIC_TSA_ROOTS_PEM: &str` | Built-in public RFC 3161 TSA roots: 16 certificates, including DigiCert Trusted Root G4 and USERTrust RSA. |
| `DNSSEC_ROOT_DS` | IANA root DS tuples `(SHA-256 digest, valid_from, valid_until)` in Unix seconds, including expired anchors. For archival tools; `verify` does not validate saved DNSSEC chains. |
| `MAX_SIGNED_PART`, `MAX_RECORD_LINE`, `MAX_TIMESTAMPS`, `MAX_RECORDS`, `MAX_SDPP_DATA`, `MAX_SOURCE_URI`, `MAX_LOOKUPS`, `MAX_HTTPS_KEY_FILE`, `MAX_PUBLIC_KEY_FILE` | The draft's limits, as `usize`: 65,536, 131,072, 4, 16, 1,048,576, 2,048, 16, 4,096 and 4,096. |
| `MAX_EVIDENCE_FIELDS: usize` | 8: the most unsigned evidence fields after `b` in one record (`tst`, `dns`, `wit` and unknown names together). |
| `MAX_KEY_FILE: usize` | 16,384: the largest private key file, in octets, that `key_file_label` and `load_key_file` read. |
| `PBKDF2_ITERATIONS: u32` | 600,000. These are the PBKDF2-HMAC-SHA256 iterations used by `export_private_key`. |
| `VERIFIED_DNSSEC`, `VERIFIED_DNS`, `VERIFIED_PUBLIC_RECORD`, `VERIFIED_DNS_HTTPS`, `INVALID`, `REVOKED`, `UNABLE_TO_VERIFY`, `UNSIGNED` | The exact status strings. |
| `STATUSES: [&str; 8]` | All eight status strings. |

### Keys and publication

| Function | Description |
|---|---|
| `generate_key(algorithm: Option<&str>) -> Result<PrivateKey>` | Creates a new key from operating-system randomness. `None` means `mldsa87`; an unknown name is an error. |
| `key_file_label(data: &[u8]) -> Result<KeyLabel>` | Returns the domain and selector a private key file names, and whether its key is encrypted. It needs no passphrase and does not decode the key. See "Key files" below. |
| `load_key_file(data: &[u8], passphrase: Option<&str>) -> Result<KeyFile>` | Checks the file like `key_file_label`, then loads its key like `load_private_key`. A label error comes before a missing passphrase. A passphrase is ignored for an unencrypted key. |
| `load_private_key(data: &[u8], passphrase: Option<&str>) -> Result<PrivateKey>` | Loads a bare PEM key in one of two forms (see the notes below the table). It ignores a key file's label; use `load_key_file` to learn which domain and selector the key signs for. |
| `export_private_key(key: &PrivateKey, domain: &str, selector: &str, passphrase: Option<&str>) -> Result<String>` | Writes the key file for `load_key_file`: the `SDPP-Domain` and `SDPP-Selector` lines, an empty line and seed-only PKCS#8 PEM. With a passphrase the key is an `ENCRYPTED PRIVATE KEY`; see the notes below. The domain and selector are checked like `dns_name` (`Error::Format`). |
| `key_algorithm(key: impl Into<KeyRef>) -> Result<&'static str>` | Returns `mldsa87` or `mldsa65` for a `&PrivateKey`, or for a raw public key (`&[u8]` or `&Vec<u8>`) by its length. |
| `public_key(key: &PrivateKey) -> Vec<u8>` | Returns the raw ML-DSA public key (2592 octets for `mldsa87`, 1952 for `mldsa65`). |
| `key_fingerprint(public: &[u8]) -> Result<String>` | Returns `Base64(SHA-512(public))`, which is the `ph` value (88 characters). |
| `dns_name(domain: &str, selector: &str) -> Result<String>` | Returns the owner name `<selector>._sdpp.<domain>`. Names are validated like record parsing does. |
| `dns_txt_record(public: &[u8], not_after: Option<u64>) -> Result<String>` | Returns `v=SDPP1; a=<algorithm>; ph=<fingerprint>`, plus `; na=<not_after>` when a retirement cutoff is given. The cutoff is Unix seconds from 0 to 253402300799; any other value is `Error::InvalidArgument`. |
| `revocation_txt_record(algorithm: Option<&str>) -> Result<String>` | Returns `v=SDPP1; a=<algorithm>; ph=`. The default algorithm is `mldsa87`. |
| `key_file_stem(ph: &str) -> Result<String>` | Decodes the canonical full fingerprint and encodes its first 100 bits as five groups of four lowercase RFC 4648 Base32 symbols separated by hyphens. |
| `https_key_url(domain: &str, selector: &str, ph: &str) -> Result<String>` | Returns `https://<domain>/.well-known/sdpp/<hash-stem>.json`. |
| `https_key_file(public: &[u8], domain: &str, selector: &str, not_after: Option<u64>) -> Result<String>` | Canonical publisher JSON with the key, full digest, optional cutoff and one LF. |
| `https_record_file(domain: &str, selector: &str, ph: &str, dns_line: &str) -> Result<String>` | Converts a DNS revocation to JSON for the saved original fingerprint. Active DNS records lack the public key: use `https_key_file` instead. |
| `public_key_url(domain: &str, selector: &str, ph: &str) -> Result<String>` | Alias of `https_key_url`. |
| `public_key_file(public: &[u8], domain: &str, selector: &str) -> Result<String>` | Alias of `https_key_file` without a cutoff; there is no separate download. |
| `inspect_key_file(body: &[u8]) -> Result<KeyFileInfo>` | Parses saved publisher JSON by content, without a filename or network. `Ok` means internally consistent, not authorized. |
| `validate_key_file(body: &[u8], domain: &str, selector: &str, algorithm: &str, ph: &str, filename: &str) -> Result<KeyFileInfo>` | Also compares the original identity, full fingerprint, algorithm and requested publisher basename. |
| `check_key_publications(files) -> Result<()>` | Pass existing and proposed file bodies together as an iterator of byte slices before writing. Rejects conflicting owners, hashes, algorithms or cutoffs at one domain and stem. |

Use the same canonical values as signing: lowercase ASCII domain (including subdomains and canonical IDNA
A-labels), no trailing dot, and the configured DNS selector. `key_fingerprint` hashes the raw FIPS 204
`pkEncode` bytes exactly once: 32-byte `ρ` followed by packed `t1`, 1,952 bytes total for `mldsa65`, 2,592 for
`mldsa87`. It excludes labels, PEM, encodings and filenames. The full SHA-512 digest uses standard padded
Base64. Never hash the Base64 string or use the short stem to decide whether a key matches.

For the `mldsa87-detached` test key, DNS uses `key1._sdpp.example.org`. The file at
`https://example.org/.well-known/sdpp/gh7q-lenc-mzts-7hep-z4d3.json` has this shape before the LF
(replace the placeholders with standard padded Base64 of the raw key and its full digest):

```json
{"v":"SDPP1","d":"example.org","s":"key1","a":"mldsa87","p":"BASE64","ph":"BASE64"}
```

Serve the file directly without redirects. For retirement, append `,"na":SECONDS` before `}` with the
same integer as DNS. All paths require ASCII, exact member order and exactly one LF (4096 bytes total
maximum), with no other whitespace, escapes, BOM or extra members. Do not reformat or embed a signature
in the publisher file.

`inspect_key_file(&std::fs::read("download.json")?)?` recovers `domain`, `selector`, `algorithm`, `ph`,
`not_after`, `filename`, `url` and the active `public_key`. A revocation (`"ph":""` with no `p` or `na`) retains its
domain, selector and algorithm but returns empty strings for `ph`, `filename` and `url`. It cannot pass
active-key validation. Inspection does not check live revocation or prove ownership. Never reuse a selector.
The same key has the same stem across domains, but each domain needs its own labeled contents. Do not
silently replace an existing file: two selectors for the same key on one domain would share one URL.

`load_private_key` accepts these forms:

- PEM `PRIVATE KEY`: RFC 9881 PKCS#8 for ML-DSA-65 or ML-DSA-87.
  - The `seed` form is accepted.
  - The `both` form is accepted only if its expanded key equals the key expanded from the seed.
  - The expanded-only form is refused.
- PEM `ENCRYPTED PRIVATE KEY`: PBES2 with PBKDF2 (HMAC-SHA256 or HMAC-SHA1) and AES-128/192/256-CBC.

`export_private_key` with a passphrase uses PBES2 with PBKDF2-HMAC-SHA256 (600,000 iterations and a random 16-byte
salt) and AES-256-CBC (a random 16-byte IV). An empty passphrase is an error.

`PrivateKey` provides `from_seed(algorithm: &str, seed: &[u8; 32])`, `algorithm()`, `seed()` and `public_key()`.

#### Key files

A private key file names the domain and selector its key signs for. The whole file, at most 16,384 octets
(`MAX_KEY_FILE`), is exactly:

```text
SDPP-Domain: example.com
SDPP-Selector: s1

-----BEGIN ENCRYPTED PRIVATE KEY-----
...
-----END ENCRYPTED PRIVATE KEY-----
```

- The two fields come first, in this order, with one space after the colon, then one empty line and one PEM block:
  `PRIVATE KEY` or `ENCRYPTED PRIVATE KEY`.
- Lines end in LF or CRLF. Only line ends may follow the block.
- The domain and selector must pass the checks of `dns_name`. They are never repaired.
- Anything else is `Error::Key`: other lines, a byte order mark, extra spaces, a second block or a label below the key.
  The message says which part is wrong.

`key_file_label` returns `KeyLabel { domain, selector, encrypted }`; `load_key_file` returns
`KeyFile { domain, selector, key }`. Sign with `sign_file(&data, &file.domain, &file.selector, &file.key, &options)`.
The label is not authenticated: only the published key record proves that a key belongs to a domain and selector.

### Signing

Signing never uses the network.

| Function | Description |
|---|---|
| `sign_detached(content: &[u8], domain: &str, selector: &str, key: &PrivateKey, options: &SignOptions) -> Result<Vec<u8>>` | Returns sidecar bytes: one record line plus LF over SHA-512 of `content`. The record is appended to `options.existing_sidecar` if one is given (co-signature). It is an error if the result would exceed 16 records or 1,048,576 octets. |
| `sign_embedded(data: &[u8], domain: &str, selector: &str, key: &PrivateKey, options: &SignOptions) -> Result<Vec<u8>>` | Returns the file with a record embedded. Existing records are kept, so this co-signs. See the notes below the table. |
| `sign_file(data: &[u8], domain: &str, selector: &str, key: &PrivateKey, options: &SignOptions) -> Result<SignResult>` | Embeds when enabled for the format. Signs detached when the file is not a supported format, is outside a profile, or the payload does not fit. |
| `sign_folder(folder: impl AsRef<Path>, domain: &str, selector: &str, key: &PrivateKey, options: &SignOptions) -> Result<Vec<PathBuf>>` | Signs every file in the folder tree that lacks a current record for this domain and selector. Returns the paths it wrote (signed files and sidecars). See the notes below the table. |

`sign_embedded` behaves as follows:

- A JPEG payload that is larger than one APP15 segment is split across consecutive segments.
- An Office file (docx, xlsx or pptx) holds at most 65,535 octets of payload in its ZIP comment, which is six
  `mldsa87` records.
- If the format is unsupported, the file is outside its strict profile, or the payload does not fit, it returns an
  error. The input is never partially modified.

`sign_folder` behaves as follows:

- It handles files in path order (case-insensitive on Windows) and skips every name that starts with `.` and every
  `.sdpp` file.
- Each supported sidecar or embedded record is independently checked. Valid co-signatures are retained.
- A file whose embedded block already holds a record for this domain and selector is skipped.
- When embedding is enabled for the format, a file with a usable block gets the record embedded, and its sidecar, if any, is deleted.
  This does not happen when the sidecar holds another signer's current record, because embedding would change the
  file and invalidate that record.
- Otherwise the record is appended to `<file>.sdpp`, unless the sidecar already holds a record for this domain and
  selector.
- With `embed`, a warning says why a supported file got a sidecar. It is given only when a sidecar is written, so a
  second run is silent.

`SignOptions` has these fields:

- `source: Option<String>`: an absolute HTTP(S) URI of at most 2,048 octets, stored as `u=`.
- `time: Option<u64>`: the signing time in Unix seconds. The default is now.
- `deterministic: bool`: FIPS 204 deterministic signing, for test vectors. The default is `false`, which signs hedged.
- `filename: Option<String>`: routes the text formats (`.html`, `.js`, `.css`, `.json`).
- `embed: bool`: defaults to `true`. Set to `false` to disable embedding in `sign_file` and `sign_folder`.
- `embed_text: bool`: defaults to `false`. Set to `true` alongside `embed` to embed JavaScript, CSS and JSON.
- `existing_sidecar: Option<Vec<u8>>`: used by `sign_detached`.
- `warn: Option<Arc<dyn Fn(&str) + Send + Sync>>`: receives the warnings of `sign_folder`. The default, `None`, writes
  `warning: ...` lines to standard error.
- `witness_pointers: Vec<String>`: up to four unsigned `id:locator` hints appended to each new record as `wit=`.

`SignResult` has these fields:

- `mode: SignMode`: `Embedded` or `Detached`, with `as_str()`.
- `format: Option<String>`: the binding, when embedded.
- `file: Vec<u8>`: the signed copy, or the unchanged original.
- `sidecar: Option<Vec<u8>>`: the sidecar bytes, when detached.

### Inspecting

| Function | Description |
|---|---|
| `detect_format(data: &[u8], filename: Option<&str>) -> Option<String>` | Returns the embedded binding for the bytes, or `None`. |
| `extract_embedded(data: &[u8], filename: Option<&str>) -> Result<Option<Extracted>>` | Returns `Extracted { format, content, payload }`: `C` (the exact signed bytes) plus the record lines, if any. |
| `strip_embedded(data: &[u8], filename: Option<&str>) -> Result<Vec<u8>>` | Returns `C`, the file without its SDPP block. It is an error if no embedded signature is present. |
| `parse_record(line: &str) -> Result<Record>` | Parses one record line with the strict version 1 grammar and limits. `p` and `b` must decode to the exact lengths for the algorithm. A future version, or a well-formed record with an unknown algorithm, returns `Error::Unsupported` (distinct from `Error::Format`). |
| `parse_sidecar(data: &[u8]) -> Result<Vec<String>>` | Splits a sidecar into record lines with strict framing: 1–16 printable-ASCII lines, each ending in LF. |

`Record` has these fields:

- `algorithm`
- `domain`
- `selector`
- `public_key`
- `time`
- `digest`: 64 octets.
- `signature`
- `source`: the decoded `u`.
- `timestamp_tokens`: Base64 `tst` values.
- `unsigned`: the record through `; b=`.
- `evidence: Vec<(String, String)>`: every unsigned evidence field after `b`, as `(name, value)` in wire order. This
  includes `tst`, `dns`, `wit` and unknown names. The tail holds at most 8 fields, with at most 4 `tst`, 4 `wit` and one `dns`,
  and no field may use the name of a signed field.

### Verifying

| Function | Description |
|---|---|
| `verify(data: &[u8], options: &VerifyOptions) -> Result<Report>` | Runs the draft's full verification procedure on every record. It returns an error only for invalid options; every verification failure is a status. |
| `verify_offline(data: &[u8], sidecar: Option<&[u8]>, filename: Option<&str>) -> Result<Vec<OfflineResult>>` | Checks the digest and the ML-DSA signature against the enclosed key only, without network access. This is not provenance. |
| `lookup_key(domain: &str, selector: &str, resolver: &str) -> Result<Answer>` | Looks up the TXT record over DNS-over-HTTPS (RFC 8484, DO bit set). Returns the answer with its DNSSEC state (`Secure`, `Insecure` or `Indeterminate`). |
| `fetch_https_key(domain: &str, selector: &str, ph: &str) -> Result<Vec<u8>>` | Fetches the JSON and checks the original domain, selector and full fingerprint. |
| `lookup_https_key(domain: &str, selector: &str, algorithm: Option<&str>, ph: &str) -> Result<KeyFileInfo>` | Independent JSON inspection, checking the labels and optional algorithm. Check `info.revoked()` before using the metadata. Does not authorize a key. |
| `redirect_allowed(domain: &str, selector: &str, ph: &str, status: u16, location: &str) -> bool` | Applies the single-redirect rule between `<domain>` and `www.<domain>` at the same hash path. |
| `is_verified(report: &Report) -> bool` | Returns true when there is at least one record and every record is Verified. |

`fetch_https_key` uses HTTPS only. The response must be HTTP 200 `application/json` (parameters allowed), at most 4096 octets.
It follows at most one permitted redirect. The body must name the original publisher, not the redirect host.
`verify` checks the key, algorithm, full digest and retirement cutoff against the signed document and DNS.

For an explicit historical lookup or when SDPP DNS is unavailable, compute `ph` with
`key_fingerprint(&record.public_key)?` and use `lookup_https_key(&record.domain, &record.selector,
Some(&record.algorithm), &ph)?` with permission to contact the publisher. An active file must match the
full digest. A correctly labeled `"ph":""` at that URL
returns `info.revoked() == true` with empty `ph`, `filename` and `url`: an unverified marker, not an
active key or an authenticated revocation. If only the domain and selector
are known, obtain the current fingerprint from DNS first. A surviving file cannot establish past authorization.
`verify` does not fall back to publisher contact on DNS failure, mismatch or revocation.

A key record with a retirement cutoff (`na`) is checked on every path. The record verifies
only if a direct timestamp token passes and its time plus accuracy is at or before `na`. This needs `tsa_roots`.
Otherwise the record is `Unable to verify`, with a reason like
`Key record retired at 2026-01-01T00:00:00Z (na=1767225600); trusted timestamp exceeds retirement cutoff`.

`VerifyOptions` has these fields:

- `sidecar: Option<Vec<u8>>`
- `filename: Option<String>`
- `resolver: String`: the default is `cloudflare`.
- `tsa_roots: Option<TsaTrust>`: `None` skips timestamps, which gives the time status `not checked`.
- `algorithms: Option<Vec<String>>`: a local policy. A record it refuses is `Unable to verify`, with a reason that
  contains `policy`, and causes no lookup.
- `lookup_txt: Option<Box<dyn Fn(&str) -> Result<Answer>>>`: a test hook that replaces network access. It receives the
  owner name without a trailing dot. If it returns `Err`, discovery fails.
- `fetch_https_key`: off by default. Set `Some(Box::new(sdpp::fetch_https_key))` only with permission to share
  the reader's IP address, key path and time with the publisher, or supply a callback taking `(domain, selector, ph)`.
  An error fails discovery.

If the selected resolver is unavailable, identical secure answers from other operators do not
replace it. The result is `Unable to verify` with a primary resolver outage reason, not disagreement.
For unsigned DNS, three independent operators must return the same key record. Key record witnesses
are then checked by default; they see the key URL, address and time, not the file or signature.
A matching capture in the latest matching run earns `Verified (DNS + public record)`, with a new-key
warning (`recent`) while the oldest match is less than 30 days old. Without a match the result remains
`Verified (DNS, 3 resolvers)` unless a requested HTTPS check is made.
Only a well-formed HTTP 200 `application/json` capture at the exact requested URL counts. A different record there, including
a different cutoff, revocation or well-formed unknown algorithm, is a conflict. Malformed captures and legacy
files do not count. The newest conflicting capture gives
`Unable to verify`; live DNS revocation always wins. DNSSEC
skips witnesses. Internet Archive and Arquivo.pt supply raw copies; Perma.cc is link-only.
Each index request asks for the newest nine rows. At most eight distinct, valid, nonfuture timestamps
for HTTP 200 at the exact URL are replayed, newest first. `Witness.note` reports truncation if the
index reaches nine rows, even before filtering. An index over 65,536 bytes is rejected in full.
Replay requests prefer identity encoding but also accept gzip up to 8,192 compressed bytes.
The decoded JSON must still fit in 4,096 bytes, including the required LF. Custom transports return decoded bytes.

Use `VerifyOptions.witness` (`WitnessPolicy`) to choose `ids`, `min_witnesses` (1 or 2) and `threshold` (the `recent` warning age in seconds). Clear `ids` to disable all services. Use `lookup_provider` for independent test answers and `get` for recorded replies. Read `RecordResult.public_record`; use `witness_pointers` when signing.
Up to four unsigned `wit=id:locator` fields fit within the eight-field evidence limit.
Unknown IDs are preserved but not contacted. The observation dates are not proof of signing time.
The synthetic `sdpp-witness-cases-03.json` fixture exercises this policy offline.

A file looks up at most 16 distinct owner names. Duplicate names are looked up once.

`Report` has these fields:

- `binding`: `detached` when a sidecar is given or the file is not a supported format. Otherwise it is the file's
  format, also when the file has no embedded signature, its block is malformed (`Invalid`), or it is a signed file
  outside the profile (`Unable to verify`). An unsigned file gives one `Unsigned` result, with the reason
  "No embedded signature found" for a supported format and "No detached signature supplied" otherwise.
- `records: Vec<RecordResult>`
- `key_lookups`
- `https_lookups`

`RecordResult` has these fields:

- `status: Status`: it has `as_str()`, `is_verified()` and `Display`, which give the exact strings.
- `reason`
- `domain`
- `selector`
- `algorithm`: `None` when the line cannot be parsed.
- `time`: the publisher's `t`.
- `time_evidence: Option<TimeEvidence>`
- `key_not_after: Option<u64>`: the `na` of the key record, when the lookup found a well-formed record that has one.

`TimeEvidence` has these fields:

- `status: TimeStatus`: `absent`, `not checked`, `untrusted` or `trusted`.
- `tokens`
- `proofs`: accepted tokens in order, with one-based `token`, `renewal`, `time`, `authority`, `anchor_sha256`
  (lowercase DER fingerprint), `trust_source` and `trust_version`. `TsaTrust::Public` reports `built-in` and
  `Some(PUBLIC_TSA_ROOTS_VERSION)`; caller-supplied roots report `user-supplied` and `None`.
- `trusted_time`: the original time, from the earliest passing direct token.
- `authority`
- `renewed_time`: from the latest passing renewal.
- `renewed_authority`
- `renew_before`: the earliest certificate `notAfter` in the path of the latest passing token. This is advisory.
- `warnings`: for example, a renewal earlier than its target, which is ignored.

`OfflineResult` has these fields:

- `domain`
- `selector`
- `algorithm`
- `time`
- `valid`
- `reason`

### RFC 3161 timestamps

Imprints are SHA-512. A **direct** token covers the decoded `b`. A **renewal** covers the decoded preceding `tst`.
A record holds at most four tokens.

| Function | Description |
|---|---|
| `timestamp_request(target: &[u8], options: &TimestampOptions) -> Result<Vec<u8>>` | Builds a DER TimeStampReq for the selected record of a sidecar or embedded-signature file, after checking that record's digest and signature. See the notes below the table. |
| `fetch_timestamp(url: &str, request: &[u8], timeout: Option<Duration>) -> Result<Vec<u8>>` | POSTs the request to an `http(s)` TSA, without redirects (default timeout 30 s), and returns the response. |
| `timestamp_attach(target: &[u8], request: &[u8], response: &[u8], tsa_roots: &TsaTrust, options: &TimestampOptions) -> Result<Vec<u8>>` | Checks the response against the request and validates the token. Then it appends `; tst=` to the record and rewrites the sidecar or embedded block. Nothing is returned if a limit would break. |
| `verify_timestamp(token: &[u8], target: &[u8], tsa_roots: &TsaTrust) -> Result<TimestampProof>` | Validates one token whose imprint is SHA-512 of `target`. Returns `TimestampProof { time, authority, not_after, anchor_sha256, trust_source, trust_version }`. |
| `load_tsa_roots(pem: &[u8]) -> Result<TsaRoots>` | Parses trusted TSA root certificates from PEM. |

The `timestamp_request` request has these properties:

- The imprint is SHA-512 of the decoded signature. With `renew`, it is SHA-512 of the record's last token.
- It includes a 128-bit random nonce.
- `certReq` is set.

The TSA URLs in `DEFAULT_TSA_URLS` are the tool defaults.

`TsaTrust` is one of three values:

- `Public`: the built-in bundle.
- `Pem(Vec<u8>)`
- `Roots(TsaRoots)`

`TimestampOptions { record, filename, renew }` takes `RecordSelector::Number(n)` or `Last` for `record`. Numbers start
at 1, and the default is 1. `renew` (default `false`) timestamps the record's last token instead of its signature.

### Errors

`Error` has these variants:

- `Format`: a malformed record or framing.
- `Unsupported`: a future version or an unknown algorithm.
- `Embed`
- `UnsupportedContainer`
- `UnsupportedProfile`
- `Discovery`
- `DomainMismatch`, `SelectorMismatch`, `KeyAlgorithmMismatch`, `KeyHashMismatch`, `KeyFilenameMismatch`:
  distinct discovery errors for a well-formed publisher file that differs from independent expectations.
- `Revoked`
- `Evidence`: unusable RFC 3161 evidence.
- `Key`: a private key or key file that cannot be loaded.
- `InvalidArgument`
- `Network`
- `Io`

`Error::is_format()` is true for format-class errors, including the embed, container and profile errors.

## Tests

```sh
cargo test                                   # unit, API, conformance and evidence tests; no network
SDPP_GO=go SDPP_PYTHON=python cargo test --test conformance -- --test-threads=1   # + interoperability
cargo test --test evidence                   # evidence framing and retirement vectors
cargo test --test conformance -- --ignored   # live check against https://sdpp.net/examples/dispatch.txt
```

`tests/conformance.rs` runs the checks in the "Conformance" section of `libraries/API.md`. It reads the shared
fixtures from `../../fixtures`, or from `$SDPP_REPO/fixtures` when set. The Go library generates these fixtures with
`go run ./cmd/sdpp-vectors`. The suite checks:

- **Reference vectors**: deterministic signing reproduces every record byte for byte.
- **Key files**: each key loads or is refused as listed.
- **Labeled key files** (`sdpp-keyfile-vectors-00.json`): each file loads to the listed domain, selector and key, or
  `key_file_label` and `load_key_file` both refuse it with the listed error.
- **Version envelopes.**
- **Negative vectors.**
- **DNS assurance and redirect cases.**
- **Timestamp chain**: direct, renewal and backdated tokens, plus the ML-DSA token, which gives no trusted time.
- **All 16 embedded bindings and the JPEG multi-segment cases**: byte-for-byte re-signing, `C` round trips, and
  one-octet tampering.
- **Office payload limit.**

`tests/api.rs` checks renamed publisher files, digest-prefix collisions, rotation, cross-owner isolation,
witness conflicts, `witness_pointers` on every signing function and key records with `na`.
Unit tests in `src/doh.rs` check HTTPS key name, redirect and response rules without a network.

`tests/evidence.rs` runs `fixtures/sdpp-evidence-vectors-00.json` for extensible evidence framing
and the `na` retirement cutoff with and without trusted timestamps.

Both suites require the shared fixtures. A missing file fails the run.

Interoperability tests run only when their tools are set. With `SDPP_REQUIRE_FIXTURES=1`, a missing tool fails the
run instead of skipping the tests:

- `SDPP_GO`: a Go 1.27+ binary. The suite builds a helper against `libraries/go`, then signs and verifies in both
  directions. Set `GOTOOLCHAIN=local` to prevent toolchain downloads.
- `SDPP_PYTHON`: a Python 3.11+ interpreter with the dependencies from `python/pyproject.toml`.
  It cross-verifies with `python/sdpp` and runs request, attach, renewal and limit tests
  against the Python test TSA in `python/tests`.

## Limitations

- RFC 3161 tokens signed with ML-DSA (RFC 9882) are not supported. Such a token gives no trusted time, with the reason
  "Unsupported token algorithm". Only the Go library validates them.
- TSA certificate path validation is a focused port of the reference checks, not full RFC 5280. Revocation is not
  checked.
  - Only SHA-2 is supported, with RSA keys of at least 2048 bits or ECDSA P-256/384/521.
  - Each CA certificate must have `basicConstraints` CA and `keyCertSign`, and a valid `pathLen`.
  - Any unknown critical extension is rejected.
- DNSSEC trust comes from the resolver's AD bit. An "insecure" answer also requires a proven unsigned delegation
  (NSEC/NSEC3 opt-out).
- ML-DSA records are large: about 9.8 KB with `mldsa87` and 7.2 KB with `mldsa65`. They also make the files that carry
  them larger.
- `ml-dsa` 0.1.2 has not been independently audited (see the crate's security warning).

## License

BSD-3-Clause. See `LICENSE`.
