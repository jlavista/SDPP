# sdpp (Rust)

**Source preview:** Build from this checkout for key record witnesses and three-resolver agreement. The published 0.3.0 package predates both changes.

This is the Rust implementation of the **Simple Domain Provenance Protocol** (SDPP) library API, version 0.3.0
(`libraries/API.md`). It implements the protocol defined in `draft-lavista-sdpp-01` (`public/drafts/`).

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
    // One-time setup: create an ML-DSA-87 key, store it encrypted, and publish its key record.
    let key = sdpp::generate_key(None)?; // Some("mldsa65") for smaller signatures
    std::fs::write("sdpp-key.pem", sdpp::export_private_key(&key, Some("passphrase"))?)?;
    let public = sdpp::public_key(&key);
    println!("{} TXT \"{}\"", sdpp::dns_name("example.com", "s1")?, sdpp::dns_txt_record(&public, None)?);
    // For optional key record witnesses, serve this body (the same line plus LF) as text/plain at this URL.
    print!("{}\n{}", sdpp::https_key_url("example.com", "s1")?, sdpp::https_key_file(&public, None)?);

    // Load the key and sign a file. The signature is embedded when the format supports it.
    let key = sdpp::load_private_key(&std::fs::read("sdpp-key.pem")?, Some("passphrase"))?;
    let data = std::fs::read("photo.png")?;
    let options = SignOptions { filename: Some("photo.png".into()), ..Default::default() };
    let signed = sdpp::sign_file(&data, "example.com", "s1", &key, &options)?;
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
DNS revokes immediately on a classified answer. Refresh any website copy and request new captures.

To retire a key without revoking it, republish its record with a cutoff:
`sdpp::dns_txt_record(&public, Some(not_after))?` appends `; na=<not_after>` (Unix seconds). After that, a signature
verifies only if it has a trusted RFC 3161 timestamp that places it at or before the cutoff.

Before you co-sign a file you received from someone else, you can remove its existing records with
`sdpp::strip_embedded`. To verify a detached file, pass its `.sdpp` sidecar in `VerifyOptions::sidecar`.

## API reference

Every fallible function returns `sdpp::Result<T>` (`Result<T, sdpp::Error>`). Names follow `libraries/API.md` in
`snake_case`.

### Constants

| Name | Description |
|---|---|
| `VERSION: &str` | Library API version (`"0.3.0"`). |
| `ALGORITHMS: [&str; 2]` | `["mldsa87", "mldsa65"]`, default first. |
| `DEFAULT_ALGORITHM: &str` | `"mldsa87"`. |
| `SUPPORTED_FORMATS: [&str; 16]` | Embedded binding identifiers, in routing order. |
| `RESOLVERS: [(&str, &str); 4]` | Built-in DoH resolvers as (name, URL): `cloudflare`, `google`, `quad9`, `dnssb`. |
| `DEFAULT_TSA_URLS: [&str; 2]` | `http://timestamp.digicert.com`, then `https://timestamp.sectigo.com`. This is a tool default; the protocol names no TSA. |
| `PUBLIC_TSA_ROOTS_PEM: &str` | Built-in public RFC 3161 TSA roots: 16 certificates, including DigiCert Trusted Root G4 and USERTrust RSA. |
| `MAX_SIGNED_PART`, `MAX_RECORD_LINE`, `MAX_TIMESTAMPS`, `MAX_RECORDS`, `MAX_SDPP_DATA`, `MAX_SOURCE_URI`, `MAX_LOOKUPS`, `MAX_HTTPS_KEY_FILE` | The draft's limits, as `usize`: 65,536, 131,072, 4, 16, 1,048,576, 2,048, 16 and 256. |
| `MAX_EVIDENCE_FIELDS: usize` | 8: the most unsigned evidence fields after `b` in one record (`tst`, `dns`, `kh`, `wit` and unknown names together). |
| `HISTORY_ENTRY_VERSION`, `HISTORY_DIRECTORY`, `MAX_HISTORY_ENTRIES`, `MAX_HISTORY_OCTETS` | Key history: `"SDPPKH1"`, `"/.well-known/sdpp/history/"`, 2,048 entries and 16,777,216 octets. |
| `PBKDF2_ITERATIONS: u32` | 600,000. These are the PBKDF2-HMAC-SHA256 iterations used by `export_private_key`. |
| `VERIFIED_DNSSEC`, `VERIFIED_DNS`, `VERIFIED_PUBLIC_RECORD`, `VERIFIED_DNS_HTTPS`, `INVALID`, `REVOKED`, `UNABLE_TO_VERIFY`, `UNSIGNED` | The exact status strings. |
| `STATUSES: [&str; 8]` | All eight status strings. |

### Keys and publication

| Function | Description |
|---|---|
| `generate_key(algorithm: Option<&str>) -> Result<PrivateKey>` | Creates a new key from operating-system randomness. `None` means `mldsa87`; an unknown name is an error. |
| `load_private_key(data: &[u8], passphrase: Option<&str>) -> Result<PrivateKey>` | Loads one of two PEM forms. See the notes below the table. |
| `export_private_key(key: &PrivateKey, passphrase: Option<&str>) -> Result<String>` | Writes seed-only PKCS#8 PEM. With a passphrase it writes `ENCRYPTED PRIVATE KEY`; see the notes below. |
| `key_algorithm(key: impl Into<KeyRef>) -> Result<&'static str>` | Returns `mldsa87` or `mldsa65` for a `&PrivateKey`, or for a raw public key (`&[u8]` or `&Vec<u8>`) by its length. |
| `public_key(key: &PrivateKey) -> Vec<u8>` | Returns the raw ML-DSA public key (2592 octets for `mldsa87`, 1952 for `mldsa65`). |
| `key_fingerprint(public: &[u8]) -> Result<String>` | Returns `Base64(SHA-512(public))`, which is the `ph` value (88 characters). |
| `dns_name(domain: &str, selector: &str) -> Result<String>` | Returns the owner name `<selector>._sdpp.<domain>`. Names are validated like record parsing does. |
| `dns_txt_record(public: &[u8], not_after: Option<u64>) -> Result<String>` | Returns `v=SDPP1; a=<algorithm>; ph=<fingerprint>`, plus `; na=<not_after>` when a retirement cutoff is given. The cutoff is Unix seconds from 0 to 253402300799; any other value is `Error::InvalidArgument`. |
| `revocation_txt_record(algorithm: Option<&str>) -> Result<String>` | Returns `v=SDPP1; a=<algorithm>; ph=`. The default algorithm is `mldsa87`. |
| `https_key_url(domain: &str, selector: &str) -> Result<String>` | Returns `https://<domain>/.well-known/sdpp/<selector>.txt`. |
| `https_key_file(public: &[u8], not_after: Option<u64>) -> Result<String>` | Returns `dns_txt_record(public, not_after)` plus LF, the body to serve at `https_key_url`. |
| `public_key_url(domain: &str, selector: &str) -> Result<String>` | Returns `https://<domain>/.well-known/sdpp/<selector>.pub`. |
| `public_key_file(public: &[u8]) -> Result<String>` | Returns `Base64(public)` plus LF, an optional discovery file. Verifiers never use it. |

`load_private_key` accepts these forms:

- PEM `PRIVATE KEY`: RFC 9881 PKCS#8 for ML-DSA-65 or ML-DSA-87.
  - The `seed` form is accepted.
  - The `both` form is accepted only if its expanded key equals the key expanded from the seed.
  - The expanded-only form is refused.
- PEM `ENCRYPTED PRIVATE KEY`: PBES2 with PBKDF2 (HMAC-SHA256 or HMAC-SHA1) and AES-128/192/256-CBC.

`export_private_key` with a passphrase uses PBES2 with PBKDF2-HMAC-SHA256 (600,000 iterations and a random 16-byte
salt) and AES-256-CBC (a random 16-byte IV). An empty passphrase is an error.

`PrivateKey` provides `from_seed(algorithm: &str, seed: &[u8; 32])`, `algorithm()`, `seed()` and `public_key()`.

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
- `history_pointer: Option<String>`: the signer's `history_pointer(entries)`. Every signing function appends it to each
  new record as the unsigned evidence field `; kh=<value>` after `b=`. Anything other than canonical padded Base64 of
  64 octets is `Error::InvalidArgument`; `sign_folder` checks it before it writes anything. The pointer never changes
  a verification result.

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
  includes `tst`, `dns`, `kh`, `wit` and unknown names. The tail holds at most 8 fields, with at most 4 `tst` and one `dns`,
  and no field may use the name of a signed field.

### Verifying

| Function | Description |
|---|---|
| `verify(data: &[u8], options: &VerifyOptions) -> Result<Report>` | Runs the draft's full verification procedure on every record. It returns an error only for invalid options; every verification failure is a status. |
| `verify_offline(data: &[u8], sidecar: Option<&[u8]>, filename: Option<&str>) -> Result<Vec<OfflineResult>>` | Checks the digest and the ML-DSA signature against the enclosed key only, without network access. This is not provenance. |
| `lookup_key(domain: &str, selector: &str, resolver: &str) -> Result<Answer>` | Looks up the TXT record over DNS-over-HTTPS (RFC 8484, DO bit set). Returns the answer with its DNSSEC state (`Secure`, `Insecure` or `Indeterminate`). |
| `fetch_https_key(domain: &str, selector: &str) -> Result<Vec<u8>>` | Fetches the publisher's HTTPS key file. See the notes below the table. |
| `redirect_allowed(domain: &str, selector: &str, status: u16, location: &str) -> bool` | Applies the draft's single-redirect rule between `<domain>` and `www.<domain>`. |
| `is_verified(report: &Report) -> bool` | Returns true when there is at least one record and every record is Verified. |

`fetch_https_key` uses HTTPS only. The response must be HTTP 200 with type `text/plain` and at most 256 octets. It
follows at most one redirect, and only one that `redirect_allowed` permits. `verify` then requires the body to equal
the DNS line byte for byte, plus at most one LF or CRLF.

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
  the reader's IP address, selector and time with the publisher, or supply a custom callback. An error fails discovery.

For unsigned DNS, three independent operators must return the same key record. Key record witnesses
are then checked by default; they see the key URL, address and time, not the file or signature.
A matching capture at least 30 days old in the latest matching run earns `Verified (DNS + public record)`.
Otherwise the result remains `Verified (DNS, 3 resolvers)` unless a requested HTTPS check is made.
The newest conflicting capture gives `Unable to verify`; live DNS revocation always wins. DNSSEC
skips witnesses. Internet Archive and Arquivo.pt supply raw copies; Perma.cc is link-only.

Use `VerifyOptions.witness` (`WitnessPolicy`) to choose `ids`, `threshold` and `min_witnesses` (1 or 2). Clear `ids` to disable all services. Use `lookup_provider` for independent test answers and `get` for recorded replies. Read `RecordResult.public_record`; use `witness_pointers` when signing.
Up to four unsigned `wit=id:locator` fields fit within the eight-field evidence limit.
Unknown IDs are preserved but not contacted. The observation dates are not proof of signing time.
The synthetic `sdpp-witness-cases-00.json` fixture exercises this policy offline.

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

### Key history

This is the draft's optional key history (`src/keyhistory.rs`).

- A domain can serve an append-only list of entries at `https://<domain>/.well-known/sdpp/history/entries.txt`, one
  entry per key addition, retirement or revocation.
- Each entry is signed with ML-DSA and linked to the previous entry by SHA-512.
- SHA-256 of each entry is recorded in a public transparency log.

The history is informational. `verify` never retrieves one and ignores `kh`, and only `fetch_history` uses the network.
Tools show history information beside the SDPP status, never instead of it.

| Function | Description |
|---|---|
| `history_url(domain: &str) -> Result<String>` | Returns `https://<domain>/.well-known/sdpp/history/entries.txt`. |
| `history_submitter_url(domain: &str) -> Result<String>` | Returns `https://<domain>/.well-known/sdpp/history/submitter.pub`, the URL of the log submitter's public key. |
| `history_proof_url(domain: &str, index: i64) -> Result<String>` | Returns `https://<domain>/.well-known/sdpp/history/<index>.proof`. An index outside 0–2047 is `Error::InvalidArgument`. |
| `fetch_history(domain: &str) -> Result<Vec<u8>>` | GETs `history_url` and returns the body. See the notes below the table. |
| `split_history(data: &[u8]) -> Result<Vec<String>>` | Splits `entries.txt` into entry lines with strict framing: each line is non-empty printable ASCII ending in LF, so CRLF is refused. Empty input has no entries. |
| `parse_history_entry(line: &str) -> Result<HistoryEntry>` | Checks one entry on its own: the grammar, the entry rules and the proof of possession `pb`. |
| `verify_history<S: AsRef<str>>(lines: &[S], domain: &str) -> Result<HistoryReport>` | Applies the chain rules of `libraries/API.md` in order. The first failure is the history's only error. An invalid `domain` is an error, not a finding. |
| `read_history(data: &[u8], domain: &str) -> Result<HistoryReport>` | Runs `split_history`, then `verify_history`. A framing error becomes a report with no entries and one `malformed` error. |
| `history_key_summary(report: &HistoryReport, selector: &str, public_key: &[u8]) -> String` | Returns the one line to show beside the result of a record signed by `selector` with `public_key`, with the exact texts of `libraries/API.md`. |
| `compare_history_dns(report: &HistoryReport, dns: &BTreeMap<String, Option<String>>) -> Vec<HistoryFinding>` | For monitors: compares a valid history with the live key record TXT of each selector (`None` when there is none). Returns warnings sorted by selector. |
| `find_history_forks<S: AsRef<str>>(lines: &[S]) -> Result<Vec<Vec<String>>>` | Groups different entries, gathered from anywhere, for the same domain with the same `prev`. An honest publisher never produces one. |
| `history_divergence<A: AsRef<str>, B: AsRef<str>>(pinned: &[A], current: &[B]) -> Option<usize>` | Returns `None` when `current` keeps every pinned entry (it may append). Otherwise it returns the first index that was rewritten or removed. |
| `history_log_message(line: &str) -> Result<[u8; 32]>` | Returns SHA-256 of the entry line without its LF, the message recorded in the transparency log. |
| `history_signing_input(role: HistoryRole, unsigned: &str) -> Vec<u8>` | Returns `KI(role)`, the input of `pb` (`HistoryRole::Pop`) or `ob` (`HistoryRole::Endorse`), for external signers such as an offline root key. `"pop".parse::<HistoryRole>()` parses a role name. |
| `history_pointer<S: AsRef<str>>(lines: &[S]) -> Result<String>` | Returns the `kh` value for records signed now: Base64 SHA-512 of the newest entry. Pass it as `SignOptions::history_pointer`. |
| `check_history_pointer(report: &HistoryReport, record: &Record) -> Vec<HistoryFinding>` | Shows where a record's `kh` places its signing in a valid history of the record's domain. |
| `history_add<S: AsRef<str>>(lines: &[S], domain: &str, selector: &str, key: &PrivateKey, options: &HistoryOptions) -> Result<String>` | Returns the `add` entry, without LF, that appends `key` under `selector` to the valid history `lines`. Pass an empty `lines` to start a history. |
| `history_retire<S: AsRef<str>>(lines: &[S], domain: &str, selector: &str, not_after: u64, options: &HistoryOptions) -> Result<String>` | Returns the `retire` entry that sets the retirement cutoff of an active key (the key record's `na`). The key may endorse its own retirement. |
| `history_revoke<S: AsRef<str>>(lines: &[S], domain: &str, selector: &str, options: &HistoryOptions) -> Result<String>` | Returns the `revoke` entry for an active key. The key may endorse its own revocation. Revoke its DNS key record first. |

`fetch_history` follows the rules of `fetch_https_key`:

- It uses HTTPS only, without credentials, query or referrer. The response must be HTTP 200 with type `text/plain`
  and at most 16,777,216 octets.
- It follows at most one redirect, to the same path on the alternate host that `redirect_allowed` accepts.
- Connections are pinned to the checked public addresses of the host. Each connect, read and write gets 3 s, and the
  whole fetch gets at most 60 s.
- A failure is `Error::Discovery`, and an invalid domain is `Error::Format`.
- It contacts the publisher even on the DNSSEC path, so a file verifier calls it only after the user opts in.

`HistoryOptions` has these fields:

- `time: Option<u64>`: the entry time `t` in Unix seconds. The default is now.
- `endorser: Option<(&str, &PrivateKey)>`: the selector and private key of an active key that endorses the change
  (`es` and `ob`). Without it, every entry after the first is an unendorsed change, which verifiers and monitors flag.
- `root: bool`: for `history_add` only. It adds a root key (`r=root`), which endorses changes but never signs content.
- `not_after: Option<u64>`: for `history_add` only. It is the retirement cutoff `na` of the added key.

`history_retire` and `history_revoke` refuse `root` and `not_after` with `Error::InvalidArgument`. The builders never
return an entry that breaks a rule:

- An invalid `lines` gives `Error::History` with that history's error code and index.
- Retiring or revoking a selector that is not active gives `not-active`, with index `lines.len()`.
- An entry that would break a chain rule gives that rule's code, for example `needs-root`, `reused-selector`, or
  `bad-genesis` for an endorsed first entry.
- Signatures are hedged. An unendorsed `retire` or `revoke` is exactly `U`.

The key history types are:

- `HistoryEntry`: `line`, `unsigned` (`U`), `event`, `domain`, `selector`, `algorithm`, `key_fingerprint` (the decoded
  `ph`), `time`, `not_after`, `root`, `prev`, `endorser` (`es`), `public_key` (`add` only) and `endorsement` (the
  decoded `ob`). `digest()` returns SHA-512 of `line`.
- `HistoryKey`: `selector`, `algorithm`, `key_fingerprint`, `public_key`, `root`, `added` (an entry index),
  `endorsed_by`, `anchor` (the unendorsed entry its endorsements trace back to), `not_after` and `revoked` (an entry
  index).
- `HistoryFinding`: `index`, `level`, `code`, `text` (free wording) and `selector` (set only by
  `compare_history_dns`).
- `HistoryReport`: `domain`, `entries` (those accepted), `keys` (in order of addition) and `findings` (in order).
  `valid()` is true when no finding is an error, `error()` returns the first error finding, and `key(selector)`
  returns the key the history records for a selector.
- `HistoryError`: `code`, `index` (a 0-based entry index, or `None`) and `message`. `Error::History` carries it.
- `HistoryEvent` (`Add`, `Retire`, `Revoke`), `HistoryLevel` (`Error`, `Warning`, `Note`) and `HistoryRole` (`Pop`,
  `Endorse`): `as_str()` and `Display` give the lowercase names.

### Errors

`Error` has these variants:

- `Format`: a malformed record or framing.
- `Unsupported`: a future version or an unknown algorithm.
- `Embed`
- `UnsupportedContainer`
- `UnsupportedProfile`
- `Discovery`
- `Revoked`
- `Evidence`: unusable RFC 3161 evidence.
- `Key`
- `InvalidArgument`
- `Network`
- `Io`
- `History(HistoryError)`: a malformed key history entry or history, or a broken chain rule. It carries the rule's
  `code` and the entry `index`.

`Error::is_format()` is true for format-class errors, including the embed, container, profile and key history errors.

## Tests

```sh
cargo test                                   # unit, API, conformance and key history tests; no network
SDPP_GO=go SDPP_PYTHON=python cargo test --test conformance -- --test-threads=1   # + interoperability
cargo test --test keyhistory                 # the key history vectors only
cargo test --test conformance -- --ignored   # live check against https://sdpp.net/examples/dispatch.txt
```

`tests/conformance.rs` runs the checks in the "Conformance" section of `libraries/API.md`. It reads the shared
fixtures from `../../fixtures`, or from `$SDPP_REPO/fixtures` when set. The Go library generates these fixtures with
`go run ./cmd/sdpp-vectors`. The suite checks:

- **Reference vectors**: deterministic signing reproduces every record byte for byte.
- **Key files**: each key loads or is refused as listed.
- **Version envelopes.**
- **Negative vectors.**
- **DNS assurance and redirect cases.**
- **Timestamp chain**: direct, renewal and backdated tokens, plus the ML-DSA token, which gives no trusted time.
- **All 16 embedded bindings and the JPEG multi-segment cases**: byte-for-byte re-signing, `C` round trips, and
  one-octet tampering.
- **Office payload limit.**

`tests/api.rs` covers behavior that the fixtures do not, such as `history_pointer` on every signing function and key
records with `na`. Unit tests in `src/doh.rs` check the `fetch_history` name, redirect and response rules without a
network.

`tests/keyhistory.rs` runs every section of `fixtures/sdpp-keyhistory-vectors-00.json`, which
`python/tools/keyhistory_vectors.py` generates:

- **Keys and valid histories**: the test keys, and each history's report, `kh` pointer and framing round trip.
- **Invalid histories and framing**: each case's error code, index, findings and summary.
- **Summaries, DNS comparison, `kh` pointers, divergence and forks.**
- **Builders**: each built entry has the expected `U` and extends its history validly. Exact lines are not compared,
  because signatures are hedged.
- **URLs, signing inputs** (checked with ML-DSA), **log messages, the evidence tail and the key record cutoff**
  (`na`), the last with the test TSA.

Both suites require the shared fixtures. A missing file fails the run.

Interoperability tests run only when their tools are set:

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
