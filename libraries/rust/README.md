# sdpp (Rust)

Rust implementation of the **Simple Domain Provenance Protocol** (SDPP) library API
(`libraries/API.md`). You sign files offline with an Ed25519 key. Verifiers then check the
signature against the key published at `<selector>._sdpp.<domain>` in DNS (DNSSEC) or in DNS
plus publisher HTTPS (`https://<domain>/.well-known/sdpp/<selector>.txt`).

The output is byte-identical to the Python reference implementation. Signatures can be
embedded in 16 formats: png, jpeg, webp, gif, pdf, mov, mp4, webm, mp3, docx, xlsx, pptx,
html, js, css and json. Any other file gets a detached `.sdpp` sidecar.

The crate is pure Rust and needs no C compiler. It uses `ed25519-dalek`, `sha2`, `rsa`,
`p256`/`p384`/`p521`, and `ureq` with `rustls`. DER, CMS/X.509 and DNS wire parsing are
written by hand.

## Install

```toml
[dependencies]
sdpp = { git = "https://github.com/jlavista/SDPP", package = "sdpp" }
```

Tested with stable Rust 1.100 (`x86_64-pc-windows-gnu`). Current dependency versions need a recent stable toolchain.

## Quick start

```rust
use sdpp::{SignOptions, VerifyOptions};

fn main() -> sdpp::Result<()> {
    // One-time setup: create a key and publish its TXT record.
    let key = sdpp::generate_key();
    std::fs::write("sdpp-key.pem", sdpp::export_private_key(&key, Some("passphrase"))?)?;
    println!("{} TXT \"{}\"", sdpp::dns_name("example.com", "s1")?,
             sdpp::dns_txt_record(&sdpp::public_key(&key))?);

    // Sign a file. The signature is embedded when the format supports it.
    let data = std::fs::read("photo.png")?;
    let signed = sdpp::sign_file(&data, "example.com", "s1", &key,
                                 &SignOptions { filename: Some("photo.png".into()), ..Default::default() })?;
    std::fs::write("photo.png", &signed.file)?;
    if let Some(sidecar) = &signed.sidecar {
        std::fs::write("photo.png.sdpp", sidecar)?; // detached fallback
    }

    // Verify the file with DNS-over-HTTPS (and the publisher's HTTPS key when DNSSEC is unavailable).
    let report = sdpp::verify(&std::fs::read("photo.png")?, &VerifyOptions::default())?;
    for record in &report.records {
        println!("{}: {}", record.status, record.reason);
    }
    assert!(sdpp::is_verified(&report));
    Ok(())
}
```

Before signing an untrusted file, remove any existing signature with `sdpp::strip_embedded`.
Passing a detached file's `.sdpp` sidecar in `VerifyOptions::sidecar` verifies that file.

## API reference

Every fallible function returns `sdpp::Result<T>` (`Result<T, sdpp::Error>`).

### Constants

| Name | Description |
|---|---|
| `VERSION: &str` | Library version (`"0.1.0"`). |
| `SUPPORTED_FORMATS: [&str; 16]` | Embedded binding identifiers, in routing order. |
| `RESOLVERS: [(&str, &str); 3]` | Built-in DoH resolvers: `cloudflare`, `google`, `quad9`. |
| `PUBLIC_TSA_ROOTS_PEM: &str` | Built-in public RFC 3161 TSA root bundle (16 certificates). |
| `MAX_RECORD: usize` | Maximum octets in one record line. |
| `PBKDF2_ITERATIONS: u32` | PBKDF2-HMAC-SHA256 iterations used by `export_private_key`. |
| `VERIFIED_DNSSEC`, `VERIFIED_DNS_HTTPS`, `INVALID`, `REVOKED`, `UNABLE_TO_VERIFY`, `UNSIGNED` | The exact status strings. |
| `STATUSES: [&str; 6]` | All six status strings, in the order listed above. |

### Keys and publication

| Function | Description |
|---|---|
| `generate_key() -> PrivateKey` | Creates a new random Ed25519 signing key. |
| `load_private_key(data: &[u8], passphrase: Option<&str>) -> Result<PrivateKey>` | Loads a 32-byte raw seed, a PKCS#8 PEM/DER key, or an encrypted PKCS#8 key (PBES2: PBKDF2 + AES-CBC). |
| `export_private_key(key: &PrivateKey, passphrase: Option<&str>) -> Result<String>` | Writes PKCS#8 PEM. With a passphrase it writes `ENCRYPTED PRIVATE KEY` (PBES2, PBKDF2-HMAC-SHA256, AES-256-CBC). |
| `public_key(key: &PrivateKey) -> [u8; 32]` | Returns the raw Ed25519 public key. |
| `dns_name(domain: &str, selector: &str) -> Result<String>` | Returns the key's owner name `<selector>._sdpp.<domain>`. Names are validated. |
| `dns_txt_record(public: &[u8]) -> Result<String>` | Returns the TXT value `v=SDPP1; k=ed25519; p=<base64>`. |
| `revocation_txt_record() -> String` | Returns the revocation TXT value `v=SDPP1; k=ed25519; p=`. |
| `https_key_url(domain: &str, selector: &str) -> Result<String>` | Returns the publisher HTTPS key URL. |
| `https_key_file(public: &[u8]) -> Result<String>` | Returns the body of the HTTPS key file. |

`PrivateKey` also provides `from_seed(&[u8; 32])`, `seed()` and `public_key()`.

### Signing

| Function | Description |
|---|---|
| `sign_detached(content: &[u8], domain: &str, selector: &str, key: &PrivateKey, options: &SignOptions) -> Result<Vec<u8>>` | Returns sidecar bytes. The new record is appended to `options.existing_sidecar` if one is given. |
| `sign_embedded(data: &[u8], domain: &str, selector: &str, key: &PrivateKey, options: &SignOptions) -> Result<Vec<u8>>` | Returns the file with a record embedded. Existing records are kept, so this co-signs. |
| `sign_file(data: &[u8], domain: &str, selector: &str, key: &PrivateKey, options: &SignOptions) -> Result<SignResult>` | Embeds when the format is supported and `options.embed` is set, otherwise signs detached. |
| `sign_folder(folder: impl AsRef<Path>, domain: &str, selector: &str, key: &PrivateKey, embed: bool) -> Result<Vec<PathBuf>>` | Signs every file in a folder tree that is not yet validly signed by this key, the same way `sdpp sign-folder` does. Returns the paths it wrote. |

`SignOptions { source: Option<String>, time: Option<u64>, filename: Option<String>, embed: bool, existing_sidecar: Option<Vec<u8>> }`
has these defaults: `embed = true`, and `time = now`.

`SignResult { mode: SignMode, format: Option<String>, file: Vec<u8>, sidecar: Option<Vec<u8>> }`,
where `SignMode` is `Embedded` or `Detached` and has `as_str()`.

### Inspecting

| Function | Description |
|---|---|
| `detect_format(data: &[u8], filename: Option<&str>) -> Option<String>` | Returns the embedded binding for the bytes, or `None`. |
| `extract_embedded(data: &[u8], filename: Option<&str>) -> Result<Option<Extracted>>` | Returns `Extracted { format, content, payload }`: the unsigned content plus the record payload, if any. |
| `strip_embedded(data: &[u8], filename: Option<&str>) -> Result<Vec<u8>>` | Removes embedded records and restores the exact unsigned bytes. |
| `parse_record(line: &str) -> Result<Record>` | Strictly parses one record line. Unknown versions or algorithms return `Error::Unsupported`. |
| `parse_sidecar(data: &[u8]) -> Result<Vec<String>>` | Splits a sidecar into record lines, checking its framing. |

### Verifying

| Function | Description |
|---|---|
| `verify(data: &[u8], options: &VerifyOptions) -> Result<Report>` | Fully verifies every record. Each `RecordResult` carries a status, reason, domain, selector, time and time evidence. |
| `verify_offline(data: &[u8], sidecar: Option<&[u8]>, filename: Option<&str>) -> Result<Vec<OfflineResult>>` | Checks the signature and digest against the enclosed key only. This is not provenance. |
| `lookup_key(domain: &str, selector: &str, resolver: &str) -> Result<Answer>` | Fetches the DoH TXT answer with its DNSSEC state (`Secure`, `Insecure` or `Indeterminate`). |
| `fetch_https_key(domain: &str, selector: &str) -> Result<Vec<u8>>` | Fetches the publisher's HTTPS key file and returns the 32-byte key. |
| `is_verified(report: &Report) -> bool` | Returns true when there is at least one record and every record is Verified. |
| `strict_verify(public: &[u8], signature: &[u8], message: &[u8]) -> bool` | Strict Ed25519 verification: canonical, non-small-order A and R, and S < L. |

`VerifyOptions { sidecar, filename, resolver, tsa_roots: Option<TsaTrust>, lookup_txt, fetch_https_key }`
defaults to the `cloudflare` resolver, does not check timestamps, and uses live DoH and HTTPS.
The `lookup_txt: Option<Box<dyn Fn(&str) -> Result<Answer>>>` and
`fetch_https_key: Option<Box<dyn Fn(&str, &str) -> Result<Vec<u8>>>>` hooks replace network access.
If a hook returns `Err`, discovery fails.

`Report { binding, records, key_lookups, https_lookups }` holds the result.
`Status` has `as_str()` and implements `Display`, which gives the exact status strings.

### RFC 3161 timestamps

| Function | Description |
|---|---|
| `timestamp_request(target: &[u8], options: &TimestampOptions) -> Result<Vec<u8>>` | Builds a DER TimeStampReq over the selected record's signature: SHA-256, random nonce, `certReq`. |
| `fetch_timestamp(url: &str, request: &[u8], timeout: Option<Duration>) -> Result<Vec<u8>>` | POSTs the request to an `http(s)` TSA and returns the response. |
| `timestamp_attach(target: &[u8], request: &[u8], response: &[u8], tsa_roots: &TsaTrust, options: &TimestampOptions) -> Result<Vec<u8>>` | Validates the response and appends `tst=` to the record in a sidecar or embedded file. |
| `verify_timestamp(token: &[u8], signature: &[u8], tsa_roots: &TsaTrust) -> Result<TimestampProof>` | Validates a token and returns `TimestampProof { time, authority }`. |
| `load_tsa_roots(pem: &[u8]) -> Result<TsaRoots>` | Parses trusted TSA root certificates from PEM. |

`TsaTrust` is one of `Public` (the built-in bundle), `Pem(Vec<u8>)` or `Roots(TsaRoots)`.
`TimestampOptions { record: RecordSelector, filename }` takes `RecordSelector::Number(n)` (1-based, the default is 1) or `Last`.

### Errors

`Error` has these variants:

- `Format` (malformed record or framing)
- `Unsupported` (unknown version or algorithm)
- `Embed`
- `UnsupportedContainer`
- `UnsupportedProfile`
- `Discovery`
- `Revoked`
- `Evidence` (unusable RFC 3161 evidence)
- `Key`
- `InvalidArgument`
- `Network`
- `Io`

`Error::is_format()` is true for format-class errors.

## Tests

```sh
cargo test                       # conformance fixtures; reads ../../fixtures (or $SDPP_REPO/fixtures)
SDPP_PYTHON=python cargo test    # also runs Python interoperability (needs the reference package's deps)
cargo test -- --ignored          # live check against https://sdpp.net/examples/dispatch.txt
```

## Limitations

- TSA certificate path validation is a focused port of the Python reference checks, not full
  RFC 5280. Revocation is not checked (the reference does not check it either).
  - Only SHA-2 is supported, with RSA keys of at least 2048 bits or ECDSA P-256/384/521.
  - Each CA certificate must have `basicConstraints` CA and `keyCertSign`, and a valid `pathLen`.
  - Any unknown critical extension is rejected.
- DNSSEC trust comes from the resolver's AD bit. An "insecure" answer additionally requires a
  proven unsigned delegation (NSEC/NSEC3 opt-out), as in `doh.py`.

## License

BSD-3-Clause. See `LICENSE`.
