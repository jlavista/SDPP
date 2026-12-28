# Python: publishing and inspecting SDPP keys

Run `sdpp keygen --domain example.org --selector key1`. Keep `key1.pem` private.
At `key1._sdpp.example.org`, publish **only** the printed DNS TXT value. The
website files are separate. For example, the public ML-DSA-87 test vector gives:

```text
DNS: v=SDPP1; a=mldsa87; ph=Mf8FkaJmZy+cj88HurikN3SG5CWS+weI1tqjLmdlaKkX9DBgNSgatU/XGm84+iRe448ueEjdNVzLqMSix2Reyg==
https://example.org/.well-known/sdpp/gh7q-lenc-mzts-7hep-z4d3.txt
v=SDPP1; d=example.org; s=key1; a=mldsa87; ph=Mf8FkaJmZy+cj88HurikN3SG5CWS+weI1tqjLmdlaKkX9DBgNSgatU/XGm84+iRe448ueEjdNVzLqMSix2Reyg==
```

Never use a test key for production. The optional `.pub` file uses the same
stem and `v`, `d`, `s`, `a` fields, followed by `p=` and the standard padded
Base64 public key instead of `ph`. The `.txt` limit is 512 bytes, including
any `; na=UNIX_SECONDS` cutoff matching DNS; `.pub` is limited to 4096 bytes.
Writers end both with LF. Readers accept one LF or no line ending. Only direct
publisher confirmation against agreed DNS also accepts CRLF; offline inspection,
independent lookup, archives, receipts and `.pub` files do not. Neither file
is itself proof of authorization.

```python
import sdpp

domain, selector = "example.org", "key1"
public = sdpp.public_key(sdpp.generate_key())  # disposable example
ph = sdpp.key_fingerprint(public)
stem = sdpp.key_file_stem(ph)
txt = sdpp.https_key_file(public, domain, selector)
pub = sdpp.public_key_file(public, domain, selector)
print(sdpp.https_key_url(domain, selector, ph), txt)
print(sdpp.public_key_url(domain, selector, ph), pub)
sdpp.validate_key_file(txt, domain, selector, sdpp.key_algorithm(public), ph, stem + ".txt")
```

`ph` encodes SHA-512 of the FIPS 204 raw public key (1952 bytes for ML-DSA-65,
2592 for ML-DSA-87), excluding PEM, labels and filenames. The stem groups the
first 20 lowercase RFC 4648 Base32 symbols of that digest into blocks of four.
Always compare the **full** `ph`, not just those 100 bits. Do not overwrite a
published file, even for a different selector sharing the same key. Keep the
original digest for historical lookups and for locating a labeled
`sdpp.https_revocation_file(domain, selector)` tombstone. Empty `ph=` cannot
locate a file. Never restore an active file over a tombstone.

* `sdpp inspect-key download.txt` or `sdpp.inspect_key_file(body)` reads a
  renamed `.txt` or `.pub` entirely offline. The result gives the declared
  identity, digest, filename and URL, not verified ownership.
* `sdpp lookup-key --record FILE` uses a single signed sidecar or embedded
  signature. Alternatively use `sdpp lookup-key --domain DOMAIN --selector NAME
  --ph BASE64`. `sdpp.lookup_https_key(domain, selector, ph)` also accepts
  `public=raw_key` instead of `ph`. These explicitly contact the publisher
  without a DNS TXT query and check the identity and full digest. Even a match
  cannot establish past or current authorization. A correctly labeled revocation
  marker has `ph=None`; `original_ph` locates the record without restoring a key.
  The command rejects ambiguous or invalid records before contacting the publisher.
* `sdpp.verify` never contacts the publisher unless explicitly given a
  `fetch_https_key(domain, selector, ph)` callback. Confirmation is gated by
  DNS policy; a failed DNS lookup or revocation never triggers a fallback.
  Explicit confirmation still requires matching algorithm and retirement cutoff.
  Publisher archive tools require the exact URL and no ending or one LF.

Run `python -m pytest` from this directory for offline tests.
