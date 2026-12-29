# Python: publishing and inspecting SDPP keys

Run `sdpp keygen --domain example.org --selector key1`. Keep `key1.pem` private.
At `key1._sdpp.example.org`, publish **only** the printed DNS TXT value. The
website JSON is separate. For example, the public ML-DSA-87 test vector gives:

```text
DNS: v=SDPP1; a=mldsa87; ph=Mf8FkaJmZy+cj88HurikN3SG5CWS+weI1tqjLmdlaKkX9DBgNSgatU/XGm84+iRe448ueEjdNVzLqMSix2Reyg==
https://example.org/.well-known/sdpp/gh7q-lenc-mzts-7hep-z4d3.json
```

Never use a test key for production. For unsigned DNS, serve `STEM.json` unchanged
with HTTP 200 and `application/json`, without redirects. Confirm an independent
matching capture before relying on an archive. A key file is not proof of authorization.
The single ASCII object has exactly `v`, `d`, `s`, `a`, `p`, `ph` in that order,
plus numeric `na` last if DNS has `; na=UNIX_SECONDS`. Both binary fields use
standard padded Base64. All readers require exactly one final LF and at most
4096 bytes including that LF; no BOM, other whitespace, escapes or extra fields.
Do not reserialize or open in text mode with newline translation. There is no
`.txt` or `.pub` fallback. Keep any older clients' publications synchronized
with lifecycle changes or retire those URLs separately.

```python
import sdpp

domain, selector = "example.org", "key1"
public = sdpp.public_key(sdpp.generate_key())  # disposable example
ph = sdpp.key_fingerprint(public)
stem = sdpp.key_file_stem(ph)
body = sdpp.https_key_file(public, domain, selector).encode("ascii")
print(sdpp.https_key_url(domain, selector, ph))
item = sdpp.validate_key_file(body, domain, selector, sdpp.key_algorithm(public),
                              ph, stem + ".json", dns_txt=sdpp.dns_txt_record(public))
assert item.public_key == public
```

`ph` encodes SHA-512 of the FIPS 204 raw public key (1952 bytes for ML-DSA-65,
2592 for ML-DSA-87), excluding PEM, labels and filenames. The stem groups the
first 20 lowercase RFC 4648 Base32 symbols of that digest into blocks of four.
Always compare the **full** `ph`, not just those 100 bits. Do not overwrite a
published file for another identity, even for a different selector sharing the
same key. Keep the original digest for historical lookups and for locating a
`sdpp.https_revocation_file(domain, selector, algorithm)` tombstone. This has
empty `ph` and no `p` or `na`. Empty DNS `ph=` cannot locate a file. Never
restore an active file over a tombstone or reuse a selector.

* `sdpp inspect-key download.json` or `sdpp.inspect_key_file(body)` reads a
  renamed file offline. The result gives the declared identity, public key,
  digest, filename and URL, not verified ownership. Structurally valid unknown
  algorithms can signal a conflict but cannot confirm a key.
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
  Only direct confirmation allows the restricted alternate-host redirect.
  Archives require the exact URL; a different valid record there conflicts,
  while malformed or unavailable responses do not count. Only archive replays
  may return gzip instead of identity: at most 8192 compressed bytes and 4096
  decoded bytes, with one complete, checksum-valid gzip member.

Run `python -m pytest` from this directory for offline tests.
