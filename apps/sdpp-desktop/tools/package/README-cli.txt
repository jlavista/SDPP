SDPP command-line tool {{VERSION}} ({{PLATFORM}})
================================================

sdpp signs and verifies files with the Simple Domain Provenance Protocol
(https://sdpp.net), using post-quantum ML-DSA signatures. It is a single
self-contained program: no installer, no runtime, nothing else to download.

  sdpp help                   list every command
  sdpp help sign              help for one command
  sdpp keygen --domain example.org --selector press1
  sdpp sign report.pdf --embed --key press1.pem
  sdpp sign notes.txt --no-timestamp --key press1.pem
  sdpp sign-folder ./press --embed --key press1.pem
  sdpp verify report-signed.pdf
  sdpp preserve notes.txt --confirm
  sdpp renew notes.txt.sdpp
  sdpp witness status --domain example.org --selector press1
  sdpp check-domain example.org press1
  sdpp witness save --domain example.org --selector press1

keygen creates an ML-DSA-87 key (--alg mldsa65 for smaller signatures) and
writes two files: press1.pem (the private key, encrypted with your
passphrase) and STEM.json (the public key record). STEM comes from
the key fingerprint. press1.pem
starts with two lines that name example.org and press1, so signing needs
only --key. You can send the signed file privately. Only key information
needs to be public.

Signing first asks Cloudflare DNS for the key named in the key file and
signs nothing if DNS has a different or revoked key. It then checks
DNSSEC locally and asks Certum to timestamp the signature and chain
together. Without a usable chain, or with --no-dns-evidence, which also
skips the key check, DigiCert or Sectigo can timestamp the signature
alone. Use --no-timestamp to sign offline. Check warnings for missing
proof. With your consent, "preserve" can add it to a verified copy now,
not retroactively. The resolver sees the domain and selector. Timestamp
requests carry a hash and nonce. Both services see your IP, not the file.
Use "renew" before the date shown by "verify" to retain the original time.

Verifying looks up the publisher's key record with DNS-over-HTTPS.
For unsigned DNS, a matching archive capture counts immediately.
If the oldest matching copy is less than 30 days old, "verify" warns
and sets "recent" in JSON without changing the successful exit code.
"verify" exits with 0 when every signature is verified, 1 otherwise, and 2
on errors.

Before signing, publish the key record. DNSSEC is recommended: an
authenticated TXT record is enough. Publish the printed DNS line at
press1._sdpp.example.org. With unsigned DNS, serve the JSON file at
https://example.org/.well-known/sdpp/STEM.json unchanged: HTTP 200,
application/json, no redirect, at most 4096 bytes including exactly
one final LF (not CRLF). Check that
three independent resolvers agree, then use "sdpp witness save" and
"sdpp witness status" to request and confirm a matching capture.

DNSSEC verification skips archives. For unsigned DNS, three independent
resolvers must agree. Public archives then see the key record URL and
your address, not your document. Disable them with --no-witness.
Publisher HTTPS confirmation requires --confirm-publisher.
"witness status" checks DNS and archives without visiting the publisher.
"check-domain" visits the publisher for unsigned DNS even with --no-witness.
See "sdpp help witness" for saving and "sdpp help evidence" for adding
links to signed files. A Perma.cc link is for inspection only.

Use a new selector for each key. Refresh the witness copy after changes.
Automatic submissions require --confirm and may be permanent. Never
wait for an archive before revoking in DNS. Keep the original ph to
capture the JSON tombstone at the old URL with "witness save --ph".
Update or retire any legacy website copies separately.
Use "inspect-key FILE" offline or explicitly contact the publisher with
"lookup-key --domain DOMAIN --selector NAME --ph PH". Neither verifies trust.

{{FIRST_RUN}}

Contents: {{BINARY}} (the program), README.txt (this file), LICENSE, NOTICES.txt
(notices for bundled data and software).
Full command reference: https://sdpp.net/cli.html
Want an app window too? Download SDPP Desktop: https://sdpp.net/downloads.html
