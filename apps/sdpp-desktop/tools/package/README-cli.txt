SDPP command-line tool {{VERSION}} ({{PLATFORM}})
================================================

sdpp signs and verifies files with the Simple Domain Provenance Protocol
(https://sdpp.net), using post-quantum ML-DSA signatures. It is a single
self-contained program: no installer, no runtime, nothing else to download.

  sdpp help                   list every command
  sdpp help sign              help for one command
  sdpp keygen --domain example.org --selector press1
  sdpp sign report.pdf --embed --domain example.org --selector press1 --key press1.pem
  sdpp sign notes.txt --no-timestamp --domain example.org --selector press1 --key press1.pem
  sdpp sign-folder ./press --embed --domain example.org --selector press1 --key press1.pem
  sdpp verify report-signed.pdf
  sdpp preserve notes.txt --confirm
  sdpp renew notes.txt.sdpp
  sdpp witness status --domain example.org --selector press1
  sdpp check-domain example.org press1
  sdpp history-publish --domain example.org --archive-link

keygen creates an ML-DSA-87 key (--alg mldsa65 for smaller signatures) and
writes three files: press1.pem (the private key, encrypted with your
passphrase), press1.txt (the key record to publish in DNS at
press1._sdpp.example.org) and press1.pub (the public key). You can send
the signed file privately. Only key information needs to be public.

Signing checks DNSSEC locally using Cloudflare DNS and asks Certum to
timestamp the signature and chain together. Without a usable chain, or
with --no-dns-evidence, DigiCert or Sectigo can timestamp the signature
alone. Use --no-timestamp to sign offline. Check warnings for missing
proof. With your consent, "preserve" can add it to a verified copy now,
not retroactively. The resolver sees the domain and selector. Timestamp
requests carry a hash and nonce. Both services see your IP, not the file.
Use "renew" before the date shown by "verify" to retain the original time.

Verifying looks up the publisher's key record with DNS-over-HTTPS.
"verify" exits with 0 when every signature is verified, 1 otherwise, and 2
on errors.

Before signing, publish the key record. DNSSEC is recommended: an
authenticated TXT record is enough. With unsigned DNS, first publish
your signed history ("sdpp help history-add"). Serve the same line in
DNS and at https://example.org/.well-known/sdpp/press1.txt. Check that
three independent resolvers agree, then use "sdpp witness save" and
"sdpp witness status" to request and confirm a matching capture.

DNSSEC verification skips archives. For unsigned DNS, three independent
resolvers must agree. Public archives then see the key record URL and
your address, not your document. Disable them with --no-witness.
Publisher HTTPS confirmation requires --confirm-publisher.
"witness status" checks DNS and archives without visiting the publisher.
"check-domain" visits the publisher even with --no-witness.
See "sdpp help witness" for saving and "sdpp help evidence" for adding
links to signed files. A Perma.cc link is for inspection only.

After deploying your signed entries.txt, history-publish --archive-link
gives you a Wayback Machine link for the history and each signing key's
matching .txt and .pub files on your site. Use --archive with IA_ACCESS_KEY
and IA_SECRET_KEY for automatic captures. Automatic submissions require
--confirm and may be permanent. If you supply your local entries.txt,
it must match the live history. Run "sdpp help history-publish" for details.

{{FIRST_RUN}}

Contents: {{BINARY}} (the program), README.txt (this file), LICENSE, NOTICES.txt
(notices for bundled data and software).
Full command reference: https://sdpp.net/cli.html
Want an app window too? Download SDPP Desktop: https://sdpp.net/downloads.html
