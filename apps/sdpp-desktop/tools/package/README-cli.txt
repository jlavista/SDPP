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
  sdpp check-domain example.org press1

keygen creates an ML-DSA-87 key (--alg mldsa65 for smaller signatures) and
writes three files: press1.pem (the private key, encrypted with your
passphrase), press1.txt (the key record to publish in DNS at
press1._sdpp.example.org) and press1.pub (the public key). Signing adds a
trusted timestamp by default: only a hash of the signature is sent, to
DigiCert, or to Sectigo if DigiCert does not answer; --no-timestamp signs
fully offline. Verifying looks up the publisher's key with DNS-over-HTTPS.
"verify" exits with 0 when every signature is verified, 1 otherwise, and 2
on errors.

{{FIRST_RUN}}

Contents: {{BINARY}} (the program), README.txt (this file), LICENSE, NOTICES.txt
(the notices of the data built into the program).
Full command reference: https://sdpp.net/cli.html
Want an app window too? Download SDPP Desktop: https://sdpp.net/downloads.html
