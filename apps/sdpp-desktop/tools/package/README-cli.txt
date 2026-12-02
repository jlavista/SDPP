SDPP command-line tool {{VERSION}} ({{PLATFORM}})
================================================

sdpp signs and verifies files with the Simple Domain Provenance Protocol
(https://sdpp.net). It is a single self-contained program: no installer,
no runtime, nothing else to download.

  sdpp help                   list every command
  sdpp help sign              help for one command
  sdpp keygen --domain example.org --selector press1 --key press1.pem
  sdpp sign report.pdf --embed --domain example.org --selector press1 --key press1.pem
  sdpp sign report.pdf --embed --timestamp http://timestamp.sectigo.com ...
  sdpp sign-folder ./press --embed --domain example.org --selector press1 --key press1.pem
  sdpp verify report-signed.pdf

Signing never uses the network (except the optional --timestamp request).
Verifying looks up the publisher's key with DNS-over-HTTPS. "verify" exits
with 0 when every signature is verified, 1 otherwise, and 2 on errors.

{{FIRST_RUN}}

Contents: {{BINARY}} (the program), README.txt (this file), LICENSE.
Full command reference: https://sdpp.net/cli.html
Want an app window too? Download SDPP Desktop: https://sdpp.net/downloads.html
