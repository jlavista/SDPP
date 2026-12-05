=== SDPP Provenance ===
Contributors: sdpp
Tags: provenance, digital-signature, post-quantum, ml-dsa, authenticity
Requires at least: 6.0
Tested up to: 6.7
Requires PHP: 8.0
Stable tag: 0.2.0
License: BSD-3-Clause
License URI: https://opensource.org/licenses/BSD-3-Clause

Publish post-quantum SDPP domain keys at /.well-known/sdpp/ and sign uploaded WordPress PDFs, images, and media with ML-DSA.

== Description ==

SDPP Provenance makes your WordPress site a verified Simple Domain Provenance Protocol (SDPP) publisher in minutes:

* **Built-in 4-step Setup Wizard** inside Settings -> SDPP Provenance.
* **Automatic `/.well-known/sdpp/` hosting** with exact `Content-Type: text/plain; charset=utf-8` and `Access-Control-Allow-Origin: *` headers (no FTP or server edits needed).
* **Zero-install browser signing** using FIPS 204 ML-DSA-87 / ML-DSA-65 — works on every WordPress host, and your private key never leaves your browser.
* **Optional background CLI auto-signing** via the standalone `sdpp` binary (with RFC 3161 DigiCert/Sectigo timestamps) when `SDPP_KEY_PATH` and `SDPP_KEY_PASSPHRASE` are set in `wp-config.php`.
* **Reader-friendly shortcodes**: `[sdpp_badge id="123"]` and `[sdpp_download id="123"]`.

== Installation ==

1. Download `sdpp-wordpress-0.2.0.zip` from https://sdpp.net/integrations.html.
2. In WordPress Admin, go to **Plugins -> Add New -> Upload Plugin** and upload the ZIP file.
3. Activate **SDPP Provenance**.
4. Open **Settings -> SDPP Provenance** and follow the 4-step wizard.

== Changelog ==

= 0.2.0 =
* Fixed optional `sdpp` CLI invocation to use `--out` and `--json` and never overwrite original files when an unsupported format falls back to a detached `.sdpp` sidecar.
* Added pure-PHP verification of browser-signed uploads (checks configured domain/selector, SHA-512 `bh=` against the existing attachment bytes, key fingerprint `ph`, and ML-DSA signature length) with atomic temp-file replacement.
* Protected active selectors from accidental key overwrites (prompting rotation to a new selector instead).
* Improved admin UX: returning admins land directly on Sign Media, Media Library "Sign..." links pre-select the exact attachment, added media search filtering, and added direct Verify links after signing.

= 0.1.0 =
* Initial release with 4-step Setup Wizard, automatic `/.well-known/sdpp/` serving, browser-side ML-DSA signing, optional CLI auto-signing, Media Library status column, and shortcodes.
