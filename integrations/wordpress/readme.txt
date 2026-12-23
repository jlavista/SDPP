=== SDPP Provenance ===
Contributors: sdpp
Tags: provenance, digital-signature, post-quantum, ml-dsa, authenticity
Requires at least: 6.0
Tested up to: 6.7
Requires PHP: 8.0
Stable tag: 0.3.0
License: BSD-3-Clause
License URI: https://opensource.org/licenses/BSD-3-Clause

Publish post-quantum SDPP domain keys at /.well-known/sdpp/ and sign uploaded WordPress PDFs, images, and media with ML-DSA.

== Description ==

**Development preview 0.4.0-preview.4.** This unsigned ZIP is built locally, not distributed through the stable WordPress channel. The Stable tag remains 0.3.0, which does not include key record witnesses.

SDPP Provenance helps you publish and sign files with the Simple Domain Provenance Protocol (SDPP):

* **Built-in 4-step Setup Wizard** inside Settings -> SDPP Provenance.
* **Automatic `.txt` and `.pub` key file hosting** with `Content-Type: text/plain; charset=utf-8` and `Access-Control-Allow-Origin: *` headers. Host the signed key history separately for unsigned DNS.
* **Zero-install browser signing** using FIPS 204 ML-DSA-87 / ML-DSA-65 — works on every WordPress host, and your private key never leaves your browser.
* **Optional background CLI auto-signing** for administrator uploads explicitly approved by your `sdpp_approved_for_signing` filter (default false), via the standalone `sdpp` binary when `SDPP_KEY_PATH` and `SDPP_KEY_PASSPHRASE` are set in `wp-config.php`.
* **DNSSEC evidence** is on by default. Cloudflare sees the selector and domain. Certum receives a hash and nonce, via rfc3161.ai.moda in the browser. Without a usable chain the CLI can request a signature-only timestamp from DigiCert or Sectigo. Turn off evidence in the browser or timestamps for automatic signing to skip these requests.
* **Reader-friendly shortcodes**: `[sdpp_badge id="123"]` and `[sdpp_download id="123"]`.

== Installation ==

1. For the DNSSEC evidence preview, build the source with `npm run build` and use `dist/downloads/sdpp-wordpress-0.4.0-preview.4.zip`.
2. In WordPress Admin, go to **Plugins -> Add New -> Upload Plugin** and upload the ZIP file.
3. Activate **SDPP Provenance**.
4. Open **Settings -> SDPP Provenance** and follow the 4-step wizard.

== Frequently Asked Questions ==

= Does Check domain setup contact archives? =

Only for proven unsigned DNS, after three independent resolvers agree and with the public record option selected. Internet Archive and Arquivo.pt see the administrator's address and key URL, not documents. A Wayback listing alone is not evidence. Request a capture separately, then enable both the public record and website file checks to confirm unsigned DNS setup before signing.

= Do I need an SDPP key history? =

DNSSEC is recommended and needs no history or witness. With unsigned DNS, publish the signed history before adding the DNS record. Make it offline with the `sdpp` CLI (see https://sdpp.net/publishers.html#key-history) and upload `entries.txt` unchanged in binary mode to `/.well-known/sdpp/history/` in your document root. Serve it as `text/plain` with `Access-Control-Allow-Origin: *`. The plugin does not intercept the file. Its README.md has Apache and nginx examples.

== Changelog ==

= 0.4.0-preview.4 =
* Distinguish DNSSEC from unsigned DNS setup, which requires three matching DNS responses, a matching website record, signed history and a confirmed witness copy.

= 0.4.0-preview.2 =
* Check three-resolver agreement and optional public captures without requiring a website visit.

= 0.3.0 =
* Update the bundled browser signer to the shared SDPP 0.3.0 domain profile.

= 0.2.2 =
* Clarify per-file approval requirements for automatic signing.

= 0.2.1 =
* Require approval for automatic signing, accept b= records and support selector retirement.

= 0.2.0 =
* Fixed optional `sdpp` CLI invocation to use `--out` and `--json` and never overwrite original files when an unsupported format falls back to a detached `.sdpp` sidecar.
* Added pure-PHP verification of browser-signed uploads (checks configured domain/selector, SHA-512 `bh=` against the existing attachment bytes, key fingerprint `ph`, and ML-DSA signature length) with atomic temp-file replacement.
* Protected active selectors from accidental key overwrites (prompting rotation to a new selector instead).
* Improved admin UX: returning admins land directly on Sign Media, Media Library "Sign..." links pre-select the exact attachment, added media search filtering, and added direct Verify links after signing.

= 0.1.0 =
* Initial release with 4-step Setup Wizard, automatic `/.well-known/sdpp/` serving, browser-side ML-DSA signing, optional CLI auto-signing, Media Library status column, and shortcodes.
