# SDPP Provenance Module for Drupal 10 / 11 (0.4.0-preview.9)

Publish post-quantum SDPP domain keys directly from Drupal at `/.well-known/sdpp/<hash-stem>.{txt,pub}` (with exact `text/plain` and CORS headers) and automatically sign uploaded PDFs, images, and documents with ML-DSA.

## Installation

1. Build the preview with `npm run build` at the source root. Use `dist/downloads/sdpp-drupal-0.4.0-preview.9.tar.gz`. The published 0.3.0 module predates witnesses.
2. Extract it into your site's `modules/contrib/sdpp` (or `modules/custom/sdpp`) folder:
   ```bash
   tar -xzf sdpp-drupal-0.4.0-preview.9.tar.gz -C web/modules/contrib/
   ```
3. Enable the module via Drupal Admin (**Extend → SDPP Provenance**) or Drush:
   ```bash
   drush en sdpp -y && drush cr
   ```
4. Open **Configuration → Web services → SDPP Provenance** (`/admin/config/services/sdpp`):
   - Generate an ML-DSA-87 key right in your browser (private `.pem` stays offline on your machine; only public `.txt` and `.pub` are saved to Drupal).
   - Click **Save configuration** — Drupal immediately serves `/.well-known/sdpp/<hash-stem>.txt` and `.pub`.
   - Use DNSSEC if available. Add the DNS TXT record at `<selector>._sdpp.<domain>`.
   - For unsigned DNS, [request a capture](https://sdpp.net/publishers.html#witnesses) and select both the public record and website checks. Click **Check domain setup** before signing.

DNSSEC needs only the authenticated record. For unsigned DNS, three resolvers, the website record and a dated witness replay must agree. The browser shows Wayback dates and compares Arquivo.pt captures. Both services see your address and the key URL. To check Wayback replay bytes, use `sdpp check-domain DOMAIN SELECTOR`.

## Optional Automatic Upload Signing

Signing is off by default. Only public files owned by the current uploader with the `administer sdpp` permission are eligible. Your module must implement `hook_sdpp_approved_for_signing_alter(&$approved, $file)` and set `$approved = TRUE` only after editorial review of that file. Without that code, approval stays false even if the checkbox is enabled.

To configure signing via `hook_file_insert()`:

1. Install the standalone `sdpp` CLI from [sdpp.net/downloads.html](https://sdpp.net/downloads.html).
2. Add your signing key settings to `sites/default/settings.php` (never commit private keys into `config/sync/`):
   ```php
   $settings['sdpp_cli_path'] = '/usr/local/bin/sdpp';
   $settings['sdpp_key_path'] = '/path/outside/webroot/press1.pem';
   $settings['sdpp_key_passphrase'] = 'your-passphrase';
   ```
   The key file starts with the domain and selector it signs as, for example `SDPP-Domain: example.org` and `SDPP-Selector: press1`, then an empty line and the PEM key. Keys generated in the browser already have these lines.
3. Check **Automatically sign uploaded public files** in `/admin/config/services/sdpp`. Step 4 shows the name the key file signs as.

Signing fails closed. Before running the CLI, the module reads the key file's lines (without the passphrase) and requires the configured domain and active selector, whose published key record must be active (not revoked or retired). Before replacing a file or its `.sdpp` sidecar, it requires the CLI to report the same domain, selector and key record. Otherwise the file and its file entity stay unchanged, and the reason is logged.

## Note on `.htaccess` for `/.well-known/`

Drupal's default `.htaccess` allows `/.well-known/` through to `index.php`. If you use a custom Nginx rule that blocks dotfiles, ensure `location ^~ /.well-known/sdpp/` passes to Drupal's `index.php`.

## Selector lifetime

Paste complete labeled website files, not the DNS value or bare Base64. The `.txt` is `v=SDPP1; d=example.org; s=press1; a=mldsa87; ph=…` and the optional `.pub` uses `p=…` instead. Both end in LF. DNS omits `d` and `s`. Use a lowercase ASCII signing domain; IDNA A-labels require PHP intl.

The filename stem uses the first 20 lowercase Base32 symbols of the decoded SHA-512 fingerprint, grouped by fours with hyphens. Only the raw ML-DSA public-key bytes are hashed (2592 for ML-DSA-87, 1952 for ML-DSA-65). Keep a private list of all selectors and full fingerprints. Use a fresh selector and key when rotating. Never relabel a domain or reuse a path. Set a retirement cutoff (`; na=<unix-seconds>`) at most once. To revoke, update DNS immediately, then publish a labeled `.txt` with the same identity and algorithm, empty `ph=` and no `na`. Drupal retains the original digest for the same URL and removes `.pub`. For unsigned DNS, request a fresh [witness capture](https://sdpp.net/publishers.html#witnesses) after every change. A surviving file alone cannot establish past authorization.

## License

BSD-3-Clause
