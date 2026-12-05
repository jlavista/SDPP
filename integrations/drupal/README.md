# SDPP Provenance Module for Drupal 10 / 11 (v0.1.0)

Publish post-quantum SDPP domain keys directly from Drupal at `/.well-known/sdpp/<selector>.{txt,pub}` (with exact `text/plain` and CORS headers) and automatically sign uploaded PDFs, images, and documents with ML-DSA.

## Installation

1. Download `sdpp-drupal-0.1.0.tar.gz` from [sdpp.net/integrations.html](https://sdpp.net/integrations.html).
2. Extract it into your site's `modules/contrib/sdpp` (or `modules/custom/sdpp`) folder:
   ```bash
   tar -xzf sdpp-drupal-0.1.0.tar.gz -C web/modules/contrib/
   ```
3. Enable the module via Drupal Admin (**Extend → SDPP Provenance**) or Drush:
   ```bash
   drush en sdpp -y && drush cr
   ```
4. Open **Configuration → Web services → SDPP Provenance** (`/admin/config/services/sdpp`):
   - Generate an ML-DSA-87 key right in your browser (private `.pem` stays offline on your machine; only public `.txt` and `.pub` are saved to Drupal).
   - Click **Save configuration** — Drupal immediately serves `/.well-known/sdpp/<selector>.txt` and `.pub`.
   - Add the single DNS TXT record at `<selector>._sdpp.<domain>` and click **Check DNS & HTTPS live now**.

## Optional Automatic Upload Signing

To automatically sign every uploaded public PDF, image, or Office file via `hook_file_insert()`:

1. Install the standalone `sdpp` CLI from [sdpp.net/downloads.html](https://sdpp.net/downloads.html).
2. Add your signing key settings to `sites/default/settings.php` (never commit private keys into `config/sync/`):
   ```php
   $settings['sdpp_cli_path'] = '/usr/local/bin/sdpp';
   $settings['sdpp_key_path'] = '/path/outside/webroot/press1.pem';
   $settings['sdpp_key_passphrase'] = 'your-passphrase';
   ```
3. Check **Automatically sign uploaded public files** in `/admin/config/services/sdpp`.

## Note on `.htaccess` for `/.well-known/`

Drupal's default `.htaccess` allows `/.well-known/` through to `index.php`. If you use a custom Nginx rule that blocks dotfiles, ensure `location ^~ /.well-known/sdpp/` passes to Drupal's `index.php`.

## License

BSD-3-Clause
