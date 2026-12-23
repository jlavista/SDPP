# SDPP Provenance Module for Drupal 10 / 11 (0.4.0-preview.3)

Publish post-quantum SDPP domain keys directly from Drupal at `/.well-known/sdpp/<selector>.{txt,pub}` (with exact `text/plain` and CORS headers) and automatically sign uploaded PDFs, images, and documents with ML-DSA.

## Installation

1. Build the preview with `npm run build` at the source root. Use `dist/downloads/sdpp-drupal-0.4.0-preview.3.tar.gz`. The published 0.3.0 module predates witnesses.
2. Extract it into your site's `modules/contrib/sdpp` (or `modules/custom/sdpp`) folder:
   ```bash
   tar -xzf sdpp-drupal-0.4.0-preview.3.tar.gz -C web/modules/contrib/
   ```
3. Enable the module via Drupal Admin (**Extend → SDPP Provenance**) or Drush:
   ```bash
   drush en sdpp -y && drush cr
   ```
4. Open **Configuration → Web services → SDPP Provenance** (`/admin/config/services/sdpp`):
   - Generate an ML-DSA-87 key right in your browser (private `.pem` stays offline on your machine; only public `.txt` and `.pub` are saved to Drupal).
   - Click **Save configuration** — Drupal immediately serves `/.well-known/sdpp/<selector>.txt` and `.pub`.
   - Use DNSSEC if available. For unsigned DNS, publish the [signed key history](#key-history) first. Then add the DNS TXT record at `<selector>._sdpp.<domain>`.
   - For unsigned DNS, [request a capture](https://sdpp.net/publishers.html#witnesses) and select both the public record and website checks. Click **Check domain setup** before signing.

DNSSEC needs only the authenticated record. For unsigned DNS, three resolvers, the website record, signed history and a dated witness replay must agree. The browser shows Wayback dates and compares Arquivo.pt captures. Both services see your address and the key URL. To check Wayback replay bytes, use `sdpp check-domain DOMAIN SELECTOR`.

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
3. Check **Automatically sign uploaded public files** in `/admin/config/services/sdpp`.

## Note on `.htaccess` for `/.well-known/`

Drupal's default `.htaccess` allows `/.well-known/` through to `index.php`. If you use a custom Nginx rule that blocks dotfiles, ensure `location ^~ /.well-known/sdpp/` passes to Drupal's `index.php`.

## Key history

The [signed history](https://sdpp.net/key-history.html) is required for unsigned DNS publishers and optional with DNSSEC. Readers need not fetch it. Maintain it offline with the `sdpp` CLI (`history-add`, `history-retire` and `history-revoke`; see the [publisher guide](https://sdpp.net/publishers.html#key-history)) and upload `entries.txt`, unchanged, to `/.well-known/sdpp/history/` in Drupal's document root (the folder with `index.php`, often `web/`).

The module does not store, create or intercept this file: its routes match only `/.well-known/sdpp/<selector>.txt` and `<selector>.pub`. Drupal's default `.htaccess` lets Apache serve any file that exists, and exempts `/.well-known/` from its block on dot-folders. A history request that reaches Drupal, because the file is missing, gets a 404, which verifiers read as "no key history".

Serve the history as `text/plain` with `Access-Control-Allow-Origin: *`, so that browser checkers can read it. On Apache, put this `.htaccess` file in the `history` folder:

```apache
AddType text/plain .txt
AddCharset utf-8 .txt
<IfModule mod_headers.c>
  Header set Access-Control-Allow-Origin "*"
  Header set X-Content-Type-Options "nosniff"
</IfModule>
```

On Apache for Windows, also add `<Files "entries.txt">Require all granted</Files>` to that file. Drupal's `.htaccess` denies files named `Entries*` (old CVS metadata), and Apache on Windows applies that rule without regard to case, so it would also deny `entries.txt`.

On Nginx, add this to the `server` block. Common Drupal recipes deny dot-folders and `*.txt` files; an exact match wins over those rules:

```nginx
location = /.well-known/sdpp/history/entries.txt {
    types { }
    default_type "text/plain; charset=utf-8";
    add_header Access-Control-Allow-Origin "*" always;
    add_header X-Content-Type-Options "nosniff" always;
    try_files $uri =404;
}
```

Upload in binary mode: `entries.txt` must keep its LF line endings byte for byte. Then check it with `curl -sI https://example.org/.well-known/sdpp/history/entries.txt` (expect `200`, `text/plain` and the CORS header; a `403` or an HTML page means a server rule still blocks or rewrites the path) and `sdpp history-verify --domain example.org`.

## License

BSD-3-Clause
