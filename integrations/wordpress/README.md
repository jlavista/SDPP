# SDPP Provenance for WordPress (0.4.0-preview.4)

Publish SDPP key records at `/.well-known/sdpp/` and sign uploaded WordPress documents and images without storing private keys in the WordPress database.

## Installation (2 minutes)

1. Build the preview with `npm run build` at the source root. Use `dist/downloads/sdpp-wordpress-0.4.0-preview.4.zip`. The published 0.3.0 plugin predates witnesses.
2. In WordPress Admin, go to **Plugins → Add New → Upload Plugin**, choose the ZIP, and click **Install Now → Activate**.
3. Open **Settings → SDPP Provenance** and follow the 4-step wizard:
   - **Step 1:** Generate an ML-DSA-87 signing key in your browser (your `.pem` downloads to your computer; WordPress stores only the public `.txt` and `.pub` records).
   - **Step 2:** Use DNSSEC if available. For unsigned DNS, publish your [signed key history](#key-history) first. Then add the DNS TXT record at your DNS provider.
   - **Step 3:** For unsigned DNS, [request a capture](https://sdpp.net/publishers.html#witnesses) and select both the public record and website checks. Click **Check domain setup**. Look for `Ready (DNSSEC)`, `Ready (DNS + witness)` or `Ready (DNS + public record)`.
   - **Step 4:** Sign Media Library files right in your browser — or optionally enable automatic server-side signing with the standalone `sdpp` CLI.

DNSSEC needs only the authenticated record. For unsigned DNS, three resolvers, the `.txt` file, signed history and a dated witness replay must agree. The browser asks Internet Archive for dates and compares Arquivo.pt copies. Both see your address and the URL. A matching replay suffices for setup; the public-record label normally requires 30 days. To check Wayback replay bytes, use `sdpp check-domain DOMAIN SELECTOR`. Never store archive credentials in WordPress.

## Optional Automatic Background Signing (CLI)

If your server allows running binaries (`proc_open`), install the single-file `sdpp` CLI from [sdpp.net/downloads.html](https://sdpp.net/downloads.html) and add these constants to `wp-config.php` (never store private keys in the database):

```php
define('SDPP_CLI_PATH', '/usr/local/bin/sdpp');
define('SDPP_KEY_PATH', '/path/outside/webroot/press1.pem');
define('SDPP_KEY_PASSPHRASE', 'your-passphrase');
```

The checkbox alone never grants approval. Only administrator uploads are eligible. Your code must implement the `sdpp_approved_for_signing` filter (default `false`, second argument: attachment ID) and return `true` only after editorial approval of that file. Never approve unreviewed uploads.

Then enable **Auto-sign new uploads** under **Settings → SDPP Provenance → Step 4**.

## Shortcodes

- `[sdpp_badge id="123"]` — displays a signed-by badge and link to `https://sdpp.net/verify-file.html` (plus `.sdpp` download link if detached).
- `[sdpp_download id="123" label="Download signed PDF"]` — renders a download link with provenance badge.

## Key history

The [signed history](https://sdpp.net/key-history.html) is required for unsigned DNS publishers and optional with DNSSEC. Readers need not fetch it. Maintain it offline with the `sdpp` CLI (`history-add`, `history-retire` and `history-revoke`; see the [publisher guide](https://sdpp.net/publishers.html#key-history)) and upload `entries.txt`, unchanged, to `/.well-known/sdpp/history/` in your site's document root (usually the WordPress folder).

The plugin does not store, create or intercept this file. WordPress's standard rewrite rules (the Apache `.htaccess` rules and the usual nginx `try_files $uri $uri/ /index.php?$args`) let the web server serve any file that exists before WordPress runs, and the plugin only answers `<selector>.txt` and `<selector>.pub` requests that reach WordPress. A history request that reaches WordPress, because the file is missing, gets a 404, which verifiers read as "no key history".

Serve the history as `text/plain` with `Access-Control-Allow-Origin: *`, so that browser checkers can read it. On Apache, put this `.htaccess` file in the `history` folder:

```apache
AddType text/plain .txt
AddCharset utf-8 .txt
<IfModule mod_headers.c>
  Header set Access-Control-Allow-Origin "*"
  Header set X-Content-Type-Options "nosniff"
</IfModule>
```

On nginx, add this to the `server` block (an exact match wins over rules that block dot-folders or `.txt` files):

```nginx
location = /.well-known/sdpp/history/entries.txt {
    types { }
    default_type "text/plain; charset=utf-8";
    add_header Access-Control-Allow-Origin "*" always;
    add_header X-Content-Type-Options "nosniff" always;
    try_files $uri =404;
}
```

Upload in binary mode: `entries.txt` must keep its LF line endings byte for byte. Then check it with `curl -sI https://example.org/.well-known/sdpp/history/entries.txt` (expect `200`, `text/plain` and the CORS header) and `sdpp history-verify --domain example.org`.

## License

BSD-3-Clause
