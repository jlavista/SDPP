# SDPP Provenance for WordPress (0.4.0-preview.1)

Publish post-quantum SDPP domain keys at `/.well-known/sdpp/` and sign uploaded WordPress PDFs, images, and documents — with zero FTP uploads and no private keys ever stored in your WordPress database.

## Installation (2 minutes)

1. Build the preview with `npm run build` at the source root. Use `dist/downloads/sdpp-wordpress-0.4.0-preview.1.zip`. The published 0.3.0 plugin predates witnesses.
2. In WordPress Admin, go to **Plugins → Add New → Upload Plugin**, choose the ZIP, and click **Install Now → Activate**.
3. Open **Settings → SDPP Provenance** and follow the 4-step wizard:
   - **Step 1:** Generate an ML-DSA-87 signing key in your browser (your `.pem` downloads to your computer; WordPress stores only the public `.txt` and `.pub` records).
   - **Step 2:** Copy-paste the single DNS TXT record into your DNS provider.
   - **Step 3:** Click **Check domain setup**. Look for `Ready (DNSSEC)`, `Ready (DNS, 3 resolvers)` or `Ready (DNS + public record)`.
   - **Step 4:** Sign Media Library files right in your browser — or optionally enable automatic server-side signing with the standalone `sdpp` CLI.

For a proven unsigned delegation, three independent resolvers must agree. By default, the browser then asks Internet Archive for dates and Arquivo.pt for copies of the exact `.txt` URL. Both see your address and the URL. A matching run at least 30 days old adds the public-record label; a newest conflict stops the check. You can disable archive lookups or separately check the hosted files. Request [captures](https://sdpp.net/publishers.html#witnesses) separately; no archive credentials belong in WordPress.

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

## Key history (optional)

An SDPP [key history](https://sdpp.net/key-history.html) is an optional, append-only record of your domain's key changes. It never changes a verification result. You make it offline with the `sdpp` CLI (`sdpp history-add`, `history-retire`, `history-revoke` and `history-log`; see the [publisher guide](https://sdpp.net/publishers.html#key-history)) and upload its files, unchanged, to `/.well-known/sdpp/history/` in your site's document root (usually the WordPress folder):

- `entries.txt`, the history itself
- `0.proof`, `1.proof`, … the Sigsum transparency-log proof of each entry
- `submitter.pub`, the public key that submits entries to the log

The plugin does not store, create or intercept these files. WordPress's standard rewrite rules (the Apache `.htaccess` rules and the usual nginx `try_files $uri $uri/ /index.php?$args`) let the web server serve any file that exists before WordPress runs, and the plugin only answers `<selector>.txt` and `<selector>.pub` requests that reach WordPress. A history request that reaches WordPress, because the file is missing, gets a 404, which verifiers read as "no key history".

Serve the files as `text/plain` with `Access-Control-Allow-Origin: *`, so that browser checkers can read them. On Apache, put this `.htaccess` file in the `history` folder (Apache's default type for `.pub` is not text):

```apache
AddType text/plain .txt .proof .pub
AddCharset utf-8 .txt .proof .pub
<IfModule mod_headers.c>
  Header set Access-Control-Allow-Origin "*"
  Header set X-Content-Type-Options "nosniff"
</IfModule>
```

On nginx, add this to the `server` block (`^~` makes it win over rules that block dot-folders or `.txt` files):

```nginx
location ^~ /.well-known/sdpp/history/ {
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
