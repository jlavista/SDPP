# SDPP Provenance for WordPress (v0.1.0)

Publish post-quantum SDPP domain keys at `/.well-known/sdpp/` and sign uploaded WordPress PDFs, images, and documents — with zero FTP uploads and no private keys ever stored in your WordPress database.

## Installation (2 minutes)

1. Download `sdpp-wordpress-0.1.0.zip` from [sdpp.net/integrations.html](https://sdpp.net/integrations.html).
2. In WordPress Admin, go to **Plugins → Add New → Upload Plugin**, choose the ZIP, and click **Install Now → Activate**.
3. Open **Settings → SDPP Provenance** and follow the 4-step wizard:
   - **Step 1:** Generate an ML-DSA-87 signing key in your browser (your `.pem` downloads to your computer; WordPress stores only the public `.txt` and `.pub` records).
   - **Step 2:** Copy-paste the single DNS TXT record into your DNS provider.
   - **Step 3:** Click **Check DNS & HTTPS now** to verify `Ready (DNS + HTTPS)` or `Ready (DNSSEC)`.
   - **Step 4:** Sign Media Library files right in your browser — or optionally enable automatic server-side signing with the standalone `sdpp` CLI.

## Optional Automatic Background Signing (CLI)

If your server allows running binaries (`proc_open`), install the single-file `sdpp` CLI from [sdpp.net/downloads.html](https://sdpp.net/downloads.html) and add these constants to `wp-config.php` (never store private keys in the database):

```php
define('SDPP_CLI_PATH', '/usr/local/bin/sdpp');
define('SDPP_KEY_PATH', '/path/outside/webroot/press1.pem');
define('SDPP_KEY_PASSPHRASE', 'your-passphrase');
```

Then enable **Auto-sign new uploads** under **Settings → SDPP Provenance → Step 4**.

## Shortcodes

- `[sdpp_badge id="123"]` — displays a signed-by badge and link to `https://sdpp.net/verify-file.html` (plus `.sdpp` download link if detached).
- `[sdpp_download id="123" label="Download signed PDF"]` — renders a download link with provenance badge.

## License

BSD-3-Clause
