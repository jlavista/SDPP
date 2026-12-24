# SDPP Provenance for WordPress (0.4.0-preview.6)

Publish SDPP key records at `/.well-known/sdpp/` and sign uploaded WordPress documents and images without storing private keys in the WordPress database.

## Installation (2 minutes)

1. Build the preview with `npm run build` at the source root. Use `dist/downloads/sdpp-wordpress-0.4.0-preview.6.zip`. The published 0.3.0 plugin predates witnesses.
2. In WordPress Admin, go to **Plugins → Add New → Upload Plugin**, choose the ZIP, and click **Install Now → Activate**.
3. Open **Settings → SDPP Provenance** and follow the 4-step wizard:
   - **Step 1:** Generate an ML-DSA-87 signing key in your browser (your `.pem` downloads to your computer; WordPress stores only the public `.txt` and `.pub` records). The key file starts with the domain and selector it signs as. Already have a key? Choose its `.pem`: WordPress publishes its public records under the name in the file.
   - **Step 2:** Use DNSSEC if available. Add the DNS TXT record at your DNS provider.
   - **Step 3:** For unsigned DNS, [request a capture](https://sdpp.net/publishers.html#witnesses) and select both the public record and website checks. Click **Check domain setup**. Look for `Ready (DNSSEC)`, `Ready (DNS + witness)` or `Ready (DNS + public record)`.
   - **Step 4:** Sign Media Library files right in your browser — or optionally enable automatic server-side signing with the standalone `sdpp` CLI. Choosing a key file shows the name it signs as. It signs only as this site's active key: its domain and active selector, with a published key record that is not revoked or retired and matches the key.

DNSSEC needs only the authenticated record. For unsigned DNS, three resolvers, the `.txt` file and a dated witness replay must agree. The browser asks Internet Archive for dates and compares Arquivo.pt copies. Both see your address and the URL. A matching replay suffices for setup; the public-record label normally requires 30 days. To check Wayback replay bytes, use `sdpp check-domain DOMAIN SELECTOR`. Never store archive credentials in WordPress.

## Optional Automatic Background Signing (CLI)

If your server allows running binaries (`proc_open`), install the single-file `sdpp` CLI from [sdpp.net/downloads.html](https://sdpp.net/downloads.html) and add these constants to `wp-config.php` (never store private keys in the database):

```php
define('SDPP_CLI_PATH', '/usr/local/bin/sdpp');
define('SDPP_KEY_PATH', '/path/outside/webroot/press1.pem');
define('SDPP_KEY_PASSPHRASE', 'your-passphrase');
```

The key file names the domain and selector it signs as in its first lines:

```text
SDPP-Domain: example.org
SDPP-Selector: press1

-----BEGIN ENCRYPTED PRIVATE KEY-----
...
```

Signing fails closed. Before running the CLI, the plugin reads these lines (without the passphrase) and requires this site's domain and active selector, whose published key record must be active (not revoked or retired). Before replacing a file or its `.sdpp` sidecar, it requires the CLI to report the same domain, selector and key record. Otherwise the file and its metadata stay unchanged. **Settings → SDPP Provenance → Step 4** shows the name the key file signs as.

The checkbox alone never grants approval. Only administrator uploads are eligible. Your code must implement the `sdpp_approved_for_signing` filter (default `false`, second argument: attachment ID) and return `true` only after editorial approval of that file. Never approve unreviewed uploads.

Then enable **Auto-sign new uploads** under **Settings → SDPP Provenance → Step 4**.

## Shortcodes

- `[sdpp_badge id="123"]` — displays a signed-by badge and link to `https://sdpp.net/verify-file.html` (plus `.sdpp` download link if detached).
- `[sdpp_download id="123" label="Download signed PDF"]` — renders a download link with provenance badge.

## Selector lifetime

Keep a private list of every selector you use, even after deletion or revocation. Use a new selector for each new key or algorithm. A retirement cutoff (`na`) can be set once; do not change or remove it. To revoke, keep the algorithm, empty `ph=` and omit `na`. Revoke in DNS immediately. With unsigned DNS, update the website record and request a fresh [witness capture](https://sdpp.net/publishers.html#witnesses) after every change.

## License

BSD-3-Clause
