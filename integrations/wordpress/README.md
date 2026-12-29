# SDPP Provenance for WordPress (0.4.0-preview.10)

Publish SDPP key records at `/.well-known/sdpp/` and sign uploaded WordPress documents and images without storing private keys in the WordPress database.

## Installation (2 minutes)

1. Build the preview with `npm run build` at the source root. Use `dist/downloads/sdpp-wordpress-0.4.0-preview.10.zip`. The published 0.3.0 plugin predates witnesses.
2. In WordPress Admin, go to **Plugins → Add New → Upload Plugin**, choose the ZIP, and click **Install Now → Activate**.
3. Open **Settings → SDPP Provenance** and follow the 4-step wizard:
   - **Step 1:** Generate an ML-DSA-87 signing key in your browser (your `.pem` downloads to your computer; WordPress stores only public information). The key file starts with the domain and selector it signs as. Already have a key? Choose its `.pem`: WordPress publishes its JSON record under the name in the file.
   - **Step 2:** Use DNSSEC if available. Add the DNS TXT record at your DNS provider.
   - **Step 3:** For unsigned DNS, [request a capture](https://sdpp.net/publishers.html#witnesses) and select both the public record and website checks. Click **Check domain setup**. Look for `Ready (DNSSEC)` or `Ready (DNS + public record)`.
   - **Step 4:** Sign Media Library files right in your browser — or optionally enable automatic server-side signing with the standalone `sdpp` CLI. Choosing a key file shows the name it signs as. It signs only as this site's active key: its domain and active selector, with a published key record that is not revoked or retired and matches the key.

DNSSEC needs only the authenticated record. For unsigned DNS, three resolvers, the `.json` file and a dated witness replay must agree. The browser asks Internet Archive for dates and compares Arquivo.pt copies. Both see your address and the URL. A matching replay suffices for setup; readers see a new-key warning until it is 30 days old. To check Wayback replay bytes, use `sdpp check-domain DOMAIN SELECTOR`. Never store archive credentials in WordPress.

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

Paste one publisher JSON line, not DNS or bare Base64. WordPress serves `/.well-known/sdpp/<hash-stem>.json` as `application/json` with one terminal LF (4096 bytes maximum). Keep `v`, `d`, `s`, `a`, `p`, `ph` and optional `na` in that order without spaces or escapes. DNS omits `d`, `s` and `p`. Use a lowercase ASCII signing domain; IDNA A-labels require PHP intl.

The stem uses the first 20 lowercase Base32 symbols of the decoded SHA-512 fingerprint, grouped by fours with hyphens. `p` and `ph` are standard padded Base64 of the raw ML-DSA key (2592 bytes for ML-DSA-87, 1952 for ML-DSA-65) and its full digest. Save every selector and full fingerprint. Rotate with a fresh selector and key; never relabel or reuse a path. Set the same integer `na` cutoff (Unix seconds) once in DNS and JSON. To revoke, update DNS immediately, then publish JSON with the same identity and algorithm, empty `"ph":""` and no `p` or `na`. WordPress retains the original URL and forbids deletion.

Older records with verified key bytes or a tombstone automatically serve JSON. If only a fingerprint was saved, the selector and path stay reserved but cannot serve JSON until you supply the original key or matching JSON, including any cutoff. Update or retire separate static copies when changing a record. For unsigned DNS, request a fresh [witness capture](https://sdpp.net/publishers.html#witnesses) of the JSON URL after upgrading or changing a record. A capture at another URL does not count.

## License

BSD-3-Clause
