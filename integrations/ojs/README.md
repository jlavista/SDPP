# SDPP Provenance — Open Journal Systems (OJS 3.3 / 3.4) Plugin

Cryptographically sign published academic PDFs with **Simple Document Provenance Protocol (SDPP)** post-quantum ML-DSA signatures and RFC 3161 timestamps right inside OJS.

## Install (2 minutes)

1. Download **`sdpp-ojs-0.1.0.tar.gz`** from https://sdpp.net/integrations.html.
2. In OJS, go to **Website Settings → Plugins → Upload A New Plugin** and upload `sdpp-ojs-0.1.0.tar.gz`.
3. Enable **SDPP Provenance** under **Generic Plugins**, then click **Settings**.
4. Click **Generate ML-DSA-87 Key Pair** (private `.pem` downloads straight to your computer — never saved in OJS), add the displayed DNS TXT record, and click **Save**.
5. Click **Check DNS & HTTPS Live** to confirm `Ready`.

## Automatic PDF Galley Signing on Publication (optional)

Install the standalone `sdpp` CLI from https://sdpp.net/downloads.html and add a `[sdpp]` section to your OJS `config.inc.php` (never inside the database or public webroot):

```ini
[sdpp]
cli_path = "/usr/local/bin/sdpp"
key_path = "/etc/sdpp/journal1.pem"
key_passphrase = "your-strong-passphrase"
```

Once enabled in plugin settings, every newly published PDF galley is automatically signed in-place (`--embed`) with an embedded ML-DSA signature and RFC 3161 timestamp during `Publication::publish`.

## Note on `/.well-known/sdpp/` routing

If your web server serves static files from a separate root before OJS handles requests, ensure `/.well-known/sdpp/` either proxies to OJS or serves static `.txt` / `.pub` files with `Content-Type: text/plain; charset=utf-8` and `Access-Control-Allow-Origin: *`. Alternatively, pair OJS with the **SDPP Cloudflare Worker** (`https://sdpp.net/integrations.html`) for instant edge key hosting.

## License

BSD-3-Clause — see https://sdpp.net
