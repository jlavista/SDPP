# SDPP Provenance — Open Journal Systems (OJS 3.3 / 3.4) Plugin

Requires PHP 8.0 or later and a compatible OJS installation. Use a PHP release still receiving security updates.

Sign published academic PDFs with **Simple Domain Provenance Protocol (SDPP)** post-quantum ML-DSA signatures and RFC 3161 timestamps right inside OJS.

## Install (2 minutes)

1. Build the preview with `npm run build` at the source root. Use `dist/downloads/sdpp-ojs-0.4.0-preview.6.tar.gz` (OJS numeric version `0.4.0.6`). The published 0.3.0 plugin predates witnesses.
2. In OJS, go to **Website Settings → Plugins → Upload A New Plugin** and upload the preview archive.
3. Enable **SDPP Provenance** under **Generic Plugins**, then click **Settings**.
4. Click **Generate ML-DSA-87 Key Pair** (private `.pem` downloads straight to your computer — never saved in OJS) and **Save**. Use DNSSEC if available. Add the displayed DNS TXT record.
5. For unsigned DNS, [request a capture](https://sdpp.net/publishers.html#witnesses) and select both the public record and website checks. Click **Check domain setup** before signing.

DNSSEC needs only the authenticated record. For unsigned DNS, three resolvers, the website record and a dated witness replay must agree. The browser shows Wayback dates and compares Arquivo.pt captures. Both services see your address and the key URL, not the article. To check Wayback replay bytes, use `sdpp check-domain DOMAIN SELECTOR`.

## Automatic PDF Galley Signing on Publication (optional)

Install the standalone `sdpp` CLI from https://sdpp.net/downloads.html and add a `[sdpp]` section to your OJS `config.inc.php` (never inside the database or public webroot):

```ini
[sdpp]
cli_path = "/usr/local/bin/sdpp"
key_path = "/etc/sdpp/journal1.pem"
key_passphrase = "your-strong-passphrase"
```

Once enabled in plugin settings, every newly published PDF galley is automatically signed in-place (`--embed`) with an embedded ML-DSA signature and RFC 3161 timestamp during `Publication::publish`.

The key file starts with the domain and selector it signs as, for example `SDPP-Domain: journal.example.org` and `SDPP-Selector: journal1`, then an empty line and the PEM key. Keys generated in the browser already have these lines. One `key_path` serves every journal on the server, so a galley is signed only for the journal whose saved domain and active selector the key file names, and only while that selector's key record is active (not revoked or retired). Before replacing a galley, the plugin also requires the CLI to report the same domain, selector and key record, and an embedded signature. Otherwise the PDF stays unchanged and the reason is logged. The settings page shows the name the key file signs as.

## Note on `/.well-known/sdpp/` routing

If your web server serves static files from a separate root before OJS handles requests, ensure `/.well-known/sdpp/` either proxies to OJS or serves static `.txt` / `.pub` files with `Content-Type: text/plain; charset=utf-8` and `Access-Control-Allow-Origin: *`. Alternatively, pair OJS with the **SDPP Cloudflare Worker** (`https://sdpp.net/integrations.html`) for instant edge key hosting.

## Selector lifetime

Keep a private list of every selector you use, even after deletion or revocation. Use a new selector for each new key or algorithm. A retirement cutoff (`na`) can be set once; do not change or remove it. To revoke, keep the algorithm, empty `ph=` and omit `na`. Revoke in DNS immediately. With unsigned DNS, update the website record and request a fresh [witness capture](https://sdpp.net/publishers.html#witnesses) after every change.

## License

BSD-3-Clause — see https://sdpp.net
