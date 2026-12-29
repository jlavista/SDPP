# SDPP Provenance — Open Journal Systems (OJS 3.3 / 3.4) Plugin

Requires PHP 8.0 or later and a compatible OJS installation. Use a PHP release still receiving security updates.

Sign published academic PDFs with **Simple Domain Provenance Protocol (SDPP)** post-quantum ML-DSA signatures and RFC 3161 timestamps right inside OJS.

## Install (2 minutes)

1. Build the preview with `npm run build` at the source root. Use `dist/downloads/sdpp-ojs-0.4.0-preview.10.tar.gz` (OJS numeric version `0.4.0.10`). The published 0.3.0 plugin predates witnesses.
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

If your web server serves static files from a separate root before OJS handles requests, ensure `/.well-known/sdpp/` either proxies to OJS or serves the static `.json` record with `Content-Type: application/json` and `Access-Control-Allow-Origin: *`. Alternatively, pair OJS with the **SDPP Cloudflare Worker** (`https://sdpp.net/integrations.html`) for instant edge key hosting.

## Selector lifetime

Paste one publisher JSON line, not DNS or bare Base64. OJS serves `/.well-known/sdpp/<hash-stem>.json` with one terminal LF (4096 bytes maximum). Keep `v`, `d`, `s`, `a`, `p`, `ph` and optional `na` in that order without spaces or escapes. DNS omits `d`, `s` and `p`. Use a lowercase ASCII signing domain; IDNA A-labels require PHP intl.

The stem uses the first 20 lowercase Base32 symbols of the decoded SHA-512 fingerprint, grouped by fours with hyphens. `p` and `ph` are standard padded Base64 of the raw ML-DSA key (2592 bytes for ML-DSA-87, 1952 for ML-DSA-65) and its full digest. Save every selector and full fingerprint. Rotate with a fresh selector and key; never relabel or reuse a path, including across journals on the same host. Set the same integer `na` cutoff (Unix seconds) once in DNS and JSON. To revoke, update DNS immediately, then publish JSON with the same identity and algorithm, empty `"ph":""` and no `p` or `na`. OJS retains the original URL.

Older records with verified key bytes or a tombstone automatically serve JSON. If only a fingerprint was saved, the selector and path stay reserved but cannot serve JSON until you supply matching JSON with the original key and any cutoff. Update or retire separate static copies when changing a record. For unsigned DNS, request a fresh [witness capture](https://sdpp.net/publishers.html#witnesses) of the JSON URL after upgrading or changing a record. A capture at another URL does not count.

## License

BSD-3-Clause — see https://sdpp.net
