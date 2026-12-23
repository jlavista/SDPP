# SDPP Provenance — Open Journal Systems (OJS 3.3 / 3.4) Plugin

Requires PHP 8.0 or later and a compatible OJS installation. Use a PHP release still receiving security updates.

Sign published academic PDFs with **Simple Domain Provenance Protocol (SDPP)** post-quantum ML-DSA signatures and RFC 3161 timestamps right inside OJS.

## Install (2 minutes)

1. Build the preview with `npm run build` at the source root. Use `dist/downloads/sdpp-ojs-0.4.0-preview.4.tar.gz` (OJS numeric version `0.4.0.4`). The published 0.3.0 plugin predates witnesses.
2. In OJS, go to **Website Settings → Plugins → Upload A New Plugin** and upload the preview archive.
3. Enable **SDPP Provenance** under **Generic Plugins**, then click **Settings**.
4. Click **Generate ML-DSA-87 Key Pair** (private `.pem` downloads straight to your computer — never saved in OJS) and **Save**. Use DNSSEC if available. For unsigned DNS, publish the [signed key history](#key-history) first. Then add the displayed DNS TXT record.
5. For unsigned DNS, [request a capture](https://sdpp.net/publishers.html#witnesses) and select both the public record and website checks. Click **Check domain setup** before signing.

DNSSEC needs only the authenticated record. For unsigned DNS, three resolvers, the website record, signed history and a dated witness replay must agree. The browser shows Wayback dates and compares Arquivo.pt captures. Both services see your address and the key URL, not the article. To check Wayback replay bytes, use `sdpp check-domain DOMAIN SELECTOR`.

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

## Key history

The [signed history](https://sdpp.net/key-history.html) is required for unsigned DNS publishers and optional with DNSSEC. Readers need not fetch it. Maintain it offline with the `sdpp` CLI (`history-add`, `history-retire` and `history-revoke`; see the [publisher guide](https://sdpp.net/publishers.html#key-history)) and upload `entries.txt`, unchanged, to `/.well-known/sdpp/history/` at the root of the domain (one history per domain, shared by all journals on it).

The plugin does not store, create or intercept this file: its `LoadHandler` hook claims only `/.well-known/sdpp/<selector>.txt` and `<selector>.pub` requests that reach OJS, and leaves every other path to OJS and the web server. The usual OJS rewrite rules send a request to `index.php` only when no file exists, so the web server serves the history directly. If you use the SDPP Cloudflare Worker, it passes this path through to your server.

Serve the history as `text/plain` with `Access-Control-Allow-Origin: *`, so that browser checkers can read it. On Apache, put this `.htaccess` file in the `history` folder:

```apache
AddType text/plain .txt
AddCharset utf-8 .txt
<IfModule mod_headers.c>
  Header set Access-Control-Allow-Origin "*"
  Header set X-Content-Type-Options "nosniff"
</IfModule>
```

On Nginx, add this to the `server` block (an exact match wins over rules that block dot-folders):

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

BSD-3-Clause — see https://sdpp.net
