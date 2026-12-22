# SDPP Provenance — Open Journal Systems (OJS 3.3 / 3.4) Plugin

Requires PHP 8.0 or later and a compatible OJS installation. Use a PHP release still receiving security updates.

Cryptographically sign published academic PDFs with **Simple Document Provenance Protocol (SDPP)** post-quantum ML-DSA signatures and RFC 3161 timestamps right inside OJS.

## Install (2 minutes)

1. Build the preview with `npm run build` at the source root. Use `dist/downloads/sdpp-ojs-0.4.0-preview.1.tar.gz` (OJS numeric version `0.4.0.0`). The published 0.3.0 plugin predates witnesses.
2. In OJS, go to **Website Settings → Plugins → Upload A New Plugin** and upload the preview archive.
3. Enable **SDPP Provenance** under **Generic Plugins**, then click **Settings**.
4. Click **Generate ML-DSA-87 Key Pair** (private `.pem` downloads straight to your computer — never saved in OJS), add the displayed DNS TXT record, and click **Save**.
5. Click **Check domain setup**. The browser requires DNSSEC or, for a proven unsigned delegation, agreement by three independent resolvers.

After agreement, an optional public-record check shows Wayback dates and compares Arquivo.pt copies. Both services see your address and key URL, not the article. A newest conflict stops the check; an outage does not. You can switch off archive lookups or separately check the hosted files. Request [captures](https://sdpp.net/publishers.html#witnesses) separately.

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

## Key history (optional)

An SDPP [key history](https://sdpp.net/key-history.html) is an optional, append-only record of your domain's key changes. It never changes a verification result. You make it offline with the `sdpp` CLI (`sdpp history-add`, `history-retire`, `history-revoke` and `history-log`; see the [publisher guide](https://sdpp.net/publishers.html#key-history)) and upload its files, unchanged, to `/.well-known/sdpp/history/` at the root of the domain (one history per domain, shared by all journals on it):

- `entries.txt`, the history itself
- `0.proof`, `1.proof`, … the Sigsum transparency-log proof of each entry
- `submitter.pub`, the public key that submits entries to the log

The plugin does not store, create or intercept these files: its `LoadHandler` hook claims only `/.well-known/sdpp/<selector>.txt` and `<selector>.pub` requests that reach OJS, and leaves every other path to OJS and the web server. The usual OJS rewrite rules send a request to `index.php` only when no file exists, so the web server serves the history files directly. If you use the SDPP Cloudflare Worker, it passes these paths through to your server.

Serve the files as `text/plain` with `Access-Control-Allow-Origin: *`, so that browser checkers can read them. On Apache, put this `.htaccess` file in the `history` folder (Apache's default type for `.pub` is not text):

```apache
AddType text/plain .txt .proof .pub
AddCharset utf-8 .txt .proof .pub
<IfModule mod_headers.c>
  Header set Access-Control-Allow-Origin "*"
  Header set X-Content-Type-Options "nosniff"
</IfModule>
```

On Nginx, add this to the `server` block (`^~` makes it win over rules that block dot-folders):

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

BSD-3-Clause — see https://sdpp.net
