# SDPP for Cloudflare (Worker + 1-Command Setup)

Publish SDPP key records at the edge on a website fronted by Cloudflare. With unsigned DNS your origin must also serve a signed key history.

Because Cloudflare controls both DNS and edge routing, this package sets up:
1. Your DNS TXT record (`<selector>._sdpp.<domain>`)
2. An edge Worker serving `https://<domain>/.well-known/sdpp/<selector>.txt` and `<selector>.pub` with exact `Content-Type: text/plain; charset=utf-8` and `Access-Control-Allow-Origin: *` headers
3. Passthrough for your [key history](#key-history) at `/.well-known/sdpp/history/entries.txt` and for URLs outside `/.well-known/sdpp/`

No private keys are ever uploaded to Cloudflare. Keep your `.pem` private key offline or in your signing environment.

**Prefer DNSSEC:** an authenticated TXT record is enough. **For unsigned DNS**, publish the signed history on the origin before adding a DNS record with either method below. Check that the exact HTTPS `<selector>.txt` URL returns the DNS line without redirects. Request a [witness capture](https://sdpp.net/publishers.html#witnesses) separately and confirm a matching replay before signing. Refresh it after changes. The Worker does not submit URLs or authorize keys. Its CORS header lets a browser inspect the live file; archive replay depends on the archive's own headers.

---

## Prerequisite: Proxied (Orange-Cloud) Hostname

Cloudflare Worker Routes only run on **proxied (orange-cloud)** hostnames. If your domain is currently DNS-only (grey cloud) — or if your host requires grey-cloud DNS records — Worker Routes will not intercept `/.well-known/sdpp/`. In that case, enable orange-cloud proxying on Cloudflare or publish `/.well-known/sdpp/` directly on your origin using the [SDPP Setup Wizard](https://sdpp.net/setup.html).

---

## Option A — Copy-Paste in Cloudflare Dashboard (No Terminal Needed)

1. Generate your key in the [SDPP Setup Wizard](https://sdpp.net/setup.html) (or [Integrations Worker Builder](https://sdpp.net/integrations.html#cloudflare)).
2. Add the DNS TXT record in **Cloudflare Dashboard → DNS → Records**.
3. Open **Workers & Pages → Create → Create Worker**, paste the generated `worker.js`, and click **Deploy**.
4. Open **Your Domain → Workers Routes → Add route**:
   - **Route:** `yourdomain.com/.well-known/sdpp/*`
   - **Worker:** your new Worker
5. Verify live at [sdpp.net/check-domain.html](https://sdpp.net/check-domain.html).

---

## Option B — 1-Command Automated Setup (DNS + Worker + Route)

Requires Node.js 24+ (zero npm installs needed):

1. Create a scoped Cloudflare API token (**My Profile → API Tokens → Create Custom Token**) with only:
   - **Zone → Zone → Read** (your domain)
   - **Zone → DNS → Edit** (your domain)
   - **Zone → Workers Routes → Edit** (your domain)
   - **Account → Workers Scripts → Edit**
2. Run:

```bash
export CLOUDFLARE_API_TOKEN="your-scoped-token"
node setup-cloudflare.mjs \
  --domain example.org \
  --selector press1 \
  --txt ./press1.txt \
  --pub ./press1.pub
```

Each domain gets its own Worker name (`sdpp-<domain>`) so multiple domains on one Cloudflare account never collide, and running the command again with a new selector (for example `press2`) automatically **merges** the new key alongside your existing selectors rather than overwriting them.

Add `--dry-run` first if you want to preview the DNS record and Worker payload before touching Cloudflare.

---

## Option C — Deploy with Wrangler

Edit `wrangler.toml` with your domain and `SDPP_KEYS` JSON, then run:

```bash
npx wrangler deploy
```

## Key Rotation & Revocation

`SDPP_KEYS` supports multiple selectors simultaneously. To rotate keys, add the new selector alongside the old one. To revoke a compromised selector, set its `txt` to the empty-fingerprint revocation record (`v=SDPP1; a=mldsa87; ph=`) and update the DNS TXT record to match.

## Key history

Maintain the [signed history](https://sdpp.net/key-history.html) with `sdpp history-add`, `history-retire` and `history-revoke` (see the [publisher guide](https://sdpp.net/publishers.html#key-history)). Readers do not need to retrieve it. Keep `/.well-known/sdpp/history/entries.txt` on your origin. For that exact history path the Worker passes `GET` and `HEAD` through to your origin with `fetch(request)` and sets `Access-Control-Allow-Origin: *` so browser checkers can read the response.

`OPTIONS` gets the same CORS answer as for key files, other methods get 405, and every other path under `/.well-known/sdpp/` stays 404, including other names in `history/` and encoded path tricks. Your origin must serve `entries.txt` as `text/plain` and keep its LF line endings byte for byte. Your origin's other headers, status codes and caching are not changed. If the origin cannot serve the history, use DNSSEC or arrange separate hosting at the required path before using unsigned DNS.

## License

BSD-3-Clause
