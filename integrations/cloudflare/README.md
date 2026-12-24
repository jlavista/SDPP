# SDPP for Cloudflare (Worker + 1-Command Setup)

Publish SDPP key records at the edge on a website fronted by Cloudflare.

Because Cloudflare controls both DNS and edge routing, this package sets up:
1. Your DNS TXT record (`<selector>._sdpp.<domain>`)
2. An edge Worker serving `https://<domain>/.well-known/sdpp/<selector>.txt` and `<selector>.pub` with exact `Content-Type: text/plain; charset=utf-8` and `Access-Control-Allow-Origin: *` headers
3. Passthrough for URLs outside `/.well-known/sdpp/` only. Unknown paths inside it return 404.

No private keys are ever uploaded to Cloudflare. Keep your `.pem` private key offline or in your signing environment.

**Prefer DNSSEC:** an authenticated TXT record is enough. **For unsigned DNS**, check that the exact HTTPS `<selector>.txt` URL returns the DNS line without redirects. Request a [witness capture](https://sdpp.net/publishers.html#witnesses) separately and confirm a matching replay before signing. Refresh it after changes. The Worker does not submit URLs or authorize keys. Its CORS header lets a browser inspect the live file; archive replay depends on the archive's own headers.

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

`SDPP_KEYS` supports multiple selectors simultaneously. Add the new selector alongside the old one. The setup script checks existing Worker and DNS records before writing. Manual deployments must preserve these bindings too.

Keep a private list of every selector you use, even after deletion or revocation. Use a new selector for each new key or algorithm. A retirement cutoff (`na`) can be set once; do not change or remove it. To revoke, keep the algorithm, empty `ph=` and omit `na`. Revoke in DNS immediately. With unsigned DNS, update the website record and request a fresh [witness capture](https://sdpp.net/publishers.html#witnesses) after every change.

## License

BSD-3-Clause
