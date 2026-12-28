# SDPP for Cloudflare (Worker + 1-Command Setup)

Publish SDPP key records at the edge on a website fronted by Cloudflare.

Because Cloudflare controls both DNS and edge routing, this package sets up:
1. Your DNS TXT record (`<selector>._sdpp.<domain>`)
2. An edge Worker serving `https://<domain>/.well-known/sdpp/<hash-stem>.txt` and optional `<hash-stem>.pub` with `Content-Type: text/plain; charset=utf-8` and `Access-Control-Allow-Origin: *` headers
3. Passthrough for URLs outside `/.well-known/sdpp/` only. Unknown paths inside it return 404.

No private keys are ever uploaded to Cloudflare. Keep your `.pem` private key offline or in your signing environment.

**Prefer DNSSEC:** an authenticated TXT record is enough. **For unsigned DNS**, check that the exact HTTPS `<hash-stem>.txt` URL returns the corresponding labeled record without redirects. Request a [witness capture](https://sdpp.net/publishers.html#witnesses) separately and confirm a matching replay before signing. Refresh it after changes. The Worker does not submit URLs or authorize keys. Its CORS header lets a browser inspect the live file; archive replay depends on the archive's own headers.

The DNS value remains `v=SDPP1; a=mldsa87; ph=…` at `key1._sdpp.example.org`. The website files carry the domain and selector. For example, this **test key only** has a website record at `https://example.org/.well-known/sdpp/gh7q-lenc-mzts-7hep-z4d3.txt`:

```text
v=SDPP1; d=example.org; s=key1; a=mldsa87; ph=Mf8FkaJmZy+cj88HurikN3SG5CWS+weI1tqjLmdlaKkX9DBgNSgatU/XGm84+iRe448ueEjdNVzLqMSix2Reyg==
```

The matching `.pub` starts `v=SDPP1; d=example.org; s=key1; a=mldsa87; p=` followed by the canonical padded Base64 public key. The Worker emits one ASCII line with LF (512 bytes maximum for `.txt`, 4096 for `.pub`). SHA-512 covers only the raw FIPS 204 public key (2592 bytes for ML-DSA-87, 1952 for ML-DSA-65), not its encoding or labels. Standard padded Base64 of all 64 digest bytes is `ph`; the first 20 lowercase RFC 4648 Base32 symbols of the **same bytes**, grouped by fours with hyphens, form the stem. A filename is not proof: all 64 bytes, the algorithm and both labels must match.

For offline inspection, import `inspectPublicFile` from `./src/worker.js` and pass the complete text to `await inspectPublicFile(text)`. It reconstructs the declared identity and URL without a filename or network request. The result always has `authorized: false`.

---

## Prerequisite: Proxied (Orange-Cloud) Hostname

Cloudflare Worker Routes only run on **proxied (orange-cloud)** hostnames. If your domain is currently DNS-only (grey cloud) — or if your host requires grey-cloud DNS records — Worker Routes will not intercept `/.well-known/sdpp/`. In that case, enable orange-cloud proxying on Cloudflare or publish `/.well-known/sdpp/` directly on your origin using the [SDPP Setup Wizard](https://sdpp.net/setup.html).

---

## Option A — Copy-Paste in Cloudflare Dashboard (No Terminal Needed)

1. Generate your key in the [SDPP Setup Wizard](https://sdpp.net/setup.html) (or [Integrations Worker Builder](https://sdpp.net/integrations.html#cloudflare)).
2. Add the DNS TXT record in **Cloudflare Dashboard → DNS → Records**.
3. For a **new deployment only**, open **Workers & Pages → Create → Create Worker**, paste the generated `worker.js`, and click **Deploy**. Never replace an existing key map with this one-key script.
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
  --selector key1 \
  --txt ./gh7q-lenc-mzts-7hep-z4d3.txt \
  --pub ./gh7q-lenc-mzts-7hep-z4d3.pub \
  --dry-run
```

Substitute your domain, selector and **own** labeled files. Neither a DNS line nor bare Base64 is a public file. The setup command derives the DNS value and both publication paths from the files, regardless of local names. Omit `--pub` when not publishing it. Remove `--dry-run` only after reviewing the plan; dry runs make no API requests and cannot check remote conflicts or recover a tombstone’s previous digest.

Use one Worker per domain. If two domain slugs coincide, give each its own `--script` name. The setup command reads existing Worker bindings and DNS records first, refuses a domain change or conflicting URL, and merges new selectors into `SDPP_KEYS`. A Worker configured manually with only `INLINE_KEYS` must be maintained manually; setup refuses to overwrite an unreadable binding.

---

## Option C — Deploy with Wrangler

Edit `wrangler.toml` with your domain and the full `keysMap` JSON from a dry run. Each selector maps to `{d, s, ph, txt, pub}`: original canonical domain, DNS selector, full original digest, labeled website line and labeled public key line (or an empty string). Store lines without terminators; the Worker adds LF. Then run:

```bash
npx wrangler deploy
```

## Key Rotation & Revocation

`SDPP_KEYS` supports multiple selectors simultaneously. Add a fresh key under a fresh selector alongside the old one. The same key cannot be labeled for two selectors on one domain, and even distinct digests may not share a path. This also applies to retired and revoked keys. Manual deployments must preserve these bindings too.

Keep a private list of every selector and full digest. A retirement cutoff (`; na=<unix-seconds>`) can be set once in both the DNS and website records. To revoke, revoke in DNS immediately, then supply the labeled `.txt` with the same `d`, `s` and algorithm but empty `ph=` and no `na`. Omit `--pub`. The Worker retains the prior full `ph` in its binding, serves the tombstone at the same URL and removes the `.pub`. A tombstone alone has no derivable filename. For unsigned DNS, request a fresh [witness capture](https://sdpp.net/publishers.html#witnesses) after every change. Surviving files alone never establish past authorization.

## License

BSD-3-Clause
