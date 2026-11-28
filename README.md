# Simple Domain Provenance Protocol (SDPP)

A static, local-first demonstration of the proposed **draft-lavista-sdpp-04** detached-file binding. It checks which domain signed the exact bytes, using either DNSSEC-authenticated TXT or matching DNS TXT and publisher HTTPS. Optional inline RFC 3161 evidence can show that the signature already existed by an independently attested time, not the exact signing time. Neither check certifies truth, authorship, or safety.

**Published site:** <https://sdpp.net/>, served by GitHub Pages from the `gh-pages` branch. `public/CNAME` keeps that custom domain in each build. Until the official example below is activated, its examples use only the synthetic test key, and no live domain authorization is claimed.

## Try it locally

From this directory, with Node.js 24 LTS (24.13.1 or later), npm, and tar:

```sh
npm ci
npm run build
npm run preview
```

Open the loopback address printed by Vite (normally **http://127.0.0.1:4173**). No backend or account is needed. The build in `dist` is an ordinary static site.

- **Guided demo (`demo.html`):** Generate a disposable Ed25519 key pair, install its public key in simulated DNS TXT and (for an unsigned delegation) publisher HTTPS, then sign and edit your own text. The `.sdpp` download signs the exact UTF-8 bytes of the text box at signing time. Checking always uses the current text and that saved signature. Neither path performs network lookups. The optional private seed download is unencrypted and for this exercise only.
- **One-byte example:** Click **Verify example**, **Change one byte**, and **Verify example** again. Select the timestamped example to also verify an actual RFC 3161 token against its test-only CA. Its CA is never used for the live verifier. The shipped examples use the draft's **public synthetic key** for `example.org`; the signatures really are checked, but no live domain authorization is claimed.
- **Verify your file:** Select the original bytes and optional `.sdpp` sidecar, choose a resolver, then click Verify. The resolver can see the selector and delegation checks. Only for a confirmed unsigned delegation is the signing domain also contacted. The file, digest and signature stay local. The offline example key is **never** substituted for a live result.
- **Implementers:** Run the bundled reference and DNS assurance cases entirely offline after the page loads. The two supplemental point-boundary cases come from [C2SP/CCTV](https://github.com/C2SP/CCTV/tree/main/ed25519); their notice ships with the website.

Alongside the guided demo, the masthead links to **SDPP Basics**, **FAQ**, **Publishers** (install and sign), **Users** (verify), **Developers** (reference code and vectors), and **Specifications** (read or download the proposals). These six reading guides work without JavaScript; the lab and guided demo controls need it.

The dev and build scripts package the Python manifest and CLI modules, not the working directory or any signing keys, as `sdpp-cli.tar`. Developer downloads use the actual fixture files. The two versioned Markdown files in `public/drafts` are portable snapshots of the author's `protocol_latest_version` sources; refresh them byte-for-byte when updating the proposals. Vite renders the reading copies from those same files. No sibling directory, external document service, or Datatracker submission is needed to serve the site.

## Python publisher and verifier

Python 3.11+; install in a virtual environment. From an activated environment use `python -m pip install ./python` (on Windows, `python -m pip install .\python`). This installs the `sdpp` command.

```powershell
$key = 'E:\offline-sdpp-keys\key1.pem'
sdpp keygen --domain your-domain.example --selector key1 --key $key --https-out key1.txt
sdpp sign my-file.txt --domain your-domain.example --selector key1 --key $key
sdpp verify my-file.txt --sidecar my-file.txt.sdpp --resolver cloudflare
```

Substitute your domain and an **offline, non-synced path** for the private key. `keygen` prompts for a passphrase, writes an encrypted PKCS#8 private key, and prints the public DNS TXT record. Publish that record with your DNS provider. `--https-out` also writes a public text file without overwriting. For unsigned DNS, serve it at `https://your-domain.example/.well-known/sdpp/key1.txt`, with HTTP 200, `Content-Type: text/plain`, `Access-Control-Allow-Origin: *`, and no redirects. Its contents are the bare padded Base64 SDPP public key, not the TXT record or the TLS certificate. With DNSSEC-authenticated TXT, omit `--https-out`; no publisher endpoint is needed.

`sign` works offline and writes `<file>.sdpp` with the signed public key field (`p=`). The signing input starts with `SDPP1`. Sidecars from before the rename must be **re-signed**, even if they already contained `p=`; changing the extension does not convert the signature. Publish the DNS key as `v=SDPP1` at `<selector>._sdpp.<domain>` and, if required, at the new HTTPS path. `verify` prints JSON per signature, including the authorization path, and returns 0 only when all records verify. An absent default sidecar is `Unsigned`; an explicitly empty one is `Invalid`.

### Optional timestamp, in the same record

After signing, create a binary request, send **only the request** to a TSA you choose, and attach its response. The CLI itself does not contact a TSA. Obtain `tsa-roots.pem` independently; do not treat a certificate included with the document as a trust anchor.

```sh
sdpp timestamp-request my-file.txt.sdpp --out stamp.tsq
curl --fail -H "Content-Type: application/timestamp-query" --data-binary "@stamp.tsq" --output stamp.tsr https://tsa.example/timestamp
sdpp timestamp-attach my-file.txt.sdpp --request stamp.tsq --response stamp.tsr --tsa-ca tsa-roots.pem --out stamped.sdpp
sdpp verify my-file.txt --sidecar stamped.sdpp --tsa-ca tsa-roots.pem
```

Replace the example URL with your TSA endpoint; use `curl.exe` in Windows PowerShell. Use `--record N` (one-based) for a specific line of a multi-record sidecar. Attachment checks the original request, nonce, imprint, CMS signature and TSA chain before writing a **new** sidecar. Distribute that sidecar and the original content, not a third evidence file. The signed portion and `b` are byte-for-byte unchanged. The optional `; tst=` contains the Base64 CMS token, not the whole TSR. Its imprint is SHA-256 of the **64 decoded signature bytes**.

Both verifiers report the publisher's `timestamp` separately from `time_evidence`: absent, not checked (no TSA roots), untrusted (no token passed), or trusted (earliest qualifying `trusted_time`, Unix UTC seconds, and `authority`). Timestamp verification is offline, including certificate-path validation at `genTime`. Embedded certificates are not trust anchors. Bad tokens do not invalidate a good signature; good tokens do not repair failed domain checks. The browser uses PKI.js and WebCrypto (SHA-2 with supported RSA and NIST EC keys); the CLI uses pyHanko. Neither fetches certificates or revocation data from a token.

## Activate the official example (owner action)

The demonstration uses the already registered `verysimpleprovenance.org` as its signing domain. The protocol name and GitHub repository name are independent of that hostname. No live signature or domain signing key is supplied. Do not generate the official key on a shared machine, in this directory, in OneDrive, or in GitHub Actions. Never use the fixture seed.

> **Hosting changed:** this Pages site now serves `sdpp.net`, and a Pages site has only one custom domain. Do not change that domain in step 5. For the steps below, either give `verysimpleprovenance.org` a valid DNSSEC delegation, which needs no HTTPS key file, or use `sdpp.net` as the signing domain everywhere `verysimpleprovenance.org` appears. The `sdpp.net` choice also requires editing the official-sample identity checks in `web/main.ts` and `.github/workflows/demo.yml`.

1. On a device you control offline, run `sdpp keygen` with `--domain verysimpleprovenance.org --selector demo1` and a private key path outside synced storage. Keep an encrypted backup. Take the **public** TXT value to GoDaddy.
2. In GoDaddy DNS for `verysimpleprovenance.org`, add one TXT record named **`demo1._sdpp`** using the printed value. Either configure a valid DNSSEC delegation, or leave the delegation unsigned and publish the public `--https-out demo1.txt` file at `https://verysimpleprovenance.org/.well-known/sdpp/demo1.txt`. In this Pages project keep that file in `public/.well-known/sdpp/demo1.txt`. For an unsigned first release, the file must already be readable on the exact HTTPS origin. If there is no site yet, configure the custom domain and certificate first, and publish a key-only static site (for branch-based Pages: `.nojekyll` and `.well-known/sdpp/demo1.txt`) before switching to the gated demo workflow. The release gate checks the key live and ensures the artifact retains it. A project-subpath URL or redirect is not equivalent. Preserve existing DNS and mail records.
3. Sign an exact byte-for-byte copy of `examples/dispatch.txt` offline using `sdpp sign` with the same domain, selector and private key. Return only `dispatch.txt.sdpp` and put it next to the original in `examples`. Preserve file bytes and LF sidecar framing. Rebuild: the site now defaults to the **official sample** and must use live DNS; it will never substitute a fixture if that lookup fails.
4. On a connected device, run `sdpp verify` on the pair. Require **Verified (DNSSEC)** or **Verified (DNS + HTTPS)** for `verysimpleprovenance.org`, selector `demo1`. Try the one-byte edit: it must be **Invalid** with no network lookups.
5. After approving the code license and public files, put **only this project** in `jlavista/SDPP`. Verify domain ownership with GitHub's TXT challenge. Select **GitHub Actions** in Pages, set the custom domain, then configure the [documented Pages apex A records](https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/managing-a-custom-domain-for-your-github-pages-site) and `www` CNAME to `jlavista.github.io` in GoDaddy. Run the **SDPP demo** workflow on `main` with **publish** selected and enable **Enforce HTTPS** once the certificate is ready. Pushes and PRs test only; deployment needs no DNS credentials or private signing key.

Rotate under a new selector and retain the old TXT and any required HTTPS public file for as long as old signatures should verify. Full revocation is different: leave DNS `p=` empty forever. Once observed on a classified DNS path, all signatures using it are **Revoked**, including timestamped ones. Removing a key yields **Unable to verify**, not proof of revocation; no time-based `r=` cutoff is defined.

## Trust boundaries and scope

Both clients hash the unmodified file and strictly check the signature against the enclosed key before network access. They query `<selector>._sdpp.<domain>` via a configured validating RFC 8484 wire-format DoH resolver. The DNS key is mandatory, must be valid and not revoked, and must match the enclosed key. No source URL from the file is opened.

**Verified (DNSSEC):** an authenticated answer from the trusted resolver covers the TXT RRset and any aliases; no publisher contact. **Verified (DNS + HTTPS):** a confirmed unsigned delegation additionally requires a matching key at the signing domain's fixed HTTPS location. AD clear alone is insufficient: the clients check the enclosing zone and the parent's denial of a DS record at a real zone cut. For supported NSEC3 Opt-Out denials they verify the covering record's signature with the direct parent's DNSKEY obtained in an authenticated answer. They rely on the configured resolver for the DNS root chain. The browser's bounded Opt-Out profile supports RSA/SHA-256 or SHA-512 and ECDSA P-256 or P-384. An unclassified chain (including AD-clear CNAMEs), bogus result, timeout, mismatch or HTTPS failure is **Unable to verify**, never DNS-only success.

The browser caps content at 32 MiB. Both clients limit a sidecar to 32 lines of 32,768 bytes each (including timestamps, excluding LF) and eight distinct DNS key owners per operation; delegation queries are bounded separately. A well-framed future version prompts no lookup; a malformed version or alternative v1 suite is invalid. The strict Ed25519 check rejects small-order public keys and small-order `R`. Results count distinct DNS key lookups and publisher HTTPS requests. The CLI connects only to a checked public address and verifies the certificate for the signing domain. Browser JavaScript cannot pin a connection's IP address: the lab rejects local hostnames, requests public address space, and relies on browser and network policy to enforce it. No telemetry, file uploads, or visitor signing as the official domain. These tools are not an independently reviewed production security implementation.

## Development

```text
python -m unittest discover -s python/tests -v
npm run build
npx playwright install chromium firefox webkit
npm test
```

Run with the Python environment above activated and `python` on PATH. On Windows the Python test directory is `python\tests`; on Linux use `npx playwright install --with-deps chromium firefox webkit`. Browser tests check a fresh Python-signed file using simulated DNS and publisher HTTPS, not a production key or public network. Live domain authorization and the real signed file are separate launch checks.

## Logo

Vector logo files are in `public/brand`: the ibex mark, the `SDPP` wordmark, a stacked logo, and a horizontal logo. The site header combines the mark and wordmark, and `public/favicon.*` and `public/apple-touch-icon.png` use the mark. The wordmark is outlined from Montserrat (weight 560), licensed under the SIL Open Font License 1.1; no font file is distributed.
