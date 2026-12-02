# Simple Domain Provenance Protocol (SDPP)

A static, local-first demonstration of the proposed **draft-lavista-sdpp-04** detached-file binding. It checks which domain signed the exact bytes, using either DNSSEC-authenticated TXT or matching DNS TXT and publisher HTTPS. Optional inline RFC 3161 evidence can show that the signature already existed by an independently attested time, not the exact signing time. Neither check certifies truth, authorship, or safety.

**Published site:** <https://sdpp.net/>, served by GitHub Pages from the `gh-pages` branch. `public/CNAME` keeps that custom domain in each build. The default **official sample** (`examples/dispatch.txt`) is signed by `sdpp.net` with selector `demo1` and verifies live as **Verified (DNS + HTTPS)**. The build also publishes it unchanged at <https://sdpp.net/examples/dispatch.txt>, with its signature at <https://sdpp.net/examples/dispatch.txt.sdpp>. The other examples use only the synthetic test key.

## Try it locally

From this directory, with Node.js 24 LTS (24.13.1 or later), npm, and tar:

```sh
npm ci
npm run build
npm run preview
```

Open the loopback address printed by Vite (normally **http://127.0.0.1:4173**). No backend or account is needed. The build in `dist` is an ordinary static site.

- **Home page (`index.html`):** A plain-language explanation of what SDPP does and does not prove, an overview video (`public/media/sdpp-explainer.mp4`), and links to the verifier, the guided demo, and the guides.
- **Guided demo (`demo.html`):** Generate a disposable Ed25519 key pair, install its public key in simulated DNS TXT and (for an unsigned delegation) publisher HTTPS, then sign and edit your own text. The `.sdpp` download signs the exact UTF-8 bytes of the text box at signing time. Checking always uses the current text and that saved signature. Neither path performs network lookups. The optional private seed download is unencrypted and for this exercise only.
- **Verify a file (`verify-file.html`):** Consolidated browser verifier for checking your own file and optional `.sdpp` sidecar locally in the browser (with built-in public RFC 3161 TSA roots checked automatically, and resolver or custom TSA roots under Options), trying the interactive **one-byte example** (defaulting to the live `sdpp.net` `dispatch.txt` sample plus offline `example.org` fixtures), and reading the canonical verification result guide. Without a sidecar, it checks for an embedded signature in 16 supported formats (PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3, DOCX, XLSX, PPTX, HTML, JS, CSS, JSON). The resolver can see the selector and delegation checks; only for a confirmed unsigned delegation is the signing domain contacted. The file, digest and signature stay local.
- **Domain Setup Checker (`check-domain.html`):** Diagnostic tool for publishers to test a domain and selector live against DNS TXT, DNSSEC status (`AD`), and `.well-known/sdpp/<selector>.txt` HTTPS headers, CORS, and key equality before distributing signed files.
- **Sign a file (`sign-file.html`):** The simple browser signer. Choose a file and a key file (a raw 32-byte seed, a PKCS#8 PEM, or the passphrase-protected PEM written by `sdpp keygen`), enter the domain and selector, and sign. Supported formats come back as one signed file with the signature inside; anything else comes back as the original plus a `.sdpp` sidecar. Strict `connect-src 'none'`: the file and key never leave the browser.
- **Browser Signer &amp; Config Generator (`sign.html`):** Strict `connect-src 'none'` offline workbench to generate or import Ed25519 keys (including encrypted `sdpp keygen` PEMs), copy DNS TXT and web server/CDN configurations (nginx, Apache, Cloudflare, Caddy, static hosts), and sign files into `.sdpp` sidecars (including multi-signer append) or embedded copies directly in the browser.
- **Command-line tool (`cli.html`):** Install, a five-step quick start, and every `sdpp` command and option with exit codes and the verify JSON output.
- **Downloads (`downloads.html`):** One page listing the SDPP Desktop builds, the standalone Go `sdpp` command-line builds, the Python CLI, the six library packages and source archives, the GitHub Actions workflow, and test vectors. Linked from the main navigation.
- **Desktop app (`desktop.html`):** Downloads (Windows, macOS, Linux; amd64 and arm64) and first-run notes for SDPP Desktop, a single Go binary in `apps/sdpp-desktop` that is both the `sdpp` CLI and a local app window.
- **Key Rotation &amp; Revocation Helper (`rotate.html`):** Interactive planner for safe selector rollover, key retirement, and emergency empty-`p=` DNS revocation with optional live DoH selector inspection.
- **Developers (`developers.html`):** SDPP libraries for Python, Node.js, Go, Rust, C# and Java (`#libraries`), reference code, snippets, machine-readable test vectors, and the offline implementer conformance checks (`#implementers`). The two supplemental point-boundary cases come from [C2SP/CCTV](https://github.com/C2SP/CCTV/tree/main/ed25519); their notice ships with the website.
- **Legacy URL (`verify.html`):** Compatibility redirect page forwarding bookmarks to `verify-file.html` (`#demo`, `#guide`, `#files`) or `developers.html#implementers`.

A build-time Vite plugin (`siteChrome()` in `vite.config.ts`) injects a single shared masthead (**How it works**, **Publishers**, **Developers**, **Specifications**, **Downloads**, **FAQ**, plus the **Verify a file** CTA) and grouped footer (**Learn**, **Tools**, **Reference**) into every HTML page. The home page and all reading guides work without JavaScript; the interactive verifier, publisher tools, conformance checks, and guided demo controls need it.

The dev and build scripts package the Python manifest and CLI modules, not the working directory or any signing keys, as `sdpp-cli.tar`. Developer downloads use the actual fixture files. The two versioned Markdown files in `public/drafts` are portable snapshots of the author's `protocol_latest_version` sources; refresh them byte-for-byte when updating the proposals. Vite renders the reading copies from those same files. No sibling directory, external document service, or Datatracker submission is needed to serve the site.

## Libraries

`libraries/` holds SDPP libraries for Node.js, Go, Rust, C# and Java; the Python library is the `sdpp` package in `python/` (`sdpp/api.py`). They all expose the same functions (keys, signing detached or embedded, inspecting, verifying, and RFC 3161 timestamps), defined in [`libraries/API.md`](libraries/API.md), and each passes the same conformance checks against `fixtures/`. Each language folder has a README with install, a quick start and the full API reference.

## SDPP Desktop

`apps/sdpp-desktop` is a single Go binary built on `libraries/go`. Run `sdpp` with no arguments to open the app (Verify, Sign, Keys) in its own window — Edge WebView2 on Windows, WebKit on macOS (`SDPP Desktop.app`), a Chromium-family app window on Linux — showing a private page served on `127.0.0.1`; or use it as a CLI (`sdpp help`). The `SDPP Desktop build` workflow (`.github/workflows/sdpp-desktop.yml`) builds the release archives on macOS. `build.ps1` / `build.sh` cross-compile release archives for Windows, macOS and Linux (amd64, arm64): `sdpp-desktop-*` (app + CLI) and `sdpp-cli-*`, the command-line-only build (`go build -tags cli`), each with a SHA256SUMS file; `go test ./...` runs the unit tests and `e2e/desktop.e2e.mjs` the Playwright check. Release archives are copied into `libraries/packages/` (gitignored) and published under `/downloads/`. See its [README](apps/sdpp-desktop/README.md).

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

### Signing a folder automatically (GitHub Actions)

`sdpp sign-folder <folder> --domain D --selector S --key K` signs every file in a folder that lacks a current signature from that domain and selector. Already-signed, unchanged files are skipped. A changed file is re-signed without its stale record, and other domains' current records are kept. `--embed` signs 16 supported formats (PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3, DOCX, XLSX, PPTX, HTML, JS, CSS, JSON) in place, falling back to a `.sdpp` sidecar when a file can't take an embedded signature (for example, JSON arrays or encrypted PDFs). `--passphrase-env NAME` (also accepted by `sign`) reads the key passphrase from an environment variable, so CI can sign without a prompt.

`examples/github-action/sign-documents.yml`, published at `/downloads/sign-documents.yml`, is a ready-to-copy workflow. It signs a folder on every push (embedding signatures inside all 16 supported formats by default, with `.sdpp` fallback for other formats), optionally attaches an external RFC 3161 timestamp to each newly signed file, and commits the result, with the key held in an environment-scoped secret, the signer pinned to a commit, and every action pinned to a commit SHA. Setup steps are on the publishers page (`publishers.html#github-actions`).

### Embedded signatures (experimental)

For 16 common formats (PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3, DOCX, XLSX, PPTX, HTML, JavaScript, CSS and JSON), the signature can travel inside the file instead of a sidecar:

```sh
sdpp sign photo.png --embed --domain your-domain.example --selector key1 --key $key   # writes photo-signed.png
sdpp verify photo-signed.png                                                          # finds the embedded signature
sdpp strip photo-signed.png --out original.png                                        # the exact bytes that were signed
```

Each format has one inert SDPP block whose payload is exactly a sidecar's records. The signature covers the file with that block removed, and records are signed with the format name (`png`, `jpeg`, `webp`, `gif`, `pdf`, `mov`, `mp4`, `webm`, `mp3`, `docx`, `xlsx`, `pptx`, `html`, `js`, `css`, `json`) as the binding identifier, so they can't be moved between formats or into a sidecar. A verifier must reproduce the received file exactly by re-inserting the payload at the one allowed position, which rejects duplicate or misplaced blocks. The PDF placement follows `draft-lavista-sdpp-pdf-00`; the other fifteen placements are site proposals, documented on the developers page (`developers.html#embedded`) with vectors in `fixtures/sdpp-embedded-vectors-00.json`. `timestamp-request`, `timestamp-attach`, and `--record` (including `--record last`) work on both detached `.sdpp` sidecars and embedded-signature files.

Embedded signatures are lost or broken when a tool rewrites the file, for example when photos are re-encoded on upload or a PDF is re-saved by a labelling tool. Such files report Unsigned or Invalid. The PDF test sample is generated in `python/tests/embedded_fixture.py` rather than stored as a file, because sensitivity-labelling tools in synced folders can rewrite PDFs. The build fails if any output file carries Microsoft Purview label metadata.

PDFs must also pass a strict structure check before they are signed or verified (`sdpp/pdf.py`, mirrored in `web/pdf.ts`). It walks the cross-reference chain from the final `startxref` without repair: every table or stream must parse exactly, every in-use object offset in every revision must point at a matching `N G obj` that parses to `endobj`, structures must not overlap, and the bytes between them may hold only whitespace, comments and earlier `startxref` footers, so no unreferenced object is left for a repairing reader to find. Encrypted, linearized, hybrid-reference and already-signed PDFs are refused. A signed PDF outside this profile reports **Unable to verify**. `python/tests/pdf_corpus.py` checks the profile against PDFs from ReportLab, pypdf (including an incremental update), qpdf (classic and compressed cross-reference streams) and Chromium, and confirms with qpdf and strict pypdf that signing introduces no warnings or repairs.

### Signing the site's own releases (owner action)

`scripts/sign-release.ps1` signs a versioned CLI archive (`releases/sdpp-cli-<version>.tar` plus a detached `.sdpp`) and an embedded-signature PNG (`releases/sample-signed.png`, from `examples/sample.png`) with the live `sdpp.net` key, then verifies both against live DNS and HTTPS. It prompts for the key passphrase. The build copies the archive to `/downloads/` and the PNG to `/examples/` unchanged.

## Activate the official example (owner action)

The official example is signed by `sdpp.net`, selector `demo1`, which is also the domain that serves this site. The steps below are done for `demo1`; repeat them for a new selector when you rotate keys. This repository holds only the public signature and public key file, never the private signing key. Generate keys on a machine you control, never in this directory, in OneDrive, or in GitHub Actions, and never use the fixture seed.

1. Run `sdpp keygen --domain sdpp.net --selector demo1 --key <private folder>\demo1.pem --https-out <private folder>\demo1.txt`, using a folder outside synced storage. Keep an encrypted backup of the private key, and keep its passphrase.
2. In GoDaddy DNS for `sdpp.net`, add a TXT record named **`demo1._sdpp`** with the printed value, and keep the existing records. Because `sdpp.net` has no DNSSEC, also copy the public `demo1.txt` to `public/.well-known/sdpp/demo1.txt`, so the site serves it at `https://sdpp.net/.well-known/sdpp/demo1.txt`. GitHub Pages serves it as `text/plain` with `Access-Control-Allow-Origin: *` and no redirect.
3. Sign an exact byte-for-byte copy of `examples/dispatch.txt` with `sdpp sign`, using the same domain, selector, and key. Put only `dispatch.txt.sdpp` next to the original, preserving the file bytes and LF sidecar framing. After a rebuild, the site defaults to the **official sample** and uses live DNS. If that lookup fails, it never substitutes a fixture.
4. Run `sdpp verify examples/dispatch.txt`. It must report **Verified (DNS + HTTPS)** for `sdpp.net`, selector `demo1`, or **Verified (DNSSEC)** if DNSSEC is enabled later. The one-byte edit must be **Invalid**, with no network lookups.
5. Publish the rebuilt `dist` to the `gh-pages` branch with `.nojekyll` added. The build already contains `CNAME` and `.well-known`. Never deploy a build without `.well-known/sdpp/demo1.txt` while signatures from that key should still verify.

Rotate under a new selector and retain the old TXT and any required HTTPS public file for as long as old signatures should verify. Full revocation is different: leave DNS `p=` empty forever. Once observed on a classified DNS path, all signatures using it are **Revoked**, including timestamped ones. Removing a key yields **Unable to verify**, not proof of revocation; no time-based `r=` cutoff is defined.

## Trust boundaries and scope

Both clients hash the unmodified file and strictly check the signature against the enclosed key before network access. They query `<selector>._sdpp.<domain>` via a configured validating RFC 8484 wire-format DoH resolver. The browser lab offers Cloudflare and Google. The CLI also supports Quad9, but the lab omits it because Quad9's HTTP/3 responses lacked the CORS header browsers require when last checked (2026-11-28). The DNS key is mandatory, must be valid and not revoked, and must match the enclosed key. No source URL from the file is opened.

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

Optional test tools: `python -m pip install pikepdf pypdf reportlab` enables the PDF producer corpus, and a Go toolchain on PATH (or `GO_BIN`) runs the Go snippet from the developers page against the test vector. Without them those checks are skipped. The suite also runs an axe-core WCAG 2.2 AA check on every page.

## Logo

Vector logo files are in `public/brand`: the ibex mark, the `SDPP` wordmark, a stacked logo, and a horizontal logo. The site header combines the mark and wordmark, and `public/favicon.*` and `public/apple-touch-icon.png` use the mark. The wordmark is outlined from Montserrat (weight 560), licensed under the SIL Open Font License 1.1; no font file is distributed.

## License

The reference code (Python, TypeScript, scripts, tests, and test vectors) is licensed under the [BSD 3-Clause License](LICENSE), the license the IETF Trust uses for code components in RFCs and Internet-Drafts. The Internet-Draft text in `public/drafts` is governed by the IETF Trust Legal Provisions once submitted. Third-party material keeps its own terms: the Met Museum photograph is Open Access (CC0), Montserrat is SIL OFL 1.1, and the C2SP/CCTV test cases are covered by `public/notices/CCTV-ed25519-LICENSE.txt`. Library notices are in `public/notices/dependencies.md`.
