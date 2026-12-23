# Simple Domain Provenance Protocol (SDPP)

**DNSSEC evidence preview.** [Desktop and CLI 0.7.0-preview.4](https://sdpp.net/downloads.html#preview) and the 0.4.0-preview.4 libraries and integrations accompany the revised SDPP proposals, not IETF standards. Domain owners can sign public or private files. Only key information needs to be public; no website or file URL is required with DNSSEC.

A static, local-first demonstration of the proposed **draft-lavista-sdpp-02**. A publisher signs the exact bytes of a file with a post-quantum ML-DSA key (FIPS 204), and a reader checks which domain authorized that key: either through a DNSSEC-authenticated TXT record, or for a confirmed unsigned delegation, through three independently operated resolvers that agree on the record. RFC 3161 timestamps inside the signature record show that the signature already existed by an independently attested time (signing itself may have occurred earlier). Neither check certifies truth, authorship, or safety.

**[SDPP is open source](https://github.com/jlavista/SDPP).** The reference software uses the [BSD 3-Clause license](LICENSE).

**[DNSSEC is recommended](public/drafts/draft-lavista-sdpp-02.md#publication-profiles-publication).** It authenticates the DNS answer and requires no publisher website file, witness or key history. Preserving the validated DNSSEC chain and a trusted RFC 3161 timestamp covering both it and the signature lets a reader check historical authorization offline, even after the domain expires. That does not check for later revocation. Unsigned DNS can be spoofed. Publishers must maintain a signed key history and confirm a matching archive capture for each signing key. Readers check three resolvers and, by default, witnesses rather than the publisher's site.

**Published site:** <https://sdpp.net/>, served by GitHub Pages from the `gh-pages` branch. `public/CNAME` keeps that custom domain in each build. The default **official sample** (`examples/dispatch.txt`) is signed by `sdpp.net` with selector `pq1` (ML-DSA-87). The live result depends on the current DNS and witness evidence. The build also publishes it unchanged at <https://sdpp.net/examples/dispatch.txt>, with its signature at <https://sdpp.net/examples/dispatch.txt.sdpp>. Two more live samples sit next to it, each with its `.sdpp` file: `mldsa65.txt` (selector `pq65`, ML-DSA-65) and `revoked.txt` (selector `revoked-pq`, which reports **Revoked**). The other examples use only synthetic test keys.

## What "post-quantum" covers

Signatures use pure ML-DSA-87 (`a=mldsa87`, the default) or ML-DSA-65 (`a=mldsa65`) with an empty context string. Hashes are SHA-512. The DNS record carries only a SHA-512 fingerprint of the public key (`v=SDPP1; a=mldsa87; ph=...`, about 112 characters), so it fits in one DNS string; each signature record carries the full public key in `p=`. The parts SDPP relies on but does not control remain classical: DNSSEC, the Web PKI that protects the HTTPS check, and the RSA timestamp authorities. A future quantum computer could forge those, so the tools never report a blanket "post-quantum verified"; they report the signature algorithm, the domain-authorization path and the time evidence separately.

## Try it locally

From this directory, with Node.js 24 LTS (24.13.1 or later), npm, and tar:

```sh
npm ci
npm run build
npm run preview
```

Open the loopback address printed by Vite (normally **http://127.0.0.1:4173**). No backend or account is needed. The build in `dist` is an ordinary static site. A source-only checkout builds the website, source downloads and integrations. For a complete release, put the matching Desktop, CLI and library packages in `libraries/packages/` before building. Do not reuse a version for different bytes.

- **Home page (`index.html`):** A plain-language explanation of what SDPP does and does not prove, an overview video (`public/media/sdpp-explainer.mp4`), and links to the verifier, the guided demo, and the guides.
- **Guided demo (`demo.html`):** Generate a disposable ML-DSA key pair and install its key record in simulated DNSSEC. Or choose unsigned DNS to make a signed `entries.txt` and simulate a dated witness capture. The `.sdpp` download signs the exact UTF-8 bytes of the text box at signing time. Checking always uses the current text and that saved signature. Neither path performs network lookups.
- **Verify a file (`verify-file.html`):** Consolidated browser verifier for checking your own file and optional `.sdpp` sidecar locally in the browser (with built-in public RFC 3161 TSA roots checked automatically, and resolver or custom TSA roots under Options), trying the interactive **one-byte example** (defaulting to the live `sdpp.net` `dispatch.txt` sample plus offline `example.org` fixtures), and reading the canonical verification result guide. Without a sidecar, it checks for an embedded signature in 16 supported formats (PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3, DOCX, XLSX, PPTX, HTML, JS, CSS, JSON). Resolvers and enabled key record witnesses see the domain and selector; publisher key confirmation requires a confirmed unsigned delegation and separate permission. The file, digest and signature stay local. An opt-in check of the publisher's key history under Options (off by default, because it contacts the signing domain) adds an informational summary, including the signing key’s endorsements, that never changes the result; a second opt-in shows when the signing domain was registered, to help readers notice a [lookalike domain](#lookalike-domains-informational).
- **Domain Setup Checker (`check-domain.html`):** Publisher diagnostic for DNS, website files and signed history. For unsigned DNS, choose **Check public record** to confirm a matching capture. Only a valid history matching the selected key, the exact live `.txt` and a matching replay can complete setup after three resolvers agree. Domain age and the `.pub` file are informational.
- **Sign a file (`sign-file.html`):** Choose a file and a signing key, enter the domain and selector, and sign. Eligible formats can carry the signature inside; otherwise the original travels with a `.sdpp` sidecar. Prefer sidecars for JavaScript, CSS and JSON. An optional key history file (`entries.txt`) adds the unsigned `kh=` pointer.
- **Browser Signer &amp; Config Generator (`sign.html`):** Generate or import ML-DSA keys and copy the DNS TXT record and optional server configurations. Both browser signers keep files and private keys local. By default, they query Cloudflare for the selector and, with a locally validated chain, send an imprint and nonce to Certum via `rfc3161.ai.moda`. Clear the evidence checkbox to sign offline.
- **Platform Integrations (`integrations.html`):** Ready-to-install packages for WordPress (`integrations/wordpress/`), Cloudflare Workers + 1-command API setup (`integrations/cloudflare/`), Drupal 10/11 (`integrations/drupal/`), and Open Journal Systems 3.3/3.4 (`integrations/ojs/`), plus an interactive offline Cloudflare Worker generator.
- **Command-line tool (`cli.html`):** Install, a four-step quick start, and every `sdpp` command and option with exit codes and the verify JSON output.
- **Downloads (`downloads.html`):** One page listing the SDPP Desktop builds, the standalone Go `sdpp` command-line builds, the Python CLI, the six library packages and source archives, the signing and monitoring workflows, test vectors and an example key history. Linked from the main navigation.
- **Desktop app (`desktop.html`):** Downloads (Windows, macOS, Linux; amd64 and arm64) and first-run notes for SDPP Desktop, a single Go binary in `apps/sdpp-desktop` that is both the `sdpp` CLI and a local app window.
- **Key Rotation &amp; Revocation Guide (`rotate.html`):** Step-by-step guide to selector rollover, key retirement, and emergency revocation with an empty `ph=` (immediately in DNS, then update the history, website copy and captures).
- **Key history (`key-history.html`):** Explains and checks a domain's signed, hash-chained record of key changes or a local `entries.txt` in the browser (**Load the example** uses `examples/key-history/`). See [Key history](#key-history) below.
- **Developers (`developers.html`):** SDPP libraries for Python, Node.js, Go, Rust, C# and Java (`#libraries`), the key history API (`#key-history`), reference code, snippets, machine-readable test vectors, and the offline implementer conformance checks (`#implementers`).
- **Legacy URL (`verify.html`):** Compatibility redirect page forwarding bookmarks to `verify-file.html` (`#demo`, `#guide`, `#files`) or `developers.html#implementers`.

A build-time Vite plugin (`siteChrome()` in `vite.config.ts`) injects a single shared masthead (**How it works**, **Publishers**, **Developers**, **Specifications**, **Downloads**, **FAQ**, plus the **Verify a file** CTA) and grouped footer (**Learn**, **Tools**, **Reference**) into every HTML page. The home page and all reading guides work without JavaScript; the interactive verifier, publisher tools, conformance checks, and guided demo controls need it.

The dev and build scripts package `sdpp-python.tar` and separate `sdpp-<name>-<version>-src.tar` sources for the other five libraries and Desktop. The Desktop archive builds both the app and CLI. Extract each archive into its own empty directory. Use the full checkout for tests, including the shared cases in `fixtures/`.

Vite renders five reading copies from the IETF Markdown in `public/drafts`: [core](public/drafts/draft-lavista-sdpp-02.md), optional [evidence](public/drafts/draft-lavista-sdpp-evidence-02.md), [key record witnesses](public/drafts/draft-lavista-sdpp-witness-00.md), [key history](public/drafts/draft-lavista-sdpp-key-history-01.md) and [embedded signatures](public/drafts/draft-lavista-sdpp-embedded-02.md) for all 16 formats, including PDF. To refresh the checked-in XML, text and standalone HTML after editing, put Ruby, `kramdown-rfc` and `xml2rfc` on PATH and run `python scripts/build-drafts.py` from the repository root before `npm run build`. The renderer needs access to the IETF bibliography or a populated `KRAMDOWN_REFCACHEDIR`. No sibling directory, external document service, or Datatracker submission is needed to serve the site.

## Libraries

`libraries/` holds the development sources for Node.js, Go, Rust, C# and Java; the Python library is the `sdpp` package in `python/` (`sdpp/api.py`). They all expose the same functions (keys, signing detached or embedded, inspecting, verifying, RFC 3161 timestamps and renewals, and key history), defined in [`libraries/API.md`](libraries/API.md). Each passes the FIPS 204 known-answer tests and the same conformance vectors in `fixtures/`, and verifies signatures made by the others. Each language folder has a README with install, a quick start and the full API reference. The Go library generates the vectors (`libraries/go/cmd/sdpp-vectors`), using deterministic ML-DSA signing only for that purpose; every signer otherwise uses hedged (randomized) signing. The key history vectors, `fixtures/sdpp-keyhistory-vectors-00.json`, are written by the Python reference implementation (`python/tools/keyhistory_vectors.py`).

## SDPP Desktop

`apps/sdpp-desktop` is a single Go binary built on `libraries/go`. Run `sdpp` with no arguments to open the app (Verify, Sign, Keys) in its own window (Edge WebView2 on Windows, WebKit on macOS via `SDPP Desktop.app`, or a Chromium-family app window on Linux) showing a private page served on `127.0.0.1`; or use it as a CLI (`sdpp help`). The `SDPP Desktop build` workflow (`.github/workflows/sdpp-desktop.yml`, with a pinned Go version) builds the release archives on macOS. `build.ps1` / `build.sh` cross-compile release archives for Windows, macOS and Linux (amd64, arm64): `sdpp-desktop-*` (app + CLI) and `sdpp-cli-*`, the command-line-only build (`go build -tags cli`), each with a SHA256SUMS file; `go test ./...` runs the unit tests and `e2e/desktop.e2e.mjs` the Playwright check. Release archives are copied into `libraries/packages/` (gitignored) and published under `/downloads/`. A published version is never rebuilt with different bytes, because the GitHub Action pins the CLI archive by SHA-256. See its [README](apps/sdpp-desktop/README.md).

## Command-line tool

The standalone Go `sdpp` (from SDPP Desktop, or the `sdpp-cli-*` downloads) and the Python reference implementation (`python -m pip install ./python`, Python 3.11+, in a virtual environment) share the same commands, options, exit codes and JSON output. The Go tool adds `check-domain`, `history-publish`, `app` and the experimental `--tsa pq`. The full reference is `cli.html`.

```powershell
$keys = 'E:\offline-sdpp-keys'
sdpp keygen --domain your-domain.example --selector key1 --out-dir $keys
# Complete the publication steps below before signing.
sdpp sign my-file.txt --domain your-domain.example --selector key1 --key "$keys\key1.pem"
sdpp verify my-file.txt
```

Substitute your domain and an **offline, non-synced folder** for the private key. `keygen` prompts for a passphrase and writes three files without overwriting: `key1.pem`, the private key (RFC 9881 seed-form PKCS#8, encrypted with PBES2, PBKDF2-HMAC-SHA256 at 600,000 iterations and AES-256-CBC); `key1.txt`, the one-line key record; and `key1.pub`, the Base64 public key. Publish the line in `key1.txt` as the TXT record at `key1._sdpp.your-domain.example`.

With DNSSEC, the authenticated DNS record is sufficient. For unsigned DNS, first publish the [signed history](#key-history). Serve the same `key1.txt` at `https://your-domain.example/.well-known/sdpp/key1.txt`: HTTP 200, `Content-Type: text/plain`, at most 256 bytes, no redirects, optionally one final LF. Confirm a matching witness capture before signing. `Access-Control-Allow-Origin: *` lets browser tools read the public files **directly**. Crawlers do not require it. Reading a capture in a browser depends on the archive's own CORS headers. `key1.pub` is optional for diagnostics; file verification uses the enclosed key.

### Key record witnesses

For unsigned DNS, three independent operators must return the same key record. Key record witnesses
are then checked by default; they see the key URL, address and time, not the file or signature.
A matching capture at least 30 days old in the latest matching run earns `Verified (DNS + public record)`.
Otherwise the result remains `Verified (DNS, 3 resolvers)` unless a requested HTTPS check is made.
The newest conflicting capture gives `Unable to verify`; live DNS revocation always wins. DNSSEC
skips witnesses. Internet Archive and Arquivo.pt supply raw copies; Perma.cc is link-only.

```text
sdpp witness save --domain example.org --selector key1
sdpp witness status --domain example.org --selector key1 --json
sdpp evidence add-witness report.pdf.sdpp --out updated.sdpp
sdpp verify report.pdf --sidecar updated.sdpp --min-witnesses 2
```

The new sources include these commands; earlier releases do not. `save` checks the live `.txt`
against DNS and prints manual links. Public submission needs `--confirm` and the appropriate
environment variables: `IA_ACCESS_KEY` and `IA_SECRET_KEY`, or `PERMA_API_KEY`. Arquivo.pt
requires a manual save. Inspect a Perma.cc link before using `--pointer perma:AB12-CD34`.
The CLI and Desktop keep locators by key URL for future signatures. A save request or a link is
not a confirmed capture. Check for a matching replay (`first_seen`) with `witness status` before
first use. Refresh periodically and after every change. Do not wait for capture before revoking in DNS.

Use `--no-witness` to disable these lookups or `--witness ia,arquivo` to select services.
Website verification can read Arquivo.pt bytes but only a Wayback date and link. No relay is
used. See the [dated policy](trust/witness-policy-2026-12-22.json) and
[shared cases](fixtures/sdpp-witness-cases-00.json). Key record witnesses are distinct from
archived DNSSEC proofs and from the signed history of key changes.

`sign` writes `<file>.sdpp` (or, with `--embed`, a signed copy of the file) with one record line: `v=1; a=mldsa87; d=...; s=...; p=...; t=...; bh=...; b=...`, followed by up to four `; tst=` timestamps. `bh` is the SHA-512 of the content and `b` is the ML-DSA signature over `"SDPP1" || 0x00 || binding || 0x00 || record-through-"; b="`, where the binding is `detached` for a sidecar or the format name for an embedded signature. A record is at most 65,536 octets from `v=` through the end of `b`, and 131,072 octets (128 KiB) including its timestamps. `verify` prints the result per signature and exits 0 only when every record verifies. An absent default sidecar is `Unsigned`; an explicitly empty one is `Invalid`.

### Timestamps, in the same record

After signing, the CLI tries to validate the DNSSEC chain locally over Cloudflare DoH. It asks Certum to timestamp the signature and chain together. With no usable chain or with `--no-dns-evidence`, it requests a signature-only timestamp from DigiCert or Sectigo. Services see your IP address; the timestamp request contains only an imprint and nonce. `--second-tsa URL` requires two independently operated authorities for joint evidence. A failed proof warns but leaves the signature intact. Use `--no-timestamp` to sign offline, or `sdpp timestamp FILE --in-place` to try again later.

Recipients can run `sdpp preserve FILE --confirm` on the actual content to save a fresh proof after checking the signature and live DNSSEC authorization. Consent covers DNS and timestamp requests. This dates preservation, not signing. `sdpp renew FILE.sdpp` renews the last timestamp in place. Use an embedded file instead of the sidecar for embedded records. For an air-gapped signer, carry a signature-only request and response by hand:

```sh
sdpp timestamp-request my-file.txt.sdpp --out stamp.tsq
curl --fail -H "Content-Type: application/timestamp-query" --data-binary "@stamp.tsq" --output stamp.tsr http://timestamp.digicert.com
sdpp timestamp-attach my-file.txt.sdpp --request stamp.tsq --response stamp.tsr --out stamped.sdpp
```

Use `curl.exe` in Windows PowerShell. Attachment checks the original request, nonce, imprint, CMS signature and TSA chain before writing a **new** file. `sdpp timestamp FILE --in-place --renew` adds a renewal: a new token whose imprint is the SHA-512 of the preceding decoded token, which keeps the evidence checkable after the first authority's certificates expire. A record holds at most four tokens.

Verifiers report the publisher's claimed time (`t=`) separately from `time_evidence`: absent, not checked (no TSA roots), untrusted (no token passed), or trusted, with `trusted_time` and `authority`, any `renewed_time` and `renewed_authority`, and `renew_before`, the earliest `notAfter` in the latest passing timestamp token's validated chain. Timestamp verification is offline, including certificate-path validation at `genTime`. Embedded certificates are not trust anchors. Bad tokens do not invalidate a good signature; good tokens do not repair failed domain checks. No verifier fetches certificates or revocation data from a token.

### Signing a folder automatically (GitHub Actions)

`sdpp sign-folder <folder> --domain D --selector S --key K` signs every file in a folder that lacks a current signature from that domain and selector, and timestamps each new signature (one request at a time, retrying politely and at least 15 seconds apart when Sectigo is used). Already-signed, unchanged files are skipped. A changed file is re-signed without its stale record, and other domains' current records are kept. `--embed` signs 16 supported formats (PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3, DOCX, XLSX, PPTX, HTML, JS, CSS, JSON) in place, falling back to a `.sdpp` sidecar when a file can't take an embedded signature (for example, JSON arrays, encrypted PDFs, or Office files whose signatures would not fit in the 65,535-byte ZIP comment). `--passphrase-env NAME` (also accepted by `sign` and `keygen`) reads the key passphrase from an environment variable, so CI can sign without a prompt. Standard output lists only the files written.

`examples/github-action/sign-documents.yml`, published at `/downloads/sign-documents.yml`, is a ready-to-copy workflow. On every push it downloads a fixed `sdpp` CLI release from `https://sdpp.net/downloads/`, checks its SHA-256, signs and timestamps the folder (embedding signatures in all 16 supported formats by default, with `.sdpp` fallback for other formats), and commits the result. The key is held in an environment-scoped secret and every action is pinned to a commit SHA. Setup steps are on the publishers page (`publishers.html#github-actions`); <https://github.com/jlavista/sdpp-documents> runs it for `sdpp.net` with the `pq1` key.

### Key history

Publishers using unsigned DNS must serve a [signed key history](public/drafts/draft-lavista-sdpp-key-history-01.md) at `https://DOMAIN/.well-known/sdpp/history/entries.txt`. With DNSSEC this is optional. Each line adds, retires or revokes a key and links to the preceding line with SHA-512 (`prev`). An added key proves possession with an ML-DSA signature (`pb`). An active key, ideally an offline root (`r=root`), can endorse a change (`es`, `ob`). A later change without an endorsement triggers a warning. History does not authorize keys or change file verification results.

```sh
sdpp keygen --domain example.org --selector root --root          # offline root key: writes only root.pem
sdpp history-add --history entries.txt --domain example.org --selector root --key root.pem --root
sdpp keygen --domain example.org --selector key1                 # a signing key
sdpp history-add --history entries.txt --domain example.org --selector key1 --key key1.pem --endorser root --endorser-key root.pem
sdpp history-verify entries.txt --domain example.org               # check the local chain
# Publish the history and key record, then confirm the witness copy for unsigned DNS.
sdpp sign report.pdf --domain example.org --selector key1 --key key1.pem --history entries.txt   # adds ; kh=
sdpp verify report.pdf --history                                 # opt-in: also fetch the signer's history
sdpp verify report.pdf --registration                            # opt-in: also show when the domain was registered
```

Publish an addition before publishing the new key record. Retire with the same `na` as the key record. Revoke in DNS first, then append the revocation. Serve `entries.txt` as `text/plain` with `Access-Control-Allow-Origin: *`, and preserve LF line endings (`-text` in `.gitattributes`). The `kh=` field that `sign --history` adds is an unsigned pointer, not proof. File verifiers fetch a history only on request because that contacts the publisher, even with DNSSEC.

After deploying `entries.txt` and the key records, use [**Keys > Publish key history**](apps/sdpp-desktop/README.md#publishing-a-key-history) or `sdpp history-publish entries.txt --domain example.org --archive-link` in the Go CLI. To request captures instead of showing links, set `IA_ACCESS_KEY` and `IA_SECRET_KEY` and use `--archive --confirm`. Archive.org can preserve the full history and each signing key's matching `.txt` and `.pub` files. Only a capture of the exact selector `.txt` is eligible for a key record witness check.

- `examples/key-history/` holds a complete, valid five-entry history for `example.org`, made with deleted throwaway keys ([README](examples/key-history/README.md)). The build publishes it at `/examples/key-history/entries.txt`.
- [`key-history-monitor.yml`](examples/github-action/key-history-monitor.yml) checks the served history, its agreement with DNS and the previously pinned prefix daily. To run the comparison directly: `sdpp history-verify --domain example.org --dns --pinned pinned/entries.txt`.
- Keep an independently reviewed `approved/entries.txt` to flag *any* unapproved change, even a valid extension. Never replace it automatically. A pinned copy detects a rewrite or truncation of that prefix, not changes observed only by other readers. Entry dates are publisher claims.
- The library functions are in [`libraries/API.md`](libraries/API.md), section 6, and the conformance vectors are `fixtures/sdpp-keyhistory-vectors-00.json` (conformance item 6).
- The site explains it on `key-history.html`, `publishers.html#key-history` and `rotate.html#key-history`, and documents the commands on `cli.html#history-add`.

### Lookalike domains (informational)

A lookalike of a well-known domain, such as `examp1e.org` for `example.org`, can publish its own key record and sign files that verify: SDPP proves which domain signed, not that it is the domain the reader expects. Two signals help a reader notice one (the "Lookalike Domains" section of the draft):

- **Key history:** a publisher can show which earlier keys endorsed a change. Compare it with a copy you already trust. A new domain can create a valid history with earlier dates, so the dates alone cannot establish its age.
- **Domain age:** the registration date of the registrable domain (from the [Public Suffix List](https://publicsuffix.org/)), as its registry reports over RDAP (RFC 9082 and 9083), found through IANA's bootstrap file `https://data.iana.org/rdap/dns.json`. A registration less than 30 days old triggers a warning. Older domains can change hands.

Neither changes a file verification result or the exit code of `verify`. File verifiers check them only after the user opts in (**Also check the publisher's key history** and **Also check when the domain was registered**, or `--history` and `--registration`), because they contact the publisher's website, IANA and the domain's registry. The publisher diagnostic `check-domain` requires a matching history for unsigned DNS. See `faq.html#lookalike` and `cli.html#verify`.

### Embedded signatures

For 16 common formats (PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3, DOCX, XLSX, PPTX, HTML, JavaScript, CSS and JSON), the signature can travel inside the file instead of a sidecar:

```sh
sdpp sign photo.png --embed --domain your-domain.example --selector key1 --key key1.pem   # writes photo-signed.png
sdpp verify photo-signed.png                                                              # finds the embedded signature
sdpp strip photo-signed.png --out original.png                                            # the exact bytes that were signed
```

Each format has one designated SDPP block carrying a sidecar's records (at most 16 records and 1 MiB including framing). The signature covers the exact original bytes and uses the format name (`png`, `jpeg`, `webp`, `gif`, `pdf`, `mov`, `mp4`, `webm`, `mp3`, `docx`, `xlsx`, `pptx`, `html`, `js`, `css`, `json`) as the binding identifier, so records can't be moved between formats or into a sidecar. A verifier must reproduce the received file exactly by re-inserting the payload at the one allowed position. In JSON the block is a top-level `"$sdpp"` member, visible to strict parsers or schemas until stripped. JPEG allows up to 16 APP15 segments, with all 11 bytes per segment counted against the limit. Office files require canonical ZIP paths and a matching main content-type override, with no macros or preexisting XML signatures. Automatic MP3 signing requires two consecutive complete Layer III frames; raw audio also needs the `.mp3` suffix. Prefer detached signatures for JS, CSS and JSON unless embedding is explicitly selected.

For UTF-8 HTML the block is a leading BOM and one Base64 comment before the markup. The verifier restores the original BOM only if the original had one. Sign the reviewed source again; trailing signature comments from 0.5.1 and earlier read as Unsigned. The BOM forces UTF-8 even over a conflicting charset declaration; use a sidecar when unsure. This authenticates the file, not external resources or script output.

The [embedded draft](public/drafts/draft-lavista-sdpp-embedded-02.md) groups the 16 formats into images, video and audio, documents (including PDF) and text. See `developers.html#embedded` and `fixtures/sdpp-embedded-vectors-00.json`. `timestamp`, `timestamp-request`, `timestamp-attach`, and `--record` (including `--record last`) work on both detached `.sdpp` sidecars and embedded-signature files.

Embedded signatures are lost or broken when a tool rewrites the file, for example when photos are re-encoded on upload or a PDF is re-saved by a labelling tool. Such files report Unsigned or Invalid. The PDF test samples are built in memory (`python/tests/support.py`, and Base64 inside `fixtures/sdpp-embedded-vectors-00.json`) instead of being stored as files, because sensitivity-labelling tools in synced folders can rewrite PDFs. The build fails if any output file carries Microsoft Purview label metadata.

PDFs must also pass a strict structure check before they are signed or verified (`sdpp/pdf.py`, mirrored in `web/pdf.ts`). It walks the cross-reference chain from the final `startxref` without repair: every table or stream must parse exactly, every in-use object offset in every revision must point at a matching `N G obj` that parses to `endobj`, structures must not overlap, and the bytes between them may hold only whitespace, comments and earlier `startxref` footers, so no unreferenced object is left for a repairing reader to find. Encrypted, linearized, hybrid-reference and already-signed PDFs are refused. A signed PDF outside this profile reports **Unable to verify**. `python/tests/pdf_corpus.py` checks the profile against PDFs from ReportLab, pypdf (including an incremental update), qpdf (classic and compressed cross-reference streams) and Chromium, and confirms with qpdf and strict pypdf that signing introduces no warnings or repairs.

### Signing the site's own releases (owner action)

Build the native binaries and source downloads from the same clean export with Git's original line endings (`git -c core.autocrlf=false -c core.eol=lf archive --output=sdpp-source.tar HEAD`). Windows checkout conversion changes the compiled bytes, including the embedded Desktop UI. Rebuild from the downloadable source before pinning the Linux CLI archive's SHA-256 in both example workflows.

For a complete site release, stage the native packages in `libraries/packages`, run `npm run build`, and review the **entire** `dist` tree, including hidden paths. Only then run `.\scripts\sign-release.ps1 -Site -Sdpp PATH_TO_CURRENT_GO_CLI` with PowerShell 7.2 or later. Use `-PassphraseEnv NAME` with a securely populated local environment variable to avoid repeated prompts. Never put a passphrase on the command line. Publish that exact `dist` without rebuilding it. Do not publish on failure. SDPP signatures do not replace OS code signing or notarization.

`-Site` includes the `-Downloads` checks and signatures, embeds signatures in the final HTML, and signs other assets with detached sidecars. It preserves and checks the signed examples, including the revoked selector demonstration. The last step signs `SITE-SHA512SUMS.txt`, a UTF-8, LF-terminated list of SHA-512 hashes and relative paths sorted in ordinal order. It covers all deployed files, including sidecars, except itself and its own signature. This is a signed checksum list, not a new SDPP binding. Verify it with an independently obtained `sdpp verify SITE-SHA512SUMS.txt --expected-domain sdpp.net` before comparing bytes and checking for missing or extra paths. Use `-Downloads` alone for a downloads-only release.

`scripts/sign-release.ps1` signs a versioned Python CLI archive (`releases/sdpp-python-<version>.tar` plus a detached `.sdpp`) and an embedded-signature PNG (`releases/sample-signed.png`, from `examples/sample.png`) with the live `sdpp.net` key, timestamps them, then verifies both against live DNS. The witness-aware CLI includes stored locators for the signing selector. It prompts for the key passphrase, or reads it from the environment variable named by `-PassphraseEnv`. The build copies the archive to `/downloads/` and the PNG to `/examples/` unchanged.

## Activate the official example (owner action)

The official example is signed by `sdpp.net`, selector `pq1` (ML-DSA-87), which is also the domain that serves this site; the same key signs the files in `jlavista/sdpp-documents` through the GitHub Action. Other `sdpp.net` selectors: `pq65` (signs the ML-DSA-65 sample `examples/mldsa65.txt`) and `revoked-pq` (a revoked key; it signed `examples/revoked.txt`). This repository holds only public signatures and public key files, never a private signing key. Generate keys on a machine you control, never in this directory, in OneDrive, or in GitHub Actions, and never use a fixture seed.

1. Run `sdpp keygen --domain sdpp.net --selector pq1 --out-dir <private folder>`, using a folder outside synced storage. Keep an encrypted backup of `pq1.pem`, and keep its passphrase in a password manager.
2. In GoDaddy DNS for `sdpp.net`, add a TXT record named **`pq1._sdpp`** whose value is the line in `pq1.txt`, and keep the existing records. `sdpp.net` is DNSSEC-signed. For consistency and clients checking the HTTPS copy, also copy `pq1.txt` (and optionally `pq1.pub`) to `public/.well-known/sdpp/`, so the site serves it at `https://sdpp.net/.well-known/sdpp/pq1.txt`. GitHub Pages serves it as `text/plain` with `Access-Control-Allow-Origin: *` and no redirect.
3. Sign an exact byte-for-byte copy of `examples/dispatch.txt` with `sdpp sign`, using the same domain, selector, and key. Put only `dispatch.txt.sdpp` next to the original so the file bytes and LF sidecar framing stay unchanged. After a rebuild, the site defaults to the **official sample** and uses live DNS. If that lookup fails, it never substitutes a fixture.
4. Run `sdpp verify examples/dispatch.txt`. It must report **Verified (DNSSEC)** for `sdpp.net`, selector `pq1`, with trusted time evidence. The one-byte edit must be **Invalid**, with no network lookups.
5. Publish the signed `dist` to the `gh-pages` branch without rebuilding. The build includes `.nojekyll`, `CNAME` and `.well-known`. Never deploy a build without `.well-known/sdpp/pq1.txt` while signatures from that key should still verify. Check the version and SHA-256 of the CLI archive pinned in both example workflows.

GitHub Pages cannot set custom response headers. The pages use CSP and referrer metadata. When using a configurable HTTPS front end, also return `Content-Security-Policy: frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `Permissions-Policy: camera=(), microphone=(), geolocation=()`. Preserve CORS and plain-text responses for the public key files.

Rotate under a new selector and retain the old TXT and HTTPS key file for as long as old signatures should verify. Full revocation is different: publish the record with an empty `ph=` (`v=SDPP1; a=mldsa87; ph=`) forever, in DNS. Update any HTTPS copy and refresh its captures. Once observed on a classified path, all signatures using that key are **Revoked**, including timestamped ones. Removing a key yields **Unable to verify** and does not count as revocation; for time-bounded key retirement, append `na=<unix>` to the key record.

## Trust boundaries and scope

The proposed summary labels are **Verified**, **Not verified**, **Could not check** and **No signature**. Report the exact domain, detailed status and authorization method. Keep all record outcomes visible, flag mixed results and never use a different domain to satisfy an expected-domain check. Compare exact lowercase ASCII names under strict IDNA2008; nontransitional UTS #46 conversion is for user input only. Timestamp details identify the authority and anchor trust source, including the version of a built-in policy.

All clients hash the unmodified file and strictly check the ML-DSA signature against the public key enclosed in the record before network access. They then query `<selector>._sdpp.<domain>` via RFC 8484 wire-format DoH. The browser starts with Cloudflare, Google or Quad9. For a proven unsigned delegation, three independent operators must agree. DNS.SB can replace an unavailable operator, not a conflicting answer. The DNS key record is mandatory, must be valid and not revoked, must name the record's algorithm, and its `ph=` must equal the SHA-512 of the enclosed public key. No source URL from the file is opened. The optional key history check is off by default in file verifiers; when it is turned on, they also fetch `https://DOMAIN/.well-known/sdpp/history/entries.txt` from each signing domain and report it separately, without changing any result. The optional registration check, also off by default, asks `data.iana.org` which RDAP service to use and that service when the signing domain was registered, again without changing any result.

**Verified (DNSSEC):** the TXT RRset and any aliases are authenticated by DNSSEC; no publisher key lookup. The core distinguishes validation locally from a configured root anchor and validation by a trusted resolver over an authenticated channel. Do not substitute resolver agreement for a DNSSEC validation failure. Request zero-prefix ECS; the resolver still sees the client address. Never downgrade a failed or indeterminate validation. **Verified (DNS + HTTPS):** only after three resolvers agree on a proven unsigned delegation and public evidence falls short, publisher confirmation requires explicit permission and an identical line at the signing domain's fixed HTTPS location. Without permission the DNS result stands. AD clear alone is insufficient: the clients check the enclosing zone and the parent's denial of a DS record at a real zone cut. For supported NSEC3 Opt-Out denials they verify the covering record's signature with the direct parent's DNSKEY obtained in an authenticated answer. They rely on the configured resolver for the DNS root chain. The browser's bounded Opt-Out profile supports RSA/SHA-256 or SHA-512 and ECDSA P-256 or P-384. An unclassified chain (including AD-clear CNAMEs), bogus result, insufficient replies, mismatch or requested HTTPS failure is **Unable to verify**, never DNS-only success.

A signature file or embedded block holds at most 16 records and 1 MiB, so an operation looks up at most 16 distinct DNS key owners; delegation queries are bounded separately. A well-framed future version, or a version 1 record naming an algorithm the verifier does not implement, is **Unable to verify** without any lookup; a malformed version envelope is **Invalid**. Results count distinct DNS key lookups and publisher HTTPS requests. The CLI connects only to a checked public address and verifies the certificate for the signing domain. Browser JavaScript cannot pin a connection's IP address: the browser tools reject local hostnames, request public address space, and rely on browser and network policy to enforce it. No telemetry, file uploads, or visitor signing as the official domain. These tools are not an independently reviewed production security implementation.

## Development

```text
python -m pip install ./python pytest
python -m pytest python/tests
npm run build
npx playwright install chromium firefox webkit
npm test
```

Run with the Python environment above activated and `python` on PATH. On Windows the Python test directory is `python\tests`; on Linux use `npx playwright install --with-deps chromium firefox webkit`. Browser tests check a fresh signed file using simulated DNS and publisher HTTPS (without using a production key or the public network). Live domain authorization and the real signed file are separate launch checks. Each library under `libraries/` has its own test command in its README; all of them run the shared vectors in `fixtures/`.

Optional test tools: `python -m pip install pikepdf pypdf reportlab` enables the PDF producer corpus, and a Go toolchain on PATH (or `GO_BIN`) runs the Go snippet from the developers page against the test vector. Without them those checks are skipped. The suite also runs an axe-core WCAG 2.2 AA check on every page.

## Logo

Vector logo files are in `public/brand`: the ibex mark, the `SDPP` wordmark, a stacked logo, and a horizontal logo. The site header combines the mark and wordmark, and `public/favicon.*` and `public/apple-touch-icon.png` use the mark. The wordmark is outlined from Montserrat (weight 560), licensed under the SIL Open Font License 1.1; no font file is distributed.

## License

The reference code (Python, TypeScript, Go, Rust, C#, Java, scripts, tests, and test vectors) is licensed under the [BSD 3-Clause License](LICENSE), the license the IETF Trust uses for code components in RFCs and Internet-Drafts. The Internet-Draft text in `public/drafts` is governed by the IETF Trust Legal Provisions once submitted. Third-party material keeps its own terms: the Met Museum photograph is Open Access (CC0) and Montserrat is SIL OFL 1.1. Library notices for the site's JavaScript dependencies are generated at build time as `/notices/dependencies.md`.
