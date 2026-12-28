# Simple Domain Provenance Protocol (SDPP)

**SDPP Preview 8.** [Desktop and CLI 0.7.0-preview.8](https://sdpp.net/downloads.html#preview) and the 0.4.0-preview.8 libraries and integrations accompany the revised SDPP proposals, not IETF standards. Domain owners can sign public or private files. Only key information needs to be public; no website or file URL is required with DNSSEC.

A static, local-first demonstration of the proposed **draft-lavista-sdpp-05**. A publisher signs the exact bytes of a file with a post-quantum ML-DSA key (FIPS 204), and a reader checks which domain authorized that key: either through a DNSSEC-authenticated TXT record, or for a confirmed unsigned delegation, through three independently operated resolvers that agree on the record. RFC 3161 timestamps inside the signature record show that the signature already existed by an independently attested time (signing itself may have occurred earlier). Neither check certifies truth, authorship, or safety.

**[SDPP is open source](https://github.com/jlavista/SDPP).** The reference software uses the [BSD 3-Clause license](LICENSE).

**[DNSSEC is recommended](public/drafts/draft-lavista-sdpp-05.md#publication-profiles-publication).** It authenticates the DNS answer and requires no publisher website file or witness. Preserving the validated DNSSEC chain and a trusted RFC 3161 timestamp covering both it and the signature lets a reader check historical authorization offline, even after the domain expires. That does not check for later revocation. Unsigned DNS can be spoofed. Publishers must serve the matching labeled record over HTTPS and confirm a matching archive capture for each signing key. Readers check three resolvers and, by default, witnesses rather than the publisher's site.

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
- **Guided demo (`demo.html`):** Generate a disposable ML-DSA key pair and install its key record in simulated DNSSEC. Or choose unsigned DNS to serve the matching HTTPS record and simulate a dated witness capture. The `.sdpp` download signs the exact UTF-8 bytes of the text box at signing time. Checking always uses the current text and that saved signature. Neither path performs network lookups.
- **Verify a file (`verify-file.html`):** Consolidated browser verifier for checking your own file and optional `.sdpp` sidecar locally in the browser (with built-in public RFC 3161 TSA roots checked automatically, and resolver or custom TSA roots under Options), trying the interactive **one-byte example** (defaulting to the live `sdpp.net` `dispatch.txt` sample plus offline `example.org` fixtures), and reading the canonical verification result guide. Without a sidecar, it checks for an embedded signature in 16 supported formats (PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3, DOCX, XLSX, PPTX, HTML, JS, CSS, JSON). Resolvers and enabled key record witnesses see the domain and selector; publisher key confirmation requires a confirmed unsigned delegation and separate permission. The file, digest and signature stay local. An opt-in check under Options shows when the signing domain was registered, to help readers notice a [lookalike domain](#lookalike-domains-informational).
- **Domain Setup Checker (`check-domain.html`):** Publisher diagnostic for DNS, website files and witness captures. For unsigned DNS, choose **Check public record** to confirm a matching capture. The exact live `.txt` and a matching replay can complete setup after three resolvers agree. Domain age and the `.pub` file are informational.
- **Sign a file (`sign-file.html`):** Choose a file and a key file, which names the domain and selector, and sign. Eligible formats can carry the signature inside; otherwise the original travels with a `.sdpp` sidecar. Prefer sidecars for JavaScript, CSS and JSON.
- **Browser Signer &amp; Config Generator (`sign.html`):** Generate or import ML-DSA keys and copy the DNS TXT record and optional server configurations. A generated or loaded key fixes its domain and selector. Both browser signers keep files and private keys local. By default, they ask Cloudflare whether DNS publishes the key before signing and, with a locally validated chain, send an imprint and nonce to Certum via `rfc3161.ai.moda`. Clear the evidence checkbox to sign offline.
- **Platform Integrations (`integrations.html`):** Ready-to-install packages for WordPress (`integrations/wordpress/`), Cloudflare Workers + 1-command API setup (`integrations/cloudflare/`), Drupal 10/11 (`integrations/drupal/`), and Open Journal Systems 3.3/3.4 (`integrations/ojs/`), plus an interactive offline Cloudflare Worker generator.
- **Command-line tool (`cli.html`):** Install, a four-step quick start, and every `sdpp` command and option with exit codes and the verify JSON output.
- **Downloads (`downloads.html`):** One page listing the SDPP Desktop builds, the standalone Go `sdpp` command-line builds, the Python CLI, the six library packages and source archives, the signing workflow and test vectors. Linked from the main navigation.
- **Desktop app (`desktop.html`):** Downloads (Windows, macOS, Linux; amd64 and arm64) and first-run notes for SDPP Desktop, a single Go binary in `apps/sdpp-desktop` that is both the `sdpp` CLI and a local app window.
- **Key Rotation &amp; Revocation Guide (`rotate.html`):** Step-by-step guide to selector rollover, key retirement, and emergency revocation with an empty `ph=` (immediately in DNS, then update the website copy and captures).
- **Developers (`developers.html`):** SDPP libraries for Python, Node.js, Go, Rust, C# and Java (`#libraries`), reference code, snippets, machine-readable test vectors, and the offline implementer conformance checks (`#implementers`).
- **Legacy URL (`verify.html`):** Compatibility redirect page forwarding bookmarks to `verify-file.html` (`#demo`, `#guide`, `#files`) or `developers.html#implementers`.

A build-time Vite plugin (`siteChrome()` in `vite.config.ts`) injects a single shared masthead (**How it works**, **Publishers**, **Developers**, **Specifications**, **Downloads**, **FAQ**, plus the **Verify a file** CTA) and grouped footer (**Learn**, **Tools**, **Reference**) into every HTML page. The home page and all reading guides work without JavaScript; the interactive verifier, publisher tools, conformance checks, and guided demo controls need it.

The dev and build scripts package `sdpp-python.tar` and separate `sdpp-<name>-<version>-src.tar` sources for the other five libraries and Desktop. The Desktop archive builds both the app and CLI. Extract each archive into its own empty directory. Use the full checkout for tests, including the shared cases in `fixtures/`.

Vite renders four reading copies from the IETF Markdown in `public/drafts`: [core](public/drafts/draft-lavista-sdpp-05.md), optional [evidence](public/drafts/draft-lavista-sdpp-evidence-04.md), [key record witnesses](public/drafts/draft-lavista-sdpp-witness-04.md) and [embedded signatures](public/drafts/draft-lavista-sdpp-embedded-04.md) for all 16 formats, including PDF. To refresh the checked-in XML, text and standalone HTML after editing, put Ruby, `kramdown-rfc` and `xml2rfc` on PATH and run `python scripts/build-drafts.py` from the repository root before `npm run build`. The renderer needs access to the IETF bibliography or a populated `KRAMDOWN_REFCACHEDIR`. No sibling directory, external document service, or Datatracker submission is needed to serve the site.

## Libraries

`libraries/` holds the development sources for Node.js, Go, Rust, C# and Java; the Python library is the `sdpp` package in `python/` (`sdpp/api.py`). They all expose the same functions (keys and key files, signing detached or embedded, inspecting, verifying, RFC 3161 timestamps and renewals, and key record witnesses), defined in [`libraries/API.md`](libraries/API.md). Each passes the FIPS 204 known-answer tests and the same conformance vectors in `fixtures/`, and verifies signatures made by the others. Each language folder has a README with install, a quick start and the full API reference. The Go library generates the vectors (`libraries/go/cmd/sdpp-vectors`), using deterministic ML-DSA signing only for that purpose; every signer otherwise uses hedged (randomized) signing. The evidence and retirement vectors, `fixtures/sdpp-evidence-vectors-00.json`, are written by the Python reference implementation (`python/tools/evidence_vectors.py`), and so are the key file vectors, `fixtures/sdpp-keyfile-vectors-00.json` (`python/tools/keyfile_vectors.py`).

## SDPP Desktop

`apps/sdpp-desktop` is a single Go binary built on `libraries/go`. Run `sdpp` with no arguments to open the app (Verify, Sign, Keys) in its own window (Edge WebView2 on Windows, WebKit on macOS via `SDPP Desktop.app`, or a Chromium-family app window on Linux) showing a private page served on `127.0.0.1`; or use it as a CLI (`sdpp help`). The `SDPP Desktop build` workflow (`.github/workflows/sdpp-desktop.yml`, with a pinned Go version) builds the release archives on macOS. `build.ps1` / `build.sh` cross-compile release archives for Windows, macOS and Linux (amd64, arm64): `sdpp-desktop-*` (app + CLI) and `sdpp-cli-*`, the command-line-only build (`go build -tags cli`), each with a SHA256SUMS file; `go test ./...` runs the unit tests and `e2e/desktop.e2e.mjs` the Playwright check. Release archives are copied into `libraries/packages/` (gitignored) and published under `/downloads/`. A published version is never rebuilt with different bytes, because the GitHub Action pins the CLI archive by SHA-256. See its [README](apps/sdpp-desktop/README.md).

## Command-line tool

The standalone Go `sdpp` (from SDPP Desktop, or the `sdpp-cli-*` downloads) and the Python reference implementation (`python -m pip install ./python`, Python 3.11+, in a virtual environment) share the same commands, options, exit codes and JSON output. The Go tool adds `check-domain`, `app` and the experimental `--tsa pq`. The full reference is `cli.html`.

```powershell
$keys = 'E:\offline-sdpp-keys'
sdpp keygen --domain your-domain.example --selector key1 --out-dir $keys
# Complete the publication steps below before signing.
sdpp sign my-file.txt --key "$keys\key1.pem"
sdpp verify my-file.txt
```

Substitute your domain and an **offline, non-synced folder** for the private key. `keygen` prompts for a passphrase and writes three files without overwriting: `key1.pem`, the private key (RFC 9881 seed-form PKCS#8, encrypted with PBES2, PBKDF2-HMAC-SHA256 at 600,000 iterations and AES-256-CBC); `<stem>.txt`, the labeled key record; and `<stem>.pub`, the labeled public key. Publish the **DNS value printed by keygen**, not either file, at `key1._sdpp.your-domain.example`.

`key1.pem` starts with two unencrypted lines, `SDPP-Domain: your-domain.example` and `SDPP-Selector: key1`, and an empty line. `sign` and `sign-folder` take the domain and selector from them and no longer accept `--domain` or `--selector`; a key file without these lines is refused. Before asking for the passphrase they print `Signing as key1._sdpp.your-domain.example`. Unless `--no-dns-evidence` or `--no-timestamp` is given, they then compare the key with the record Cloudflare returns and sign nothing if DNS has a different or revoked key, a passed retirement cutoff, or an answer that is ambiguous or fails DNSSEC validation. A missing record or an unreachable resolver only gives a warning. `--json` output includes the key's `domain`, `selector`, `algorithm` and `dns_txt`.

Both public files live under `https://your-domain.example/.well-known/sdpp/`. Take the first 20 lowercase RFC 4648 Base32 symbols of the raw SHA-512 key digest and group them in fours, separated by hyphens. This stem locates a file; always check the entire 64-byte digest. For example, the reference ML-DSA-87 key in the test vectors gives `gh7q-lenc-mzts-7hep-z4d3.txt` and `gh7q-lenc-mzts-7hep-z4d3.pub`. The selector remains `key1`.

| DNS TXT at `key1._sdpp.your-domain.example` | HTTPS `/.well-known/sdpp/<stem>.txt` |
|---|---|
| `v=SDPP1; a=mldsa87; ph=<fingerprint>` | `v=SDPP1; d=your-domain.example; s=key1; a=mldsa87; ph=<fingerprint>` |

Both use the same full padded Base64 SHA-512 fingerprint and, when present, the same `; na=<cutoff>`.
Only the website file adds `d` and `s`. The optional `.pub` uses the same labels and `p=<padded Base64 public key>` instead of `ph`, without a cutoff.

With DNSSEC, the authenticated DNS record is sufficient. For unsigned DNS, serve the generated `.txt` with HTTP 200, `Content-Type: text/plain`, at most 512 bytes, no redirects and at most one final LF. Confirm a matching witness capture at that exact URL before signing. `Access-Control-Allow-Origin: *` lets browser tools read the files directly. The `.pub` is optional for diagnostics (4,096 bytes maximum); verification uses the enclosed key.

`sdpp inspect-key download.txt` reads either public format offline, even if renamed. `sdpp lookup-key --domain your-domain.example --selector key1 --ph "$PH"` explicitly contacts the publisher for the original fingerprint and does not establish authorization. Retain the original fingerprint for revocation: replace the original `.txt` with its labeled empty-`ph=` record, omit `na`, and withdraw `.pub`. Never delay DNS revocation to find a filename. Rotate to a fresh key and selector. Records from a different URL cannot establish the age of a new key.

### Key record witnesses

For unsigned DNS, three independent operators must return the same key record. Key record witnesses
are then checked by default. The archive or relay you contact sees the lookup, your IP address
and the time, not the file or signature.
A matching capture in the latest matching run earns `Verified (DNS + public record)`, with a new-key
warning (`recent`) while the oldest match is less than 30 days old. Without a match the result remains
`Verified (DNS, 3 resolvers)` unless a requested HTTPS check is made.
The newest conflicting capture gives `Unable to verify`; live DNS revocation always wins. DNSSEC
skips witnesses. The browser can use raw copies from Internet Archive, Arquivo.pt and Perma.cc.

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
For unsigned DNS the website sends the domain, selector and public key fingerprint (not the document digest) to the
[SDPP archive relay](https://github.com/jlavista/sdpp_witness). The browser compares the
records locally but relies on the relay for their contents and dates. The
[browser policy](trust/witness-policy-2026-12-27.json) also accepts public Perma.cc WARC
responses from non-uploaded primary captures. Desktop and CLI still query archives directly
and treat Perma.cc as link-only. See the [Preview 7 policy](trust/witness-policy-2026-12-25.json) and
[shared cases](fixtures/sdpp-witness-cases-02.json). Key record witnesses are distinct from
archived DNSSEC proofs.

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

`sdpp sign-folder <folder> --key K` signs every file in a folder that lacks a current signature from the domain and selector named in the key file, and timestamps each new signature (one request at a time, retrying politely and at least 15 seconds apart when Sectigo is used). Already-signed, unchanged files are skipped. A changed file is re-signed without its stale record, and other domains' current records are kept. `--embed` signs 16 supported formats (PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3, DOCX, XLSX, PPTX, HTML, JS, CSS, JSON) in place, falling back to a `.sdpp` sidecar when a file can't take an embedded signature (for example, JSON arrays, encrypted PDFs, or Office files whose signatures would not fit in the 65,535-byte ZIP comment). `--passphrase-env NAME` (also accepted by `sign` and `keygen`) reads the key passphrase from an environment variable, so CI can sign without a prompt. Standard output lists only the files written.

`examples/github-action/sign-documents.yml`, published at `/downloads/sign-documents.yml`, is a ready-to-copy workflow. On every push it downloads a fixed `sdpp` CLI release from `https://sdpp.net/downloads/`, checks its SHA-256, signs and timestamps the folder (embedding signatures in all 16 supported formats by default, with `.sdpp` fallback for other formats), and commits the result. The key file, which names the domain and selector, is held in an environment-scoped secret, and every action is pinned to a commit SHA. Setup steps are on the publishers page (`publishers.html#github-actions`); <https://github.com/jlavista/sdpp-documents> runs it for `sdpp.net` with the `pq1` key.

### Selector lifetime

Keep a private inventory of selectors and changes. Bind each selector to one key and algorithm, even after deletion. Rotate with a fresh selector. A retirement cutoff (`na`) may be set initially or added once. Revoke immediately in DNS with empty `ph=` and no `na`; never reactivate a revoked selector. For unsigned DNS, update the HTTPS record and request a fresh witness capture after each change. An archive is not a complete inventory.

### Lookalike domains (informational)

A lookalike of a well-known domain, such as `examp1e.org` for `example.org`, can publish its own key record and sign files that verify: SDPP proves which domain signed, not that it is the domain the reader expects. One optional signal can help a reader notice one (the "Lookalike Domains" section of the draft):

- **Domain age:** the registration date of the registrable domain (from the [Public Suffix List](https://publicsuffix.org/)), as its registry reports over RDAP (RFC 9082 and 9083), found through IANA's bootstrap file `https://data.iana.org/rdap/dns.json`. A registration less than 30 days old triggers a warning. Older domains can change hands.

Domain age never changes a file verification result or the exit code of `verify`. File verifiers check it only after the user opts in (**Also check when the domain was registered** or `--registration`) because it contacts IANA and the domain's registry. See `faq.html#lookalike` and `cli.html#verify`.

### Embedded signatures

For 16 common formats (PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3, DOCX, XLSX, PPTX, HTML, JavaScript, CSS and JSON), the signature can travel inside the file instead of a sidecar:

```sh
sdpp sign photo.png --embed --key key1.pem       # writes photo-signed.png
sdpp verify photo-signed.png                     # finds the embedded signature
sdpp strip photo-signed.png --out original.png   # the exact bytes that were signed
```

Each format has one designated SDPP block carrying a sidecar's records (at most 16 records and 1 MiB including framing). The signature covers the exact original bytes and uses the format name (`png`, `jpeg`, `webp`, `gif`, `pdf`, `mov`, `mp4`, `webm`, `mp3`, `docx`, `xlsx`, `pptx`, `html`, `js`, `css`, `json`) as the binding identifier, so records can't be moved between formats or into a sidecar. A verifier must reproduce the received file exactly by re-inserting the payload at the one allowed position. In JSON the block is a top-level `"$sdpp"` member, visible to strict parsers or schemas until stripped. JPEG allows up to 16 APP15 segments, with all 11 bytes per segment counted against the limit. Office files require canonical ZIP paths and a matching main content-type override, with no macros or preexisting XML signatures. Automatic MP3 signing requires two consecutive complete Layer III frames; raw audio also needs the `.mp3` suffix. Prefer detached signatures for JS, CSS and JSON unless embedding is explicitly selected.

For UTF-8 HTML the block is a leading BOM and one Base64 comment before the markup. The verifier restores the original BOM only if the original had one. Sign the reviewed source again; trailing signature comments from 0.5.1 and earlier read as Unsigned. The BOM forces UTF-8 even over a conflicting charset declaration; use a sidecar when unsure. This authenticates the file, not external resources or script output.

The [embedded draft](public/drafts/draft-lavista-sdpp-embedded-04.md) groups the 16 formats into images, video and audio, documents (including PDF) and text. See `developers.html#embedded` and `fixtures/sdpp-embedded-vectors-00.json`. `timestamp`, `timestamp-request`, `timestamp-attach`, and `--record` (including `--record last`) work on both detached `.sdpp` sidecars and embedded-signature files.

Embedded signatures are lost or broken when a tool rewrites the file, for example when photos are re-encoded on upload or a PDF is re-saved by a labelling tool. Such files report Unsigned or Invalid. The PDF test samples are built in memory (`python/tests/support.py`, and Base64 inside `fixtures/sdpp-embedded-vectors-00.json`) instead of being stored as files, because sensitivity-labelling tools in synced folders can rewrite PDFs. The build fails if any output file carries Microsoft Purview label metadata.

PDFs must also pass a strict structure check before they are signed or verified (`sdpp/pdf.py`, mirrored in `web/pdf.ts`). It walks the cross-reference chain from the final `startxref` without repair: every table or stream must parse exactly, every in-use object offset in every revision must point at a matching `N G obj` that parses to `endobj`, structures must not overlap, and the bytes between them may hold only whitespace, comments and earlier `startxref` footers, so no unreferenced object is left for a repairing reader to find. Encrypted, linearized, hybrid-reference and already-signed PDFs are refused. A signed PDF outside this profile reports **Unable to verify**. `python/tests/pdf_corpus.py` checks the profile against PDFs from ReportLab, pypdf (including an incremental update), qpdf (classic and compressed cross-reference streams) and Chromium, and confirms with qpdf and strict pypdf that signing introduces no warnings or repairs.

### Signing the site's own releases (owner action)

Build the native binaries and source downloads from the same clean export with Git's original line endings (`git -c core.autocrlf=false -c core.eol=lf archive --output=sdpp-source.tar HEAD`). Windows checkout conversion changes the compiled bytes, including the embedded Desktop UI. Rebuild from the downloadable source before pinning the Linux CLI archive's SHA-256 in both example workflows.

For a complete site release, stage the native packages in `libraries/packages`, run `npm run build`, and review the **entire** `dist` tree, including hidden paths. Only then run `.\scripts\sign-release.ps1 -Site -Sdpp PATH_TO_CURRENT_GO_CLI` with PowerShell 7.2 or later. Use `-PassphraseEnv NAME` with a securely populated local environment variable to avoid repeated prompts. Never put a passphrase on the command line. Publish that exact `dist` without rebuilding it. Do not publish on failure. SDPP signatures do not replace OS code signing or notarization.

`-Site` includes the `-Downloads` checks and signatures, embeds signatures in the final HTML, and signs other assets with detached sidecars. It preserves and checks the signed examples, including the revoked selector demonstration. The last step signs `SITE-SHA512SUMS.txt`, a UTF-8, LF-terminated list of SHA-512 hashes and relative paths sorted in ordinal order. It covers all deployed files, including sidecars, except itself and its own signature. This is a signed checksum list, not a new SDPP binding. Verify it with an independently obtained `sdpp verify SITE-SHA512SUMS.txt --expected-domain sdpp.net` before comparing bytes and checking for missing or extra paths. Use `-Downloads` alone for a downloads-only release.

`scripts/sign-release.ps1` signs a versioned Python CLI archive (`releases/sdpp-python-<version>.tar` plus a detached `.sdpp`) and an embedded-signature PNG (`releases/sample-signed.png`, from `examples/sample.png`) with the live `sdpp.net` key, timestamps them, then verifies both against live DNS. Its `-Key` must be the `pq1.pem` key file, which names `sdpp.net` and `pq1`. The script checks every new signature against that domain, selector, algorithm and the `pq1` key fingerprint, which it pins itself rather than reading them from the key file. The witness-aware CLI includes stored locators for the signing selector. It prompts for the key passphrase, or reads it from the environment variable named by `-PassphraseEnv`. The build copies the archive to `/downloads/` and the PNG to `/examples/` unchanged.

## Activate the official example (owner action)

The official example is signed by `sdpp.net`, selector `pq1` (ML-DSA-87), which is also the domain that serves this site; the same key signs the files in `jlavista/sdpp-documents` through the GitHub Action. Other `sdpp.net` selectors: `pq65` (signs the ML-DSA-65 sample `examples/mldsa65.txt`) and `revoked-pq` (a revoked key; it signed `examples/revoked.txt`). This repository holds only public signatures and public key files, never a private signing key. Generate keys on a machine you control, never in this directory, in OneDrive, or in GitHub Actions, and never use a fixture seed.

1. Run `sdpp keygen --domain sdpp.net --selector pq1 --out-dir <private folder>`, using a folder outside synced storage. Keep an encrypted backup of `pq1.pem`, and keep its passphrase in a password manager.
2. In GoDaddy DNS for `sdpp.net`, use **`pq1._sdpp`** with the DNS value printed by `keygen`. Keep the other records. `sdpp.net` is DNSSEC-signed. Also copy the hash-named pair to `public/.well-known/sdpp/`. The current `pq1` key uses `w7ms-3wuw-xwpj-qufc-zntm.txt` and `w7ms-3wuw-xwpj-qufc-zntm.pub`. Verify both against the configured owner and fingerprint before publication.
3. Sign an exact byte-for-byte copy of `examples/dispatch.txt` with `sdpp sign --key pq1.pem`; the key file supplies the domain and selector. Put only `dispatch.txt.sdpp` next to the original so the file bytes and LF sidecar framing stay unchanged. After a rebuild, the site defaults to the **official sample** and uses live DNS. If that lookup fails, it never substitutes a fixture.
4. Run `sdpp verify examples/dispatch.txt`. It must report **Verified (DNSSEC)** for `sdpp.net`, selector `pq1`, with trusted time evidence. The one-byte edit must be **Invalid**, with no network lookups.
5. Publish the signed `dist` to the `gh-pages` branch without rebuilding. The build includes `.nojekyll`, `CNAME` and `.well-known`. Verify every public record at its derived path and request fresh captures for unsigned domains. Check the version and SHA-256 of the CLI archive pinned in both example workflows.

GitHub Pages cannot set custom response headers. The pages use CSP and referrer metadata. When using a configurable HTTPS front end, also return `Content-Security-Policy: frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `Permissions-Policy: camera=(), microphone=(), geolocation=()`. Preserve CORS and plain-text responses for the public key files.

Rotate under a new selector and retain the old TXT and HTTPS key file for as long as old signatures should verify. Full revocation is different: publish the record with an empty `ph=` (`v=SDPP1; a=mldsa87; ph=`) forever, in DNS. Update any HTTPS copy and refresh its captures. Once observed on a classified path, all signatures using that key are **Revoked**, including timestamped ones. Removing a key yields **Unable to verify** and does not count as revocation; for time-bounded key retirement, append `na=<unix>` to the key record.

## Trust boundaries and scope

The proposed summary labels are **Verified**, **Not verified**, **Could not check** and **No signature**. Report the exact domain, detailed status and authorization method. Keep all record outcomes visible, flag mixed results and never use a different domain to satisfy an expected-domain check. Compare exact lowercase ASCII names under strict IDNA2008; nontransitional UTS #46 conversion is for user input only. Timestamp details identify the authority and anchor trust source, including the version of a built-in policy.

All clients hash the unmodified file and strictly check the ML-DSA signature against the public key enclosed in the record before network access. They then query `<selector>._sdpp.<domain>` via RFC 8484 wire-format DoH. The browser starts with Cloudflare, Google or Quad9. For a proven unsigned delegation, three independent operators must agree. DNS.SB can replace an unavailable operator, not a conflicting answer. The DNS key record is mandatory, must be valid and not revoked, must name the record's algorithm, and its `ph=` must equal the SHA-512 of the enclosed public key. No source URL from the file is opened. The optional registration check, off by default, asks `data.iana.org` which RDAP service to use and that service when the signing domain was registered, again without changing any result.

**Verified (DNSSEC):** the TXT RRset and any aliases are authenticated by DNSSEC; no publisher key lookup. The core distinguishes validation locally from a configured root anchor and validation by a trusted resolver over an authenticated channel. Do not substitute resolver agreement for a DNSSEC validation failure. Request zero-prefix ECS; the resolver still sees the client address. Never downgrade a failed or indeterminate validation. **Verified (DNS + HTTPS):** only after three resolvers agree on a proven unsigned delegation and public evidence falls short, publisher confirmation requires explicit permission and the matching labeled line at the signing domain's fingerprint-based HTTPS location. Without permission the DNS result stands. AD clear alone is insufficient: the clients check the enclosing zone and the parent's denial of a DS record at a real zone cut. For supported NSEC3 Opt-Out denials they verify the covering record's signature with the direct parent's DNSKEY obtained in an authenticated answer. They rely on the configured resolver for the DNS root chain. The browser's bounded Opt-Out profile supports RSA/SHA-256 or SHA-512 and ECDSA P-256 or P-384. An unclassified chain (including AD-clear CNAMEs), bogus result, insufficient replies, mismatch or requested HTTPS failure is **Unable to verify**, never DNS-only success.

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
