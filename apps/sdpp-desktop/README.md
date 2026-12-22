# SDPP Desktop

**Source preview:** The witness controls, `witness` and `evidence add-witness` commands and three-resolver agreement are not in the published 0.6.0 app or CLI.

SDPP Desktop signs and verifies files with the
[Simple Domain Provenance Protocol](https://sdpp.net), using post-quantum ML-DSA signatures
(ML-DSA-87 by default, ML-DSA-65 as an option). It is a single program, `sdpp` (`sdpp.exe` on
Windows), that works two ways:

- **As an app.** Double-click it, or run `sdpp` with no arguments. The app opens in its own
  window with three screens: **Verify**, **Sign** and **Keys** (which includes a 4-step Domain
  Setup Wizard that creates your key, shows exact DNS values, checks DNS live, and can save
  optional `.well-known/sdpp/` files directly into your website folder).
- **As a command-line tool.** Run `sdpp help`. The commands follow the same contract as the
  Python `sdpp` CLI, and one reference page, [sdpp.net/cli.html](https://sdpp.net/cli.html),
  documents both: `keygen`, `sign`, `sign-folder`, `verify`, `inspect`, `strip`, `timestamp`,
  `timestamp-request`, `timestamp-attach`, and the key history commands `history-add`,
  `history-retire`, `history-revoke`, `history-verify` and `history-log`. `check-domain`,
  `history-publish` and `app` are only in this tool.

Documents and private keys stay on your computer. The network traffic is:

- when verifying, DNS-over-HTTPS lookups and, for unsigned DNS, key record witnesses by default.
  Publisher confirmation requires a separate opt-in. Two more lookups happen only when you ask
  for them: the publisher's key history and the Sigsum proofs served beside it
  (`verify --history`, or **Also check the publisher's key history** in the app), and the
  signing domain's registration date, from its registry's RDAP service found through IANA
  (`verify --registration`, or **Also check when the domain was registered** in the app);
- when checking a domain, the publisher's `.txt` and optional `.pub` files, its key
  history with the Sigsum proofs, and the domain's registration date, in addition to DNS
  and any enabled archive checks. The wizard's DNS-only step does not visit the website;
- with `sdpp history-verify`, the domain's key history when no file is given (with `--log`, also
  its Sigsum proofs), and with `--dns` the key record of each selector;
- when [publishing a key history](#publishing-a-key-history), the live history and optionally
  its proofs, plus the public submissions you authorize to Archive.org and Sigsum;
- when signing (and with `sdpp timestamp`), a trusted timestamp request. It is on by default and
  sends only a hash of the signature; turn it off with `--no-timestamp`, or untick
  **Add a trusted timestamp** in the app.

Version 0.3.0 is the first post-quantum release. Keys made before 0.3.0 are refused,
and signatures made with them do not verify: create a new key and sign again.

It is built on the Go SDPP library in [`libraries/go`](../../libraries/go).

## The app window

The app's screens are a private page served by the program itself on `127.0.0.1`, shown in
a window that uses the web view built into the operating system — no browser tab and no
bundled browser engine:

| Platform | Window |
|---|---|
| Windows 10 and 11 | Microsoft Edge **WebView2** (part of Windows), via the pure-Go [go-webview2](https://github.com/jchv/go-webview2) |
| macOS 11 and later | **WebKit** (WKWebView), via [webview](https://github.com/webview/webview_go) (cgo), packaged as `SDPP Desktop.app` |
| Linux | a standalone **app window** in Google Chrome, Chromium, Microsoft Edge or Brave when installed |

When no window can be opened (for example, the WebView2 runtime was removed), the app opens in
the default browser instead. `sdpp app --browser` always uses the browser, and
`sdpp app --no-browser` only prints the private address. In the window, **Save as…** uses the
system Save dialog, and closing the window stops the app. On Windows, the console window is
hidden when you double-click `sdpp.exe`; when started from a terminal it stays there.

## Download

| Platform | File |
|---|---|
| Windows (Intel/AMD) | `sdpp-desktop-0.6.0-windows-amd64.zip` |
| Windows (ARM) | `sdpp-desktop-0.6.0-windows-arm64.zip` |
| macOS (Apple silicon) | `sdpp-desktop-0.6.0-macos-arm64.tar.gz` |
| macOS (Intel) | `sdpp-desktop-0.6.0-macos-amd64.tar.gz` |
| Linux (x86-64) | `sdpp-desktop-0.6.0-linux-amd64.tar.gz` |
| Linux (ARM64) | `sdpp-desktop-0.6.0-linux-arm64.tar.gz` |

Each archive contains `README.txt`, `LICENSE`, `NOTICES.txt` (see
[Third-party data](#third-party-data)) and the program: `sdpp` (`sdpp.exe` on Windows),
or, in the macOS archives, `SDPP Desktop.app` (the command-line tool is
`SDPP Desktop.app/Contents/MacOS/sdpp`). Check your download against
`sdpp-desktop-0.6.0-SHA256SUMS.txt`: use `Get-FileHash` on Windows or `shasum -a 256` on macOS
and Linux. The smaller command-line-only tool comes as `sdpp-cli-0.6.0-<platform>.zip` (Windows)
or `sdpp-cli-0.6.0-<platform>.tar.gz` (macOS and Linux), with the plain `sdpp` program on every
platform, checked against `sdpp-cli-0.6.0-SHA256SUMS.txt`.

## First run

The binaries have no independently validated publisher certificate and the macOS app is not notarized.
Do not bypass OS warnings. Use the browser verifier or build from reviewed source if your system blocks the app.

- **Windows.** Unzip and open `sdpp.exe` if permitted.
- **macOS.** Unpack and move `SDPP Desktop.app` to Applications.
- **Linux.** Unpack it, run `chmod +x sdpp`, then `./sdpp`. File pickers use `zenity` or
  `kdialog` when installed; otherwise the app's own picker is used.

To put the CLI on your PATH, copy the binary into a PATH folder, e.g. `/usr/local/bin` or
`%LOCALAPPDATA%\Programs` (or use the smaller `sdpp-cli` download).

## Using the app

- **Verify.** Choose a signed file, and add its `.sdpp` file if the signature is separate.
  When you choose the file with the system file dialog, a `.sdpp` next to it is found
  automatically. Click **Verify**. A large card shows the verdict:
  - **Verified (DNSSEC)**, **Verified (DNS, 3 resolvers)**, **Verified (DNS + public record)** or **Verified (DNS + HTTPS)**
  - **Revoked** (the publisher revoked the signing key)
  - **Invalid** (the signature does not match the file, or is malformed)
  - **Not signed**
  - **Unable to verify** (for example, the domain did not confirm the key)

  The card names the publishing domain and shows the timestamp: **Trusted** (with its time and
  authority), **Not trusted**, **Not checked** or **None**. **Details** lists the signature
  algorithm (for example "ML-DSA-87, post-quantum signature") and the record. **Options** sets
  the first DNS-over-HTTPS resolver (Cloudflare, Google, Quad9 or DNS.SB) and whether trusted timestamps are
  checked against the built-in public timestamp authorities.

  **Also check the publisher's key history** (in **Options**, off by default) fetches each
  signing domain's key history from its website, as `verify --history` does. Each card then
  shows a **Key history** row: when the key was added and which key endorsed it (or why the
  history is unavailable or invalid), then any finding about the signature's pointer into the
  history, with warnings marked `WARNING:`. For a valid history, a **Public log** row follows:
  the Sigsum proofs served beside the history are checked on your computer, and the row shows
  since when the history, and the entry that added the signing key, have been on public record
  (or that a proof is missing, with a warning when one does not verify).

  **Also check when the domain was registered** (in **Options**, off by default) adds a
  **Domain age** row, as `verify --registration` does: when the signing domain (its registrable
  part, such as `example.co.uk` for `news.example.co.uk`) was registered, as its registry
  reports over RDAP. Lookalike domains are usually new, so a domain registered less than 30 days
  ago gets a warning, and so does one whose key history was on public record before it was
  registered (the history may belong to an earlier holder of the domain). The registry learns
  which domain you checked.

  A note under the cards says that these rows are informational: they never change a result.
  When an option is off, nothing is fetched for it.
- **Sign.** Choose **One file** or **A whole folder**, then fill in:
  1. The file or folder.
  2. Your private key file. A passphrase field appears if the key is encrypted.
  3. Domain and key selector. The selector is filled in from the key file name, so
     `press1.pem` (or `press1-private.pem`) gives `press1`.

  **Put the signature inside the file** is on by default. Formats that can carry a signature
  inside them produce one file, `NAME-signed.EXT`, and the result says "Signed. Your file is
  ready (1 file)." Other formats get a `FILE.sdpp` next to the original: "Signed. Keep these 2
  files together." Results are saved next to the original when you picked it with the system
  file dialog, otherwise in your Downloads folder (or your Desktop or home folder when there is
  no Downloads folder). Each result has **Save as…** and **Show in folder**.

  **Add a trusted timestamp** is on by default. Only a hash of the signature is sent, to
  DigiCert, or to Sectigo if DigiCert does not answer, and the token is checked against the
  built-in public timestamp roots before it is added. If no authority answers, the file is
  still signed: the result shows the timestamp as **Not added**, with a note on how to add one
  later. Under **More options**, **Timestamp authority URL** asks only that authority, with no
  fallback, and **Source URL** records where the file is published.

  **Key history file** (also under **More options**) takes your domain's key history,
  `entries.txt`, as `sign --history` does. An invalid history, or a key that is a root key in
  it, stops signing. Each new signature points to the newest entry of the history (`kh=`), and
  the result shows "Key history: points to entry #N of entries.txt (kh)". A key that is not in
  the history, differs from the key it records, is revoked in it, or is past its retirement
  cutoff only gets a warning.

  **A whole folder** signs every file in the folder and its subfolders that is not yet signed
  by you, skipping files and folders whose names start with a dot. With **Put the signature
  inside the file**, supported files are signed in place and other files get a `.sdpp` file
  next to them. A file whose `.sdpp` already holds another signer's current signature is
  co-signed in that `.sdpp` instead, because signing inside the file would change it and
  invalidate their signature. Newly signed files are timestamped one at a time. Signing the
  same folder again reports **Nothing to sign**.
- **Keys.** **Create a new key** takes a domain, a key selector, the algorithm (**ML-DSA-87**,
  recommended, or **ML-DSA-65**, with smaller signatures) and a passphrase of at least 8
  characters. Three files are saved in the `sdpp-keys` folder in your home folder:
  `SELECTOR.pem` (the private key, encrypted with the passphrase), `SELECTOR.txt` (the key
  record line) and `SELECTOR.pub` (the public key). If a file with one of those names already
  exists, the three files are named `SELECTOR-2` (then `SELECTOR-3`, …) instead; the selector
  itself stays the same. The result shows:
  - the DNS TXT record to publish, with copy buttons: its name, `SELECTOR._sdpp.DOMAIN`, and
    its value, `v=SDPP1; a=mldsa87; ph=…` (also in zone-file form);
  - the same line, to serve at `https://DOMAIN/.well-known/sdpp/SELECTOR.txt` for optional
    witness captures, and the public key, recommended at
    `https://DOMAIN/.well-known/sdpp/SELECTOR.pub`;
  - the revocation record to publish if the key is ever lost or stolen;
  - **Use this key to sign** and **Check domain**.

  **Check my domain** looks up a published key live and gives the verdict
  **Ready (DNSSEC)**, **Ready (DNS + public record)**, **Ready (DNS, 3 resolvers)**, **Revoked** or **Not ready** with the reason,
  with one line each for DNS, witnesses where applicable, the HTTPS line and the public key file. Like
  `check-domain`, it also fetches the domain's key history and adds a **Key history** row: when
  the key was added and which key endorsed it, whether the DNS record agrees with the history,
  or why the history is unavailable. A **Public log** row shows since when the history and the
  key have been on public record, from the Sigsum proofs served beside it, and a **Domain age**
  row when the domain was registered (over RDAP), with a warning when that was less than 30
  days ago. None of these rows changes the verdict.

  **Publish key history** checks your served history and lets you archive it and the public
  key files, log its entries in Sigsum, or both. It is separate from creating a key or checking a domain.
- **Quit** (or closing the window) stops the app. In a browser, it also stops by itself
  shortly after its tab is closed.

## Key record witnesses

For unsigned DNS, three independent operators must return the same key record. Key record witnesses
are then checked by default; they see the key URL, address and time, not the file or signature.
A matching capture at least 30 days old in the latest matching run earns `Verified (DNS + public record)`.
Otherwise the result remains `Verified (DNS, 3 resolvers)` unless a requested HTTPS check is made.
The newest conflicting capture gives `Unable to verify`; live DNS revocation always wins. DNSSEC
skips witnesses. Internet Archive and Arquivo.pt supply raw copies; Perma.cc is link-only.

Under **Verify > Options**, select services and a minimum of one or two. Uncheck all to disable
them. Inspect the **Public record** row for dates, links, differences and policy. Opting into
publisher HTTPS explicitly shares your IP address, selector and the time and requires a match.

Choose **Keys > Key record witnesses** or run:

```text
sdpp witness save --domain example.org --selector press1
sdpp witness status --domain example.org --selector press1 --json
sdpp evidence add-witness report.pdf.sdpp --out updated.sdpp
```

Save visits the exact public `press1.txt` URL and checks DNS. It returns manual links unless you
confirm account submission (`--confirm`, using `IA_ACCESS_KEY` and `IA_SECRET_KEY` or `PERMA_API_KEY`).
Arquivo.pt saves are manual. Confirm that a capture really exists. Keep credentials out of commands.
Use `--pointer perma:AB12-CD34` with `save` to remember an existing link you checked yourself.
Public locators under `~/.sdpp/witnesses` are scoped to the key URL and added automatically when
signing. **Add pointers** uses stored hints for a signed file or sidecar. The CLI can also
take repeated `--pointer` values. Without `--out` the CLI updates the signature file in place.
Refresh captures at rotation, retirement and revocation. Never delay revocation in DNS.

## Publishing a key history

First serve your signed `entries.txt` at `https://DOMAIN/.well-known/sdpp/history/entries.txt`.
In a build with `history-publish` (not the 0.6.0 downloads), choose **Keys > Publish key
history** and enter your domain. SDPP checks the signed chain for that domain. Any local
copy you select must match the live bytes exactly.

Both archive options include `entries.txt` and check `/.well-known/sdpp/<selector>.txt`
and `<selector>.pub` for each signing key in the verified history, including retired and
revoked keys. Each selector is checked once, using its latest record (including `na` or
an empty `ph` for revocation) and the original public key. Offline roots have no separate
record. SDPP does not look for selectors outside the history.

- **Get Save Page Now links** needs no API keys. SDPP checks the site without contacting
  Archive.org. Open a link for each file you want the Wayback Machine to save.
- **Archive automatically** uses your [Internet Archive API keys](https://archive.org/account/s3.php).
  Enter both for this run only, or set `IA_ACCESS_KEY` and `IA_SECRET_KEY` in the
  environment before starting SDPP. Archive.org fetches each URL from your site and can
  keep the **entire public history and key files**. SDPP reads each snapshot back and
  reports a match only if it is byte-for-byte identical to the file it checked.
- **Log missing entries in Sigsum** requires your copy of `entries.txt`. SDPP submits the
  SHA-256 of each entry without a verified proof, with a separate submitter signature and
  public key. It checks the proofs under `sigsum-generic-2025-1` before saving them.

Confirm the selected public submissions. They can be permanent. From the command line:

```sh
# Just get the links; no capture or logging
sdpp history-publish --domain example.org --archive-link
# Both services, with your Archive.org credentials already in the environment
sdpp history-publish entries.txt --domain example.org --archive --sigsum --confirm
```

Omit either destination to use just the other. On first use, SDPP creates a dedicated,
**unencrypted** OpenSSH Ed25519 submitter key at `~/sdpp-keys/sigsum-DOMAIN`. Keep it private
and backed up. If you already log entries, select the matching key in the app or use
`--submitter-key KEY`. Never use a login key, SDPP signing key or root key. If a log requires
rate-limit tokens, use a separate key as described in the
[log workflow](../../examples/github-action/key-history-log.yml), and set `SIGSUM_TOKEN_DOMAIN`
and `SIGSUM_TOKEN_KEY_FILE` (the private token key's path).

Deploy **only `submitter.pub` and the numbered `N.proof` files** beside `entries.txt`.
SDPP saves them next to your local history or, for a browser upload, in `sdpp-history-DOMAIN`
under the app's download folder. Check the deployment with `sdpp history-verify --domain
example.org --log`. Neither service authorizes a key, changes DNS or uploads files to your site.

An absent key file (HTTP 404 or 410) is marked **Not served** and skipped. This includes
optional `.pub` files and records not deployed yet. Run again after deploying a key file
to archive it. Other fetch errors and files that disagree with the history are reported
without submitting those URLs. Other files can still succeed. With `--json`, `archive`
reports the history file, `key_archives` the individual key files and `sigsum` the log.
A failed or unconfirmed action exits 2; it may already be public. Check **Past captures**
before retrying. SDPP checks existing proofs and recovers missing local copies from the
site without overwriting files.

## Command-line reference

```
sdpp                      start the app (same as "sdpp app")
sdpp app [--browser | --no-browser] [--port N]
sdpp keygen --domain DOMAIN --selector NAME [--alg mldsa87|mldsa65] [--out-dir DIR] [--key FILE]
            [--passphrase-env NAME] [--insecure-plaintext] [--root] [--json]
sdpp sign FILE --key KEY --domain DOMAIN --selector NAME [--embed] [--out FILE] [--source URL]
          [--history FILE] [--passphrase-env NAME] [--no-timestamp] [--tsa URL] [--tsa-ca PATH] [--json]
sdpp sign-folder FOLDER --key KEY --domain DOMAIN --selector NAME [--embed] [--history FILE]
          [--passphrase-env NAME] [--no-timestamp] [--tsa URL] [--tsa-ca PATH] [--json]
sdpp verify FILE [--sidecar FILE.sdpp] [--resolver cloudflare|google|quad9|dnssb] [--tsa-ca PATH] [--no-tsa]
          [--no-witness | --witness ia,arquivo,perma] [--min-witnesses 1|2] [--local-dnssec] [--confirm-publisher]
          [--algorithms mldsa87,mldsa65] [--history] [--registration] [--json]
sdpp witness save|status --domain DOMAIN --selector NAME [--witness ia,arquivo,perma]
          [--min-witnesses 1|2] [--pointer perma:AB12-CD34] [--confirm] [--json]
sdpp evidence add-witness FILE [--pointer ID:LOCATOR] [--out PATH]
sdpp inspect FILE [--sidecar FILE.sdpp] [--json]
sdpp check-domain DOMAIN SELECTOR [--resolver cloudflare|google|quad9|dnssb] [--no-witness] [--json]
sdpp strip FILE --out FILE
sdpp timestamp FILE (--out FILE | --in-place) [--renew] [--record N|last] [--tsa URL] [--tsa-ca PATH]
          [--json]
sdpp timestamp-request FILE --out REQUEST.tsq [--record N|last] [--renew]
sdpp timestamp-attach FILE --request REQUEST.tsq --response RESPONSE.tsr --out FILE [--record N|last]
          [--tsa-ca PATH]
sdpp history-add --history FILE --domain DOMAIN --selector NAME --key KEY [--root] [--not-after UNIX]
          [--endorser NAME --endorser-key KEY | --unendorsed] [--time UNIX] [--passphrase-env NAME]
          [--endorser-passphrase-env NAME] [--json]
sdpp history-retire --history FILE --domain DOMAIN --selector NAME --not-after UNIX
          [--endorser NAME --endorser-key KEY | --unendorsed] [--time UNIX]
          [--endorser-passphrase-env NAME] [--json]
sdpp history-revoke --history FILE --domain DOMAIN --selector NAME
          [--endorser NAME --endorser-key KEY | --unendorsed] [--time UNIX]
          [--endorser-passphrase-env NAME] [--json]
sdpp history-verify [FILE] --domain DOMAIN [--dns] [--selector NAME]... [--resolver cloudflare|google|quad9]
          [--pinned FILE] [--log] [--json]
sdpp history-log FILE --out DIR [--policy NAME] [--submitter-key KEY] [--json]
sdpp history-publish [FILE] --domain DOMAIN [--archive | --archive-link] [--sigsum [--submitter-key KEY]]
          [--confirm] [--json]
sdpp version
sdpp help [COMMAND]
```

`sdpp help COMMAND` (or `sdpp COMMAND --help`) prints the full help of a command.

- **keygen** creates an ML-DSA-87 key (`--alg mldsa65` for ML-DSA-65, with smaller
  signatures) and writes three new files, never overwriting one:
  - `NAME.pem`, the private key (PKCS#8), encrypted with a passphrase that is asked for twice
    (`--insecure-plaintext` writes it unencrypted, which is not recommended);
  - `NAME.txt`, the key record line `v=SDPP1; a=<alg>; ph=<Base64 SHA-512 of the public key>`;
  - `NAME.pub`, the public key in Base64 (an optional discovery file).

  It then prints what to publish: the DNS TXT record at `NAME._sdpp.DOMAIN` (the `NAME.txt`
  line), and the URLs for `NAME.txt` (`https://DOMAIN/.well-known/sdpp/NAME.txt`, for optional
  key record witnesses) and `NAME.pub` (`https://DOMAIN/.well-known/sdpp/NAME.pub`,
  recommended). `--out-dir` chooses the folder (default: the current one). With `--root` it
  creates an offline root key for the key history instead: it writes only `NAME.pem`, there is
  nothing to publish, and it prints the `history-add` command that starts the history.
- **sign** signs offline with the key's algorithm. Without `--embed` the signature goes into
  `FILE.sdpp`; when that file exists and all its records are current, the new record is
  appended to them, and a `.sdpp` file with stale or unreadable records is replaced instead,
  with a warning. With `--embed` it goes inside PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3,
  DOCX, XLSX, PPTX, HTML, JavaScript, CSS and JSON files, and the signed copy is written to
  `NAME-signed.EXT`; other files, and signatures that do not fit (an Office ZIP comment holds at
  most 65,535 bytes), fall back to `FILE.sdpp` with a note saying why.
- **Timestamps.** `sign` and `sign-folder` then add an RFC 3161 timestamp to each new
  signature, sending only its hash: `http://timestamp.digicert.com`, falling back to
  `https://timestamp.sectigo.com`. Each token is validated against the built-in public TSA roots
  before it is attached. If no authority answers, the file is still signed, the exit code is 0,
  and a warning says how to add the timestamp later (`sdpp timestamp FILE --in-place`).
  - `--no-timestamp` signs fully offline.
  - `--tsa URL` asks only that authority, with no fallback.
  - `--tsa pq` selects the experimental post-quantum authority (BeatQuantum CNSA 2.0,
    `https://tsa.beatquantum.com/cnsa`); it requires `--tsa-ca` and never falls back.
  - `--tsa-ca PATH` validates against the CA certificates in that PEM file instead of the
    built-in roots.
- **sign-folder** signs every file in the folder (recursively) that lacks a current signature
  from `DOMAIN`/`NAME`, skipping names that start with a dot and `.sdpp` files. Stale signatures
  are dropped; other domains' current signatures are kept. With `--embed`, supported formats
  are signed in place (a now-redundant `.sdpp` file is removed). A file whose `.sdpp` holds
  another signer's current signature is co-signed in that `.sdpp` instead, with a warning,
  because embedding would change the file and invalidate their signature. Running it again on
  the same folder writes and prints nothing. Timestamps are requested one at a time, with
  retries and backoff, honoring HTTP 429 and `Retry-After`, and at least 15 s between two
  Sectigo requests. Each written path is printed on its own line on stdout; progress and
  warnings go to stderr.
- **verify** uses `--sidecar`, else `FILE.sdpp` when it exists, else the signature embedded in
  the file. Each signing key must match the domain's DNS TXT record at `NAME._sdpp.DOMAIN`,
  authenticated by DNSSEC or confirmed by three independent operators for unsigned DNS.
  `--no-witness` skips archives. `--witness` selects services; `--min-witnesses` raises the
  minimum for the stronger result. `--confirm-publisher` permits direct confirmation only if
  corroboration is insufficient and there is no conflict. For each signature it
  shows the result, the signing domain and selector, the algorithm (for example
  "ML-DSA-87 (post-quantum signature)"), how the key was authorized, the signer's claimed time
  and the timestamp evidence: the trusted time and authority, any renewal, and the date to renew
  it before. It never claims a blanket "post-quantum verified": the post-quantum part is the
  signature algorithm.
  - `--no-tsa` skips the timestamp checks, and `--tsa-ca PATH` replaces the built-in roots
    (`--tsa-roots public|none|PATH` is the older spelling).
  - `--algorithms` limits the accepted algorithms (default `mldsa87,mldsa65`); signatures with
    other algorithms are reported as "Unable to verify".
  - A key record that ends with `; na=UNIX` (a retirement cutoff) verifies only when a trusted
    timestamp of the signature itself (not a renewal) shows that it existed by the cutoff,
    accuracy included (`genTime + accuracy <= na`). Otherwise the result is "Unable to verify",
    with a reason that starts `Key record retired at`. With `--no-tsa`, such a key never
    verifies.
  - `--history` (off by default; it contacts the publisher) also fetches each signing domain's
    key history and shows, after each record, a `Key history` row and any finding about the
    record's `kh=` pointer. For a valid history, it also checks the Sigsum proofs served beside
    it (`submitter.pub`, `N.proof`) and adds a `Public log` row: since when the history's first
    entry, and the entry that added the signing key, have been on public record. It is
    informational: it never changes a result or the exit code. `--json` adds `history` to each
    record and a last key, `histories`, with each domain's `log` check.
  - `--registration` (off by default; it contacts `data.iana.org` and the domain's registry)
    adds a `Domain age` row after each record: when the signing domain's registrable domain was
    registered, as its registry reports over RDAP, with a warning when that was less than 30
    days ago (lookalike domains are usually new) or after the key history was already on public
    record. It is informational too. `--json` adds a last key, `registrations`.
- **inspect** prints the format and every record (algorithm, domain, selector, claimed time,
  source, number of timestamps), and checks each signature offline against its enclosed key.
  It makes no network requests, so it does *not* show whether the domain authorized the key;
  `verify` does.
- **check-domain** checks that a domain publishes a key so that verifiers report Verified:
  - the DNS TXT record at `SELECTOR._sdpp.DOMAIN` and its DNSSEC state: exactly one `v=SDPP1`
    line with a registered algorithm, active or revoked;
  - for a proven unsigned delegation, check three-resolver agreement, witnesses and the optional HTTPS line at
    `https://DOMAIN/.well-known/sdpp/SELECTOR.txt`: HTTP 200, `text/plain`, at most 256 bytes.
    For capture, serve the exact line without redirects, optionally followed by one LF.
    Direct confirmation also accepts CRLF and one redirect to the same path on the alternate
    `www` or non-`www` host. `Access-Control-Allow-Origin: *` on the live file enables direct
    browser diagnostics, not archive replay;
  - the optional `https://DOMAIN/.well-known/sdpp/SELECTOR.pub`, whose SHA-512 must equal
    `ph` (a missing file is only a warning).

  Use `--no-witness` to skip Internet Archive and Arquivo.pt. This publisher diagnostic still
  contacts the website and registry. For a read-only check that skips the website, use
  `witness status`. In the setup wizard Step 3 checks DNS only. Step 4 and **Check an existing
  domain** each have a separate switch for public-record lookups.

  It prints the verdict, Ready (DNSSEC), Ready (DNS, 3 resolvers), Ready (DNS + public record), Revoked, or Not ready with the
  reason, and, for a ready key, the record that would revoke it. It then fetches the domain's
  key history and shows when SELECTOR was added, which key endorsed it, and whether the key
  record agrees with the history (or why the history is unavailable); checks the Sigsum proofs
  served beside it, to show since when the history and SELECTOR have been on public record; and
  shows when the domain was registered, over RDAP, with a warning when that was less than 30
  days ago. This is informational: it never changes the verdict or the exit code. `--json` adds
  two last keys, `history` (with its `log` check) and `registration`.
- **Key history.** A key history is an optional, append-only file of a domain's key changes,
  `entries.txt`, served at `https://DOMAIN/.well-known/sdpp/history/entries.txt`. Each entry
  adds, retires or revokes one key. An entry that adds a key is signed by that key; each later
  change is endorsed by an active key of the domain (normally an offline root key made with
  `keygen --root`); and each entry is chained to the previous one by SHA-512. DNS stays
  authoritative: a key history never changes a verification result.
  - `history-add`, `history-retire` and `history-revoke` append one entry (a new key, a
    retirement cutoff or a revocation) and print what to publish next.
  - `sign --history FILE` and `sign-folder --history FILE` add a pointer to the newest entry of
    the history (`kh=`) to each new signature. An invalid history, or a key that is a root key
    in it, stops signing; a key that is missing from it, differs from the key it records, is
    revoked or is past its retirement cutoff only gets a warning.
  - `history-verify` checks a history (FILE, or the one the domain serves) and lists its entries
    and keys. With `--dns` it compares the history with the live key records, as a monitor does,
    and `--pinned FILE` warns when it no longer extends a copy seen before. With `--log` it
    checks the Sigsum proof of every entry, as `sigsum-verify` does, and shows since when each
    entry has been on public record. The proofs are `submitter.pub` and `N.proof` next to FILE,
    or, without FILE, those served beside `entries.txt`; a missing or failing proof is a warning.
  - `history-log` writes the SHA-256 of each entry (the Sigsum transparency log messages) and
    prints the `sigsum-submit` command that logs them and writes their proofs, and the
    `sigsum-verify` command. It never contacts a log. Publish the proofs (`N.proof`) and the
    submitter's public key (`submitter.pub`) beside `entries.txt`.
  - `history-publish` [archives the live history or submits missing hashes](#publishing-a-key-history).
    Choose at least one destination. `--confirm` is required for `--archive` and `--sigsum`.

  Verification checks proofs on your computer, against the Sigsum trust policy that `submitter.pub`
  names (`sigsum-policy="NAME"`; by default `sigsum-generic-2025-1`, Sigsum's production logs),
  taken from the policies built into the program; no log is contacted. Sigsum's signatures are
  classical and protect only the log's own records, so log proofs are never called
  post-quantum; the entries themselves rest on ML-DSA and SHA-512 alone.

  The repository's [`examples/key-history`](../../examples/key-history) folder holds a valid
  example history, with its expected `history-verify` output.
- **strip** writes the exact signed original without its embedded signature.
- **timestamp** requests, fetches, validates and attaches a token in one step (default
  record: the last), with the same authorities and fallback as `sign`. `--renew` adds a
  renewal over the record's last timestamp, before its certificates expire. On any error the
  file is left unchanged. **timestamp-request** and **timestamp-attach** do the same in
  separate steps, for any authority and for offline use (default record: 1).
- **Passphrases** are asked for without echo. For scripts, use `--passphrase-env NAME` to
  read one from an environment variable. Passphrases can also be piped on stdin when stdin is
  not a terminal, one line per prompt.
- **Output.** Human-readable by default; `--json` prints one JSON document on stdout with
  `snake_case` keys. Warnings go to stderr. Output files (`--out`, `NAME-signed.EXT`) are never
  overwritten.
- **Exit codes**:
  - 0 on success;
  - 1 when `verify` finds a signature that is not verified (including an unsigned file),
    `check-domain` finds the domain not ready, or `history-verify` finds an invalid history or
    a warning;
  - 2 for usage errors and failures (bad option, unreadable file, wrong passphrase, signing
    error).

Example:

```sh
sdpp keygen --domain example.org --selector press1    # writes press1.pem, press1.txt, press1.pub
# Publish the press1.txt line as the TXT record press1._sdpp.example.org (for witnesses, also
# serve press1.txt at https://example.org/.well-known/sdpp/press1.txt), then:
sdpp check-domain example.org press1
sdpp sign report.pdf --embed --key press1.pem --domain example.org --selector press1
sdpp verify report-signed.pdf
```

The repository's [`examples`](../../examples) folder holds files signed by `sdpp.net`:
`dispatch.txt` (ML-DSA-87, selector `pq1`), `mldsa65.txt` (ML-DSA-65, selector `pq65`) and
`revoked.txt` (selector `revoked-pq`). From the repository root:

```sh
sdpp check-domain sdpp.net pq1
sdpp verify examples/dispatch.txt
```

The results depend on the key records that `sdpp.net` publishes at the time.

## Security model

- **Local only.** The UI server listens on `127.0.0.1` only, on a random port unless
  `--port` is given.
- **Per-launch token.** Every launch has a new random secret token in the URL, and requests
  without it are refused.
- **Request checks.** The `Host` header must be `127.0.0.1:PORT`, which blocks DNS
  rebinding. Cross-site requests are refused based on `Origin` and `Sec-Fetch-Site`, and the
  server sends no CORS headers.
- **Response headers.** Responses use a strict Content-Security-Policy (`default-src 'none'`,
  scripts and styles only from the app itself, no inline script, `frame-ancestors 'none'`),
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and
  `Referrer-Policy: no-referrer`.
- **Embedded UI.** The UI (HTML, CSS and JS) is built into the binary and uses no CDNs or
  external fonts.
- **Folder access.** "Show in folder" only works for files the app itself wrote in this
  session.
- **Keys.** SDPP keys created in the app are always encrypted with a passphrase; on the command
  line, only `--insecure-plaintext` writes an unencrypted key. Private key files are created
  with owner-only permissions (mode 0600 on macOS and Linux), never replace an existing file,
  and are never sent anywhere. The separate Sigsum submitter key is not passphrase-protected.
- **Network traffic.** The only connections are:
  - DNS-over-HTTPS queries to the chosen resolver and, for unsigned records, independent
    operators (Cloudflare, Google, Quad9 and DNS.SB);
  - Internet Archive and Arquivo.pt for unsigned keys unless disabled, or on `witness status`;
    public submissions only with confirmation, including Perma.cc when configured;
  - the publisher's files under `https://DOMAIN/.well-known/sdpp/`: the key line (`.txt`)
    on opt-in confirmation, `witness save` or unsigned domain diagnostics, the public key (`.pub`) when
    checking a domain, and the key history (`history/entries.txt`) with its Sigsum proofs
    (`history/submitter.pub`, `history/N.proof`) when checking a domain, when verifying with
    the key history option, with `sdpp history-verify` (proofs only with `--log`) and with
    `sdpp history-publish` (proofs only with `--sigsum`; the `.txt` and `.pub` files of
    the history's signing keys only with `--archive` or `--archive-link`);
  - for the domain age, when checking a domain or verifying with the registration option:
    IANA's RDAP bootstrap registry (`https://data.iana.org/rdap/dns.json`) and the RDAP service
    of the domain's registry, which learns the registrable domain name;
  - the timestamp authorities, when signing or timestamping: DigiCert, then Sectigo, or the
    one authority you chose. Only a hash of the signature and a nonce are sent;
  - only for confirmed publication, `web.archive.org` (API credentials for the save and job
    status, never for snapshot replay) or Sigsum logs (signed hashes, submitter public key
    and, if configured, a rate-limit domain and token). Verification and `history-log` never
    contact a log.

## Build from source

You need Go 1.27 or newer. The Windows and Linux builds are pure Go (`CGO_ENABLED=0`), so any
OS can cross-compile them. The macOS app window needs cgo and Apple's WebKit, so the macOS
desktop app is built on a Mac (Xcode command-line tools); elsewhere the macOS desktop build is a
pure-Go binary that opens a browser app window instead.

```powershell
# Windows
.\build.ps1 -Version 0.7.0-preview.1 -Out dist
```

```sh
# macOS / Linux
./build.sh 0.7.0-preview.1 dist
```

Both scripts default to `0.7.0-preview.1` and the `dist` folder. Use the full source
checkout for packaging and tests. Never replace the published `0.6.0` archives. The scripts:

1. run `go vet` and `go test`, for both the default build and `-tags cli`;
2. build windows, darwin and linux for amd64 and arm64 with
   `-trimpath -ldflags "-s -w -X main.version=…"` — on a Mac, `build.sh` builds the macOS
   desktop app with cgo, adds the icon and `Info.plist` (`tools/macos`), and ad-hoc signs
   `SDPP Desktop.app`;
3. package the archives, each with `README.txt`, `LICENSE` and `NOTICES.txt`, checking that
   each binary is the right PE, Mach-O or ELF type for its architecture;
4. write `sdpp-desktop-<version>-SHA256SUMS.txt` and `sdpp-cli-<version>-SHA256SUMS.txt`.

They produce two sets of six archives: `sdpp-desktop-*` (app + CLI) and `sdpp-cli-*`,
the command-line-only tool described below.

The release downloads are built by the **SDPP Desktop build** GitHub Actions workflow
(`.github/workflows/sdpp-desktop.yml`), which runs `build.sh` on macOS, opens the macOS app
window as a smoke test, and uploads the archives as the `sdpp-release` artifact.

For a quick local build: `go build -o sdpp.exe .` (or `-o sdpp`). The Windows icon and
manifest (per-monitor DPI awareness) are in `rsrc_windows_*.syso`, generated from
`winres/winres.json` and `assets/icon-1024.png` with
`go run github.com/tc-hib/go-winres@v0.3.3 make --in winres/winres.json --arch amd64,arm64`.

### Command-line-only build

`go build -tags cli -o sdpp.exe .` builds the same `sdpp` command without the app: the web UI,
local server, app window and browser launcher are left out (`server.go`, `desktop.go`,
`window*.go` and `reveal_*.go` are `//go:build !cli`; `clionly.go` replaces them). The
commands, options, output and exit codes are identical. Running it with no arguments prints
help, and `sdpp app` exits with code 2. The release archives are
`sdpp-cli-<version>-<platform>.zip|.tar.gz`. Test it with `go test -tags cli .`.

### Tests

```sh
go test ./...                      # unit tests: HTTP security, sign → verify round trips, CLI,
                                   # check-domain, timestamps, shared conformance fixtures
go test -tags cli .                # the command-line tests against the command-line-only build
node e2e/desktop.e2e.mjs [path/to/sdpp]   # Playwright run of the real binary (needs @playwright/test)
```

The unit tests run offline: timestamp authorities, DNS answers, publisher web servers, key
history and Sigsum proof fetches, Archive.org, Sigsum submissions and RDAP are mocked. They use the shared
fixtures in [`fixtures`](../../fixtures):
the DNS assurance and redirect cases (`sdpp-dns-assurance-cases-00.json`) and the negative and
boundary cases (`sdpp-negative-vectors-00.json`) run through `sdpp verify --json` and the
`check-domain` redirect rule, and `sdpp-test-vectors-00.json`, `sdpp-embedded-vectors-00.json`
and `fixtures/embedded/` supply signed and unsigned sample files. The key history tests also
use the example history in [`examples/key-history`](../../examples/key-history), and the
Sigsum proof tests run the cases of `sdpp-sigsum-vectors-00.json` (test material only: its logs
and witnesses do not exist), each also checked with `sigsum-verify` from sigsum-go v1.0.0.

The end-to-end script starts `sdpp app --no-browser --no-native-dialogs` with a throwaway home
folder and walks through these steps:

1. Check that a request without the per-launch token is refused.
2. Generate an ML-DSA-87 key (three files).
3. Check the new key's domain (the key is not published, so Not ready), then exercise the
   history publication controls against a mock, without publishing.
4. Sign a PDF (embedded, one file), and check that a wrong passphrase is reported on its field.
5. Sign a text file (detached, two files).
6. Sign a folder, then sign it again (nothing to sign).
7. Sign an image with a trusted timestamp.
8. Verify the signed PDF (its test domain cannot confirm the key), the timestamp of the signed
   image, and a tampered copy (Invalid).
9. Verify the live sample `examples/dispatch.txt` (sdpp.net, selector `pq1`).
10. Check keyboard navigation, that there are no console errors, and that no screen claims a
    blanket "post-quantum verified" or names the signature algorithm of earlier versions.
11. Quit.

Steps 3, 7 and 9 need the internet; when it is unavailable, or the live key is not published,
they only print a note (and step 8 skips the timestamp). `SDPP_E2E_WORK` sets the scratch folder
(default `e2e/e2e-work`) and `SDPP_E2E_SHOTS` the screenshot folder (default `<work>/shots`).

## Third-party data

Two data files are built into the program, unmodified. Their notices are in `NOTICES.txt` in
every release archive (written by `tools/package`), and `TestSigsumBundledCopies` checks that
they equal the copies in the Python package, [`python/sdpp`](../../python/sdpp):

- [`public_suffix_list.dat`](public_suffix_list.dat), the
  [Public Suffix List](https://publicsuffix.org/) (MPL-2.0), used to find the registrable domain
  whose registration date is looked up;
- [`sigsum_policies`](sigsum_policies), the built-in Sigsum trust policies of
  [sigsum-go](https://git.glasklar.is/sigsum/core/sigsum-go) (BSD-2-Clause, see its
  [`LICENSE`](sigsum_policies/LICENSE)), used to check the Sigsum proofs of key history entries.

The notices also cover the sigsum-go submission client and its key-handling dependencies
`filippo.io/edwards25519` and `golang.org/x/crypto` (BSD-3-Clause).
