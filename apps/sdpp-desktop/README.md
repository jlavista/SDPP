# SDPP Desktop

SDPP Desktop signs and verifies files with the
[Simple Domain Provenance Protocol](https://sdpp.net). It is a single program, `sdpp`
(`sdpp.exe` on Windows), that works two ways:

- **As an app.** Double-click it, or run `sdpp` with no arguments. A private page opens in
  your browser with three screens: **Verify**, **Sign** and **Keys**.
- **As a command-line tool.** Run `sdpp help`. The commands match the Python `sdpp` CLI
  (`keygen`, `sign`, `sign-folder`, `verify`, `strip`, `timestamp-request`,
  `timestamp-attach`, …).

Everything runs on your computer. Files never leave it. The only network traffic is DNS
lookups (plus the publisher's HTTPS key file) when verifying, and the optional trusted
timestamp request when signing.

It is pure Go with no C dependencies and is built on the Go SDPP library in
[`libraries/go`](../../libraries/go).

## Download

| Platform | File |
|---|---|
| Windows (Intel/AMD) | `sdpp-desktop-0.1.0-windows-amd64.zip` |
| Windows (ARM) | `sdpp-desktop-0.1.0-windows-arm64.zip` |
| macOS (Apple silicon) | `sdpp-desktop-0.1.0-macos-arm64.tar.gz` |
| macOS (Intel) | `sdpp-desktop-0.1.0-macos-amd64.tar.gz` |
| Linux (x86-64) | `sdpp-desktop-0.1.0-linux-amd64.tar.gz` |
| Linux (ARM64) | `sdpp-desktop-0.1.0-linux-arm64.tar.gz` |

Each archive contains the `sdpp` binary, `README.txt` and `LICENSE`. Check your download
against `sdpp-desktop-0.1.0-SHA256SUMS.txt`: use `Get-FileHash` on Windows or `shasum -a 256` on macOS and Linux.

## First run

The binaries are not code-signed yet, so each OS asks once:

- **Windows.** Unzip, then double-click `sdpp.exe`. If SmartScreen says "Windows protected
  your PC", choose **More info → Run anyway**. A console window opens alongside the browser
  and shows the app's address. Closing that window stops the app.
- **macOS.** Unpack it (`tar -xzf sdpp-desktop-…tar.gz`). macOS warns about an
  "unidentified developer". Right-click `sdpp`, choose **Open**, then **Open** again.
  Alternatively, run `xattr -d com.apple.quarantine ./sdpp` and then `./sdpp`.
- **Linux.** Unpack it, run `chmod +x sdpp`, then `./sdpp`. The browser is opened with
  `xdg-open`. File pickers use `zenity` or `kdialog` when installed; otherwise the browser's
  own picker is used.

To put the CLI on your PATH, copy the binary into a PATH folder, e.g. `/usr/local/bin` or
`%LOCALAPPDATA%\Programs`.

## Using the app

- **Verify.** Choose a signed file, and add its `.sdpp` file if the signature is separate.
  A `.sdpp` next to the file is found automatically. Click **Verify**. A large card shows the
  verdict:
  - **Verified (DNSSEC)** or **Verified (DNS + HTTPS)**
  - **Not signed**
  - **Invalid** (the file was changed)
  - **Unable to verify** (the domain did not confirm the key)

  The card names the publishing domain. It also shows the trusted timestamp, with its time
  and authority, when one is present. Record details are under **Technical details**, and
  **Options** sets the DNS-over-HTTPS resolver (Cloudflare, Google, Quad9).
- **Sign.** Fill in:
  1. The file.
  2. Your key file. A passphrase field appears if the key is encrypted.
  3. Domain and key name. The key name is filled in from the key file name, so
     `press1-private.pem` gives `press1`.

  **Put the signature inside the file** is on by default. Formats that can carry a signature
  inside them produce one file, `NAME-signed.EXT`, and the result says "your file is ready
  (1 file)". Other formats get a `FILE.sdpp` next to the original: "keep these 2 files
  together". Results are saved next to the original when you picked it with the native
  dialog, otherwise in your Downloads folder. Each result has **Save as…** and **Show in
  folder**.

  **Add a trusted timestamp** fetches an RFC 3161 token, by default from
  `http://timestamp.sectigo.com`. The URL can be edited.

  Choose **A whole folder** to sign every file in a folder that lacks a current signature.
- **Keys.** Generate a key from a domain, key name and passphrase. The key is saved,
  encrypted, in `~/sdpp-keys`. The screen then shows:
  - the DNS TXT record name and value, with copy buttons;
  - the HTTPS key file to serve at `https://DOMAIN/.well-known/sdpp/NAME.txt`;
  - **Check my domain**, which does a live lookup and reports whether the published key
    matches.
- **Quit** stops the app. It also stops by itself shortly after its browser tab is closed.

## Command-line reference

```
sdpp                      start the app (same as "sdpp app")
sdpp app [--no-browser] [--port N] [--no-native-dialogs]
sdpp keygen --key FILE --domain DOMAIN --selector NAME [--https-out FILE] [--passphrase-env NAME] [--json]
sdpp sign FILE --key KEY --domain DOMAIN --selector NAME [--embed] [--out FILE] [--source URL]
          [--passphrase-env NAME] [--timestamp URL] [--tsa-roots public|PATH] [--json]
sdpp sign-folder FOLDER --key KEY --domain DOMAIN --selector NAME [--embed] [--passphrase-env NAME]
sdpp verify FILE [--sidecar FILE.sdpp] [--resolver cloudflare|google|quad9]
          [--tsa-roots public|none|PATH] [--tsa-ca PATH] [--json]
sdpp inspect FILE [--sidecar FILE.sdpp] [--json]
sdpp strip FILE --out FILE
sdpp timestamp FILE (--out FILE | --in-place) [--tsa URL] [--record N|last] [--tsa-roots public|PATH]
sdpp timestamp-request FILE --out REQUEST.tsq [--record N|last]
sdpp timestamp-attach FILE --request REQUEST.tsq --response RESPONSE.tsr --out FILE
          [--record N|last] [--tsa-roots public|PATH] [--tsa-ca PATH]
sdpp version
sdpp help [COMMAND]
```

- **keygen** creates an Ed25519 key encrypted with your passphrase. It never overwrites an
  existing file. It prints the TXT record to publish at `NAME._sdpp.DOMAIN`, and
  `--https-out` writes the HTTPS key file.
- **sign** works offline. Without `--embed` it writes `FILE.sdpp`, appending to an existing
  one. With `--embed` it writes `NAME-signed.EXT`, falling back to `FILE.sdpp` for formats
  that cannot carry an embedded signature. `--timestamp URL` adds a trusted timestamp; it is
  the only network call.
- **verify** discovers keys through DNS-over-HTTPS with DNSSEC, and through the publisher's
  HTTPS key file for unsigned zones. Timestamps are checked against the built-in public TSA
  roots.
- **inspect** prints the format and every record, and checks each signature offline against
  its enclosed key. This does *not* prove who signed.
- **strip** writes the exact signed original without its embedded signature.
- **timestamp** requests, fetches and attaches a token in one step.
  **timestamp-request** and **timestamp-attach** do the same in separate steps, for offline
  use.
- **Passphrases** are asked for without echo. For scripts, use `--passphrase-env NAME` to
  read one from an environment variable. A passphrase can also be piped on stdin when stdin
  is not a terminal.
- **Exit codes**:
  - `verify` returns 0 when every signature is verified and 1 otherwise.
  - Usage and other errors return 2.

Example:

```sh
sdpp keygen --key press1-private.pem --domain example.org --selector press1
sdpp sign report.pdf --embed --key press1-private.pem --domain example.org --selector press1
sdpp verify report-signed.pdf
```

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
- **Keys.** New keys are always passphrase-encrypted and written with owner-only permissions
  (0600). Keys are never sent anywhere.
- **Network traffic.** The only connections are:
  - DNS-over-HTTPS queries to the chosen resolver;
  - the publisher's `/.well-known/sdpp/` key file;
  - the timestamp authority you chose.

## Build from source

You need Go 1.22 or newer. The build is pure Go (`CGO_ENABLED=0`), so any OS can
cross-compile every target.

```powershell
# Windows
.\build.ps1 -Version 0.1.0 -Out dist
```

```sh
# macOS / Linux
./build.sh 0.1.0 dist
```

The build scripts:

1. run `go vet` and `go test`, for both the default build and `-tags cli`;
2. build windows, darwin and linux for amd64 and arm64 with
   `-trimpath -ldflags "-s -w -X main.version=…"`;
3. package the archives, checking that each binary is the right PE, Mach-O or ELF type for
   its architecture;
4. write `sdpp-desktop-<version>-SHA256SUMS.txt` and `sdpp-cli-<version>-SHA256SUMS.txt`.

They produce two sets of six archives: `sdpp-desktop-*` (app + CLI) and `sdpp-cli-*`,
the command-line-only tool described below.

For a quick local build: `go build -o sdpp.exe .` (or `-o sdpp`).

### Command-line-only build

`go build -tags cli -o sdpp.exe .` builds the same `sdpp` command without the app: the web UI,
local server and browser launcher are left out (`server.go`, `desktop.go` and `reveal_*.go` are
`//go:build !cli`; `clionly.go` replaces them). The commands, options, output and exit codes are
identical. Running it with no arguments prints help, and `sdpp app` exits with code 2. The
release archives are `sdpp-cli-<version>-<platform>.zip|.tar.gz`. Test it with `go test -tags cli .`.

### Tests

```sh
go test ./...                      # unit tests: HTTP security, sign → verify round trips, CLI
SDPP_LIVE=1 go test ./...          # also verify the live sample https://sdpp.net/examples/dispatch.txt
node e2e/desktop.e2e.mjs [path/to/sdpp]   # Playwright run of the real binary (needs @playwright/test)
```

The end-to-end script starts `sdpp app --no-browser --port N --no-native-dialogs` with a
scratch home folder and walks through these steps:

1. Generate a key.
2. Sign a PDF (embedded, one file).
3. Sign a text file (detached, two files).
4. Add a trusted timestamp.
5. Verify the results.
6. Verify a tampered copy.
7. Verify the live sample.
8. Quit.

`SDPP_E2E_SHOTS` selects where its screenshots go.
