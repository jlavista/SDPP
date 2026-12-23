package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	sdpp "github.com/jlavista/SDPP/libraries/go"
	"golang.org/x/term"
)

// usageError marks command-line usage problems: exit code 2 with the command's synopsis.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// strOpt is a string option that remembers whether it was given.
type strOpt struct {
	v   string
	set bool
}

func (o *strOpt) String() string {
	if o == nil {
		return ""
	}
	return o.v
}

func (o *strOpt) Set(v string) error {
	o.v, o.set = v, true
	return nil
}

type cli struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	// readSecret, when set, replaces the passphrase prompt (tests).
	readSecret func(prompt string) (string, error)
	// lines reads passphrases from a standard input that is not a terminal, one per line.
	lines *bufio.Reader
}

const mainUsage = `sdpp %s - Simple Domain Provenance Protocol (https://sdpp.net)

Usage:
  sdpp                      Start the desktop app in its own window (same as "sdpp app")
  sdpp <command> [options]

Commands:
  app                Start the desktop app (its own window; --browser for a browser tab)
  keygen             Create an ML-DSA signing key and the records to publish for it
  sign               Sign one file (a .sdpp file, or inside the file with --embed) and timestamp it
  sign-folder        Sign every file in a folder that lacks a current signature
  verify             Verify a file's signatures (DNS, key record witnesses, timestamps)
  witness            Save or inspect a public key record (save, status)
  evidence           Add witness pointers to existing signatures (add-witness)
  inspect            Show a file's format and signature records without network access
  check-domain       Check a domain's published key: DNS TXT record, HTTPS line and .pub file
  strip              Write the exact signed original without its embedded signature
  timestamp          Add a trusted RFC 3161 timestamp to a signature (request, fetch, validate, attach)
  preserve           Save current DNSSEC authorization with a joint timestamp (requires consent)
  renew              Renew the last timestamp in place, keeping the original evidence
  timestamp-request  Write an offline RFC 3161 request for a signature
  timestamp-attach   Validate a TSA response and attach its token
  history-add        Add a key to the domain's key history (an append-only record of key changes)
  history-retire     Record a key's retirement cutoff in the key history
  history-revoke     Record a key's revocation in the key history
  history-verify     Check a key history and, with --dns, compare it with the live key records
  history-publish    Archive a live history and matching public key files at Archive.org
  version            Print the version
  help               Show help for a command: sdpp help <command>

Exit codes: 0 success; 1 when verify finds a signature that is not verified, check-domain finds the
domain not ready, or history-verify finds an invalid history or a warning; 2 for usage errors and failures.
`

const tsaHelp = `  --tsa URL               use only this RFC 3161 authority (no fallback)
                          --tsa pq: the experimental post-quantum authority (BeatQuantum CNSA 2.0,
                          https://tsa.beatquantum.com/cnsa); requires --tsa-ca and never falls back`

var commandHelp = map[string]string{
	"app": `Usage: sdpp app [--browser | --no-browser] [--port N]

Starts the desktop app in its own window. The window shows a private page served only to
this computer (127.0.0.1): WebView2 on Windows, WebKit on macOS, and a Chrome, Chromium or
Edge app window on Linux. When no window can be opened, the default browser is used.

  --browser      open the app in your default browser instead of its own window
  --no-browser   only print the private address (open it yourself)
  --port N       listen on this local port (default: any free port)

Close the window, click Quit in the app, or press Ctrl+C to stop it.`,
	"keygen": `Usage: sdpp keygen --domain DOMAIN --selector NAME [--alg mldsa87|mldsa65] [--out-dir DIR] [--key FILE]
                   [--passphrase-env NAME] [--insecure-plaintext] [--root] [--json]

Creates a new ML-DSA signing key for DOMAIN and writes three new files (it never overwrites one):
  NAME.pem  the private key (PKCS#8, encrypted with a passphrase that is asked for twice)
  NAME.txt  the key record line: v=SDPP1; a=ALG; ph=<Base64 SHA-512 of the public key>
  NAME.pub  the public key in Base64 (an optional discovery file)
Publish the NAME.txt line at NAME._sdpp.DOMAIN in DNS. DNSSEC is recommended and needs no website files.
For unsigned DNS, publish a signed key history first (sdpp help history-add), serve the same NAME.txt at
https://DOMAIN/.well-known/sdpp/NAME.txt and confirm a matching witness capture before signing.
NAME.pub is optional. Keep the .pem file private.

With --root it creates a root key for the domain's key history instead (see "sdpp help history-add"): it writes
only NAME.pem and there is nothing to publish. Keep a root key offline; it endorses key changes and never signs
files.

Options:
  --domain DOMAIN         signing domain, e.g. example.org
  --selector NAME         key name (a DNS label), e.g. key1
  --alg ALG               mldsa87 (ML-DSA-87, default) or mldsa65 (ML-DSA-65, smaller signatures)
  --out-dir DIR           folder for the files (default: the current folder; created if missing)
  --key FILE              private key path (default: DIR/NAME.pem)
  --passphrase-env NAME   read the passphrase from environment variable NAME instead of asking
  --insecure-plaintext    write the private key unencrypted, without a passphrase (not recommended)
  --root                  create an offline root key for the key history (writes only NAME.pem)
  --json                  print the result as JSON`,
	"sign": `Usage: sdpp sign FILE --key KEY --domain DOMAIN --selector NAME [--embed] [--out FILE] [--source URL]
                 [--history FILE] [--passphrase-env NAME] [--no-timestamp] [--no-dns-evidence] [--tsa URL] [--second-tsa URL] [--tsa-ca PATH] [--json]

Signs FILE locally with the ML-DSA key KEY (the algorithm comes from the key). By default the signature goes
into FILE.sdpp; when FILE.sdpp exists the new record is appended and its current records are kept (a file
with stale or unreadable records is replaced). With --embed the signature goes inside PNG, JPEG, WebP, GIF,
PDF, MOV, MP4, WebM, MP3, DOCX, XLSX, PPTX, HTML, JavaScript, CSS and JSON files and the signed copy is
written to NAME-signed.EXT; other files, and signatures that do not fit (an Office ZIP comment holds at most
65,535 bytes), fall back to FILE.sdpp with a note saying why.

By default, asks Cloudflare DNS for the selector, validates the chain locally and asks Certum for one
RFC 3161 timestamp binding the signature and DNSSEC chain. Without a usable chain, requests signature
time only (DigiCert, then Sectigo). The authority sees your IP, a SHA-512 imprint and nonce, not the file.
Failure leaves the file signed with a warning. Retry with sdpp timestamp FILE --in-place.

Options:
  --key KEY               private key file (PEM); the passphrase is asked for when it is encrypted
  --domain DOMAIN         signing domain
  --selector NAME         key name, published at NAME._sdpp.DOMAIN
  --embed                 put the signature inside the file when its format allows
  --out FILE              write the signed copy or the signature file here instead (must not exist)
  --source URL            record the file's canonical http(s) URL in the signature (u=)
  --history FILE          the domain's key history (entries.txt): check that NAME is a current key in it and add
                          a pointer to its newest entry (kh=, unsigned evidence)
  --passphrase-env NAME   read the key passphrase from environment variable NAME
  --no-dns-evidence       skip DNS and request a signature-only timestamp
  --second-tsa URL        require two independent joint timestamps; no signature-only fallback
  --no-timestamp          sign fully offline; implies --no-dns-evidence
` + tsaHelp + `
  --tsa-ca PATH           validate the timestamp against the CA certificates in this PEM file instead
  --json                  print the result as JSON`,
	"sign-folder": `Usage: sdpp sign-folder FOLDER --key KEY --domain DOMAIN --selector NAME [--embed] [--history FILE]
                        [--passphrase-env NAME] [--no-timestamp] [--no-dns-evidence] [--tsa URL] [--second-tsa URL] [--tsa-ca PATH] [--json]

Signs every file in FOLDER (recursively) that lacks a current signature from DOMAIN/NAME, skipping names that
start with a dot and .sdpp files. Stale signatures are dropped; other domains' current signatures are kept.
Signatures go into FILE.sdpp files; with --embed, supported formats are signed in place (a now-redundant
.sdpp file is removed) and other files get a .sdpp file. Each newly signed file is then timestamped as by
"sdpp sign", one request at a time (retries with backoff, HTTP 429 and Retry-After honored, at least 15 s
between two Sectigo requests); a failed timestamp is only a warning.

Prints each written path on its own line on stdout and nothing else; progress and warnings go to stderr.

Options:
  --key KEY               private key file (PEM)
  --domain DOMAIN         signing domain
  --selector NAME         key name
  --embed                 sign supported formats in place instead of writing .sdpp files
  --history FILE          the domain's key history (entries.txt): check that NAME is a current key in it and add
                          a pointer to its newest entry to every signature (kh=, unsigned evidence)
  --passphrase-env NAME   read the key passphrase from environment variable NAME
  --no-dns-evidence       skip DNS and request signature-only timestamps
  --second-tsa URL        require two independent joint timestamps; no signature-only fallback
  --no-timestamp          sign fully offline; implies --no-dns-evidence
` + tsaHelp + `
  --tsa-ca PATH           validate timestamps against the CA certificates in this PEM file instead
  --json                  print {"folder", "files": [{"path", "timestamp"}], "warnings"} instead`,
	"witness": `Usage: sdpp witness save|status --domain DOMAIN --selector NAME [--witness ia,arquivo,perma]
                   [--min-witnesses 1|2] [--pointer perma:AB12-CD34] [--confirm] [--json]

Status compares public captures with DNS without visiting the publisher. Save checks the live
key file against DNS and prints manual links. With --confirm it also submits to accounts set
in IA_ACCESS_KEY and IA_SECRET_KEY or PERMA_API_KEY. Arquivo.pt is manual. Submitted is not
confirmed. Only public pointers are kept in ~/.sdpp/witnesses for subsequent signatures.
Use save --pointer to remember an existing Perma.cc link after inspecting it yourself.`,
	"evidence": `Usage: sdpp evidence add-witness FILE [--pointer perma:AB12-CD34] [--out PATH]

Append stored or supplied unsigned pointers to a sidecar or embedded records without
re-signing. Repeat --pointer to add more. Without --out the signature file is updated in place.`,
	"verify": `Usage: sdpp verify FILE [--sidecar FILE.sdpp] [--resolver cloudflare|google|quad9|dnssb] [--tsa-ca PATH] [--no-tsa]
                   [--algorithms mldsa87,mldsa65] [--expected-domain DOMAIN] [--any-expected]
                   [--no-witness | --witness ia,arquivo,perma] [--min-witnesses 1|2]
                   [--local-dnssec] [--confirm-publisher] [--history] [--registration] [--json]

Verifies FILE's signatures: those in --sidecar, else in FILE.sdpp when it exists, else the one embedded in
FILE. Each signing key must match the domain's DNS TXT record at NAME._sdpp.DOMAIN (DNS-over-HTTPS with
DNSSEC). Without DNSSEC, three independent resolvers must agree. Public archives are then
checked by default; they see the key record URL, time and your IP, never the file.
Timestamps are checked against the built-in public TSA roots.

Shows, per signature: the result, the signing domain and key, the algorithm, how the key was authorized, the
signer's claimed time and the timestamp evidence. Exit code 0 when every signature is Verified and matches
the expected domain if supplied, 1 otherwise (including Unsigned). --any-expected relaxes this policy.

Options:
  --sidecar FILE.sdpp     detached signature file to check
  --resolver NAME         first DNS-over-HTTPS resolver: cloudflare (default), google, quad9 or dnssb
  --tsa-ca PATH           trust the TSA CA certificates in this PEM file instead of the built-in roots
  --no-tsa                do not check timestamps (time evidence "not checked")
  --tsa-roots WHICH       older spelling: public (the default), none (= --no-tsa) or PATH (= --tsa-ca PATH)
  --algorithms LIST       accepted algorithms (default mldsa87,mldsa65); others are "Unable to verify"
  --expected-domain DOMAIN  require every signature to verify for this exact domain
  --any-expected          accept at least one verified record for --expected-domain; still show all records
  --local-dnssec          verify live DNSSEC proofs locally instead of trusting the resolver
  --no-witness            disable key record witness lookups and links
  --witness LIST          select ia,arquivo,perma (Perma.cc is link only)
  --min-witnesses N       minimum distinct witnesses at least 30 days old: 1 (default) or 2
  --confirm-publisher     try publisher HTTPS only if uncorroborated (reveals your IP and time)
  --history               also fetch each signing domain's key history (https://DOMAIN/.well-known/sdpp/history/
                          entries.txt; this contacts the publisher), show when the key was added and which key
                          endorsed it. Informational: it never changes a result or the exit code
  --registration          also show when each signing domain was registered, as its registry reports over RDAP
                          (this contacts data.iana.org and the registry); a domain registered less than 30 days
                          ago gets a warning, as lookalike domains are usually new. Informational: it never
                          changes a result or the exit code
  --json                  print the report as JSON`,
	"inspect": `Usage: sdpp inspect FILE [--sidecar FILE.sdpp] [--json]

Shows FILE's format and each signature record (algorithm, domain, key name, claimed time, source, number of
timestamps) with an offline check of each signature against its enclosed key. Makes no network requests, so
it does not show whether the domain authorized the key: "sdpp verify" does.`,
	"check-domain": `Usage: sdpp check-domain DOMAIN SELECTOR [--resolver cloudflare|google|quad9|dnssb] [--no-witness] [--json]

Checks publication at SELECTOR._sdpp.DOMAIN. DNSSEC (recommended) authenticates a single active key
record without a website file, history or witness. An uncertain or failed DNSSEC check cannot fall back.

Unsigned DNS requires three independent matching answers, a matching signed history and a matching capture
of https://DOMAIN/.well-known/sdpp/SELECTOR.txt (HTTP 200, text/plain, exact line, optional final LF, no
redirect). Internet Archive and Arquivo.pt see your address and the key URL. A new match suffices for setup;
the public-record label normally takes 30 days. A conflicting latest capture blocks readiness.

This diagnostic contacts your website for the history (/.well-known/sdpp/history/entries.txt) and public
files, including the optional SELECTOR.pub. Access-Control-Allow-Origin: * enables browser checks.
Domain age from data.iana.org and the registry (RDAP) is informational. Exit code 0 only when ready,
1 otherwise. File verification does not need to retrieve the history.

Options:
  --resolver NAME         DNS-over-HTTPS resolver: cloudflare (default), google, quad9 or dnssb
  --no-witness            skip archives; still contacts the publisher and cannot confirm unsigned setup
  --json                  print the report as JSON`,
	"strip": `Usage: sdpp strip FILE --out FILE

Writes the exact signed original of FILE, without its embedded SDPP signature, to --out (never overwrites).`,
	"preserve": `Usage: sdpp preserve FILE [--sidecar FILE.sdpp] [--out FILE] [--record N|last] [--confirm] [--tsa URL] [--second-tsa URL] [--tsa-ca PATH] [--json]

Use the content file. Checks its signature and current DNSSEC authorization; no private key needed.
Updates FILE.sdpp or the selected sidecar in place, or creates FILE-preserved.ext for an embedded
signature. --out writes a new copy instead. Default record: last. Evidence dates preservation, not signing.
--confirm consents to sending the selector name to Cloudflare and a hash and nonce to the selected
timestamp authorities. Each sees your IP address. --second-tsa requires both joint timestamps.
Without consent or a valid joint proof, nothing is written.`,
	"renew": `Usage: sdpp renew FILE [--record N|last] [--tsa URL] [--tsa-ca PATH] [--json]

Short for sdpp timestamp FILE --in-place --renew. Supply the .sdpp sidecar or the embedded file.
Renew before certificate expiry. The authority sees a hash of the last token, a nonce and your IP.`,
	"timestamp": `Usage: sdpp timestamp FILE (--out FILE | --in-place) [--renew] [--no-dns-evidence] [--record N|last] [--tsa URL] [--second-tsa URL] [--tsa-ca PATH]
                      [--json]

Adds a trusted RFC 3161 timestamp to a signature in one step: request, fetch, validate, attach. FILE is a
.sdpp file or a file with an embedded signature. Authorities, fallback and validation are as for
"sdpp sign". A direct request tries to add DNSSEC evidence using the current DNS record; this proves
existence by the timestamp, not the signing date. Existing evidence is never replaced.

Options:
  --out FILE              write the timestamped copy here (must not exist)
  --in-place              replace FILE
  --renew                 add a renewal over the record's last timestamp (before its certificates expire)
  --no-dns-evidence       skip DNS and request a signature-only timestamp
  --second-tsa URL        require two independent joint timestamps (not for --renew)
  --record N|last         which signature record to timestamp (default: last)
` + tsaHelp + `
  --tsa-ca PATH           validate against the CA certificates in this PEM file instead
  --json                  print the result as JSON`,
	"timestamp-request": `Usage: sdpp timestamp-request FILE --out REQUEST.tsq [--record N|last] [--renew]

Writes an RFC 3161 request (SHA-512 imprint, random nonce) for a signature record of FILE (a .sdpp file or a
file with an embedded signature) to send to any timestamp authority. Default record: 1. --renew requests a
renewal over the record's last timestamp.`,
	"timestamp-attach": `Usage: sdpp timestamp-attach FILE --request REQUEST.tsq --response RESPONSE.tsr --out FILE [--record N|last]
                             [--tsa-ca PATH]

Checks the authority's response against the request (status, nonce, imprint), validates the token against
the built-in public TSA roots (or the CA certificates in --tsa-ca PATH), appends it to the record (default
record: 1; a renewal request is recognized) and writes the result to --out (never overwrites).`,
	"history-add": `Usage: sdpp history-add --history FILE --domain DOMAIN --selector NAME --key KEY [--root] [--not-after UNIX]
                        [--endorser NAME --endorser-key KEY | --unendorsed] [--time UNIX]
                        [--passphrase-env NAME] [--endorser-passphrase-env NAME] [--json]

Appends an "add" entry for the key in KEY, under selector NAME, to the key history FILE (created when missing).
This append-only record of a domain's key changes is required for unsigned DNS and optional with DNSSEC. Serve it at
https://DOMAIN/.well-known/sdpp/history/entries.txt. Entries are linked by SHA-512. An added key signs its own
entry; a current key (normally an offline root) can endorse changes. A monitor with a saved copy can detect
changes to that prefix. History does not establish a publication date or override DNS.

Start with a root key (sdpp keygen --root), then add each signing key endorsed by it:
  sdpp history-add --history entries.txt --domain example.org --selector root --key root.pem --root
  sdpp history-add --history entries.txt --domain example.org --selector key1 --key key1.pem
                   --endorser root --endorser-key root.pem
Publish entries.txt before publishing the new key record. For unsigned DNS, also serve the matching
NAME.txt and confirm a witness capture before signing. Correct mistakes by appending entries.

Options:
  --history FILE                  the key history file (entries.txt)
  --domain DOMAIN                 signing domain
  --selector NAME                 selector of the added key (a selector is never reused)
  --key KEY                       private key file (PEM) of the added key; it signs a proof of possession
  --root                          the added key is a root key: kept offline, never published, never signs files
  --not-after UNIX                the key's retirement cutoff, equal to the na= value of its key record
  --endorser NAME                 selector of the endorsing key (a root key while one is active)
  --endorser-key KEY              private key file (PEM) of the endorsing key
  --unendorsed                    add without endorsement: only when every key able to endorse is lost, or the
                                  domain changed hands (verifiers and monitors flag it)
  --time UNIX                     time of the change in Unix seconds (default: now)
  --passphrase-env NAME           read the passphrase of --key from environment variable NAME
  --endorser-passphrase-env NAME  read the passphrase of --endorser-key from environment variable NAME
  --json                          print the result as JSON`,
	"history-retire": `Usage: sdpp history-retire --history FILE --domain DOMAIN --selector NAME --not-after UNIX
                           [--endorser NAME --endorser-key KEY | --unendorsed] [--time UNIX]
                           [--endorser-passphrase-env NAME] [--json]

Appends a "retire" entry to the key history FILE that sets the retirement cutoff of the key NAME. UNIX must
equal the na= value published in the key's record. A retired key can still endorse changes until it is revoked,
and a key may endorse its own retirement (--endorser NAME with its own key file).
Publish the updated history and DNS record. For unsigned DNS, update NAME.txt to match and request a fresh capture.

Options:
  --history FILE                  the key history file (entries.txt)
  --domain DOMAIN                 signing domain
  --selector NAME                 selector of the retired key
  --not-after UNIX                the retirement cutoff in Unix seconds, as in the key record's na=
  --endorser NAME                 selector of the endorsing key
  --endorser-key KEY              private key file (PEM) of the endorsing key
  --unendorsed                    record it without endorsement (verifiers and monitors flag it)
  --time UNIX                     time of the change in Unix seconds (default: now)
  --endorser-passphrase-env NAME  read the passphrase of --endorser-key from environment variable NAME
  --json                          print the result as JSON`,
	"history-revoke": `Usage: sdpp history-revoke --history FILE --domain DOMAIN --selector NAME
                           [--endorser NAME --endorser-key KEY | --unendorsed] [--time UNIX]
                           [--endorser-passphrase-env NAME] [--json]

Appends a "revoke" entry for the key NAME to the key history FILE. Revoke its key record first (the TXT record
at NAME._sdpp.DOMAIN becomes v=SDPP1; a=ALG; ph=): revocation is urgent and only DNS makes it effective. The
entry records it. A key may endorse its own revocation. Then publish the updated history, update any website
copy and request a fresh capture. Never wait for an archive before revoking in DNS.

Options:
  --history FILE                  the key history file (entries.txt)
  --domain DOMAIN                 signing domain
  --selector NAME                 selector of the revoked key
  --endorser NAME                 selector of the endorsing key
  --endorser-key KEY              private key file (PEM) of the endorsing key
  --unendorsed                    record it without endorsement (verifiers and monitors flag it)
  --time UNIX                     time of the change in Unix seconds (default: now)
  --endorser-passphrase-env NAME  read the passphrase of --endorser-key from environment variable NAME
  --json                          print the result as JSON`,
	"history-verify": `Usage: sdpp history-verify [FILE] --domain DOMAIN [--dns] [--selector NAME]... [--resolver cloudflare|google|quad9|dnssb]
                           [--pinned FILE] [--json]

Checks a key history: FILE, or else the one served at https://DOMAIN/.well-known/sdpp/history/entries.txt.
Applies every chain rule (format, proofs of possession, SHA-512 links, times, endorsements), lists the entries
and keys, and reports unendorsed changes. With --dns it also compares the history with the live key records of
each selector in it and of each --selector, as a monitor does. With --pinned it warns when the history no
longer extends a copy seen before (a rewrite or truncation).

Exit code 0 when the history is valid and nothing needs attention; 1 when it is invalid or has warnings.

Options:
  --domain DOMAIN         the domain whose key history it is
  --dns                   compare the history with the live key records (DNS-over-HTTPS)
  --selector NAME         with --dns, also compare this selector, e.g. one seen in signed files (repeatable)
  --resolver NAME         DNS-over-HTTPS resolver: cloudflare (default), google, quad9 or dnssb
  --pinned FILE           a copy of the history seen before; warn unless the history extends it
  --json                  print the report as JSON`,
	"history-publish": `Usage: sdpp history-publish [FILE] --domain DOMAIN (--archive | --archive-link)
                            [--confirm] [--json]

Checks the signed entries.txt served by DOMAIN before offering links or requesting captures at Archive.org.
If FILE is given it must match the live history byte for byte. Nothing changes DNS or deploys website files.
Both archive modes include entries.txt and check each signing selector's .txt record and optional .pub
under /.well-known/sdpp/. Missing files are listed as skipped. Only files matching the history are offered.

  sdpp history-publish --domain example.org --archive-link
  sdpp history-publish entries.txt --domain example.org --archive --confirm

  --domain DOMAIN         publisher serving https://DOMAIN/.well-known/sdpp/history/entries.txt
  --archive-link          show Save Page Now and past captures for each file; no Archive.org requests
  --archive               request a public capture per file using IA_ACCESS_KEY and IA_SECRET_KEY from
                          the environment; only report Archived after checking each snapshot byte for byte
  --confirm               authorize public, potentially permanent submissions (required for --archive)
  --json                  print the result as JSON

Results are per file (JSON: archive for entries.txt, key_archives for key files).
A failed or unconfirmed operation exits 2; a public submission may persist.`,
	"version": `Usage: sdpp version

Prints the version.`,
	"help": `Usage: sdpp help [COMMAND]

Shows the list of commands, or the help for COMMAND.`,
}

// helpFor returns the help text of a command.
func helpFor(topic string) (string, bool) {
	if topic == "gui" {
		topic = "app"
	}
	if topic == "app" && !guiAvailable {
		return "Usage: sdpp app\n\nThis is the command-line-only build of sdpp: the app window is in SDPP Desktop " +
			"(https://sdpp.net/downloads.html).", true
	}
	h, ok := commandHelp[topic]
	return h, ok
}

// usageText is the main help, without the app lines in command-line-only builds.
func usageText() string {
	text := fmt.Sprintf(mainUsage, version)
	if guiAvailable {
		return text
	}
	var keep []string
	for _, line := range strings.Split(text, "\n") {
		if !strings.Contains(line, "desktop app") {
			keep = append(keep, line)
		}
	}
	return strings.Join(keep, "\n")
}

func (c *cli) printUsage() { fmt.Fprint(c.stdout, usageText()) }

var commands = map[string]func(c *cli, args []string) (int, error){
	"keygen":       (*cli).keygen,
	"sign":         (*cli).sign,
	"sign-folder":  (*cli).signFolder,
	"verify":       (*cli).verify,
	"inspect":      (*cli).inspect,
	"check-domain": (*cli).checkDomain,
	"strip":        (*cli).strip,
	"timestamp":    (*cli).timestamp,
	"preserve":     (*cli).preserve,
	"renew": func(c *cli, args []string) (int, error) {
		return c.timestamp(append([]string{"--renew", "--in-place"}, args...))
	},
	"timestamp-request": (*cli).timestampRequest,
	"timestamp-attach":  (*cli).timestampAttach,
	"history-add":       func(c *cli, args []string) (int, error) { return c.historyChange("add", args) },
	"history-retire":    func(c *cli, args []string) (int, error) { return c.historyChange("retire", args) },
	"history-revoke":    func(c *cli, args []string) (int, error) { return c.historyChange("revoke", args) },
	"history-verify":    (*cli).historyVerify,
	"history-publish":   (*cli).historyPublish,
	"witness":           (*cli).witness,
	"evidence":          (*cli).evidence,
}

func isHelpFlag(a string) bool { return a == "-h" || a == "--help" }

// wantsHelp reports -h or --help among the options (before any "--").
func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if isHelpFlag(a) {
			return true
		}
	}
	return false
}

func (c *cli) unknownCommand(name string) int {
	fmt.Fprintf(c.stderr, "sdpp: unknown command '%s'\n\n%s", name, usageText())
	return 2
}

func (c *cli) dispatch(cmd string, args []string) int {
	switch cmd {
	case "help", "-h", "--help", "-help":
		if cmd == "help" && len(args) > 0 {
			topic := args[0]
			if isHelpFlag(topic) {
				topic = "help"
			}
			h, ok := helpFor(topic)
			if !ok {
				return c.unknownCommand(topic)
			}
			fmt.Fprintln(c.stdout, h)
			return 0
		}
		c.printUsage()
		return 0
	case "version", "--version", "-version", "-v":
		if wantsHelp(args) {
			h, _ := helpFor("version")
			fmt.Fprintln(c.stdout, h)
			return 0
		}
		fmt.Fprintf(c.stdout, "sdpp %s (SDPP library %s)\n", version, sdpp.Version)
		return 0
	case "app", "gui":
		if !guiAvailable {
			return c.app(args)
		}
		if wantsHelp(args) {
			h, _ := helpFor("app")
			fmt.Fprintln(c.stdout, h)
			return 0
		}
		return c.app(args)
	}
	run, ok := commands[cmd]
	if !ok {
		return c.unknownCommand(cmd)
	}
	if wantsHelp(args) {
		h, _ := helpFor(cmd)
		fmt.Fprintln(c.stdout, h)
		return 0
	}
	code, err := run(c, args)
	if err != nil {
		return c.fail(cmd, err)
	}
	return code
}

// fail reports an error: a usage error with the command's synopsis, anything else as "sdpp: MESSAGE".
func (c *cli) fail(cmd string, err error) int {
	if errors.Is(err, flag.ErrHelp) {
		h, _ := helpFor(cmd)
		fmt.Fprintln(c.stdout, h)
		return 0
	}
	var u usageError
	if errors.As(err, &u) {
		h, _ := helpFor(cmd)
		synopsis, _, _ := strings.Cut(h, "\n\n")
		fmt.Fprintf(c.stderr, "sdpp: %s\n%s\nRun \"sdpp help %s\" for details.\n", u.msg, synopsis, cmd)
		return 2
	}
	fmt.Fprintf(c.stderr, "sdpp: %s\n", errorMessage(err))
	return 2
}

func errorMessage(err error) string {
	if pe, ok := err.(*fs.PathError); ok {
		return pe.Path + ": " + pe.Err.Error()
	}
	return strings.TrimPrefix(err.Error(), "sdpp: ")
}

func (c *cli) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// flagMessage words a flag package error the way the Python sdpp (argparse) does.
func flagMessage(err error) string {
	msg := err.Error()
	if name, ok := strings.CutPrefix(msg, "flag provided but not defined: "); ok {
		return "unrecognized arguments: --" + strings.TrimLeft(name, "-")
	}
	if name, ok := strings.CutPrefix(msg, "flag needs an argument: "); ok {
		return "argument --" + strings.TrimLeft(name, "-") + ": expected one argument"
	}
	return msg
}

// parse parses options interspersed with positional arguments (like argparse), then checks the
// positional count and the required options.
func (c *cli) parse(fs *flag.FlagSet, args []string, positional []string, required ...string) ([]string, error) {
	var pos, rest []string
	for i, a := range args {
		if a == "--" {
			rest = args[i+1:]
			args = args[:i]
			break
		}
	}
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, usageError{flagMessage(err)}
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	pos = append(pos, rest...)
	if len(pos) > len(positional) {
		return nil, usageError{"unrecognized arguments: " + strings.Join(pos[len(positional):], " ")}
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	var missing []string
	for _, name := range positional[len(pos):] {
		// A name ending in "?" is an optional positional argument.
		if !strings.HasSuffix(name, "?") {
			missing = append(missing, name)
		}
	}
	for _, name := range required {
		if !given[name] {
			missing = append(missing, "--"+name)
		}
	}
	if len(missing) > 0 {
		return nil, usageError{"the following arguments are required: " + strings.Join(missing, ", ")}
	}
	return pos, nil
}

func choice(option, value string, choices []string) error {
	if slices.Contains(choices, value) {
		return nil
	}
	quoted := make([]string, len(choices))
	for i, c := range choices {
		quoted[i] = "'" + c + "'"
	}
	return usageError{fmt.Sprintf("argument --%s: invalid choice: '%s' (choose from %s)", option, value, strings.Join(quoted, ", "))}
}

// secret reads a passphrase: from the terminal without echo, or one line of a standard input that
// is not a terminal.
func (c *cli) secret(prompt string) (string, error) {
	if c.readSecret != nil {
		return c.readSecret(prompt)
	}
	noPassphrase := errors.New("no passphrase given (use --passphrase-env NAME when not running in a terminal)")
	if c.stdin == nil {
		return "", noPassphrase
	}
	if f, ok := c.stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(c.stderr, prompt)
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(c.stderr)
		return string(b), err
	}
	if c.lines == nil {
		c.lines = bufio.NewReader(c.stdin)
	}
	line, err := c.lines.ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		return "", noPassphrase
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func envPassphrase(name string) (string, error) {
	v := os.Getenv(name)
	if v == "" {
		return "", fmt.Errorf("Environment variable %s is not set or empty", name)
	}
	return v, nil
}

func (c *cli) loadKey(path, passEnv string) (*sdpp.PrivateKey, error) {
	return c.loadKeyPrompt(path, passEnv, "Key passphrase: ")
}

// loadKeyPrompt loads a private key, asking for its passphrase with prompt when it is encrypted and
// passEnv is empty.
func (c *cli) loadKeyPrompt(path, passEnv, prompt string) (*sdpp.PrivateKey, error) {
	data, err := readLimited(path, maxKeyFile)
	if err != nil {
		return nil, err
	}
	if !isEncryptedKey(data) {
		return sdpp.LoadPrivateKey(data, nil)
	}
	var pass string
	if passEnv != "" {
		pass, err = envPassphrase(passEnv)
	} else {
		pass, err = c.secret(prompt)
	}
	if err != nil {
		return nil, err
	}
	return sdpp.LoadPrivateKey(data, []byte(pass))
}

func (c *cli) printJSON(v any) error {
	enc := json.NewEncoder(c.stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func (c *cli) warn(message string) { fmt.Fprintf(c.stderr, "warning: %s\n", message) }

func (c *cli) note(message string) { fmt.Fprintln(c.stderr, message) }

func (c *cli) row(label, value string) { fmt.Fprintf(c.stdout, "  %-13s%s\n", label, value) }

// --- keygen ---------------------------------------------------------------------------------------

// createdKey describes a new key and its three files.
type createdKey struct {
	Algorithm string `json:"algorithm"`
	Domain    string `json:"domain"`
	Selector  string `json:"selector"`
	DNSName   string `json:"dns_name"`
	DNSTXT    string `json:"dns_txt"`
	HTTPSURL  string `json:"https_url"`
	HTTPSFile string `json:"https_file"`
	PubURL    string `json:"pub_url"`
	PubFile   string `json:"pub_file"`
	KeyFile   string `json:"private_key"`
	Encrypted bool   `json:"encrypted"`
	httpsBody string
	pubBody   string
}

// keyPaths returns the private key, key record and public key paths of a new key.
func keyPaths(dir, selector, key string) (string, string, string, error) {
	if key == "" {
		key = filepath.Join(dir, selector+".pem")
	}
	txt, pub := filepath.Join(dir, selector+".txt"), filepath.Join(dir, selector+".pub")
	norm := func(p string) string {
		a, err := filepath.Abs(p)
		if err != nil {
			a = filepath.Clean(p)
		}
		if runtime.GOOS == "windows" {
			a = strings.ToLower(a)
		}
		return a
	}
	if norm(key) == norm(txt) || norm(key) == norm(pub) {
		return "", "", "", usageError{fmt.Sprintf("--key must not be %s or %s", txt, pub)}
	}
	for _, p := range []string{key, txt, pub} {
		if err := refuseExisting(p); err != nil {
			return "", "", "", err
		}
	}
	return key, txt, pub, nil
}

// createKey generates a key and writes its three files (none may exist; nothing is left behind on
// failure). A nil passphrase writes the private key unencrypted. Empty txtPath and pubPath (a root
// key, which has no key record) write the private key only.
func createKey(alg, domain, selector, dir, keyPath, txtPath, pubPath string, passphrase []byte) (*createdKey, error) {
	owner, err := sdpp.DNSName(domain, selector)
	if err != nil {
		return nil, err
	}
	key, err := sdpp.GenerateKey(alg)
	if err != nil {
		return nil, err
	}
	public := sdpp.PublicKey(key)
	pem, err := sdpp.ExportPrivateKey(key, passphrase)
	if err != nil {
		return nil, err
	}
	line, err := sdpp.DNSTXTRecord(public)
	if err != nil {
		return nil, err
	}
	httpsBody, err := sdpp.HTTPSKeyFile(public)
	if err != nil {
		return nil, err
	}
	pubBody, err := sdpp.PublicKeyFile(public)
	if err != nil {
		return nil, err
	}
	httpsURL, _ := sdpp.HTTPSKeyURL(domain, selector)
	pubURL, _ := sdpp.PublicKeyURL(domain, selector)
	if dir != "" {
		if err := os.MkdirAll(dir, 0o777); err != nil {
			return nil, err
		}
	}
	var written []string
	for _, f := range []struct {
		path string
		data string
		perm os.FileMode
	}{{keyPath, pem, 0o600}, {txtPath, httpsBody, 0o666}, {pubPath, pubBody, 0o666}} {
		if f.path == "" {
			continue
		}
		if err := writeNew(f.path, []byte(f.data), f.perm); err != nil {
			for _, p := range written {
				os.Remove(p)
			}
			return nil, err
		}
		written = append(written, f.path)
	}
	return &createdKey{Algorithm: key.Algorithm(), Domain: domain, Selector: selector, DNSName: owner, DNSTXT: line,
		HTTPSURL: httpsURL, HTTPSFile: txtPath, PubURL: pubURL, PubFile: pubPath, KeyFile: keyPath,
		Encrypted: passphrase != nil, httpsBody: httpsBody, pubBody: pubBody}, nil
}

func (c *cli) keygen(args []string) (int, error) {
	fs := c.flags("keygen")
	var domain, selector, outDir, key, passEnv strOpt
	alg := strOpt{v: sdpp.AlgorithmMLDSA87}
	fs.Var(&domain, "domain", "")
	fs.Var(&selector, "selector", "")
	fs.Var(&alg, "alg", "")
	fs.Var(&outDir, "out-dir", "")
	fs.Var(&key, "key", "")
	fs.Var(&passEnv, "passphrase-env", "")
	plaintext := fs.Bool("insecure-plaintext", false, "")
	root := fs.Bool("root", false, "")
	asJSON := fs.Bool("json", false, "")
	if _, err := c.parse(fs, args, nil, "domain", "selector"); err != nil {
		return 2, err
	}
	if err := choice("alg", alg.v, sdpp.Algorithms); err != nil {
		return 2, err
	}
	domain.v = normalizeDomain(domain.v)
	if _, err := sdpp.DNSName(domain.v, selector.v); err != nil {
		return 2, err
	}
	if *plaintext && passEnv.v != "" {
		return 2, usageError{"--insecure-plaintext cannot be combined with --passphrase-env"}
	}
	dir := outDir.v
	if dir == "" {
		dir = "."
	}
	var keyPath, txtPath, pubPath string
	var err error
	if *root {
		// A root key has no key record: only the private key is written.
		if keyPath = key.v; keyPath == "" {
			keyPath = filepath.Join(dir, selector.v+".pem")
		}
		err = refuseExisting(keyPath)
	} else {
		keyPath, txtPath, pubPath, err = keyPaths(dir, selector.v, key.v)
	}
	if err != nil {
		return 2, err
	}
	var passphrase []byte
	switch {
	case passEnv.v != "":
		p, err := envPassphrase(passEnv.v)
		if err != nil {
			return 2, err
		}
		passphrase = []byte(p)
	case !*plaintext:
		first, err := c.secret("New key passphrase: ")
		if err != nil {
			return 2, err
		}
		second := ""
		if first != "" {
			if second, err = c.secret("Confirm key passphrase: "); err != nil {
				return 2, err
			}
		}
		if first == "" || first != second {
			return 2, errors.New("Passphrases must be nonempty and match")
		}
		passphrase = []byte(first)
	}
	k, err := createKey(alg.v, domain.v, selector.v, dir, keyPath, txtPath, pubPath, passphrase)
	if err != nil {
		return 2, err
	}
	if passphrase == nil {
		power := "sign as " + domain.v
		if *root {
			power = "endorse key changes for " + domain.v
		}
		c.warn(fmt.Sprintf("the private key %s is NOT encrypted (--insecure-plaintext): anyone who can read it can %s",
			keyPath, power))
	}
	if *root {
		return c.keygenRoot(k, keyPath, *asJSON)
	}
	if *asJSON {
		return 0, c.printJSON(k)
	}
	state := "encrypted"
	if passphrase == nil {
		state = "NOT encrypted"
	}
	out := c.stdout
	fmt.Fprintf(out, "Created an %s key (post-quantum signature) for %s, selector %s:\n", algorithmName(k.Algorithm), domain.v, selector.v)
	fmt.Fprintf(out, "  %s  private key (%s): keep it private and backed up, never publish it\n", keyPath, state)
	fmt.Fprintf(out, "  %s  key record\n", txtPath)
	fmt.Fprintf(out, "  %s  public key\n", pubPath)
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Use DNSSEC if possible. With unsigned DNS, publish your signed key history first (sdpp help history-add).")
	fmt.Fprintln(out, "1. Publish this DNS TXT record:")
	fmt.Fprintf(out, "     Name   %s\n", k.DNSName)
	fmt.Fprintf(out, "     Value  %s\n", k.DNSTXT)
	fmt.Fprintf(out, "2. For unsigned DNS, serve %s, unchanged and without redirects, at\n", filepath.Base(txtPath))
	fmt.Fprintf(out, "     %s\n", k.HTTPSURL)
	fmt.Fprintf(out, "3. Recommended: serve %s at\n", filepath.Base(pubPath))
	fmt.Fprintf(out, "     %s\n", k.PubURL)
	fmt.Fprintln(out, "4. For unsigned DNS, request a capture and confirm a matching replay before signing:")
	fmt.Fprintf(out, "     sdpp witness save --domain %s --selector %s\n", domain.v, selector.v)
	fmt.Fprintf(out, "     sdpp witness status --domain %s --selector %s\n", domain.v, selector.v)
	return 0, nil
}

// --- sign / sign-folder ---------------------------------------------------------------------------

var errNoEmbed = errors.New("not a format that can carry an embedded signature")

// cannotEmbed reports an embedSign error after which the signature goes into a .sdpp file instead.
func cannotEmbed(err error) bool { return errors.Is(err, errNoEmbed) || errors.Is(err, sdpp.ErrFormat) }

// checkSourceURI checks a --source value before any work is done (the library checks it again).
func checkSourceURI(uri string) error {
	if len(uri) > 2048 {
		return errors.New("Source URI exceeds 2048 octets")
	}
	bad := errors.New("Expected an absolute HTTP(S) source URI without userinfo")
	for i := 0; i < len(uri); i++ {
		if uri[i] < '!' || uri[i] > '~' {
			return bad
		}
	}
	u, err := url.Parse(uri)
	if err != nil {
		return errors.New("Invalid source URI")
	}
	if s := strings.ToLower(u.Scheme); (s != "http" && s != "https") || u.Host == "" || u.User != nil {
		return bad
	}
	return nil
}

// embedSign signs data inside its own format and returns the signed copy and the format. Current
// embedded records are kept; stale or unreadable ones are replaced (with a warning). An error for
// which cannotEmbed is true means the file cannot carry the signature.
func embedSign(data []byte, name string, key *sdpp.PrivateKey, domain, selector, source, pointer string, warn func(string)) ([]byte, string, error) {
	found, err := sdpp.ExtractEmbedded(data, name)
	if err != nil {
		return nil, "", err
	}
	if found == nil {
		return nil, "", errNoEmbed
	}
	input := data
	if found.Payload != nil && currentLines(found.Payload, found.Content) == nil {
		warn(fmt.Sprintf("%s's embedded signature holds stale or unreadable signatures; replacing them", name))
		input = found.Content
	}
	pointers, err := storedPointers(domain, selector)
	if err != nil {
		return nil, "", err
	}
	out, err := sdpp.SignEmbedded(input, domain, selector, key, &sdpp.SignOptions{Source: source, Filename: name,
		HistoryPointer: pointer, WitnessPointers: pointers})
	if err != nil {
		return nil, "", err
	}
	return out, found.Format, nil
}

// detachedSign appends a record for data to the current records of an existing .sdpp file (nil
// for none); stale or unreadable records are dropped, with a warning naming where. A pointer other
// than "" is the record's kh value.
func detachedSign(data, existing []byte, where string, key *sdpp.PrivateKey, domain, selector, source, pointer string, warn func(string)) ([]byte, error) {
	lines := currentLines(existing, data)
	if existing != nil && lines == nil {
		warn(fmt.Sprintf("%s holds stale or unreadable signatures; replacing them", where))
	}
	pointers, err := storedPointers(domain, selector)
	if err != nil {
		return nil, err
	}
	return sdpp.SignDetached(data, domain, selector, key, &sdpp.SignOptions{Source: source, ExistingSidecar: joinRecords(lines),
		HistoryPointer: pointer, WitnessPointers: pointers})
}

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

type signJSON struct {
	Path      string     `json:"path"`
	Mode      string     `json:"mode"`
	Format    *string    `json:"format"`
	Algorithm string     `json:"algorithm"`
	Domain    string     `json:"domain"`
	Selector  string     `json:"selector"`
	Timestamp *stampJSON `json:"timestamp"`
	Warnings  []string   `json:"warnings"`
}

func (c *cli) sign(args []string) (int, error) {
	fs := c.flags("sign")
	var key, domain, selector, out, source, passEnv, tsa, tsaCA, second strOpt
	fs.Var(&key, "key", "")
	fs.Var(&domain, "domain", "")
	fs.Var(&selector, "selector", "")
	embed := fs.Bool("embed", false, "")
	fs.Var(&out, "out", "")
	fs.Var(&source, "source", "")
	var history strOpt
	fs.Var(&history, "history", "")
	fs.Var(&passEnv, "passphrase-env", "")
	noTimestamp := fs.Bool("no-timestamp", false, "")
	noDNS := fs.Bool("no-dns-evidence", false, "")
	fs.Var(&second, "second-tsa", "")
	fs.Var(&tsa, "tsa", "")
	fs.Var(&tsaCA, "tsa-ca", "")
	asJSON := fs.Bool("json", false, "")
	pos, err := c.parse(fs, args, []string{"FILE"}, "key", "domain", "selector")
	if err != nil {
		return 2, err
	}
	client, err := c.stampClient(*noTimestamp, *noDNS, false, &tsa, &tsaCA, &second)
	if err != nil {
		return 2, err
	}
	domain.v = normalizeDomain(domain.v)
	if _, err := sdpp.DNSName(domain.v, selector.v); err != nil {
		return 2, err
	}
	if source.set {
		if err := checkSourceURI(source.v); err != nil {
			return 2, err
		}
	}
	path := pos[0]
	name := filepath.Base(path)
	data, err := os.ReadFile(path)
	if err != nil {
		return 2, err
	}
	var roots *stampRoots
	if !*noTimestamp {
		if roots, err = tsaRoots(&tsaCA); err != nil {
			return 2, err
		}
	}
	sidecarPath := path + ".sdpp"
	embeddedPath := out.v
	if !out.set {
		embeddedPath = filepath.Join(filepath.Dir(path), signedName(name))
	}
	if *embed && sdpp.DetectFormat(data, name) != "" {
		err = refuseExisting(embeddedPath)
	} else if out.set {
		err = refuseExisting(out.v)
	}
	if err != nil {
		return 2, err
	}
	hist, err := signingHistoryFile(&history, domain.v, selector.v)
	if err != nil {
		return 2, err
	}
	k, err := c.loadKey(key.v, passEnv.v)
	if err != nil {
		return 2, err
	}
	warnings := []string{}
	warn := func(message string) {
		c.warn(message)
		warnings = append(warnings, message)
	}
	pointer, err := hist.pointer(selector.v, k, warn)
	if err != nil {
		return 2, err
	}
	mode, binding, target := "detached", "", sidecarPath
	if out.set {
		target = out.v
	}
	var output []byte
	if *embed {
		output, binding, err = embedSign(data, name, k, domain.v, selector.v, source.v, pointer, c.warn)
		switch {
		case err == nil:
			mode, target = "embedded", embeddedPath
		case cannotEmbed(err):
			msg := fmt.Sprintf("%s cannot carry an embedded signature (%s); writing %s instead", name, errorMessage(err), target)
			c.note("note: " + msg)
			warnings = append(warnings, msg)
		default:
			return 2, err
		}
	}
	stampName := name
	if mode == "detached" {
		existing, _, err := sidecarFor(path)
		if err != nil {
			return 2, err
		}
		if output, err = detachedSign(data, existing, sidecarPath, k, domain.v, selector.v, source.v, pointer, c.warn); err != nil {
			return 2, err
		}
		stampName = filepath.Base(target)
		if !isSidecarName(stampName) {
			stampName += ".sdpp"
		}
	}
	var stamped *stampResult
	if roots != nil {
		o, s, err := stamp(output, stampName, client, roots, sdpp.LastRecord, false)
		if err != nil {
			msg := stampFailed(target, err)
			c.warn(msg)
			warnings = append(warnings, msg)
		} else {
			output, stamped = o, s
			if s.Warning != "" {
				warn(s.Warning)
			}
		}
	}
	if target == sidecarPath && fileExists(sidecarPath) {
		err = replaceFile(target, output)
	} else {
		err = writeNew(target, output, 0o666)
	}
	if err != nil {
		return 2, err
	}
	if *asJSON {
		return 0, c.printJSON(signJSON{Path: target, Mode: mode, Format: strPtr(binding), Algorithm: k.Algorithm(),
			Domain: domain.v, Selector: selector.v, Timestamp: stamped.json(), Warnings: warnings})
	}
	fmt.Fprintln(c.stdout, target)
	where := "detached (.sdpp)"
	if mode == "embedded" {
		where = "embedded in the " + formatName(binding)
	}
	c.row("Signature", where)
	c.row("Algorithm", algorithmLabel(k.Algorithm()))
	c.row("Signed by", fmt.Sprintf(`%s (selector "%s")`, sdpp.DisplayDomain(domain.v), selector.v))
	if pointer != "" {
		c.row("Key history", hist.pointerText())
	}
	switch {
	case stamped != nil:
		c.row("Timestamp", stamped.text())
	case *noTimestamp:
		c.row("Timestamp", "none (--no-timestamp)")
	default:
		c.row("Timestamp", "none (see the warning)")
	}
	return 0, nil
}

type folderFileJSON struct {
	Path      string     `json:"path"`
	Timestamp *stampJSON `json:"timestamp"`
}

type signFolderJSON struct {
	Folder   string           `json:"folder"`
	Files    []folderFileJSON `json:"files"`
	Warnings []string         `json:"warnings"`
}

// stampFolder timestamps each newly signed file of a folder in turn; failures are only warnings.
func stampFolder(written []string, client *tsaClient, roots *stampRoots, warn, note func(string)) map[string]*stampResult {
	stamps := map[string]*stampResult{}
	for _, p := range written {
		data, err := readTarget(p)
		var out []byte
		var s *stampResult
		if err == nil {
			out, s, err = stamp(data, filepath.Base(p), client, roots, sdpp.LastRecord, false)
		}
		if err == nil {
			err = replaceFile(p, out)
		}
		if err != nil {
			warn(stampFailed(p, err))
			continue
		}
		stamps[p] = s
		if s.Warning != "" {
			warn(p + ": " + s.Warning)
		}
		if note != nil {
			note(fmt.Sprintf("Timestamped %s: %s", p, s.text()))
		}
	}
	return stamps
}

func (c *cli) signFolder(args []string) (int, error) {
	fs := c.flags("sign-folder")
	var key, domain, selector, passEnv, tsa, tsaCA, second, history strOpt
	fs.Var(&key, "key", "")
	fs.Var(&domain, "domain", "")
	fs.Var(&selector, "selector", "")
	embed := fs.Bool("embed", false, "")
	fs.Var(&history, "history", "")
	fs.Var(&passEnv, "passphrase-env", "")
	noTimestamp := fs.Bool("no-timestamp", false, "")
	noDNS := fs.Bool("no-dns-evidence", false, "")
	fs.Var(&second, "second-tsa", "")
	fs.Var(&tsa, "tsa", "")
	fs.Var(&tsaCA, "tsa-ca", "")
	asJSON := fs.Bool("json", false, "")
	pos, err := c.parse(fs, args, []string{"FOLDER"}, "key", "domain", "selector")
	if err != nil {
		return 2, err
	}
	client, err := c.stampClient(*noTimestamp, *noDNS, false, &tsa, &tsaCA, &second)
	if err != nil {
		return 2, err
	}
	domain.v = normalizeDomain(domain.v)
	if _, err := sdpp.DNSName(domain.v, selector.v); err != nil {
		return 2, err
	}
	folder := pos[0]
	if st, err := os.Stat(folder); err != nil || !st.IsDir() {
		return 2, fmt.Errorf("%s is not a folder", folder)
	}
	var roots *stampRoots
	if !*noTimestamp {
		if roots, err = tsaRoots(&tsaCA); err != nil {
			return 2, err
		}
	}
	hist, err := signingHistoryFile(&history, domain.v, selector.v)
	if err != nil {
		return 2, err
	}
	k, err := c.loadKey(key.v, passEnv.v)
	if err != nil {
		return 2, err
	}
	warnings := []string{}
	warn := func(message string) {
		c.warn(message)
		warnings = append(warnings, message)
	}
	pointer, err := hist.pointer(selector.v, k, warn)
	if err != nil {
		return 2, err
	}
	pointers, err := storedPointers(domain.v, selector.v)
	if err != nil {
		return 2, err
	}
	written, err := sdpp.SignFolder(folder, domain.v, selector.v, k, &sdpp.SignFolderOptions{Detached: !*embed, EmbedText: *embed, Warn: warn,
		HistoryPointer: pointer, WitnessPointers: pointers})
	if err != nil {
		return 2, err
	}
	stamps := map[string]*stampResult{}
	if roots != nil && len(written) > 0 {
		stamps = stampFolder(written, client, roots, warn, c.note)
	}
	if *asJSON {
		files := []folderFileJSON{}
		for _, p := range written {
			files = append(files, folderFileJSON{p, stamps[p].json()})
		}
		return 0, c.printJSON(signFolderJSON{folder, files, warnings})
	}
	for _, p := range written {
		fmt.Fprintln(c.stdout, p)
	}
	return 0, nil
}

// --- verify ---------------------------------------------------------------------------------------

// Hooks replaced by tests: the DNS TXT lookup and the publisher HTTPS fetch used by verify (nil
// means the network).
var (
	verifyLookupProvider sdpp.ProviderLookup
	verifyFetchHTTPSKey  func(domain, selector string) ([]byte, error)
)

type timeEvidenceJSON struct {
	Proofs           []sdpp.TimestampEvidence `json:"proofs"`
	AccuracyMs       *float64                 `json:"accuracy_ms"`
	Status           string                   `json:"status"`
	Tokens           int                      `json:"tokens"`
	TrustedTime      *int64                   `json:"trusted_time"`
	Authority        *string                  `json:"authority"`
	RenewedTime      *int64                   `json:"renewed_time"`
	RenewedAuthority *string                  `json:"renewed_authority"`
	RenewBefore      *int64                   `json:"renew_before"`
	Warnings         []string                 `json:"warnings"`
}

type verifyRecordJSON struct {
	*sdpp.WitnessReport
	Resolvers    []string          `json:"resolvers,omitempty"`
	Path         string            `json:"path,omitempty"`
	Status       string            `json:"status"`
	Reason       string            `json:"reason"`
	Domain       *string           `json:"domain"`
	Selector     *string           `json:"selector"`
	Algorithm    *string           `json:"algorithm"`
	Time         *int64            `json:"time"`
	TimeEvidence *timeEvidenceJSON `json:"time_evidence"`
	// History is set by verify --history only: a *recordHistoryJSON, null when unavailable.
	History any `json:"history,omitempty"`
}

type verifyJSON struct {
	File           string                   `json:"file"`
	Binding        string                   `json:"binding"`
	Records        []verifyRecordJSON       `json:"records"`
	KeyLookups     int                      `json:"key_lookups"`
	HTTPSLookups   int                      `json:"https_lookups"`
	Summary        sdpp.VerificationSummary `json:"summary"`
	Verified       bool                     `json:"verified"`
	ExpectedDomain string                   `json:"expected_domain,omitempty"`
	// Histories is set by verify --history only (a *domainHistories).
	Histories any `json:"histories,omitempty"`
	// Registrations is set by verify --registration only (a *domainRegistrations).
	Registrations any `json:"registrations,omitempty"`
}

func recordJSON(r sdpp.Result) verifyRecordJSON {
	out := verifyRecordJSON{WitnessReport: r.WitnessReport, Resolvers: r.Resolvers, Path: r.Path,
		Status: r.Status, Reason: r.Reason, Domain: strPtr(r.Domain), Selector: strPtr(r.Selector),
		Algorithm: strPtr(r.Algorithm), Time: r.Time}
	if e := r.TimeEvidence; e != nil {
		warnings := e.Warnings
		if warnings == nil {
			warnings = []string{}
		}
		out.TimeEvidence = &timeEvidenceJSON{AccuracyMs: e.AccuracyMs, Status: e.Status, Tokens: e.Tokens, TrustedTime: e.TrustedTime,
			Authority: strPtr(e.Authority), RenewedTime: e.RenewedTime, RenewedAuthority: strPtr(e.RenewedAuthority),
			RenewBefore: e.RenewBefore, Warnings: warnings, Proofs: e.Proofs}
	}
	return out
}

func reportJSON(file string, report *sdpp.Report) verifyJSON {
	records := []verifyRecordJSON{}
	for _, r := range report.Records {
		records = append(records, recordJSON(r))
	}
	return verifyJSON{File: file, Binding: report.Binding, Records: records, KeyLookups: report.KeyLookups,
		HTTPSLookups: report.HTTPSLookups, Verified: sdpp.IsVerified(report)}
}

// authorization describes how a Verified record's key was authorized ("" otherwise).
func authorization(r sdpp.Result) string {
	if r.Domain == "" || r.Selector == "" {
		return ""
	}
	owner, err := sdpp.DNSName(r.Domain, r.Selector)
	if err != nil {
		return ""
	}
	switch r.Status {
	case sdpp.StatusVerifiedDNSSEC:
		return "DNSSEC-signed key record at " + owner
	case sdpp.StatusVerifiedDNS, sdpp.StatusVerifiedPublicRecord:
		return "Three independent resolvers agree on " + owner
	case sdpp.StatusVerifiedDNSHTTPS:
		u, _ := sdpp.HTTPSKeyURL(r.Domain, r.Selector)
		return fmt.Sprintf("key record at %s (zone not DNSSEC-signed) and the identical line at %s", owner, u)
	}
	return ""
}

// timeRows describes a record's time evidence as labeled rows.
func timeRows(e *sdpp.TimeEvidence) [][2]string {
	if e == nil {
		return nil
	}
	count := fmt.Sprintf("%d token", e.Tokens)
	if e.Tokens != 1 {
		count += "s"
	}
	var rows [][2]string
	switch e.Status {
	case "absent":
		rows = append(rows, [2]string{"Timestamp", "none (the signing time is only the signer's claim)"})
	case "not checked":
		rows = append(rows, [2]string{"Timestamp", count + ", not checked"})
	case "untrusted":
		rows = append(rows, [2]string{"Timestamp", count + ", none trusted"})
	default:
		rows = append(rows, [2]string{"Timestamp", fmt.Sprintf("%s by %s (trusted)", when(e.TrustedTime), e.Authority)})
	}
	if e.Status == "trusted" {
		accuracy := "unknown"
		if e.AccuracyMs != nil {
			accuracy = fmt.Sprintf("%g ms", *e.AccuracyMs)
		}
		rows = append(rows, [2]string{"Accuracy", accuracy})
	}
	if e.RenewedTime != nil {
		rows = append(rows, [2]string{"Renewed", fmt.Sprintf("%s by %s", when(e.RenewedTime), e.RenewedAuthority)})
	}
	for _, p := range e.Proofs {
		label := "Token"
		if p.Renewal {
			label = "Renewal"
		}
		rows = append(rows, [2]string{fmt.Sprintf("%s %d", label, p.Token),
			fmt.Sprintf("%s by %s; %s", when(&p.Time), p.Authority, trustText(p.TimestampTrust))})
	}
	if e.RenewBefore != nil {
		rows = append(rows, [2]string{"Renew before", when(e.RenewBefore)})
	}
	for _, w := range e.Warnings {
		rows = append(rows, [2]string{"Warning", w})
	}
	return rows
}

// resultRows describes one verification result as labeled rows (the human-readable verify output).
func resultRows(r sdpp.Result) [][2]string {
	rows := [][2]string{{"Result", r.Status}}
	if r.Domain != "" {
		label := "Claimed domain"
		if sdpp.VerifiedStatus(r.Status) {
			label = "Signed by"
		}
		rows = append(rows, [2]string{label, fmt.Sprintf(`%s (selector "%s")`, sdpp.DisplayDomain(r.Domain), r.Selector)})
	}
	if r.Algorithm != "" {
		rows = append(rows, [2]string{"Algorithm", algorithmLabel(r.Algorithm)})
	}
	auth := authorization(r)
	if auth != "" {
		rows = append(rows, [2]string{"Authorized", auth})
	}
	if r.Time != nil {
		rows = append(rows, [2]string{"Signed at", when(r.Time) + " (stated by the signer)"})
	}
	if len(r.Resolvers) > 0 {
		rows = append(rows, [2]string{"Resolvers", strings.Join(r.Resolvers, ", ")})
	}
	rows = append(rows, witnessRows(r.WitnessReport)...)
	rows = append(rows, timeRows(r.TimeEvidence)...)
	if auth == "" && r.Reason != "" {
		rows = append(rows, [2]string{"Details", r.Reason})
	}
	return rows
}

func algorithmsOption(o *strOpt) ([]string, error) {
	if !o.set {
		return nil, nil
	}
	var names []string
	for _, n := range strings.Split(o.v, ",") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	ok := len(names) > 0
	for _, n := range names {
		ok = ok && slices.Contains(sdpp.Algorithms, n)
	}
	if !ok {
		return nil, usageError{"--algorithms takes a comma-separated list of " + strings.Join(sdpp.Algorithms, ", ")}
	}
	return names, nil
}

// verifyRoots returns VerifyOptions.TSARoots: the built-in public roots, a PEM bundle, or nil.
func verifyRoots(noTSA bool, tsaCA, legacy *strOpt) ([]byte, error) {
	if noTSA {
		return nil, nil
	}
	path := ""
	switch {
	case tsaCA.set:
		path = tsaCA.v
	case legacy.set && legacy.v == "none":
		return nil, nil
	case legacy.set && legacy.v != sdpp.PublicRoots:
		path = legacy.v
	default:
		return []byte(builtinTSARoots), nil
	}
	data, err := readLimited(path, maxRootsFile)
	if err != nil {
		return nil, err
	}
	if _, err := sdpp.LoadTSARoots(data); err != nil {
		return nil, fmt.Errorf("%s: %s", path, err)
	}
	return data, nil
}

// signatureSource reads the detached signature to check: --sidecar, else FILE.sdpp when it exists.
func signatureSource(path string, option *strOpt) ([]byte, string, error) {
	if option.set {
		data, err := readHead(option.v, sdpp.MaxSDPPData+1)
		return data, option.v, err
	}
	return sidecarFor(path)
}

func publisherConfirmation(enabled bool, hook func(string, string) ([]byte, error)) func(string, string) ([]byte, error) {
	if !enabled {
		return nil
	}
	if hook != nil {
		return hook
	}
	return sdpp.FetchHTTPSKey
}

// signatureWhere is the first line of the human verify output: where the signatures were found.
// Report.Binding names the detected format even for an unsigned file, so it alone does not mean
// that the file carries an embedded signature.
func signatureWhere(report *sdpp.Report, sidecarPath string) string {
	switch {
	case sidecarPath != "":
		return "signatures in " + sidecarPath
	case len(report.Records) == 0 || report.Records[0].Status == sdpp.StatusUnsigned:
		return "no signature found"
	case fileLevelFailure(report) && (report.Binding == "" || report.Binding == "detached"):
		return "the signature could not be read"
	case fileLevelFailure(report):
		return "the signature embedded in the " + formatName(report.Binding) + " could not be read"
	}
	return "signature embedded in the " + formatName(report.Binding)
}

func (c *cli) verify(args []string) (int, error) {
	fs := c.flags("verify")
	var sidecar, tsaCA, legacyRoots, algorithms strOpt
	resolver := strOpt{v: sdpp.ResolverNames[0]}
	fs.Var(&sidecar, "sidecar", "")
	fs.Var(&resolver, "resolver", "")
	fs.Var(&tsaCA, "tsa-ca", "")
	noTSA := fs.Bool("no-tsa", false, "")
	fs.Var(&legacyRoots, "tsa-roots", "")
	fs.Var(&algorithms, "algorithms", "")
	withHistory := fs.Bool("history", false, "")
	var expectedDomain strOpt
	fs.Var(&expectedDomain, "expected-domain", "")
	anyExpected := fs.Bool("any-expected", false, "")
	confirmPublisher := fs.Bool("confirm-publisher", false, "")
	noWitness := fs.Bool("no-witness", false, "")
	var ids strOpt
	fs.Var(&ids, "witness", "")
	minimum := fs.Int("min-witnesses", 1, "")
	localDNSSEC := fs.Bool("local-dnssec", false, "")
	withRegistration := fs.Bool("registration", false, "")
	asJSON := fs.Bool("json", false, "")
	pos, err := c.parse(fs, args, []string{"FILE"})
	if err != nil {
		return 2, err
	}
	if err := choice("resolver", resolver.v, sdpp.ResolverNames); err != nil {
		return 2, err
	}
	if *noTSA && tsaCA.set {
		return 2, usageError{"--no-tsa cannot be combined with --tsa-ca"}
	}
	if legacyRoots.set && (*noTSA || tsaCA.set) {
		return 2, usageError{"--tsa-roots cannot be combined with --tsa-ca or --no-tsa"}
	}
	if *anyExpected && !expectedDomain.set {
		return 2, usageError{"--any-expected requires --expected-domain"}
	}
	if expectedDomain.set {
		expectedDomain.v, err = sdpp.InputDomain(expectedDomain.v)
		if err != nil {
			return 2, usageError{"invalid --expected-domain"}
		}
	}
	algs, err := algorithmsOption(&algorithms)
	if err != nil {
		return 2, err
	}
	policy, err := witnessPolicy(ids, *noWitness, *minimum)
	if err != nil {
		return 2, err
	}
	path := pos[0]
	data, err := os.ReadFile(path)
	if err != nil {
		return 2, err
	}
	sidecarData, sidecarPath, err := signatureSource(path, &sidecar)
	if err != nil {
		return 2, err
	}
	roots, err := verifyRoots(*noTSA, &tsaCA, &legacyRoots)
	if err != nil {
		return 2, err
	}
	report, err := sdpp.Verify(data, &sdpp.VerifyOptions{Sidecar: sidecarData, Filename: filepath.Base(path), Resolver: resolver.v,
		LocalDNSSEC: *localDNSSEC, TSARoots: roots, Algorithms: algs, LookupProvider: verifyLookupProvider, Witness: policy,
		FetchHTTPSKey: publisherConfirmation(*confirmPublisher, verifyFetchHTTPSKey)})
	if err != nil {
		return 2, err
	}
	matches := true
	for _, record := range report.Records {
		if expectedDomain.set && record.Domain != expectedDomain.v {
			matches = false
		}
	}
	code := 1
	summary := report.Summary(expectedDomain.v)
	if (*anyExpected && summary.ExpectedDomainVerified != nil && *summary.ExpectedDomainVerified) ||
		(!*anyExpected && matches && summary.AllRecordsVerified) {
		code = 0
	}
	// The key histories and the domain registrations are looked up only on
	// request: informational, they never change the results.
	var signals *verifySignals
	if *withHistory || *withRegistration {
		records := signedRecords(data, sidecarData, filepath.Base(path), report.Records)
		signals = lookupSignals(records, *withHistory, *withRegistration, signalFetch{})
	}
	if *asJSON {
		doc := reportJSON(path, report)
		doc.Summary = summary
		doc.Verified = code == 0
		doc.ExpectedDomain = expectedDomain.v
		if signals != nil && signals.histories != nil {
			for i := range doc.Records {
				doc.Records[i].History = signals.histories.recordJSON(signals.records[i])
			}
			doc.Histories = signals.histories
		}
		if signals != nil && signals.registrations != nil {
			doc.Registrations = signals.registrations
		}
		return code, c.printJSON(doc)
	}
	fmt.Fprintf(c.stdout, "%s: %s\n", path, signatureWhere(report, sidecarPath))
	if summary.MixedResults {
		fmt.Fprintln(c.stdout, "Mixed results: check each signature below.")
	}
	if summary.ExpectedDomainPresent != nil && !*summary.ExpectedDomainPresent {
		fmt.Fprintf(c.stdout, "No record from the expected domain: %s\n", expectedDomain.v)
	}
	if summary.Resolver != "" {
		fmt.Fprintf(c.stdout, "DNSSEC validation: %s (DoH: %s)\n", summary.DNSSECValidation, summary.Resolver)
	}
	if *anyExpected {
		fmt.Fprintf(c.stdout, "At least one verified signature for %s: %t\n", expectedDomain.v, code == 0)
	} else if !matches {
		fmt.Fprintf(c.stdout, "Domain mismatch: expected %s\n", expectedDomain.v)
	}
	for i, r := range report.Records {
		fmt.Fprintln(c.stdout)
		if len(report.Records) > 1 {
			fmt.Fprintf(c.stdout, "Signature %d of %d\n", i+1, len(report.Records))
		}
		if summary.States[i] != "Verified" {
			c.row("Summary", summary.States[i])
		}
		rows := append(resultRows(r), plainRows(signals.view(i))...)
		for _, row := range rows {
			c.row(row[0], row[1])
		}
	}
	if note := signals.note(); note != "" {
		fmt.Fprintln(c.stdout)
		fmt.Fprintln(c.stdout, note)
	}
	return code, nil
}

// --- inspect --------------------------------------------------------------------------------------

type inspectRecord struct {
	Algorithm  *string `json:"algorithm"`
	Domain     *string `json:"domain"`
	Selector   *string `json:"selector"`
	Time       *int64  `json:"time"`
	Source     *string `json:"source"`
	Timestamps *int    `json:"timestamps"`
	Valid      bool    `json:"valid"`
	Reason     string  `json:"reason"`
	Record     string  `json:"record"`
}

type inspectResult struct {
	File      string          `json:"file"`
	Format    *string         `json:"format"`
	Signature string          `json:"signature"`
	Sidecar   *string         `json:"sidecar"`
	Records   []inspectRecord `json:"records"`
}

// inspectData describes data's signature records offline: those of sidecar when given, else the
// embedded ones.
func inspectData(data, sidecar []byte, name string) (*inspectResult, error) {
	format := sdpp.DetectFormat(data, name)
	res := &inspectResult{Format: strPtr(format), Signature: "none", Records: []inspectRecord{}}
	var payload []byte
	if sidecar != nil {
		payload, res.Signature = sidecar, "detached"
	} else if format != "" {
		found, err := sdpp.ExtractEmbedded(data, name)
		if err != nil {
			return nil, err
		}
		if found != nil && found.Payload != nil {
			payload, res.Signature = found.Payload, "embedded"
		}
	}
	if payload == nil {
		return res, nil
	}
	lines, err := sdpp.ParseSidecar(payload)
	if err != nil {
		return nil, err
	}
	offline, err := sdpp.VerifyOffline(data, sidecar, name)
	if err != nil {
		return nil, err
	}
	for i, line := range lines {
		if i >= len(offline) {
			break
		}
		check := offline[i]
		entry := inspectRecord{Algorithm: strPtr(check.Algorithm), Domain: strPtr(check.Domain),
			Selector: strPtr(check.Selector), Time: check.Time, Valid: check.Valid, Reason: check.Reason, Record: line}
		if rec, err := sdpp.ParseRecord(line); err == nil {
			n := len(rec.TimestampTokens)
			entry.Source, entry.Timestamps = strPtr(rec.Source), &n
		}
		res.Records = append(res.Records, entry)
	}
	return res, nil
}

func (c *cli) inspect(args []string) (int, error) {
	fs := c.flags("inspect")
	var sidecar strOpt
	fs.Var(&sidecar, "sidecar", "")
	asJSON := fs.Bool("json", false, "")
	pos, err := c.parse(fs, args, []string{"FILE"})
	if err != nil {
		return 2, err
	}
	path := pos[0]
	data, err := os.ReadFile(path)
	if err != nil {
		return 2, err
	}
	sidecarData, sidecarPath, err := signatureSource(path, &sidecar)
	if err != nil {
		return 2, err
	}
	res, err := inspectData(data, sidecarData, filepath.Base(path))
	if err != nil {
		return 2, err
	}
	res.File, res.Sidecar = path, strPtr(sidecarPath)
	if *asJSON {
		return 0, c.printJSON(res)
	}
	fmt.Fprintln(c.stdout, path)
	if res.Format != nil {
		c.row("Format", fmt.Sprintf("%s (%s)", formatName(*res.Format), *res.Format))
	} else {
		c.row("Format", "not an embeddable format (.sdpp signatures only)")
	}
	count := fmt.Sprintf("%d record", len(res.Records))
	if len(res.Records) != 1 {
		count += "s"
	}
	switch res.Signature {
	case "none":
		c.row("Signature", "none found")
	case "embedded":
		c.row("Signature", "embedded, "+count)
	default:
		c.row("Signature", sidecarPath+", "+count)
	}
	for i, e := range res.Records {
		fmt.Fprintln(c.stdout)
		fmt.Fprintf(c.stdout, "Record %d\n", i+1)
		if e.Algorithm != nil {
			c.row("Algorithm", algorithmLabel(*e.Algorithm))
		}
		if e.Domain != nil {
			c.row("Domain", *e.Domain)
			c.row("Selector", deref(e.Selector))
		}
		if e.Time != nil {
			c.row("Signed at", when(e.Time)+" (stated by the signer)")
		}
		if e.Source != nil {
			c.row("Source", *e.Source)
		}
		if e.Timestamps != nil {
			c.row("Timestamps", strconv.Itoa(*e.Timestamps))
		}
		state := "intact"
		if !e.Valid {
			state = "NOT VALID"
		}
		c.row("Signature", fmt.Sprintf(`%s: %s (offline check; "sdpp verify" checks the domain)`, state, e.Reason))
	}
	return 0, nil
}

// --- check-domain ---------------------------------------------------------------------------------

func (c *cli) checkDomain(args []string) (int, error) {
	fs := c.flags("check-domain")
	resolver := strOpt{v: sdpp.ResolverNames[0]}
	fs.Var(&resolver, "resolver", "")
	noWitness := fs.Bool("no-witness", false, "")
	asJSON := fs.Bool("json", false, "")
	pos, err := c.parse(fs, args, []string{"DOMAIN", "SELECTOR"})
	if err != nil {
		return 2, err
	}
	if err := choice("resolver", resolver.v, sdpp.ResolverNames); err != nil {
		return 2, err
	}
	opts := domainCheckOptions{NoWitness: *noWitness}
	r, err := checkDomain(normalizeDomain(pos[0]), strings.ToLower(strings.TrimSpace(pos[1])), resolver.v, opts, nil, nil, signalFetch{})
	if err != nil {
		return 2, err
	}
	code := 1
	if r.Ready {
		code = 0
	}
	if *asJSON {
		return code, c.printJSON(r)
	}
	writeCheckDomain(c.stdout, r)
	return code, nil
}

// --- strip / timestamps ---------------------------------------------------------------------------

func (c *cli) strip(args []string) (int, error) {
	fs := c.flags("strip")
	var out strOpt
	fs.Var(&out, "out", "")
	pos, err := c.parse(fs, args, []string{"FILE"}, "out")
	if err != nil {
		return 2, err
	}
	if err := refuseExisting(out.v); err != nil {
		return 2, err
	}
	data, err := os.ReadFile(pos[0])
	if err != nil {
		return 2, err
	}
	content, err := sdpp.StripEmbedded(data, filepath.Base(pos[0]))
	if err != nil {
		return 2, err
	}
	if err := writeNew(out.v, content, 0o666); err != nil {
		return 2, err
	}
	fmt.Fprintln(c.stdout, out.v)
	return 0, nil
}

type timestampJSON struct {
	Path      string     `json:"path"`
	Record    any        `json:"record"`
	Renew     bool       `json:"renew"`
	Timestamp *stampJSON `json:"timestamp"`
}

func (c *cli) preserve(args []string) (int, error) {
	fs := c.flags("preserve")
	var out, sidecar, tsa, tsaCA, second strOpt
	fs.Var(&sidecar, "sidecar", "")
	fs.Var(&out, "out", "")
	fs.Var(&second, "second-tsa", "")
	fs.Var(&tsa, "tsa", "")
	fs.Var(&tsaCA, "tsa-ca", "")
	record := fs.String("record", sdpp.LastRecord, "")
	confirm := fs.Bool("confirm", false, "")
	asJSON := fs.Bool("json", false, "")
	pos, err := c.parse(fs, args, []string{"FILE"})
	if err != nil {
		return 2, err
	}
	rec, err := recordOption(*record)
	if err != nil {
		return 2, err
	}
	client, err := c.stampClient(false, false, false, &tsa, &tsaCA, &second)
	if err != nil {
		return 2, err
	}
	roots, err := tsaRoots(&tsaCA)
	if err != nil {
		return 2, err
	}
	path := pos[0]
	data, err := os.ReadFile(path)
	if err != nil {
		return 2, err
	}
	sig, target, err := signatureSource(path, &sidecar)
	if err != nil {
		return 2, err
	}
	if out.set {
		target = out.v
	} else if sig == nil {
		ext := filepath.Ext(path)
		target = strings.TrimSuffix(path, ext) + "-preserved" + ext
	}
	if out.set || sig == nil {
		if err := refuseExisting(target); err != nil {
			return 2, err
		}
	}
	if !*confirm {
		if f, ok := c.stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			fmt.Fprint(c.stderr, "Send the selector to Cloudflare and a hash and nonce to the selected timestamp services? Each sees your IP. [y/N] ")
			answer, err := bufio.NewReader(f).ReadString('\n')
			*confirm = err == nil && strings.EqualFold(strings.TrimSpace(answer), "y")
		}
		if !*confirm {
			return 2, errors.New("Preservation requires consent (--confirm); no requests made")
		}
	}
	output, stamped, err := recipientStamp(data, sig, filepath.Base(path), rec, false, client, roots)
	if err != nil {
		return 2, err
	}
	if sig != nil && !out.set {
		err = replaceFile(target, output)
	} else {
		err = writeNew(target, output, 0o600)
	}
	if err != nil {
		return 2, err
	}
	return c.stampReport(target, rec, false, stamped, *asJSON)
}

func (c *cli) timestamp(args []string) (int, error) {
	fs := c.flags("timestamp")
	var out, tsa, tsaCA, second strOpt
	record := strOpt{v: sdpp.LastRecord}
	fs.Var(&out, "out", "")
	inPlace := fs.Bool("in-place", false, "")
	renew := fs.Bool("renew", false, "")
	noDNS := fs.Bool("no-dns-evidence", false, "")
	fs.Var(&second, "second-tsa", "")
	fs.Var(&record, "record", "")
	fs.Var(&tsa, "tsa", "")
	fs.Var(&tsaCA, "tsa-ca", "")
	asJSON := fs.Bool("json", false, "")
	pos, err := c.parse(fs, args, []string{"FILE"})
	if err != nil {
		return 2, err
	}
	if (out.v != "") == *inPlace {
		return 2, usageError{"give exactly one of --out FILE or --in-place"}
	}
	client, err := c.stampClient(false, *noDNS, *renew, &tsa, &tsaCA, &second)
	if err != nil {
		return 2, err
	}
	rec, err := recordOption(record.v)
	if err != nil {
		return 2, err
	}
	path := pos[0]
	if out.v != "" {
		if err := refuseExisting(out.v); err != nil {
			return 2, err
		}
	}
	data, err := readTarget(path)
	if err != nil {
		return 2, err
	}
	roots, err := tsaRoots(&tsaCA)
	if err != nil {
		return 2, err
	}
	output, stamped, err := stamp(data, filepath.Base(path), client, roots, rec, *renew)
	if err != nil {
		var te *tsaError
		if errors.As(err, &te) {
			return 2, fmt.Errorf("no timestamp was added; %s is unchanged: %s", path, err)
		}
		return 2, err
	}
	if stamped.Warning != "" {
		c.warn(stamped.Warning)
	}
	target := path
	if out.v != "" {
		target = out.v
		err = writeNew(target, output, 0o666)
	} else {
		err = replaceFile(target, output)
	}
	if err != nil {
		return 2, err
	}
	return c.stampReport(target, rec, *renew, stamped, *asJSON)
}

func (c *cli) stampReport(target, rec string, renew bool, stamped *stampResult, asJSON bool) (int, error) {
	if asJSON {
		var recordValue any = rec
		if n, err := strconv.Atoi(rec); err == nil {
			recordValue = n
		}
		return 0, c.printJSON(timestampJSON{target, recordValue, renew, stamped.json()})
	}
	fmt.Fprintln(c.stdout, target)
	label := "Timestamp"
	if renew {
		label = "Renewal"
	}
	c.row(label, stamped.text())
	before := stamped.Proof.NotAfter
	if stamped.Second != nil {
		before = min(before, stamped.Second.Proof.NotAfter)
	}
	c.row("Renew before", formatTime(before))
	return 0, nil
}

func (c *cli) timestampRequest(args []string) (int, error) {
	fs := c.flags("timestamp-request")
	var out strOpt
	record := strOpt{v: "1"}
	fs.Var(&out, "out", "")
	fs.Var(&record, "record", "")
	renew := fs.Bool("renew", false, "")
	pos, err := c.parse(fs, args, []string{"FILE"}, "out")
	if err != nil {
		return 2, err
	}
	rec, err := recordOption(record.v)
	if err != nil {
		return 2, err
	}
	if err := refuseExisting(out.v); err != nil {
		return 2, err
	}
	data, err := readTarget(pos[0])
	if err != nil {
		return 2, err
	}
	request, err := sdpp.TimestampRequest(data, &sdpp.TimestampOptions{Record: rec, Filename: filepath.Base(pos[0]), Renew: *renew})
	if err != nil {
		return 2, err
	}
	if err := writeNew(out.v, request, 0o666); err != nil {
		return 2, err
	}
	fmt.Fprintln(c.stdout, out.v)
	return 0, nil
}

func (c *cli) timestampAttach(args []string) (int, error) {
	fs := c.flags("timestamp-attach")
	var request, response, out, tsaCA strOpt
	record := strOpt{v: "1"}
	fs.Var(&request, "request", "")
	fs.Var(&response, "response", "")
	fs.Var(&out, "out", "")
	fs.Var(&record, "record", "")
	fs.Var(&tsaCA, "tsa-ca", "")
	pos, err := c.parse(fs, args, []string{"FILE"}, "request", "response", "out")
	if err != nil {
		return 2, err
	}
	rec, err := recordOption(record.v)
	if err != nil {
		return 2, err
	}
	if err := refuseExisting(out.v); err != nil {
		return 2, err
	}
	req, err := readLimited(request.v, sdpp.MaxRecordLine)
	if err != nil {
		return 2, err
	}
	resp, err := readLimited(response.v, sdpp.MaxRecordLine)
	if err != nil {
		return 2, err
	}
	data, err := readTarget(pos[0])
	if err != nil {
		return 2, err
	}
	roots, err := tsaRoots(&tsaCA)
	if err != nil {
		return 2, err
	}
	name := filepath.Base(pos[0])
	// The library does not tell a renewal request from a first one; compare the request's imprint.
	renew := isRenewalRequest(data, name, rec, req)
	output, err := sdpp.TimestampAttach(data, req, resp, roots.certs, &sdpp.TimestampOptions{Record: rec, Filename: name, Renew: renew})
	if err != nil {
		return 2, err
	}
	if err := writeNew(out.v, output, 0o666); err != nil {
		return 2, err
	}
	fmt.Fprintln(c.stdout, out.v)
	return 0, nil
}
