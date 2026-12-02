package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	sdpp "github.com/jlavista/SDPP/libraries/go"
	"golang.org/x/term"
)

// usageError marks command-line usage problems (exit code 2, like argparse).
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

type cli struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	// readSecret, when set, replaces the terminal passphrase prompt (tests).
	readSecret func(prompt string) (string, error)
}

const mainUsage = `sdpp %s - Simple Domain Provenance Protocol (https://sdpp.net)

Usage:
  sdpp                      Start the desktop app in its own window (same as "sdpp app")
  sdpp <command> [options]

Commands:
  app                Start the desktop app (its own window; --browser for a browser tab)
  keygen             Create an encrypted private key and print its DNS TXT record
  sign               Sign one file (signature inside the file with --embed, else a .sdpp file)
  sign-folder        Sign every file in a folder that lacks a current signature
  verify             Verify a file's signatures (DNS-over-HTTPS, DNSSEC, HTTPS key, timestamps)
  inspect            Show a file's format and signature records without network access
  strip              Write the exact signed original without its embedded signature
  timestamp          Add a trusted RFC 3161 timestamp (request + fetch + attach)
  timestamp-request  Write an offline RFC 3161 request for a signature
  timestamp-attach   Validate a TSA response and attach its token
  version            Print the version
  help               Show help for a command: sdpp help <command>

Exit codes: verify returns 0 when every signature is verified and 1 otherwise; errors return 2.
`

var commandHelp = map[string]string{
	"app": `Usage: sdpp app [--browser | --no-browser] [--port N]

Starts the desktop app in its own window. The window shows a private page served only to
this computer (127.0.0.1): WebView2 on Windows, WebKit on macOS, and a Chrome, Chromium or
Edge app window on Linux. When no window can be opened, the default browser is used.

  --browser      open the app in your default browser instead of its own window
  --no-browser   only print the private address (open it yourself)

Close the window, click Quit in the app, or press Ctrl+C to stop it.`,
	"keygen": `Usage: sdpp keygen --key FILE --domain DOMAIN --selector NAME [--https-out FILE] [--passphrase-env NAME] [--json]

Creates a new Ed25519 private key encrypted with a passphrase (asked twice, or read from the
environment variable NAME), writes it to FILE (never overwrites) and prints the DNS TXT record to
publish at <selector>._sdpp.<domain>. --https-out also writes the HTTPS key file to serve at
https://<domain>/.well-known/sdpp/<selector>.txt.`,
	"sign": `Usage: sdpp sign FILE --key KEY --domain DOMAIN --selector NAME [--embed] [--out FILE]
                 [--source URL] [--passphrase-env NAME] [--timestamp URL] [--tsa-roots public|PATH] [--json]

Signs FILE without network access. By default writes a detached signature FILE.sdpp. With --embed
the signature goes inside the file (PDF, Office, images, audio/video, HTML/JS/CSS/JSON) and the
signed copy is written to NAME-signed.EXT; other types fall back to FILE.sdpp. --timestamp URL
also adds a trusted RFC 3161 timestamp from that authority (e.g. ` + DefaultTSA + `),
the only network call. The passphrase is asked for when the key is encrypted (or read from
--passphrase-env).`,
	"sign-folder": `Usage: sdpp sign-folder FOLDER --key KEY --domain DOMAIN --selector NAME [--embed] [--passphrase-env NAME]

Signs every file in FOLDER (recursively) that lacks a current signature from DOMAIN/NAME. With
--embed, supported formats are signed in place and other files get a .sdpp sidecar.`,
	"verify": `Usage: sdpp verify FILE [--sidecar FILE.sdpp] [--resolver cloudflare|google|quad9]
                   [--tsa-roots public|none|PATH] [--json]

Verifies FILE's signatures: the embedded one, or the detached FILE.sdpp (or --sidecar). Keys are
discovered with DNS-over-HTTPS (DNSSEC) and, for unsigned zones, the publisher HTTPS key file.
Timestamps are checked against the built-in public TSA roots unless --tsa-roots says otherwise.
Exit code 0 when every signature is verified, 1 otherwise.`,
	"inspect": `Usage: sdpp inspect FILE [--sidecar FILE.sdpp] [--json]

Shows the detected format and every signature record, with an offline check of each signature
against its enclosed key (no DNS lookups: this does not prove who signed).`,
	"strip": `Usage: sdpp strip FILE --out FILE

Writes the exact signed original: FILE without its embedded SDPP signature (never overwrites).`,
	"timestamp": `Usage: sdpp timestamp FILE (--out FILE | --in-place) [--tsa URL] [--record N|last] [--tsa-roots public|PATH]

Adds a trusted RFC 3161 timestamp to a signature in one step. FILE is a .sdpp sidecar or a file
with an embedded signature. The default authority is ` + DefaultTSA + `
and the default record is the last one.`,
	"timestamp-request": `Usage: sdpp timestamp-request FILE --out REQUEST.tsq [--record N|last]

Writes an RFC 3161 request over the selected signature (default record 1) for offline use.`,
	"timestamp-attach": `Usage: sdpp timestamp-attach FILE --request REQUEST.tsq --response RESPONSE.tsr --out FILE
                           [--record N|last] [--tsa-roots public|PATH]

Validates the TSA response against the request and trusted roots (default: the public roots) and
appends its token to the selected record.`,
	"version": "Usage: sdpp version",
}

// printUsage prints the main help, without the app lines in command-line-only builds.
func (c *cli) printUsage() {
	text := fmt.Sprintf(mainUsage, version)
	if !guiAvailable {
		var keep []string
		for _, line := range strings.Split(text, "\n") {
			if !strings.Contains(line, "desktop app") {
				keep = append(keep, line)
			}
		}
		text = strings.Join(keep, "\n")
	}
	fmt.Fprint(c.stdout, text)
}

func (c *cli) dispatch(cmd string, args []string) int {
	var err error
	switch cmd {
	case "app", "gui":
		return c.app(args)
	case "version", "--version", "-version", "-v":
		fmt.Fprintf(c.stdout, "sdpp %s (SDPP library %s)\n", version, sdpp.Version)
		return 0
	case "help", "--help", "-help", "-h":
		if len(args) > 0 {
			if h, ok := commandHelp[args[0]]; ok {
				fmt.Fprintln(c.stdout, h)
				return 0
			}
		}
		c.printUsage()
		return 0
	case "keygen":
		err = c.keygen(args)
	case "sign":
		err = c.sign(args)
	case "sign-folder":
		err = c.signFolder(args)
	case "verify":
		var code int
		code, err = c.verify(args)
		if err == nil {
			return code
		}
	case "inspect":
		err = c.inspect(args)
	case "strip":
		err = c.strip(args)
	case "timestamp":
		err = c.timestamp(args)
	case "timestamp-request":
		err = c.timestampRequest(args)
	case "timestamp-attach":
		err = c.timestampAttach(args)
	default:
		fmt.Fprintf(c.stderr, "sdpp: unknown command %q\n\n", cmd)
		fmt.Fprintf(c.stderr, mainUsage, version)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(c.stderr, "sdpp: %s\n", strings.TrimPrefix(err.Error(), "sdpp: "))
		var u usageError
		if errors.As(err, &u) {
			if h, ok := commandHelp[cmd]; ok {
				fmt.Fprintf(c.stderr, "\n%s\n", h)
			}
		}
		return 2
	}
	return 0
}

func (c *cli) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// parse parses flags interspersed with positional arguments (like argparse) and checks the count.
func (c *cli) parse(fs *flag.FlagSet, args []string, positional ...string) ([]string, error) {
	var pos []string
	var rest []string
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
				fmt.Fprintln(c.stdout, commandHelp[fs.Name()])
				return nil, err
			}
			return nil, usageError{err.Error()}
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	pos = append(pos, rest...)
	if len(pos) != len(positional) {
		if len(pos) < len(positional) {
			return nil, usageError{"missing " + strings.Join(positional[len(pos):], " ")}
		}
		return nil, usageError{"unexpected argument " + pos[len(positional)]}
	}
	return pos, nil
}

func required(values map[string]string) error {
	for _, name := range []string{"key", "domain", "selector", "out", "request", "response"} {
		if v, ok := values[name]; ok && v == "" {
			return usageError{"the following option is required: --" + name}
		}
	}
	return nil
}

func (c *cli) secret(prompt string) (string, error) {
	if c.readSecret != nil {
		return c.readSecret(prompt)
	}
	if f, ok := c.stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(c.stderr, prompt)
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(c.stderr)
		return string(b), err
	}
	line, err := bufio.NewReader(c.stdin).ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		return "", errors.New("no passphrase given (use --passphrase-env NAME when not running in a terminal)")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (c *cli) passphrase(env, prompt string) (string, error) {
	if env != "" {
		v := os.Getenv(env)
		if v == "" {
			return "", fmt.Errorf("Environment variable %s is not set or empty", env)
		}
		return v, nil
	}
	return c.secret(prompt)
}

func (c *cli) loadKey(path, passEnv string) (ed25519.PrivateKey, error) {
	data, err := readLimited(path, maxKeyFile)
	if err != nil {
		return nil, err
	}
	if !isEncryptedKey(data) {
		return sdpp.LoadPrivateKey(data, nil)
	}
	pass, err := c.passphrase(passEnv, "Key passphrase: ")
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

func rootsFlag(value string) ([]byte, error) {
	switch value {
	case "", "public":
		return []byte(sdpp.PublicRoots), nil
	case "none":
		return nil, nil
	}
	return readLimited(value, 4<<20)
}

// --- keygen ---

func (c *cli) keygen(args []string) error {
	fs := c.flags("keygen")
	keyPath := fs.String("key", "", "")
	domain := fs.String("domain", "", "")
	selector := fs.String("selector", "", "")
	httpsOut := fs.String("https-out", "", "")
	passEnv := fs.String("passphrase-env", "", "")
	asJSON := fs.Bool("json", false, "")
	if _, err := c.parse(fs, args); err != nil {
		return err
	}
	if err := required(map[string]string{"key": *keyPath, "domain": *domain, "selector": *selector}); err != nil {
		return err
	}
	name, err := sdpp.DNSName(*domain, *selector)
	if err != nil {
		return err
	}
	if *httpsOut != "" {
		a, _ := filepath.Abs(*httpsOut)
		b, _ := filepath.Abs(*keyPath)
		if _, err := os.Lstat(*httpsOut); err == nil || a == b {
			return errors.New("--https-out must be a new file distinct from the private key")
		}
	}
	if _, err := os.Lstat(*keyPath); err == nil {
		return fmt.Errorf("%s already exists; refusing to overwrite it", *keyPath)
	}
	var pass string
	if *passEnv != "" {
		if pass, err = c.passphrase(*passEnv, ""); err != nil {
			return err
		}
	} else {
		if pass, err = c.secret("New key passphrase: "); err != nil {
			return err
		}
		confirm, err := c.secret("Confirm key passphrase: ")
		if err != nil {
			return err
		}
		if pass == "" || pass != confirm {
			return errors.New("Passphrases must be nonempty and match")
		}
	}
	key, err := sdpp.GenerateKey()
	if err != nil {
		return err
	}
	pem, err := sdpp.ExportPrivateKey(key, []byte(pass))
	if err != nil {
		return err
	}
	if err := writeNew(*keyPath, []byte(pem), 0o600); err != nil {
		return err
	}
	pub := sdpp.PublicKey(key)
	txt, _ := sdpp.DNSTxtRecord(pub)
	body, _ := sdpp.HTTPSKeyFile(pub)
	url, _ := sdpp.HTTPSKeyURL(*domain, *selector)
	if *httpsOut != "" {
		if err := writeNew(*httpsOut, []byte(body), 0o644); err != nil {
			return err
		}
	}
	if *asJSON {
		return c.printJSON(map[string]any{
			"key": *keyPath, "dns_name": name, "dns_txt": txt, "https_url": url,
			"https_body": body, "public_key": base64.StdEncoding.EncodeToString(pub),
		})
	}
	fmt.Fprintf(c.stdout, "%s. IN TXT \"%s\"\n", name, txt)
	fmt.Fprintf(c.stderr, "Saved the encrypted private key to %s (keep it secret).\n", *keyPath)
	fmt.Fprintf(c.stderr, "Publish the TXT record above, or for a domain without DNSSEC also serve %s with:\n  %s", url, body)
	return nil
}

// --- sign ---

func (c *cli) sign(args []string) error {
	fs := c.flags("sign")
	keyPath := fs.String("key", "", "")
	domain := fs.String("domain", "", "")
	selector := fs.String("selector", "", "")
	embed := fs.Bool("embed", false, "")
	out := fs.String("out", "", "")
	source := fs.String("source", "", "")
	passEnv := fs.String("passphrase-env", "", "")
	tsa := fs.String("timestamp", "", "")
	tsaRoots := fs.String("tsa-roots", "public", "")
	asJSON := fs.Bool("json", false, "")
	pos, err := c.parse(fs, args, "FILE")
	if err != nil {
		return err
	}
	if err := required(map[string]string{"key": *keyPath, "domain": *domain, "selector": *selector}); err != nil {
		return err
	}
	file := pos[0]
	if *out != "" {
		if _, err := os.Lstat(*out); err == nil {
			return fmt.Errorf("%s already exists; refusing to overwrite it", *out)
		}
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	key, err := c.loadKey(*keyPath, *passEnv)
	if err != nil {
		return err
	}
	name := filepath.Base(file)
	opts := &sdpp.SignOptions{Source: *source, Filename: name}
	var target string
	var output []byte
	mode := "detached"
	format := ""
	if *embed {
		res, err := sdpp.SignFile(data, *domain, *selector, key, opts)
		if err != nil {
			return err
		}
		mode, format = res.Mode, res.Format
		if res.Mode == "embedded" {
			output = res.File
			target = filepath.Join(filepath.Dir(file), signedName(name))
		} else {
			output = res.Sidecar
			fmt.Fprintf(c.stderr, "note: %s cannot carry an embedded signature; writing a .sdpp sidecar instead\n", name)
		}
	} else {
		if output, err = sdpp.SignDetached(data, *domain, *selector, key, opts); err != nil {
			return err
		}
	}
	if target == "" {
		target = file + ".sdpp"
	}
	if *out != "" {
		target = *out
	}
	var proof *sdpp.TimestampProof
	if *tsa != "" {
		roots, err := rootsFlag(*tsaRoots)
		if err != nil {
			return err
		}
		tsName := name
		if mode == "detached" {
			tsName = name + ".sdpp"
		}
		if output, proof, err = addTimestamp(output, tsName, *tsa, roots); err != nil {
			return fmt.Errorf("could not add the timestamp (nothing was written): %w", err)
		}
	}
	if err := writeNew(target, output, 0o666); err != nil {
		return err
	}
	if *asJSON {
		res := map[string]any{"mode": mode, "format": format, "path": target}
		if proof != nil {
			res["timestamp"] = map[string]any{"time": proof.Time, "authority": proof.Authority}
		}
		return c.printJSON(res)
	}
	fmt.Fprintln(c.stdout, target)
	if proof != nil {
		fmt.Fprintf(c.stderr, "Timestamped %s by %s\n", formatTime(proof.Time), proof.Authority)
	}
	return nil
}

func (c *cli) signFolder(args []string) error {
	fs := c.flags("sign-folder")
	keyPath := fs.String("key", "", "")
	domain := fs.String("domain", "", "")
	selector := fs.String("selector", "", "")
	embed := fs.Bool("embed", false, "")
	passEnv := fs.String("passphrase-env", "", "")
	pos, err := c.parse(fs, args, "FOLDER")
	if err != nil {
		return err
	}
	if err := required(map[string]string{"key": *keyPath, "domain": *domain, "selector": *selector}); err != nil {
		return err
	}
	if st, err := os.Stat(pos[0]); err != nil || !st.IsDir() {
		return fmt.Errorf("%s is not a folder", pos[0])
	}
	key, err := c.loadKey(*keyPath, *passEnv)
	if err != nil {
		return err
	}
	written, err := sdpp.SignFolder(pos[0], *domain, *selector, key, &sdpp.SignFolderOptions{
		Detached: !*embed,
		Warn:     func(m string) { fmt.Fprintln(c.stderr, "warning: "+m) },
	})
	for _, p := range written {
		fmt.Fprintln(c.stdout, p)
	}
	return err
}

// --- verify / inspect ---

type verifyJSON struct {
	Resolver     string        `json:"resolver"`
	Binding      string        `json:"binding"`
	Records      []sdpp.Result `json:"records"`
	KeyLookups   int           `json:"key_lookups"`
	HTTPSLookups int           `json:"https_lookups"`
}

func (c *cli) verify(args []string) (int, error) {
	fs := c.flags("verify")
	sidecarPath := fs.String("sidecar", "", "")
	resolver := fs.String("resolver", "cloudflare", "")
	tsaRoots := fs.String("tsa-roots", "public", "")
	tsaCA := fs.String("tsa-ca", "", "")
	asJSON := fs.Bool("json", false, "")
	pos, err := c.parse(fs, args, "FILE")
	if err != nil {
		return 2, err
	}
	if _, ok := sdpp.Resolvers[*resolver]; !ok {
		return 2, usageError{fmt.Sprintf("--resolver must be one of %s", strings.Join(sdpp.ResolverNames, ", "))}
	}
	file := pos[0]
	data, err := os.ReadFile(file)
	if err != nil {
		return 2, err
	}
	var sidecar []byte
	if *sidecarPath != "" {
		if sidecar, err = readLimited(*sidecarPath, sdpp.MaxSidecar); err != nil {
			return 2, err
		}
	} else if sidecar, _, err = sidecarFor(file); err != nil {
		return 2, err
	}
	if *tsaCA != "" {
		*tsaRoots = *tsaCA
	}
	roots, err := rootsFlag(*tsaRoots)
	if err != nil {
		return 2, err
	}
	report, err := sdpp.Verify(data, &sdpp.VerifyOptions{Sidecar: sidecar, Filename: filepath.Base(file), Resolver: *resolver, TSARoots: roots})
	if err != nil {
		return 2, err
	}
	code := 1
	if sdpp.IsVerified(report) {
		code = 0
	}
	if *asJSON {
		return code, c.printJSON(verifyJSON{*resolver, report.Binding, report.Records, report.KeyLookups, report.HTTPSLookups})
	}
	where := "embedded signature"
	if sidecar != nil {
		where = "detached .sdpp signature"
	}
	fmt.Fprintf(c.stdout, "%s (%s)\n", file, where)
	for i, r := range report.Records {
		if len(report.Records) > 1 {
			fmt.Fprintf(c.stdout, "\nSignature %d of %d\n", i+1, len(report.Records))
		}
		fmt.Fprintf(c.stdout, "  %-11s %s\n", "Result", r.Status)
		if r.Domain != "" {
			fmt.Fprintf(c.stdout, "  %-11s %s (key %q)\n", "Signed by", r.Domain, r.Selector)
		}
		if r.Time != nil {
			fmt.Fprintf(c.stdout, "  %-11s %s (stated by the signer)\n", "Signed at", formatTime(*r.Time))
		}
		if te := r.TimeEvidence; te != nil && te.Status != "absent" {
			line := te.Status
			if te.TrustedTime != nil {
				line = fmt.Sprintf("%s, %s by %s", formatTime(*te.TrustedTime), te.Status, te.Authority)
			}
			fmt.Fprintf(c.stdout, "  %-11s %s\n", "Timestamp", line)
		}
		if r.Reason != "" {
			fmt.Fprintf(c.stdout, "  %-11s %s\n", "Details", r.Reason)
		}
	}
	return code, nil
}

type inspectRecord struct {
	Domain     string `json:"domain,omitempty"`
	Selector   string `json:"selector,omitempty"`
	Time       *int64 `json:"time"`
	PublicKey  string `json:"public_key,omitempty"`
	Source     string `json:"source,omitempty"`
	Timestamps int    `json:"timestamps"`
	Valid      bool   `json:"signature_valid"`
	Reason     string `json:"reason"`
	Record     string `json:"record"`
}

type inspectResult struct {
	File     string          `json:"file"`
	Format   string          `json:"format"`
	Location string          `json:"signature"`
	Records  []inspectRecord `json:"records"`
}

func inspectData(data, sidecar []byte, name string) (*inspectResult, error) {
	res := &inspectResult{File: name, Format: sdpp.DetectFormat(data, name), Location: "none", Records: []inspectRecord{}}
	var payload []byte
	if sidecar != nil {
		res.Location, payload = "detached", sidecar
	} else if res.Format != "" {
		found, err := sdpp.ExtractEmbedded(data, name)
		if err != nil {
			return nil, err
		}
		if found != nil && found.Payload != nil {
			res.Location, payload = "embedded", found.Payload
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
		ir := inspectRecord{Record: line}
		if rec, err := sdpp.ParseRecord(line); err == nil {
			t := rec.Time
			ir.Domain, ir.Selector, ir.Time, ir.Source = rec.Domain, rec.Selector, &t, rec.Source
			ir.PublicKey = base64.StdEncoding.EncodeToString(rec.PublicKey)
			ir.Timestamps = len(rec.TimestampTokens)
		}
		if i < len(offline) {
			ir.Valid, ir.Reason = offline[i].Valid, offline[i].Reason
		}
		res.Records = append(res.Records, ir)
	}
	return res, nil
}

func (c *cli) inspect(args []string) error {
	fs := c.flags("inspect")
	sidecarPath := fs.String("sidecar", "", "")
	asJSON := fs.Bool("json", false, "")
	pos, err := c.parse(fs, args, "FILE")
	if err != nil {
		return err
	}
	data, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	var sidecar []byte
	if *sidecarPath != "" {
		sidecar, err = readLimited(*sidecarPath, sdpp.MaxSidecar)
	} else {
		sidecar, _, err = sidecarFor(pos[0])
	}
	if err != nil {
		return err
	}
	res, err := inspectData(data, sidecar, filepath.Base(pos[0]))
	if err != nil {
		return err
	}
	res.File = pos[0]
	if *asJSON {
		return c.printJSON(res)
	}
	format := "not an embeddable format (detached .sdpp signatures only)"
	if res.Format != "" {
		format = formatLabel(res.Format) + " (" + res.Format + ")"
	}
	fmt.Fprintf(c.stdout, "%s\n  %-11s %s\n", res.File, "Format", format)
	switch res.Location {
	case "none":
		fmt.Fprintf(c.stdout, "  %-11s none found\n", "Signature")
		return nil
	case "embedded":
		fmt.Fprintf(c.stdout, "  %-11s inside the file, %d record(s)\n", "Signature", len(res.Records))
	default:
		fmt.Fprintf(c.stdout, "  %-11s detached .sdpp file, %d record(s)\n", "Signature", len(res.Records))
	}
	for i, r := range res.Records {
		fmt.Fprintf(c.stdout, "\nRecord %d\n", i+1)
		if r.Domain != "" {
			fmt.Fprintf(c.stdout, "  %-11s %s\n  %-11s %s\n  %-11s %s\n  %-11s %s\n", "Domain", r.Domain, "Selector", r.Selector,
				"Signed at", formatTime(*r.Time), "Public key", r.PublicKey)
			if r.Source != "" {
				fmt.Fprintf(c.stdout, "  %-11s %s\n", "Source", r.Source)
			}
			fmt.Fprintf(c.stdout, "  %-11s %d\n", "Timestamps", r.Timestamps)
		}
		state := "INVALID"
		if r.Valid {
			state = "intact"
		}
		fmt.Fprintf(c.stdout, "  %-11s %s: %s (offline check; run \"sdpp verify\" to confirm the domain)\n", "Signature", state, r.Reason)
	}
	return nil
}

// --- strip / timestamps ---

func (c *cli) strip(args []string) error {
	fs := c.flags("strip")
	out := fs.String("out", "", "")
	pos, err := c.parse(fs, args, "FILE")
	if err != nil {
		return err
	}
	if err := required(map[string]string{"out": *out}); err != nil {
		return err
	}
	data, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	content, err := sdpp.StripEmbedded(data, filepath.Base(pos[0]))
	if err != nil {
		return err
	}
	if err := writeNew(*out, content, 0o666); err != nil {
		return err
	}
	fmt.Fprintln(c.stdout, *out)
	return nil
}

func readTarget(path string) ([]byte, error) {
	if strings.HasSuffix(strings.ToLower(path), ".sdpp") {
		return readLimited(path, sdpp.MaxSidecar)
	}
	return os.ReadFile(path)
}

func (c *cli) timestamp(args []string) error {
	fs := c.flags("timestamp")
	out := fs.String("out", "", "")
	inPlace := fs.Bool("in-place", false, "")
	tsa := fs.String("tsa", DefaultTSA, "")
	record := fs.String("record", sdpp.LastRecord, "")
	tsaRoots := fs.String("tsa-roots", "public", "")
	pos, err := c.parse(fs, args, "FILE")
	if err != nil {
		return err
	}
	if (*out == "") == !*inPlace {
		return usageError{"give exactly one of --out FILE or --in-place"}
	}
	data, err := readTarget(pos[0])
	if err != nil {
		return err
	}
	roots, err := rootsFlag(*tsaRoots)
	if err != nil {
		return err
	}
	rootCerts, err := loadRoots(roots)
	if err != nil {
		return err
	}
	opts := &sdpp.TimestampOptions{Record: *record, Filename: filepath.Base(pos[0])}
	req, err := sdpp.TimestampRequest(data, opts)
	if err != nil {
		return err
	}
	resp, err := sdpp.FetchTimestamp(*tsa, req)
	if err != nil {
		return fmt.Errorf("timestamp authority %s: %w", *tsa, err)
	}
	updated, err := sdpp.TimestampAttach(data, req, resp, rootCerts, opts)
	if err != nil {
		return err
	}
	target := *out
	if *inPlace {
		target = pos[0]
		tmp := target + ".sdpp-tmp"
		if err := writeNew(tmp, updated, 0o666); err != nil {
			return err
		}
		if err := os.Rename(tmp, target); err != nil {
			os.Remove(tmp)
			return err
		}
	} else if err := writeNew(target, updated, 0o666); err != nil {
		return err
	}
	fmt.Fprintln(c.stdout, target)
	return nil
}

func (c *cli) timestampRequest(args []string) error {
	fs := c.flags("timestamp-request")
	out := fs.String("out", "", "")
	record := fs.String("record", "1", "")
	pos, err := c.parse(fs, args, "FILE")
	if err != nil {
		return err
	}
	if err := required(map[string]string{"out": *out}); err != nil {
		return err
	}
	data, err := readTarget(pos[0])
	if err != nil {
		return err
	}
	req, err := sdpp.TimestampRequest(data, &sdpp.TimestampOptions{Record: *record, Filename: filepath.Base(pos[0])})
	if err != nil {
		return err
	}
	if err := writeNew(*out, req, 0o666); err != nil {
		return err
	}
	fmt.Fprintln(c.stdout, *out)
	return nil
}

func (c *cli) timestampAttach(args []string) error {
	fs := c.flags("timestamp-attach")
	out := fs.String("out", "", "")
	record := fs.String("record", "1", "")
	request := fs.String("request", "", "")
	response := fs.String("response", "", "")
	tsaRoots := fs.String("tsa-roots", "public", "")
	tsaCA := fs.String("tsa-ca", "", "")
	pos, err := c.parse(fs, args, "FILE")
	if err != nil {
		return err
	}
	if err := required(map[string]string{"out": *out, "request": *request, "response": *response}); err != nil {
		return err
	}
	if *tsaCA != "" {
		*tsaRoots = *tsaCA
	}
	data, err := readTarget(pos[0])
	if err != nil {
		return err
	}
	req, err := readLimited(*request, sdpp.MaxRecord)
	if err != nil {
		return err
	}
	resp, err := readLimited(*response, sdpp.MaxRecord)
	if err != nil {
		return err
	}
	roots, err := rootsFlag(*tsaRoots)
	if err != nil {
		return err
	}
	rootCerts, err := loadRoots(roots)
	if err != nil {
		return err
	}
	updated, err := sdpp.TimestampAttach(data, req, resp, rootCerts, &sdpp.TimestampOptions{Record: *record, Filename: filepath.Base(pos[0])})
	if err != nil {
		return err
	}
	if err := writeNew(*out, updated, 0o666); err != nil {
		return err
	}
	fmt.Fprintln(c.stdout, *out)
	return nil
}
