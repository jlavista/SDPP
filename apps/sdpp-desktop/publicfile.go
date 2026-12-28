package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// Check both destinations before writing either. Exclusive creation still guards
// against concurrent writes and collisions between different full fingerprints.
func checkPublication(dir, domain, selector, txt, pub string) error {
	for _, path := range []string{txt, pub} {
		if err := refuseExisting(path); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if !e.Type().IsRegular() || (ext != ".txt" && ext != ".pub" && ext != ".pem") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		limit := int64(sdpp.MaxPublicKeyFile)
		if ext == ".pem" {
			limit = sdpp.MaxKeyFile
		}
		data, err := readHead(path, limit+1)
		if err != nil {
			return err
		}
		var d, s string
		if ext == ".pem" {
			label, err := sdpp.KeyFileLabel(data)
			if err != nil {
				continue
			}
			d, s = label.Domain, label.Selector
		} else {
			d, s, err = sdpp.PublicFileOwner(data)
			if err != nil {
				continue
			}
		}
		if d == domain && s == selector {
			return fmt.Errorf("selector %q for %s already used in %s; choose a new selector", selector, domain, path)
		}
	}
	return nil
}

type diagnostic struct {
	*sdpp.KeyFileInfo
	Consistent bool   `json:"consistent"`
	Verified   bool   `json:"verified"`
	Note       string `json:"note"`
}

func keyDiagnostic(f *sdpp.KeyFileInfo) diagnostic {
	note := "Internally consistent. Domain authorization and key ownership are unverified."
	if f.Revoked {
		note = "Revoked file (empty ph=). Filename and URL are unknown without the original fingerprint. " + note
	}
	return diagnostic{KeyFileInfo: f, Consistent: true, Note: note}
}

func (c *cli) printDiagnostic(f *sdpp.KeyFileInfo, asJSON bool) (int, error) {
	d := keyDiagnostic(f)
	if asJSON {
		return 0, c.printJSON(d)
	}
	c.row("Domain", f.Domain)
	c.row("Selector", f.Selector)
	c.row("Algorithm", f.Algorithm)
	if f.Revoked {
		c.row("Fingerprint", "empty (revocation)")
		c.row("Filename", "unknown")
		c.row("URL", "unknown")
	} else {
		c.row("Fingerprint", f.PH)
		c.row("Filename", f.Filename)
		c.row("URL", f.URL)
	}
	if f.NotAfter != nil {
		c.row("Not after", formatTime(*f.NotAfter))
	}
	c.row("Result", d.Note)
	return 0, nil
}

func (c *cli) inspectKey(args []string) (int, error) {
	fs := c.flags("inspect-key")
	asJSON := fs.Bool("json", false, "")
	pos, err := c.parse(fs, args, []string{"FILE"})
	if err != nil {
		return 2, err
	}
	body, err := readHead(pos[0], sdpp.MaxPublicKeyFile+1)
	if err != nil {
		return 2, err
	}
	f, err := sdpp.InspectKeyFile(body)
	if err != nil {
		return 2, err
	}
	return c.printDiagnostic(f, *asJSON)
}

type keyLookup struct {
	Domain   string `json:"domain"`
	Selector string `json:"selector"`
	PH       string `json:"ph"`
	Record   string `json:"record"`
}

func (q keyLookup) lookup(read func(string) ([]byte, string, error), fetch func(string, string, string) ([]byte, error)) (*sdpp.KeyFileInfo, error) {
	if (q.PH == "") == (q.Record == "") {
		return nil, usageError{"supply exactly one of --ph and --record"}
	}
	domain, err := sdpp.InputDomain(q.Domain)
	if err != nil {
		return nil, err
	}
	if _, err = sdpp.DNSName(domain, q.Selector); err != nil {
		return nil, err
	}
	alg := ""
	if q.Record != "" {
		data, name, err := read(q.Record)
		if err != nil {
			return nil, err
		}
		payload, err := signaturePayload(data, name)
		if err != nil {
			return nil, err
		}
		r, err := selectedRecord(payload, "1")
		if err != nil {
			return nil, err
		}
		if r.Domain != domain {
			return nil, sdpp.ErrDomainMismatch
		}
		if r.Selector != q.Selector {
			return nil, sdpp.ErrSelectorMismatch
		}
		q.PH, err = sdpp.KeyFingerprint(r.PublicKey)
		if err != nil {
			return nil, err
		}
		alg = r.Algorithm
	}
	if localNameRe.MatchString(domain) {
		return nil, errors.New("expected a public signing domain")
	}
	if fetch == nil {
		return sdpp.LookupHTTPSKey(domain, q.Selector, alg, q.PH)
	}
	stem, err := sdpp.KeyFileStem(q.PH)
	if err != nil {
		return nil, err
	}
	body, err := fetch(domain, q.Selector, q.PH)
	if err != nil {
		return nil, err
	}
	return sdpp.ValidateKeyFile(body, domain, q.Selector, alg, q.PH, stem+".txt")
}

func (c *cli) lookupKey(args []string) (int, error) {
	fs := c.flags("lookup-key")
	var q keyLookup
	fs.StringVar(&q.Domain, "domain", "", "")
	fs.StringVar(&q.Selector, "selector", "", "")
	fs.StringVar(&q.PH, "ph", "", "")
	fs.StringVar(&q.Record, "record", "", "")
	asJSON := fs.Bool("json", false, "")
	if _, err := c.parse(fs, args, nil, "domain", "selector"); err != nil {
		return 2, err
	}
	f, err := q.lookup(func(path string) ([]byte, string, error) {
		data, err := readTarget(path)
		return data, filepath.Base(path), err
	}, verifyFetchHTTPSKey)
	if err != nil {
		return 2, err
	}
	return c.printDiagnostic(f, *asJSON)
}
