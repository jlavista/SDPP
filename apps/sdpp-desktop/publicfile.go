package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// Only an export of the same validated key may sit next to its legacy files.
// These local checks guard allocation; legacy files never supply key material.
func sameLegacyPublication(data []byte, ext string, f *sdpp.KeyFileInfo) bool {
	fields, ok := strings.CutPrefix(strings.TrimSuffix(string(data), "\n"),
		"v=SDPP1; d="+f.Domain+"; s="+f.Selector+"; a="+f.Algorithm+"; ")
	if !ok || f.Revoked {
		return false
	}
	if ext == ".pub" {
		return fields == "p="+base64.StdEncoding.EncodeToString(f.PublicKey)
	}
	expected := "ph=" + f.PH
	if f.NotAfter != nil {
		expected += fmt.Sprintf("; na=%d", *f.NotAfter)
	}
	return fields == expected
}

// Exclusive creation also guards against concurrent writes and stem collisions.
func checkPublication(dir, domain, selector, record string, export *sdpp.KeyFileInfo) error {
	if err := refuseExisting(record); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if !e.Type().IsRegular() || (ext != ".json" && ext != ".pem" && ext != ".txt" && ext != ".pub") {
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
		} else if ext == ".txt" || ext == ".pub" {
			if strings.TrimSuffix(filepath.Base(record), ".json")+ext == e.Name() {
				if export != nil && sameLegacyPublication(data, ext, export) {
					continue
				}
				return fmt.Errorf("conflicting legacy publication at %s", path)
			}
			if !strings.HasPrefix(string(data), "v=SDPP1; d="+domain+"; s="+selector+"; a=") {
				continue
			}
			d, s = domain, selector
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
	if f.Revoked && f.URL == "" {
		note = "Revoked file (empty ph=). Filename and URL are unknown without the original fingerprint. " + note
	} else if f.Revoked {
		note = "Revoked file (empty ph=) at the requested URL. This does not authenticate a DNS revocation. " + note
	}
	return diagnostic{KeyFileInfo: f, Consistent: true, Note: note}
}

func (c *cli) printDiagnostic(f *sdpp.KeyFileInfo, asJSON bool) (int, error) {
	d := keyDiagnostic(f)
	if asJSON {
		return 0, c.printJSON(map[string]any{
			"domain": f.Domain, "selector": f.Selector, "algorithm": f.Algorithm,
			"ph": strPtr(f.PH), "not_after": f.NotAfter, "filename": strPtr(f.Filename), "url": strPtr(f.URL),
			"revoked": f.Revoked, "consistent": d.Consistent, "verified": d.Verified,
		})
	}
	c.row("Domain", f.Domain)
	c.row("Selector", f.Selector)
	c.row("Algorithm", f.Algorithm)
	if f.Revoked {
		c.row("Fingerprint", "empty (revocation)")
	} else {
		c.row("Fingerprint", f.PH)
	}
	if f.URL == "" {
		c.row("Filename", "unknown")
		c.row("URL", "unknown")
	} else {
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
	alg := ""
	if q.Record != "" {
		data, name, err := read(q.Record)
		if err != nil {
			return nil, err
		}
		r, err := sdpp.VerifyLookupRecord(data, name)
		if err != nil {
			return nil, err
		}
		// Desktop confirms the destination typed by the user before contacting it.
		if q.Domain != "" || q.Selector != "" {
			if domain, err := sdpp.InputDomain(q.Domain); err != nil || domain != r.Domain {
				return nil, sdpp.ErrDomainMismatch
			}
			if q.Selector != r.Selector {
				return nil, sdpp.ErrSelectorMismatch
			}
		}
		q.Domain, q.Selector, alg = r.Domain, r.Selector, r.Algorithm
		q.PH, err = sdpp.KeyFingerprint(r.PublicKey)
		if err != nil {
			return nil, err
		}
	}
	domain, err := sdpp.InputDomain(q.Domain)
	if err != nil {
		return nil, err
	}
	if _, err = sdpp.DNSName(domain, q.Selector); err != nil {
		return nil, err
	}
	if localNameRe.MatchString(domain) {
		return nil, errors.New("expected a public signing domain")
	}
	if fetch == nil {
		return sdpp.LookupHTTPSKey(domain, q.Selector, alg, q.PH)
	}
	if _, err := sdpp.KeyFileStem(q.PH); err != nil {
		return nil, err
	}
	body, err := fetch(domain, q.Selector, q.PH)
	if err != nil {
		return nil, err
	}
	return sdpp.ValidateLookupKey(body, domain, q.Selector, alg, q.PH)
}

func (c *cli) lookupKey(args []string) (int, error) {
	fs := c.flags("lookup-key")
	var q keyLookup
	fs.StringVar(&q.Domain, "domain", "", "")
	fs.StringVar(&q.Selector, "selector", "", "")
	fs.StringVar(&q.PH, "ph", "", "")
	fs.StringVar(&q.Record, "record", "", "")
	asJSON := fs.Bool("json", false, "")
	if _, err := c.parse(fs, args, nil); err != nil {
		return 2, err
	}
	var record, identity bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "record":
			record = true
		case "domain", "selector", "ph":
			identity = true
		}
	})
	if (record && (identity || q.Record == "")) || (!record && (q.Domain == "" || q.Selector == "" || q.PH == "")) {
		return 2, usageError{"use --record alone or supply --domain, --selector and --ph"}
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
