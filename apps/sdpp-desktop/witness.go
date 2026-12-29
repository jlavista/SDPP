package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

var (
	witnessGet  func(context.Context, string, int, int64) ([]byte, error)
	pointerLock sync.Mutex
)

// The Python and native signers share a file scoped to the full publication identity.
type locatorFile struct {
	URL      string   `json:"url"`
	Selector string   `json:"selector"`
	PH       string   `json:"ph"`
	Pointers []string `json:"pointers"`
}

func readLocators(target, selector, ph string) (locatorFile, string, error) {
	doc := locatorFile{URL: target, Selector: selector, PH: ph}
	home, err := os.UserHomeDir()
	if err != nil {
		return doc, "", err
	}
	path := filepath.Join(home, ".sdpp", "witnesses", fmt.Sprintf("%x.json", sha256.Sum256([]byte(target+"\n"+selector+"\n"+ph))))
	data, err := readHead(path, 4097)
	if errors.Is(err, os.ErrNotExist) {
		return doc, path, nil
	}
	if err != nil {
		return doc, path, err
	}
	doc = locatorFile{}
	if len(data) > 4096 || json.Unmarshal(data, &doc) != nil || doc.URL != target || doc.Selector != selector || doc.PH != ph || doc.Pointers == nil || len(doc.Pointers) > 4 {
		return doc, path, fmt.Errorf("invalid witness locator file: %s", path)
	}
	for _, p := range doc.Pointers {
		if err := sdpp.CheckWitnessPointer(p); err != nil {
			return doc, path, fmt.Errorf("%s: %w", path, err)
		}
	}
	return doc, path, nil
}

func keyPointers(k *sdpp.KeyFile) ([]string, error) {
	ph, err := sdpp.KeyFingerprint(k.Key.PublicKey())
	if err != nil {
		return nil, err
	}
	return storedPointers(k.Domain, k.Selector, ph)
}

func storedPointers(domain, selector, ph string) ([]string, error) {
	target, err := sdpp.HTTPSKeyURL(domain, selector, ph)
	if err != nil {
		return nil, err
	}
	doc, _, err := readLocators(target, selector, ph)
	return doc.Pointers, err
}

func rememberPointer(target, selector, ph, pointer string) error {
	if err := sdpp.CheckWitnessPointer(pointer); err != nil {
		return err
	}
	pointerLock.Lock()
	defer pointerLock.Unlock()
	doc, path, err := readLocators(target, selector, ph)
	if err != nil {
		return err
	}
	id, _, _ := strings.Cut(pointer, ":")
	doc.Pointers = slices.DeleteFunc(doc.Pointers, func(p string) bool { return strings.HasPrefix(p, id+":") })
	if len(doc.Pointers) >= 4 {
		return errors.New("too many stored witness pointers")
	}
	doc.Pointers = append(doc.Pointers, pointer)
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return replaceFile(path, data)
}

func witnessPolicy(ids strOpt, disabled bool, minimum int) (sdpp.WitnessOptions, error) {
	p := sdpp.WitnessOptions{IDs: []string{"ia", "arquivo", "perma"}, MinWitnesses: minimum, Get: witnessGet}
	if minimum < 1 || minimum > 2 {
		return p, usageError{"--min-witnesses must be 1 or 2"}
	}
	if ids.set {
		if disabled {
			return p, usageError{"--no-witness cannot be combined with --witness"}
		}
		selected := []string{}
		for _, id := range strings.Split(ids.v, ",") {
			id = strings.TrimSpace(id)
			if !slices.Contains(p.IDs, id) || slices.Contains(selected, id) {
				return p, usageError{"--witness expects distinct IDs from ia, arquivo, perma"}
			}
			selected = append(selected, id)
		}
		p.IDs = selected
	} else if disabled {
		p.IDs = []string{}
	}
	return p, nil
}

func witnessRows(r *sdpp.WitnessReport) [][2]string {
	if r == nil {
		return nil
	}
	text := "No usable capture"
	switch {
	case r.Conflict != nil:
		text = "Newest capture differs from DNS at " + when(r.Conflict)
	case r.OnRecordSince != nil:
		text = "On record since " + when(r.OnRecordSince)
	case r.FirstSeen != nil:
		text = fmt.Sprintf("Key first seen %s; %d witnesses required", when(r.FirstSeen), r.MinWitnesses)
	}
	rows := [][2]string{{"Public record", fmt.Sprintf("%s (minimum %d)", text, r.MinWitnesses)}}
	if r.Recent {
		rows = append(rows, [2]string{"", fmt.Sprintf("WARNING: the oldest matching copy is less than %d days old; make sure you expect a new key",
			r.Threshold/86400)})
	}
	for _, w := range r.Witnesses {
		if w.Note != "" {
			rows = append(rows, [2]string{w.ID, w.Note})
		}
		for _, o := range w.Observations {
			m := "differs"
			if o.Match {
				m = "matches"
			}
			rows = append(rows, [2]string{w.ID, when(&o.At) + " " + m + " " + o.URL})
		}
		for _, l := range w.Links {
			rows = append(rows, [2]string{w.ID, l})
		}
	}
	return rows
}

type witnessRequest struct {
	Action   string   `json:"action"`
	Domain   string   `json:"domain"`
	Selector string   `json:"selector"`
	PH       string   `json:"ph"`
	IDs      []string `json:"ids"`
	Minimum  int      `json:"minimum"`
	Pointer  string   `json:"pointer"`
	Confirm  bool     `json:"confirm"`
}
type saveRow struct {
	ID, Status, Link, Pointer, Job, Error string
}

func (s saveRow) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"id": s.ID, "status": s.Status, "link": strPtr(s.Link), "pointer": strPtr(s.Pointer),
		"job": strPtr(s.Job), "error": strPtr(s.Error),
	})
}

type witnessResult struct {
	*sdpp.WitnessReport
	URL       string    `json:"url"`
	DNS       string    `json:"dns"`
	Resolvers []string  `json:"resolvers"`
	Revoked   bool      `json:"revoked"`
	Saves     []saveRow `json:"saves,omitempty"`
}

func permaSubmit(ctx context.Context, target, key string) (string, error) {
	data, err := json.Marshal(map[string]string{"url": target})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.perma.cc/v1/archives/", bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "ApiKey "+key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := publishClient.Do(req)
	if err != nil {
		return "", errors.New("could not reach Perma.cc; check the account before retrying")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 202 {
		return "", fmt.Errorf("Perma.cc returned HTTP %d", res.StatusCode)
	}
	var receipt struct {
		GUID      string `json:"guid"`
		URL       string `json:"url"`
		Submitted string `json:"submitted_url"`
		Private   bool   `json:"is_private"`
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 65537))
	if err != nil || len(body) > 65536 || json.Unmarshal(body, &receipt) != nil || receipt.Private ||
		(receipt.URL == "" && receipt.Submitted == "") || (receipt.URL != "" && receipt.URL != target) ||
		(receipt.Submitted != "" && receipt.Submitted != target) || sdpp.CheckWitnessPointer("perma:"+receipt.GUID) != nil {
		return "", errors.New("invalid or mismatched Perma.cc receipt; check the account before retrying")
	}
	return receipt.GUID, nil
}

func saveWitness(ctx context.Context, file *fileFinding, id string, req witnessRequest) saveRow {
	row := saveRow{ID: id, Status: "manual"}
	switch id {
	case "ia":
		if req.Confirm && (os.Getenv("IA_ACCESS_KEY") != "" || os.Getenv("IA_SECRET_KEY") != "") {
			auth, err := archiveAuthorization("", "")
			if err != nil {
				row.Status, row.Error = "error", err.Error()
				return row
			}
			a := archiveFile(ctx, file, auth)
			row.Status, row.Job, row.Error = a.Status, a.JobID, a.Error
			if a.Status == "archived" {
				stamp, original, ok := strings.Cut(strings.TrimPrefix(a.SnapshotURL, wayback+"/web/"), "/")
				if !ok || original != file.URL {
					row.Status, row.Error = "unconfirmed", "capture was not of the exact HTTPS URL"
					return row
				}
				row.Link, row.Pointer = a.SnapshotURL, "ia:"+stamp
			}
		} else {
			row.Link = wayback + "/save/" + file.URL
		}
	case "arquivo":
		row.Link = "https://arquivo.pt/services/archivepagenow?l=en"
	case "perma":
		row.Link = "https://perma.cc/"
		if req.Pointer != "" {
			row.Status, row.Pointer, row.Link = "provided", req.Pointer, row.Link+strings.TrimPrefix(req.Pointer, "perma:")
		} else if key := os.Getenv("PERMA_API_KEY"); req.Confirm && key != "" {
			guid, err := permaSubmit(ctx, file.URL, key)
			if err != nil {
				row.Status, row.Error = "unconfirmed", err.Error()
				return row
			}
			row.Status, row.Pointer, row.Link = "submitted", "perma:"+guid, row.Link+guid
		}
	}
	if row.Pointer != "" {
		if err := rememberPointer(file.URL, req.Selector, req.PH, row.Pointer); err != nil {
			row.Error = "could not store pointer: " + err.Error()
		}
	}
	return row
}

func runWitness(ctx context.Context, req witnessRequest, lookup func(string, string, string) (sdpp.Answer, error), get publisherGetter) (*witnessResult, error) {
	if req.Action != "save" && req.Action != "status" {
		return nil, usageError{"expected witness save or status"}
	}
	domain, err := sdpp.InputDomain(req.Domain)
	if err != nil || !publicHostRe.MatchString(domain) || localNameRe.MatchString(domain) {
		return nil, errors.New("expected a public domain name")
	}
	_, err = sdpp.DNSName(domain, req.Selector)
	if err != nil {
		return nil, err
	}
	policy, err := witnessPolicy(strOpt{strings.Join(req.IDs, ","), req.IDs != nil}, false, req.Minimum)
	if err != nil {
		return nil, err
	}
	if req.Action == "status" && req.Confirm {
		return nil, usageError{"--confirm is only for save"}
	}
	if req.Pointer != "" && (req.Action != "save" || !slices.Contains(policy.IDs, "perma") ||
		!strings.HasPrefix(req.Pointer, "perma:") || sdpp.CheckWitnessPointer(req.Pointer) != nil) {
		return nil, usageError{"save expects a Perma.cc pointer such as perma:AB12-CD34"}
	}
	if lookup == nil {
		lookup = checkLookup
	}
	answer, providers, err := sdpp.LookupAgreement(domain, req.Selector, "", lookup)
	if err != nil {
		return nil, err
	}
	if answer.State != "secure" && answer.State != "insecure" {
		return nil, errors.New("DNSSEC status indeterminate")
	}
	key, problem := classifyKeyRecord(answer.TXT)
	if key == nil {
		return nil, errors.New(problem)
	}
	out := &witnessResult{DNS: key.Line, Resolvers: providers, Revoked: key.Revoked}
	if req.PH == "" {
		req.PH = key.PH
	}
	if req.PH == "" {
		return nil, errors.New("revoked: supply the saved original --ph for the tombstone URL")
	}
	if !slices.Contains(sdpp.Algorithms, key.Algorithm) {
		return nil, sdpp.ErrUnsupportedAlgorithm
	}
	if !key.Revoked && req.PH != key.PH {
		return nil, sdpp.ErrKeyHashMismatch
	}
	out.URL, err = sdpp.HTTPSKeyURL(domain, req.Selector, req.PH)
	if err != nil {
		return nil, err
	}
	if req.Action == "status" {
		pointers, err := storedPointers(domain, req.Selector, req.PH)
		if err != nil {
			return nil, err
		}
		policy.Refresh = true
		out.WitnessReport, err = sdpp.CheckWitnessesAt(ctx, domain, req.Selector, req.PH, key.Line, pointers, policy)
		return out, err
	}
	file := fetchPublisherFile(get, domain, req.Selector, req.PH, witnessCapture)
	if !file.OK {
		return nil, fmt.Errorf("cannot check the live key file: %s", file.reason)
	}
	if key.Revoked {
		expected, err := sdpp.HTTPSRecordFile(domain, req.Selector, req.PH, key.Line)
		if err != nil || string(file.body) != expected {
			return nil, errors.New("serve the exact JSON tombstone, including its final LF, at the original key URL")
		}
	} else if err := sdpp.ValidateHTTPSConfirmation(file.body, domain, req.Selector, key.Line); err != nil {
		return nil, fmt.Errorf("publisher JSON does not match DNS: %w", err)
	}
	for _, id := range policy.IDs {
		out.Saves = append(out.Saves, saveWitness(ctx, file, id, req))
	}
	return out, nil
}

func (c *cli) witness(args []string) (int, error) {
	fs := c.flags("witness")
	var req witnessRequest
	var ids, ph, pointer strOpt
	fs.StringVar(&req.Domain, "domain", "", "")
	fs.StringVar(&req.Selector, "selector", "", "")
	fs.Var(&ph, "ph", "")
	fs.Var(&pointer, "pointer", "")
	fs.BoolVar(&req.Confirm, "confirm", false, "")
	fs.IntVar(&req.Minimum, "min-witnesses", 1, "")
	fs.Var(&ids, "witness", "")
	asJSON := fs.Bool("json", false, "")
	pos, err := c.parse(fs, args, []string{"save|status"}, "domain", "selector")
	if err != nil {
		return 2, err
	}
	req.Action = pos[0]
	if (ph.set && ph.v == "") || (pointer.set && pointer.v == "") {
		return 2, usageError{"--ph and --pointer cannot be empty"}
	}
	req.PH, req.Pointer = ph.v, pointer.v
	if ids.set {
		req.IDs = strings.Split(ids.v, ",")
	}
	out, err := runWitness(context.Background(), req, nil, nil)
	if err != nil {
		return 2, err
	}
	if !*asJSON {
		c.row("Key URL", out.URL)
		c.row("DNS", out.DNS)
		if out.Revoked {
			c.row("DNS status", "Revoked. Captures describe the revocation marker only; they cannot restore authorization.")
		}
		c.row("Resolvers", strings.Join(out.Resolvers, ", "))
		report := out.WitnessReport
		if out.Revoked && report != nil {
			marker := *report
			marker.Recent = false
			report = &marker
		}
		for _, row := range witnessRows(report) {
			c.row(row[0], row[1])
		}
	}
	code := 0
	if out.WitnessReport != nil && out.Conflict != nil {
		code = 1
	}
	for _, row := range out.Saves {
		if row.Error != "" || (row.Status != "provided" && row.Status != "submitted" && row.Status != "archived") {
			code = 1
		}
		if !*asJSON {
			c.row(row.ID, strings.TrimSpace(strings.Join([]string{row.Status, row.Link, row.Pointer, row.Job, row.Error}, " ")))
		}
	}
	if *asJSON {
		return code, c.printJSON(out)
	}
	return code, nil
}

func (c *cli) evidence(args []string) (int, error) {
	fs := c.flags("evidence")
	out := fs.String("out", "", "")
	var values []string
	fs.Func("pointer", "", func(s string) error {
		if err := sdpp.CheckWitnessPointer(s); err != nil {
			return err
		}
		values = append(values, s)
		return nil
	})
	pos, err := c.parse(fs, args, []string{"add-witness", "FILE"})
	if err != nil {
		return 2, err
	}
	if pos[0] != "add-witness" {
		return 2, usageError{"expected evidence add-witness"}
	}
	path := pos[1]
	var data []byte
	if !isSidecarName(path) {
		if sc, p, err := sidecarFor(path); err != nil {
			return 2, err
		} else if p != "" {
			data, path = sc, p
		}
	}
	if data == nil {
		data, err = readTarget(path)
		if err != nil {
			return 2, err
		}
	}
	pointers := storedPointers
	if len(values) > 0 {
		pointers = func(string, string, string) ([]string, error) { return values, nil }
	}
	updated, err := sdpp.AddWitnesses(data, filepath.Base(path), pointers)
	if err != nil {
		return 2, err
	}
	if *out != "" {
		path = *out
		err = writeNew(path, updated, 0666)
	} else {
		err = replaceFile(path, updated)
	}
	if err != nil {
		return 2, err
	}
	fmt.Fprintln(c.stdout, path)
	return 0, nil
}
