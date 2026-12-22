package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

var publishClient = publicClient(30 * time.Second)

type publishOptions struct {
	domain, archive string
	access, secret  string
	history         []byte
	sigsum, confirm bool
	submitter       []byte
	folder, saveDir string
	get             publisherGetter
}

type publishResult struct {
	Domain      string           `json:"domain"`
	URL         string           `json:"url"`
	Entries     int              `json:"entries"`
	Warnings    []string         `json:"warnings"`
	Archive     *archiveResult   `json:"archive,omitempty"` // entries.txt
	KeyArchives []*archiveResult `json:"key_archives,omitempty"`
	Sigsum      *sigsumResult    `json:"sigsum,omitempty"`
}

// Check the publisher's copy and both destinations before making any public submission.
// A live history alone is never permission to sign a new Sigsum leaf.
func publishHistory(ctx context.Context, opts publishOptions, fetch signalFetch) (*publishResult, error) {
	if opts.archive != "" && opts.archive != "manual" && opts.archive != "auto" {
		return nil, errors.New("unknown Archive.org action")
	}
	if opts.archive == "" && !opts.sigsum {
		return nil, errors.New("choose Archive.org, Sigsum, or both")
	}
	if (opts.archive == "auto" || opts.sigsum) && !opts.confirm {
		return nil, errors.New("confirm publication first: Archive.org can keep the entire history and public key files; Sigsum permanently logs signed entry hashes")
	}
	if opts.sigsum && len(opts.history) == 0 {
		return nil, errors.New("Sigsum requires your local entries.txt")
	}
	domain, err := sdpp.InputDomain(opts.domain)
	if err != nil || !publicHostRe.MatchString(domain) || localNameRe.MatchString(domain) {
		return nil, errors.New("enter a public domain name, for example example.org")
	}
	target, err := sdpp.HistoryURL(domain)
	if err != nil {
		return nil, err
	}
	var auth string
	if opts.archive == "auto" {
		if auth, err = archiveAuthorization(opts.access, opts.secret); err != nil {
			return nil, err
		}
	}
	if fetch.history == nil {
		fetch.history = fetchHistory
	}
	live, err := fetch.history(domain)
	if err != nil {
		return nil, fmt.Errorf("cannot fetch %s: %w", target, err)
	}
	if opts.history != nil && !bytes.Equal(live, opts.history) {
		return nil, fmt.Errorf("the local history differs from %s; deploy the reviewed entries.txt first", target)
	}
	report, err := sdpp.ReadHistory(live, domain)
	if err != nil {
		return nil, err
	}
	if err := checkValid(target, report, "; nothing was submitted"); err != nil {
		return nil, err
	}
	res := &publishResult{Domain: domain, URL: target, Entries: len(report.Entries), Warnings: []string{}}
	for _, f := range report.Findings {
		if f.Level == sdpp.HistoryLevelWarning {
			res.Warnings = append(res.Warnings, findingText(f))
		}
	}
	var keyFiles []*fileFinding
	if opts.archive != "" {
		keyFiles, err = archiveKeyFiles(ctx, report, opts.get)
		if err != nil {
			return nil, err
		}
	}
	var batch *sigsumBatch
	if opts.sigsum {
		if opts.folder == "" {
			opts.folder = filepath.Join(opts.saveDir, "sdpp-history-"+domain)
		}
		batch, err = prepareSigsum(ctx, report, opts.submitter, opts.folder, fetch.historyFile(domain))
		if err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.archive != "" {
		res.Archive = archiveFile(ctx, &fileFinding{URL: target, OK: true, body: live}, auth)
		for _, file := range keyFiles {
			res.KeyArchives = append(res.KeyArchives, archiveFile(ctx, file, auth))
		}
	}
	if batch != nil {
		res.Sigsum = batch.publish(ctx)
	}
	return res, nil
}

func (c *cli) historyPublish(args []string) (int, error) {
	fs := c.flags("history-publish")
	domain := fs.String("domain", "", "")
	archive := fs.Bool("archive", false, "")
	link := fs.Bool("archive-link", false, "")
	log := fs.Bool("sigsum", false, "")
	key := fs.String("submitter-key", "", "")
	confirm := fs.Bool("confirm", false, "")
	asJSON := fs.Bool("json", false, "")
	pos, err := c.parse(fs, args, []string{"FILE?"}, "domain")
	if err != nil {
		return 2, err
	}
	switch {
	case *archive && *link:
		return 2, usageError{"choose either --archive or --archive-link"}
	case !*archive && !*link && !*log:
		return 2, usageError{"choose --archive, --archive-link or --sigsum"}
	case *log && len(pos) == 0:
		return 2, usageError{"--sigsum requires FILE (your local entries.txt)"}
	case !*log && *key != "":
		return 2, usageError{"--submitter-key requires --sigsum"}
	case (*archive || *log) && !*confirm:
		return 2, usageError{"use --confirm to authorize public, potentially permanent publication: Archive.org can keep the full history and public key files; Sigsum gets signed entry hashes"}
	}
	opts := publishOptions{domain: *domain, sigsum: *log, confirm: *confirm}
	if *archive {
		opts.archive = "auto"
	} else if *link {
		opts.archive = "manual"
	}
	if len(pos) != 0 {
		opts.history, err = readLimited(pos[0], sdpp.MaxHistorySize)
		if err != nil {
			return 2, err
		}
		opts.folder = filepath.Dir(pos[0])
	}
	if *key != "" {
		opts.submitter, err = readLimited(*key, maxKeyFile)
		if err != nil {
			return 2, err
		}
	}
	res, err := publishHistory(context.Background(), opts, signalFetch{})
	if err != nil {
		return 2, err
	}
	code := 0
	var archives []*archiveResult
	if res.Archive != nil {
		archives = append([]*archiveResult{res.Archive}, res.KeyArchives...)
	}
	for _, a := range archives {
		if a.Error != "" {
			code = 2
		}
	}
	if res.Sigsum != nil && res.Sigsum.Error != "" {
		code = 2
	}
	if *asJSON {
		return code, c.printJSON(res)
	}
	c.row("Key history", fmt.Sprintf("%s (%s)", res.URL, entriesText(res.Entries)))
	for _, warning := range res.Warnings {
		c.warn(warning)
	}
	if *link {
		c.note("Open each Save Page Now link to finish. No archive requests were sent.")
	}
	for _, a := range archives {
		switch {
		case a.Error != "":
			c.warn("Archive.org: " + a.URL + ": " + a.Error)
			if a.JobID != "" {
				c.row("Archive job", a.JobID)
			}
		case a.Status == "not_served":
			c.row("Not served", a.URL+" (skipped)")
		case a.Status == "manual":
			c.row("Save Page Now", " "+a.SaveURL)
		case a.Status == "archived":
			c.row("Archived", a.SnapshotURL)
		}
		c.row("Snapshots", a.SnapshotsURL)
	}
	if s := res.Sigsum; s != nil {
		if s.Error != "" {
			c.warn("Sigsum: " + s.Error)
		}
		c.row("Sigsum", fmt.Sprintf("%d new proofs, %d existing proofs verified (%s)", s.Added, s.Existing, s.Policy))
		if s.CreatedKey != "" {
			c.note("Back up your new private Sigsum key; never publish it: " + s.CreatedKey)
		}
		if s.Added+s.Existing > 0 {
			c.note("Publish submitter.pub and the N.proof files from " + s.Folder + " beside entries.txt.")
		}
	}
	return code, nil
}
