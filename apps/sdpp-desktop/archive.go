package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

const wayback = "https://web.archive.org"

var (
	archiveJobID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
	archivePoll  = 3 * time.Second
)

type archiveResult struct {
	URL          string `json:"url"`
	Status       string `json:"status"`
	SaveURL      string `json:"save_url,omitempty"`
	SnapshotsURL string `json:"snapshots_url"`
	JobID        string `json:"job_id,omitempty"`
	SnapshotURL  string `json:"snapshot_url,omitempty"`
	Error        string `json:"error,omitempty"`
}

// Keys holds each selector once, with its final retirement or revocation state.
// Root keys have no separate HTTPS record. A .pub, if still served, is always
// checked against the key originally added, even after revocation.
func archiveKeyFiles(ctx context.Context, report *sdpp.HistoryReport, get publisherGetter) ([]*fileFinding, error) {
	var files []*fileFinding
	for _, key := range report.Keys {
		if key.Root {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		txt := fetchPublisherFile(get, report.Domain, key.Selector, ".txt", historyArchive)
		if txt.OK && !httpsLineMatches(txt.body, expectedRecord(key.Algorithm, key.KeyFingerprint, key.NotAfter, key.Revoked != nil)) {
			txt.OK, txt.reason = false, "the key record does not match the signed history"
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pub := fetchPublisherFile(get, report.Domain, key.Selector, ".pub", historyArchive)
		if pub.OK {
			rec := &keyRecord{Algorithm: key.Algorithm, Hash: key.KeyFingerprint}
			if ok, _ := checkPublicKeyFile(pub.body, rec); !ok {
				pub.OK, pub.reason = false, "the public key does not match the signed history"
			}
		}
		files = append(files, txt, pub)
	}
	return files, nil
}

type archiveJob struct {
	ID        string `json:"job_id"`
	URL       string `json:"url"`
	Original  string `json:"original_url"`
	Status    string `json:"status"`
	Timestamp string `json:"timestamp"`
}

func archiveAuthorization(access, secret string) (string, error) {
	if access == "" && secret == "" {
		access, secret = os.Getenv("IA_ACCESS_KEY"), os.Getenv("IA_SECRET_KEY")
	}
	for _, value := range []string{access, secret} {
		if value == "" || strings.ContainsAny(value, " :\t\r\n") {
			return "", errors.New("automatic capture needs both IA_ACCESS_KEY and IA_SECRET_KEY; use the Save Page Now links instead to save manually")
		}
	}
	return "LOW " + access + ":" + secret, nil
}

// Only the two Save Page Now API calls carry credentials. Never follow a redirect or
// include a response body (which could echo credentials) in an error.
func archiveAPI(ctx context.Context, auth, target, id string) (archiveJob, error) {
	var job archiveJob
	method, endpoint := http.MethodGet, wayback+"/save/status/"+id
	var body io.Reader
	if id == "" {
		method, endpoint = http.MethodPost, wayback+"/save"
		body = strings.NewReader(url.Values{"url": {target}, "force_get": {"1"}}.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return job, err
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "sdpp/"+version)
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := publishClient.Do(req)
	if err != nil {
		return job, errors.New("could not reach Save Page Now; check snapshots before retrying")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return job, fmt.Errorf("Save Page Now returned HTTP %d; check credentials, rate limits and snapshots before retrying", resp.StatusCode)
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) > limit || json.Unmarshal(data, &job) != nil {
		return job, errors.New("invalid Save Page Now response")
	}
	if job.Status == "error" {
		return job, errors.New("Save Page Now reported a capture error; check that the file is accessible to Archive.org")
	}
	if !archiveJobID.MatchString(job.ID) || (id != "" && id != job.ID) || (job.URL != "" && job.URL != target) {
		return job, errors.New("Save Page Now did not confirm the requested job and URL")
	}
	return job, nil
}

func archiveFile(ctx context.Context, file *fileFinding, auth string) *archiveResult {
	target := file.URL
	a := &archiveResult{URL: target, SnapshotsURL: wayback + "/web/*/" + target}
	if !file.OK {
		if file.Status != nil && (*file.Status == http.StatusNotFound || *file.Status == http.StatusGone) {
			a.Status = "not_served"
		} else {
			a.Status, a.Error = "not_submitted", file.reason
		}
		return a
	}
	if err := ctx.Err(); err != nil {
		a.Status, a.Error = "not_submitted", err.Error()
		return a
	}
	a.SaveURL = wayback + "/save/" + target
	if auth == "" {
		a.Status = "manual"
		return a
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	a.Status = "unconfirmed"
	job, err := archiveAPI(ctx, auth, target, "")
	if err != nil {
		a.Error = err.Error()
		return a
	}
	a.JobID = job.ID
	for job.Status != "success" {
		if job.Status != "pending" && !(job.Status == "" && job.Timestamp == "") {
			a.Error = "unexpected Save Page Now status"
			return a
		}
		select {
		case <-ctx.Done():
			a.Error = "capture not confirmed yet; check snapshots before retrying"
			return a
		case <-time.After(archivePoll):
		}
		job, err = archiveAPI(ctx, auth, target, a.JobID)
		if err != nil {
			a.Error = err.Error()
			return a
		}
		if job.Status == "" {
			a.Error = "missing Save Page Now job status"
			return a
		}
	}
	// Save Page Now may return a recent capture rather than fetching the URL anew.
	// Replay the unmodified file without credentials before calling it archived.
	u, err := url.Parse(target)
	if err != nil || (job.Original != target && job.Original != "https://"+alternateHost(u.Host)+u.Path) {
		a.Error = "the capture was for a different URL"
		return a
	}
	if _, err := time.Parse("20060102150405", job.Timestamp); err != nil {
		a.Error = "missing or invalid capture timestamp"
		return a
	}
	base := wayback + "/web/" + job.Timestamp
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"id_/"+job.Original, nil)
	if err != nil {
		a.Error = "invalid replay URL"
		return a
	}
	req.Header.Set("User-Agent", "sdpp/"+version)
	resp, err := publishClient.Do(req)
	if err != nil {
		a.Error = "could not read back the snapshot; check snapshots before retrying"
		return a
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		a.Error = fmt.Sprintf("snapshot not available for verification (HTTP %d); check snapshots before retrying", resp.StatusCode)
		return a
	}
	got, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(file.body))+1))
	if err != nil || !bytes.Equal(got, file.body) {
		a.Error = "snapshot does not match the checked file; Archive.org may have reused an older capture"
		return a
	}
	a.Status, a.SnapshotURL = "archived", base+"/"+job.Original
	return a
}
