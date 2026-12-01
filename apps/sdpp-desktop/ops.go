package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// DefaultTSA is the RFC 3161 timestamp authority used when none is given. Sectigo's /qualified
// endpoint chains to a root that is not in the bundled public TSA roots, so its tokens are rejected.
const DefaultTSA = "http://timestamp.sectigo.com"

const maxKeyFile = 16 * 1024

var formatLabels = map[string]string{
	"png": "PNG image", "jpeg": "JPEG image", "webp": "WebP image", "gif": "GIF image",
	"pdf": "PDF document", "mov": "QuickTime video", "mp4": "MP4 video", "webm": "WebM video",
	"mp3": "MP3 audio", "docx": "Word document", "xlsx": "Excel workbook", "pptx": "PowerPoint presentation",
	"html": "HTML page", "js": "JavaScript file", "css": "CSS stylesheet", "json": "JSON file",
}

// formatLabel returns a friendly name for an embedded binding identifier.
func formatLabel(binding string) string {
	if l, ok := formatLabels[binding]; ok {
		return l
	}
	if binding == "" || binding == "detached" {
		return "Detached (.sdpp)"
	}
	return binding
}

// signedName mirrors the site and Python CLI: report.pdf -> report-signed.pdf.
func signedName(name string) string {
	ext := filepath.Ext(name)
	if ext == "" || ext == name {
		return name + "-signed"
	}
	return strings.TrimSuffix(name, ext) + "-signed" + ext
}

var selectorRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var keySuffixRe = regexp.MustCompile(`[-_.]?(private|priv|key|secret)$`)
var keyExtRe = regexp.MustCompile(`\.(pem|seed|key)$`)

// selectorFromKeyName guesses the selector from a key file name, like the site:
// press1-private.pem -> press1.
func selectorFromKeyName(name string) string {
	stem := keySuffixRe.ReplaceAllString(keyExtRe.ReplaceAllString(strings.ToLower(filepath.Base(name)), ""), "")
	if selectorRe.MatchString(stem) {
		return stem
	}
	return ""
}

func isEncryptedKey(data []byte) bool {
	return bytes.Contains(data, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
}

// looksLikeKey reports whether data could be a private key file (PEM or raw 32-byte seed).
func looksLikeKey(data []byte) bool {
	return len(data) == 32 || bytes.Contains(data, []byte("PRIVATE KEY-----"))
}

// readLimited reads at most limit bytes from path, failing when the file is larger.
func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return data, nil
}

// writeNew writes data to a file that must not exist yet.
func writeNew(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists; refusing to overwrite it", path)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// freePath returns dir/name, or dir/stem-2.ext, dir/stem-3.ext, ... for the first unused name.
func freePath(dir, name string) string {
	p := filepath.Join(dir, name)
	if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
		return p
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	if strings.HasSuffix(strings.ToLower(name), ".sdpp") {
		inner := strings.TrimSuffix(name, ext)
		ext = filepath.Ext(inner) + ext
		stem = strings.TrimSuffix(inner, filepath.Ext(inner))
	}
	for i := 2; ; i++ {
		p = filepath.Join(dir, fmt.Sprintf("%s-%d%s", stem, i, ext))
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			return p
		}
	}
}

// writeFree writes data under dir with name (or a numbered variant) and returns the path.
func writeFree(dir, name string, data []byte, perm os.FileMode) (string, error) {
	for attempt := 0; attempt < 5; attempt++ {
		p := freePath(dir, name)
		err := writeNew(p, data, perm)
		if err == nil {
			return p, nil
		}
		if _, statErr := os.Lstat(p); statErr != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("could not find a free file name for %s in %s", name, dir)
}

// addTimestamp fetches an RFC 3161 token for the last record of target (an embedded-signature file
// or a sidecar when name ends in .sdpp) and returns the updated bytes plus the proof.
func addTimestamp(target []byte, name, tsaURL string, rootsPEM []byte) ([]byte, *sdpp.TimestampProof, error) {
	if tsaURL == "" {
		tsaURL = DefaultTSA
	}
	opts := &sdpp.TimestampOptions{Record: sdpp.LastRecord, Filename: name}
	req, err := sdpp.TimestampRequest(target, opts)
	if err != nil {
		return nil, nil, err
	}
	resp, err := sdpp.FetchTimestamp(tsaURL, req)
	if err != nil {
		return nil, nil, fmt.Errorf("timestamp authority %s: %w", tsaURL, err)
	}
	roots, err := loadRoots(rootsPEM)
	if err != nil {
		return nil, nil, err
	}
	out, err := sdpp.TimestampAttach(target, req, resp, roots, opts)
	if err != nil {
		return nil, nil, err
	}
	proof, err := lastTimestamp(out, name, roots)
	return out, proof, err
}

func loadRoots(pem []byte) ([]*x509.Certificate, error) {
	if pem == nil || string(pem) == sdpp.PublicRoots {
		pem = []byte(sdpp.PublicTSARootsPEM)
	}
	return sdpp.LoadTSARoots(pem)
}

// lastTimestamp validates the newest token of the last record of a sidecar or embedded file.
func lastTimestamp(data []byte, name string, roots []*x509.Certificate) (*sdpp.TimestampProof, error) {
	payload := data
	if !strings.HasSuffix(strings.ToLower(name), ".sdpp") {
		found, err := sdpp.ExtractEmbedded(data, name)
		if err != nil {
			return nil, err
		}
		if found == nil || found.Payload == nil {
			return nil, errors.New("no embedded signature")
		}
		payload = found.Payload
	}
	lines, err := sdpp.ParseSidecar(payload)
	if err != nil || len(lines) == 0 {
		return nil, errors.New("no signature records")
	}
	rec, err := sdpp.ParseRecord(lines[len(lines)-1])
	if err != nil {
		return nil, err
	}
	if len(rec.TimestampTokens) == 0 {
		return nil, errors.New("no timestamp token")
	}
	token, err := base64.StdEncoding.DecodeString(rec.TimestampTokens[len(rec.TimestampTokens)-1])
	if err != nil {
		return nil, err
	}
	return sdpp.VerifyTimestamp(token, rec.Signature, roots)
}

// keyInfo describes a loaded private key for display.
type keyInfo struct {
	PublicKey string `json:"publicKey"`
	TXT       string `json:"txt"`
}

func describeKey(key ed25519.PrivateKey) keyInfo {
	pub := sdpp.PublicKey(key)
	txt, _ := sdpp.DNSTxtRecord(pub)
	return keyInfo{PublicKey: base64.StdEncoding.EncodeToString(pub), TXT: txt}
}

func formatTime(unix int64) string {
	return time.Unix(unix, 0).UTC().Format("2006-01-02 15:04:05 UTC")
}

// normalizeDomain trims spaces and trailing dots and lowercases.
func normalizeDomain(d string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(d), "."))
}

// sidecarFor returns <path>.sdpp contents when that file exists.
func sidecarFor(path string) ([]byte, string, error) {
	p := path + ".sdpp"
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return nil, "", nil
	}
	data, err := readLimited(p, sdpp.MaxSidecar)
	if err != nil {
		return nil, "", err
	}
	return data, p, nil
}

// publishedKey parses a TXT answer for an SDPP key; "" when absent, or an error message.
func publishedKey(txt []string) (key string, revoked bool, problem string) {
	var found []string
	for _, t := range txt {
		if strings.HasPrefix(t, "v=SDPP1") {
			found = append(found, t)
		}
	}
	switch {
	case len(found) == 0:
		return "", false, ""
	case len(found) > 1:
		return "", false, "More than one SDPP key record is published at this name"
	}
	t := found[0]
	if !strings.HasPrefix(t, sdpp.KeyPrefix) {
		return "", false, "The published record is not a valid SDPP key record: " + t
	}
	v := strings.TrimPrefix(t, sdpp.KeyPrefix)
	if v == "" {
		return "", true, ""
	}
	return v, false, ""
}
