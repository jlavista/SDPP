package main

import (
	"bytes"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

const (
	maxKeyFile   = 16 * 1024
	maxRootsFile = 4 * 1024 * 1024
)

var formatLabels = map[string]string{
	"png": "PNG image", "jpeg": "JPEG image", "webp": "WebP image", "gif": "GIF image",
	"pdf": "PDF document", "mov": "QuickTime video", "mp4": "MP4 video", "webm": "WebM video",
	"mp3": "MP3 audio", "docx": "Word document", "xlsx": "Excel workbook", "pptx": "PowerPoint presentation",
	"html": "HTML page", "js": "JavaScript file", "css": "CSS stylesheet", "json": "JSON file",
}

// formatName returns a friendly name for an embedded binding identifier (the command-line wording).
func formatName(binding string) string {
	if l, ok := formatLabels[binding]; ok {
		return l
	}
	if binding == "" {
		return "unknown"
	}
	return binding
}

// formatLabel returns a friendly name for a binding identifier, "Detached (.sdpp)" for detached ones.
func formatLabel(binding string) string {
	if binding == "" || binding == "detached" {
		return "Detached (.sdpp)"
	}
	return formatName(binding)
}

// fileLevelFailure reports a verification that failed for the whole file before any record could
// be read: a malformed embedded block (Invalid) or a signed file outside its binding profile
// (Unable to verify). Report.Binding names the detected format even then, and for unsigned files.
func fileLevelFailure(report *sdpp.Report) bool {
	if len(report.Records) != 1 {
		return false
	}
	r := report.Records[0]
	return r.Domain == "" && (r.Status == sdpp.StatusInvalid || r.Status == sdpp.StatusUnableToVerify)
}

var algorithmNames = map[string]string{sdpp.AlgorithmMLDSA87: "ML-DSA-87", sdpp.AlgorithmMLDSA65: "ML-DSA-65"}

// algorithmLabel describes an a= value: "ML-DSA-87 (post-quantum signature)".
func algorithmLabel(alg string) string {
	if n, ok := algorithmNames[alg]; ok {
		return n + " (post-quantum signature)"
	}
	if alg == "" {
		return "unknown"
	}
	return alg + " (not supported)"
}

// algorithmName is the display name of an algorithm ("ML-DSA-87"), or the a= value itself.
func algorithmName(alg string) string {
	if n, ok := algorithmNames[alg]; ok {
		return n
	}
	return alg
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
var keyExtRe = regexp.MustCompile(`\.(pem|key)$`)

// selectorFromKeyName guesses the selector from a key file name, like the site:
// press1.pem -> press1, press1-private.pem -> press1.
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

// looksLikeKey reports whether data could be a PKCS#8 private key file.
func looksLikeKey(data []byte) bool {
	return bytes.Contains(data, []byte("PRIVATE KEY-----"))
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

// readHead reads at most limit bytes: an oversized signature file then fails the library's framing
// checks instead of filling memory.
func readHead(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

func isSidecarName(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), ".sdpp")
}

// readTarget reads a timestamp target: the head of a .sdpp file, or a whole signed file.
func readTarget(path string) ([]byte, error) {
	if isSidecarName(filepath.Base(path)) {
		return readHead(path, sdpp.MaxSDPPData+1)
	}
	return os.ReadFile(path)
}

func refuseExisting(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s already exists; refusing to overwrite it", path)
	}
	return nil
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
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

// replaceFile atomically replaces path: a dot-named temporary file in the same folder, then a rename.
func replaceFile(path string, data []byte) error {
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".sdpp-tmp")
	os.Remove(tmp)
	if err := writeNew(tmp, data, 0o666); err != nil {
		return err
	}
	if st, err := os.Stat(path); err == nil {
		os.Chmod(tmp, st.Mode().Perm())
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// freePath returns dir/name, or dir/stem-2.ext, dir/stem-3.ext, ... for the first unused name.
func freePath(dir, name string) string {
	p := filepath.Join(dir, name)
	if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
		return p
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	if isSidecarName(name) {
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

func formatTime(unix int64) string {
	return time.Unix(unix, 0).UTC().Format("2006-01-02 15:04:05 UTC")
}

// when formats an optional Unix time ("unknown" when absent).
func when(unix *int64) string {
	if unix == nil {
		return "unknown"
	}
	return formatTime(*unix)
}

// normalizeDomain maps human input to the wire spelling, never a received record.
func normalizeDomain(d string) string {
	canonical, err := sdpp.InputDomain(d)
	if err != nil {
		return d // The caller reports a DNSName validation error.
	}
	return canonical
}

// sidecarFor returns the head of <path>.sdpp when that regular file exists.
func sidecarFor(path string) ([]byte, string, error) {
	p := path + ".sdpp"
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return nil, "", nil
	}
	data, err := readHead(p, sdpp.MaxSDPPData+1)
	if err != nil {
		return nil, "", err
	}
	return data, p, nil
}

// currentLines returns the records of payload to keep when signing content again: all of them when
// each one is a parseable record over content, otherwise none.
func currentLines(payload, content []byte) []string {
	if payload == nil {
		return nil
	}
	lines, err := sdpp.ParseSidecar(payload)
	if err != nil || len(lines) == 0 {
		return nil
	}
	digest := sha512.Sum512(content)
	for _, l := range lines {
		r, err := sdpp.ParseRecord(l)
		if err != nil || !bytes.Equal(r.Digest, digest[:]) {
			return nil
		}
	}
	return lines
}

func joinRecords(lines []string) []byte {
	var b bytes.Buffer
	for _, l := range lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// recordOption checks a --record value: a positive integer or "last".
func recordOption(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == sdpp.LastRecord {
		return value, nil
	}
	if n, err := strconv.Atoi(value); err == nil && n >= 1 && strings.Trim(value, "0123456789") == "" {
		return strconv.Itoa(n), nil
	}
	return "", usageError{"--record must be a positive integer or 'last'"}
}

// signaturePayload returns the record lines of a .sdpp file or of a file's embedded signature.
func signaturePayload(target []byte, name string) ([]byte, error) {
	if isSidecarName(name) {
		return target, nil
	}
	found, err := sdpp.ExtractEmbedded(target, name)
	if err != nil {
		return nil, err
	}
	if found == nil || found.Payload == nil {
		return nil, errors.New("No embedded SDPP signature found")
	}
	return found.Payload, nil
}

// selectedRecord parses the record that a --record value (1-based, "last", "" for 1) selects.
func selectedRecord(payload []byte, record string) (*sdpp.Record, error) {
	lines, err := sdpp.ParseSidecar(payload)
	if err != nil {
		return nil, err
	}
	i := 0
	switch record {
	case "", "1":
	case sdpp.LastRecord:
		i = len(lines) - 1
	default:
		n, err := strconv.Atoi(record)
		if err != nil {
			return nil, err
		}
		i = n - 1
	}
	if i < 0 || i >= len(lines) {
		return nil, errors.New("--record must identify a line in the supplied signature (starting at 1)")
	}
	return sdpp.ParseRecord(lines[i])
}

// timestampProof validates the newest token of the selected record of target, as attached by
// sdpp.TimestampAttach, and describes it.
func timestampProof(target []byte, name, record string, renew bool, roots *stampRoots) (*sdpp.TimestampProof, error) {
	payload, err := signaturePayload(target, name)
	if err != nil {
		return nil, err
	}
	rec, err := selectedRecord(payload, record)
	if err != nil {
		return nil, err
	}
	n := len(rec.TimestampTokens)
	if n == 0 || (renew && n < 2) {
		return nil, errors.New("the timestamp was not attached")
	}
	token, err := base64.StdEncoding.DecodeString(rec.TimestampTokens[n-1])
	if err != nil {
		return nil, err
	}
	covered := rec.Signature
	if renew {
		if covered, err = base64.StdEncoding.DecodeString(rec.TimestampTokens[n-2]); err != nil {
			return nil, err
		}
	}
	if roots.public {
		return sdpp.VerifyPublicTimestamp(token, covered)
	}
	return sdpp.VerifyTimestamp(token, covered, roots.certs)
}

// requestImprint returns the hashed message of a DER TimeStampReq, or nil.
func requestImprint(request []byte) []byte {
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(request, &outer); err != nil {
		return nil
	}
	var version int
	rest, err := asn1.Unmarshal(outer.Bytes, &version)
	if err != nil {
		return nil
	}
	var imprint struct {
		Algorithm pkix.AlgorithmIdentifier
		Hashed    []byte
	}
	if _, err := asn1.Unmarshal(rest, &imprint); err != nil {
		return nil
	}
	return imprint.Hashed
}

// isRenewalRequest reports whether request covers the last token of the selected record (a renewal)
// rather than its signature.
func isRenewalRequest(target []byte, name, record string, request []byte) bool {
	payload, err := signaturePayload(target, name)
	if err != nil {
		return false
	}
	rec, err := selectedRecord(payload, record)
	if err != nil || len(rec.TimestampTokens) == 0 {
		return false
	}
	last, err := base64.StdEncoding.DecodeString(rec.TimestampTokens[len(rec.TimestampTokens)-1])
	if err != nil {
		return false
	}
	h := sha512.Sum512(last)
	return bytes.Equal(requestImprint(request), h[:])
}

// keyRecord is the SDPP key record found in a TXT answer.
type keyRecord struct {
	Line      string
	Algorithm string
	// Hash is ph, the SHA-512 of the public key; nil for a revocation record (empty ph).
	Hash    []byte
	Revoked bool
	// NotAfter is the na= retirement cutoff, or nil.
	NotAfter *int64
}

// maxUnix is the largest Unix time in SDPP (9999-12-31 23:59:59 UTC).
const maxUnix = 253402300799

var keyRecordRe = regexp.MustCompile(`^v=SDPP1; a=([a-z][a-z0-9-]{0,31}); ph=(?:([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)?$`)

// classifyKeyRecord picks the one SDPP key record of a TXT answer the way verifiers do, or returns
// the problem ("No SDPP key record", ...).
func classifyKeyRecord(txt []string) (*keyRecord, string) {
	var found []string
	for _, t := range txt {
		if t == "v=SDPP1" || strings.HasPrefix(t, "v=SDPP1;") {
			found = append(found, t)
		}
	}
	switch {
	case len(found) == 0:
		return nil, "No SDPP key record"
	case len(found) > 1:
		return nil, fmt.Sprintf("Expected exactly one SDPP key record; found %d", len(found))
	}
	m := keyRecordRe.FindStringSubmatch(found[0])
	if m == nil {
		return nil, "Malformed DNS key record"
	}
	rec := &keyRecord{Line: found[0], Algorithm: m[1]}
	if m[2] == "" {
		rec.Revoked = true
		return rec, ""
	}
	if m[3] != "" {
		na, err := strconv.ParseInt(m[3], 10, 64)
		if err != nil || na > maxUnix {
			return nil, "Malformed DNS key record"
		}
		rec.NotAfter = &na
	}
	h, err := base64.StdEncoding.Strict().DecodeString(m[2])
	if err != nil || len(h) != sha512.Size || base64.StdEncoding.EncodeToString(h) != m[2] {
		return nil, "Malformed DNS key fingerprint"
	}
	rec.Hash = h
	return rec, ""
}
