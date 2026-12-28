//go:build !cli

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

//go:embed ui
var uiFiles embed.FS

const (
	maxUpload  = 1 << 30
	maxEntries = 24
)

// entry is a file chosen in the UI: uploaded bytes, or a path picked with a native dialog. A key file
// has both: the app signs with the bytes whose name it showed, even if the file changes afterwards.
type entry struct {
	id   string
	name string
	path string
	data []byte
}

// output is a downloadable result: a saved file (path) or in-memory bytes.
type output struct {
	name string
	path string
	data []byte
}

type server struct {
	token  string
	host   string
	native bool
	// window is set when the UI runs in the app's own window: no idle exit, Save As uses a native dialog.
	window     atomic.Bool
	publishing atomic.Bool
	saveDir    string
	keysDir    string

	// Test hooks; nil uses the network: the TXT lookup and HTTPS key fetch of verify, the key
	// lookup and publisher file fetch of check-domain, and RDAP fetches. Timestamp requests use the hooks in tsa.go.
	lookupTXT     func(name string) (sdpp.Answer, error)
	fetchHTTPSKey func(domain, selector, ph string) ([]byte, error)
	lookupKey     func(domain, selector, resolver string) (sdpp.Answer, error)
	get           publisherGetter
	fetchURL      func(url string, limit int, accept string) ([]byte, error)

	mu       sync.Mutex
	entries  map[string]*entry
	order    []string
	outputs  map[string]*output
	written  map[string]bool
	lastPing time.Time
	byeAt    time.Time
	quit     chan struct{}
	quitOnce sync.Once
	mux      *http.ServeMux
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func defaultSaveDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		wd, _ := os.Getwd()
		return wd
	}
	for _, d := range []string{"Downloads", "Desktop"} {
		p := filepath.Join(home, d)
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			return p
		}
	}
	return home
}

func defaultKeysDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		wd, _ := os.Getwd()
		home = wd
	}
	return filepath.Join(home, "sdpp-keys")
}

func newServer(host string) *server {
	s := &server{
		token:   randomHex(24),
		host:    host,
		saveDir: defaultSaveDir(),
		keysDir: defaultKeysDir(),
		entries: map[string]*entry{},
		outputs: map[string]*output{},
		written: map[string]bool{},
		quit:    make(chan struct{}),
		mux:     http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /{$}", s.handleIndex)
	s.mux.HandleFunc("GET /assets/{name}", s.handleAsset)
	s.mux.HandleFunc("GET /download/{id}", s.handleDownload)
	s.mux.HandleFunc("GET /api/info", s.handleInfo)
	s.mux.HandleFunc("POST /api/ping", s.handlePing)
	s.mux.HandleFunc("POST /api/bye", s.handleBye)
	s.mux.HandleFunc("POST /api/quit", s.handleQuit)
	s.mux.HandleFunc("POST /api/upload", s.handleUpload)
	s.mux.HandleFunc("POST /api/pick", s.handlePick)
	s.mux.HandleFunc("POST /api/sign", s.handleSign)
	s.mux.HandleFunc("POST /api/sign-folder", s.handleSignFolder)
	s.mux.HandleFunc("POST /api/verify", s.handleVerify)
	s.mux.HandleFunc("POST /api/verification-evidence", s.handleVerificationEvidence)
	s.mux.HandleFunc("POST /api/keygen", s.handleKeygen)
	s.mux.HandleFunc("POST /api/load-key", s.handleLoadKey)
	s.mux.HandleFunc("POST /api/export-web-files", s.handleExportWebFiles)
	s.mux.HandleFunc("POST /api/check-domain", s.handleCheckDomain)
	s.mux.HandleFunc("POST /api/inspect-key", s.handleInspectKey)
	s.mux.HandleFunc("POST /api/lookup-key", s.handleLookupKey)
	s.mux.HandleFunc("POST /api/witness", s.handleWitness)
	s.mux.HandleFunc("POST /api/add-witness", s.handleAddWitness)
	s.mux.HandleFunc("POST /api/reveal", s.handleReveal)
	s.mux.HandleFunc("POST /api/save-as", s.handleSaveAs)
	return s
}

// URL is the address to open, including the per-launch secret.
func (s *server) URL() string { return "http://" + s.host + "/?t=" + s.token }

func (s *server) Quit() { s.quitOnce.Do(func() { close(s.quit) }) }

func securityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
		"connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
}

// ServeHTTP enforces the Host header (DNS rebinding), the secret token and same-origin requests.
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w.Header())
	if r.Host != s.host {
		http.Error(w, "Forbidden: unexpected Host header", http.StatusForbidden)
		return
	}
	token := r.Header.Get("X-SDPP-Token")
	if token == "" {
		token = r.URL.Query().Get("t")
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) != 1 {
		http.Error(w, "Forbidden: missing or wrong access token. Open the address printed by sdpp.", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if o := r.Header.Get("Origin"); o != "" && o != "http://"+s.host {
			http.Error(w, "Forbidden: cross-origin request", http.StatusForbidden)
			return
		}
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
			http.Error(w, "Forbidden: cross-site request", http.StatusForbidden)
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

// --- helpers ---

type apiError struct {
	Error string `json:"error"`
	Field string `json:"field,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
}

func fail(w http.ResponseWriter, field string, err error) {
	writeJSON(w, http.StatusBadRequest, apiError{Error: friendlyError(err), Field: field})
}

func friendlyError(err error) string {
	msg := errorMessage(err)
	if msg != "" {
		msg = strings.ToUpper(msg[:1]) + msg[1:]
	}
	return msg
}

func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(v); err != nil {
		return errors.New("bad request")
	}
	return nil
}

func (s *server) addEntry(e *entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e.id = randomHex(12)
	s.entries[e.id] = e
	s.order = append(s.order, e.id)
	for len(s.order) > maxEntries {
		delete(s.entries, s.order[0])
		s.order = s.order[1:]
	}
}

func (s *server) entry(id string) (*entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[id]
	if !ok {
		return nil, errors.New("Please choose the file again")
	}
	return e, nil
}

func (e *entry) read(limit int64) ([]byte, error) {
	if e.path == "" || e.data != nil {
		if int64(len(e.data)) > limit {
			return nil, fmt.Errorf("%s is too large", e.name)
		}
		return e.data, nil
	}
	return readLimited(e.path, limit)
}

func (e *entry) size() int64 {
	if e.path == "" || e.data != nil {
		return int64(len(e.data))
	}
	st, err := os.Stat(e.path)
	if err != nil {
		return 0
	}
	return st.Size()
}

func (s *server) addOutput(o *output) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := randomHex(12)
	s.outputs[id] = o
	if o.path != "" {
		s.written[o.path] = true
	}
	return id
}

// guiAlgorithmLabel describes an algorithm in the app: "ML-DSA-87, post-quantum signature".
func guiAlgorithmLabel(alg string) string {
	if n, ok := algorithmNames[alg]; ok {
		return n + ", post-quantum signature"
	}
	return algorithmLabel(alg)
}

// --- pages ---

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	page, err := uiFiles.ReadFile("ui/index.html")
	if err != nil {
		http.Error(w, "missing UI", http.StatusInternalServerError)
		return
	}
	page = bytes.ReplaceAll(page, []byte("{{TOKEN}}"), []byte(s.token))
	page = bytes.ReplaceAll(page, []byte("{{VERSION}}"), []byte(version))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(page)
}

func (s *server) handleAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	data, err := fs.ReadFile(uiFiles, "ui/"+name)
	if err != nil || name == "index.html" {
		http.NotFound(w, r)
		return
	}
	ctype := mime.TypeByExtension(filepath.Ext(name))
	switch filepath.Ext(name) {
	case ".js":
		ctype = "text/javascript; charset=utf-8"
	case ".css":
		ctype = "text/css; charset=utf-8"
	case ".svg":
		ctype = "image/svg+xml"
	}
	w.Header().Set("Content-Type", ctype)
	w.Write(data)
}

func (s *server) handleDownload(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	o, ok := s.outputs[r.PathValue("id")]
	s.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	data := o.data
	if o.path != "" {
		var err error
		if data, err = os.ReadFile(o.path); err != nil {
			http.Error(w, "The saved file is no longer available", http.StatusNotFound)
			return
		}
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": o.name}))
	w.Write(data)
}

type infoResponse struct {
	Version          string   `json:"version"`
	Library          string   `json:"library"`
	Native           bool     `json:"native"`
	Window           bool     `json:"window"`
	SaveDir          string   `json:"saveDir"`
	KeysDir          string   `json:"keysDir"`
	Resolvers        []string `json:"resolvers"`
	DefaultTSA       []string `json:"defaultTsa"`
	Algorithms       []string `json:"algorithms"`
	DefaultAlgorithm string   `json:"defaultAlgorithm"`
	Formats          []string `json:"formats"`
}

func (s *server) handleInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, infoResponse{version, sdpp.Version, s.native, s.window.Load(), s.saveDir, s.keysDir,
		sdpp.ResolverNames, defaultTSAURLs, sdpp.Algorithms, sdpp.DefaultAlgorithm, sdpp.SupportedFormats})
}

func (s *server) handlePing(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.lastPing = time.Now()
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) handleBye(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.byeAt = time.Now()
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) handleQuit(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	go func() {
		time.Sleep(200 * time.Millisecond)
		s.Quit()
	}()
}

// idle reports whether the page has been closed (or silent) long enough to exit.
func (s *server) idle(now time.Time, grace, silent time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastPing.IsZero() {
		return false
	}
	if !s.byeAt.IsZero() && s.byeAt.After(s.lastPing) && now.Sub(s.byeAt) > grace {
		return true
	}
	return now.Sub(s.lastPing) > silent
}

// --- files ---

type fileInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Path        string `json:"path,omitempty"`
	Size        int64  `json:"size"`
	Format      string `json:"format"`
	FormatLabel string `json:"formatLabel"`
	Signed      string `json:"signed"`
	Sidecar     string `json:"sidecar,omitempty"`
	IsKey       bool   `json:"isKey"`
	Encrypted   bool   `json:"encrypted"`
	// SignsFor is the DNS name in a key file; KeyProblem says why the file cannot be used as a key.
	SignsFor   string `json:"signsFor,omitempty"`
	KeyProblem string `json:"keyProblem,omitempty"`
	IsSidecar  bool   `json:"isSidecar"`
}

func describe(e *entry, data []byte) fileInfo {
	info := fileInfo{ID: e.id, Name: e.name, Path: e.path, Size: int64(len(data))}
	info.IsSidecar = isSidecarName(e.name)
	if !info.IsSidecar && len(data) <= sdpp.MaxKeyFile && looksLikeKey(data) {
		if label, err := sdpp.KeyFileLabel(data); err != nil {
			info.KeyProblem = friendlyError(err)
		} else {
			info.IsKey, info.Encrypted = true, label.Encrypted
			info.SignsFor = signerName(label.Domain, label.Selector)
		}
	}
	info.Format = sdpp.DetectFormat(data, e.name)
	info.FormatLabel = formatLabel(info.Format)
	if info.Format != "" {
		if found, err := sdpp.ExtractEmbedded(data, e.name); err == nil && found != nil && found.Payload != nil {
			info.Signed = "embedded"
		}
	}
	if e.path != "" {
		if _, p, _ := sidecarFor(e.path); p != "" {
			info.Sidecar = filepath.Base(p)
			if info.Signed == "" {
				info.Signed = "detached"
			}
		}
	}
	return info
}

func (s *server) handleUpload(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(strings.ReplaceAll(r.URL.Query().Get("name"), "\\", "/"))
	if name == "" || name == "." || name == "/" {
		name = "file"
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxUpload+1))
	if err != nil {
		fail(w, "file", err)
		return
	}
	if len(data) > maxUpload {
		fail(w, "file", errors.New("Files up to 1 GiB are supported"))
		return
	}
	e := &entry{name: name, data: data}
	s.addEntry(e)
	writeJSON(w, http.StatusOK, describe(e, data))
}

func (s *server) handlePick(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Purpose string `json:"purpose"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
	}
	if !s.native {
		fail(w, "", errors.New("Native file dialogs are not available; choose the file in the page instead"))
		return
	}
	path, err := nativePick(req.Purpose)
	if err != nil {
		fail(w, "", err)
		return
	}
	if path == "" {
		writeJSON(w, http.StatusOK, map[string]bool{"cancelled": true})
		return
	}
	if req.Purpose == "folder" {
		writeJSON(w, http.StatusOK, map[string]string{"path": path})
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fail(w, "", err)
		return
	}
	e := &entry{name: filepath.Base(path), path: path}
	if req.Purpose == "key" {
		e.data = data
	}
	s.addEntry(e)
	writeJSON(w, http.StatusOK, describe(e, data))
}

func (s *server) handleReveal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
	}
	s.mu.Lock()
	ok := s.written[req.Path]
	s.mu.Unlock()
	if !ok {
		fail(w, "", errors.New("Unknown file"))
		return
	}
	if err := revealPath(req.Path); err != nil {
		fail(w, "", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleSaveAs copies a result to a place chosen in a native Save dialog (used by the app window,
// whose web view cannot download files on every platform).
func (s *server) handleSaveAs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
	}
	s.mu.Lock()
	o, ok := s.outputs[req.ID]
	s.mu.Unlock()
	if !ok {
		fail(w, "", errors.New("Unknown file"))
		return
	}
	if !s.native {
		fail(w, "", errors.New("Native file dialogs are not available on this computer"))
		return
	}
	data := o.data
	if o.path != "" {
		var err error
		if data, err = os.ReadFile(o.path); err != nil {
			fail(w, "", errors.New("The saved file is no longer available"))
			return
		}
	}
	dest, err := nativeSave(o.name)
	if err != nil {
		fail(w, "", err)
		return
	}
	if dest == "" {
		writeJSON(w, http.StatusOK, map[string]bool{"cancelled": true})
		return
	}
	write := os.WriteFile
	if _, _, err := sdpp.PublicFileOwner(data); err == nil {
		write = writeNew
	}
	if err := write(dest, data, 0o644); err != nil {
		fail(w, "", err)
		return
	}
	s.mu.Lock()
	s.written[dest] = true
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"path": dest})
}

// --- signing ---

type signRequest struct {
	File       string `json:"file"`
	Key        string `json:"key"`
	Passphrase string `json:"passphrase"`
	Embed      bool   `json:"embed"`
	// Timestamp adds a trusted timestamp; omitted means yes.
	Timestamp     *bool `json:"timestamp"`
	NoDNSEvidence bool  `json:"noDnsEvidence"`
	// TSAURL replaces the default authorities with one authority.
	TSAURL string `json:"tsaUrl"`
	Source string `json:"source"`
	Folder string `json:"folder"`
}

type savedFile struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	DownloadName string `json:"downloadName"`
	Path         string `json:"path"`
	Size         int64  `json:"size"`
	Role         string `json:"role"`
}

// timeInfo is a timestamp added while signing.
type timeInfo struct {
	sdpp.TimestampTrust
	Time         int64  `json:"time"`
	Text         string `json:"text"`
	Authority    string `json:"authority"`
	URL          string `json:"url"`
	NotAfter     int64  `json:"notAfter"`
	NotAfterText string `json:"notAfterText"`
	Joint        bool   `json:"dnsEvidence"`
}

func newTimeInfo(s *stampResult) *timeInfo {
	if s == nil {
		return nil
	}
	return &timeInfo{s.Proof.TimestampTrust, s.Proof.Time, formatTime(s.Proof.Time), s.Proof.Authority, s.URL, s.Proof.NotAfter, formatTime(s.Proof.NotAfter), s.Joint}
}

type signResponse struct {
	Mode               string      `json:"mode"`
	Format             string      `json:"format"`
	FormatLabel        string      `json:"formatLabel"`
	Algorithm          string      `json:"algorithm"`
	AlgorithmLabel     string      `json:"algorithmLabel"`
	Domain             string      `json:"domain"`
	Selector           string      `json:"selector"`
	DNSName            string      `json:"dnsName"`
	Files              []savedFile `json:"files"`
	Records            string      `json:"records"`
	RecordCount        int         `json:"recordCount"`
	SignedBytes        int         `json:"signedBytes"`
	TimestampRequested bool        `json:"timestampRequested"`
	Timestamp          *timeInfo   `json:"timestamp"`
	Warnings           []string    `json:"warnings"`
	Folder             string      `json:"folder"`
	NextTo             bool        `json:"nextToOriginal"`
	Updated            bool        `json:"updatedSidecar"`
}

// loadKeyEntry loads the chosen key, reporting which field needs attention.
func (s *server) loadKeyEntry(id, passphrase string) (*sdpp.KeyFile, string, error) {
	if id == "" {
		return nil, "key", errors.New("Choose your private key file (.pem)")
	}
	e, err := s.entry(id)
	if err != nil {
		return nil, "key", err
	}
	if e.size() > sdpp.MaxKeyFile {
		return nil, "key", fmt.Errorf("%s does not look like a key file (larger than %d KiB)", e.name, sdpp.MaxKeyFile/1024)
	}
	data, err := e.read(sdpp.MaxKeyFile)
	if err != nil {
		return nil, "key", err
	}
	label, err := sdpp.KeyFileLabel(data)
	if err != nil {
		return nil, "key", fmt.Errorf("%s: %w", e.name, err)
	}
	otherAlgorithm := func(err error) bool { return strings.Contains(err.Error(), "unsupported private key algorithm") }
	notMLDSA := fmt.Errorf("%s is not an ML-DSA key. SDPP signs with ML-DSA-87 or ML-DSA-65 keys only: create one in Keys", e.name)
	if label.Encrypted {
		if passphrase == "" {
			return nil, "passphrase", errors.New("This key is protected with a passphrase. Enter it to sign")
		}
		k, err := sdpp.LoadKeyFile(data, []byte(passphrase))
		if err != nil {
			if otherAlgorithm(err) {
				return nil, "key", notMLDSA
			}
			return nil, "passphrase", errors.New("Wrong passphrase, or the key file is not supported")
		}
		return k, "", nil
	}
	k, err := sdpp.LoadKeyFile(data, nil)
	if err != nil {
		if otherAlgorithm(err) {
			return nil, "key", notMLDSA
		}
		return nil, "key", fmt.Errorf("%s is not a usable private key: %s", e.name, friendlyError(err))
	}
	return k, "", nil
}

// signingKey loads the chosen key and, when DNS may be asked, compares it with the published one.
func (s *server) signingKey(req *signRequest, timestamp bool, warn func(string)) (*sdpp.KeyFile, string, error) {
	k, field, err := s.loadKeyEntry(req.Key, req.Passphrase)
	if err != nil || !timestamp || req.NoDNSEvidence {
		return k, field, err
	}
	warning, err := checkSigningKey(k)
	if warning != "" {
		warn(warning + ".")
	}
	if unconfirmed := (*unconfirmedKey)(nil); errors.As(err, &unconfirmed) {
		err = fmt.Errorf("%w. To sign without checking DNS, turn off “Include DNSSEC evidence”", err)
	}
	return k, "key", err
}

func checkSigner(domain, selector string) (string, string, error) {
	if domain == "" {
		return "", "domain", errors.New("Enter the domain you are signing for")
	}
	if selector == "" {
		return "", "selector", errors.New("Enter the key selector")
	}
	name, err := sdpp.DNSName(domain, selector)
	if err != nil {
		return "", "domain", err
	}
	return name, "", nil
}

// timestampSetup returns the authorities to ask and the roots that must validate their tokens
// (nil authorities: no timestamp), and the field to blame on error.
func timestampSetup(req *signRequest) ([]string, *stampRoots, string, error) {
	if req.Timestamp != nil && !*req.Timestamp {
		return nil, nil, "", nil
	}
	urls := append([]string(nil), defaultTSAURLs...)
	if u := strings.TrimSpace(req.TSAURL); u != "" {
		if checkTSAURL(u) != nil {
			return nil, nil, "tsa", errors.New("Enter an http:// or https:// timestamp authority URL, or leave it empty to use the default authorities")
		}
		urls = []string{u}
	}
	roots, err := tsaRoots(nil)
	if err != nil {
		return nil, nil, "", err
	}
	return urls, roots, "", nil
}

// noTimestamp is the non-blocking warning for a file signed without its timestamp.
func noTimestamp(path string, err error) string {
	return fmt.Sprintf("No trusted timestamp was added: %s. The signature is valid without one; to add one later, run: sdpp timestamp \"%s\" --in-place",
		strings.TrimSuffix(errorMessage(err), "."), path)
}

// freePair returns dir/name, or a numbered variant, such that neither the file nor its .sdpp exists.
func freePair(dir, name string) string {
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; ; i++ {
		n := name
		if i > 1 {
			n = fmt.Sprintf("%s-%d%s", stem, i, ext)
		}
		p := filepath.Join(dir, n)
		if !fileExists(p) && !fileExists(p+".sdpp") {
			return p
		}
	}
}

func (s *server) handleSign(w http.ResponseWriter, r *http.Request) {
	var req signRequest
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
	}
	if req.File == "" {
		fail(w, "file", errors.New("Choose a file to sign"))
		return
	}
	fe, err := s.entry(req.File)
	if err != nil {
		fail(w, "file", err)
		return
	}
	source := strings.TrimSpace(req.Source)
	if source != "" {
		if err := checkSourceURI(source); err != nil {
			fail(w, "source", err)
			return
		}
	}
	urls, roots, field, err := timestampSetup(&req)
	if err != nil {
		fail(w, field, err)
		return
	}
	data, err := fe.read(maxUpload)
	if err != nil {
		fail(w, "file", err)
		return
	}
	out := signResponse{Mode: "detached", Files: []savedFile{}, Warnings: []string{}, TimestampRequested: urls != nil}
	warn := func(m string) { out.Warnings = append(out.Warnings, m) }
	key, field, err := s.signingKey(&req, urls != nil, warn)
	if err != nil {
		fail(w, field, err)
		return
	}
	out.Domain, out.Selector, out.DNSName = key.Domain, key.Selector, key.Selector+"._sdpp."+key.Domain
	out.Algorithm, out.AlgorithmLabel = key.Key.Algorithm(), guiAlgorithmLabel(key.Key.Algorithm())
	dir := s.saveDir
	if fe.path != "" {
		dir, out.NextTo = filepath.Dir(fe.path), true
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fail(w, "", err)
		return
	}
	out.Folder = dir

	var signed []byte
	if req.Embed {
		var binding string
		signed, binding, err = embedSign(data, fe.name, key, source, warn)
		switch {
		case err == nil:
			out.Mode, out.Format = "embedded", binding
		case cannotEmbed(err):
			if f := sdpp.DetectFormat(data, fe.name); f != "" {
				warn(fmt.Sprintf("This %s cannot carry its signature inside (%s), so the signature is in a separate .sdpp file.",
					formatName(f), strings.TrimSuffix(errorMessage(err), ".")))
			}
		default:
			fail(w, "file", err)
			return
		}
	}
	out.FormatLabel = formatLabel(out.Format)

	var stampErr error
	addStamp := func(target []byte, name string) []byte {
		if urls == nil {
			return target
		}
		stamped, st, err := stamp(target, name, newTSAClient(urls, nil, req.NoDNSEvidence), roots, sdpp.LastRecord, false)
		if err != nil {
			stampErr = err
			return target
		}
		out.Timestamp = newTimeInfo(st)
		if st.Warning != "" {
			warn(st.Warning)
		}
		return stamped
	}

	var payload []byte
	if out.Mode == "embedded" {
		signed = addStamp(signed, fe.name)
		if found, _ := sdpp.ExtractEmbedded(signed, fe.name); found != nil {
			payload, out.SignedBytes = found.Payload, len(found.Content)
		}
		p, err := writeFree(dir, signedName(fe.name), signed, 0o666)
		if err != nil {
			fail(w, "", err)
			return
		}
		out.Files = append(out.Files, s.saved(p, "signed"))
	} else {
		out.SignedBytes = len(data)
		origPath := fe.path
		var existing []byte
		if origPath != "" {
			var p string
			if existing, p, err = sidecarFor(origPath); err != nil {
				fail(w, "", err)
				return
			}
			out.Updated = p != ""
		} else {
			origPath = freePair(dir, fe.name)
		}
		sidecarPath := origPath + ".sdpp"
		sidecar, err := detachedSign(data, existing, filepath.Base(sidecarPath), key, source, warn)
		if err != nil {
			fail(w, "file", err)
			return
		}
		sidecar = addStamp(sidecar, filepath.Base(sidecarPath))
		payload = sidecar
		if fe.path == "" {
			if err := writeNew(origPath, data, 0o666); err != nil {
				fail(w, "", err)
				return
			}
		}
		if out.Updated {
			err = replaceFile(sidecarPath, sidecar)
		} else {
			err = writeNew(sidecarPath, sidecar, 0o666)
		}
		if err != nil {
			if fe.path == "" {
				os.Remove(origPath)
			}
			fail(w, "", err)
			return
		}
		out.Files = append(out.Files, s.saved(origPath, "original"), s.saved(sidecarPath, "sidecar"))
	}
	if stampErr != nil {
		warn(noTimestamp(out.Files[len(out.Files)-1].Path, stampErr))
	}
	out.Records = string(payload)
	if lines, err := sdpp.ParseSidecar(payload); err == nil {
		out.RecordCount = len(lines)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) saved(path, role string) savedFile {
	return s.savedAs(path, filepath.Base(path), role)
}

// savedAs registers a written file for download under name.
func (s *server) savedAs(path, name, role string) savedFile {
	var size int64
	if st, err := os.Stat(path); err == nil {
		size = st.Size()
	}
	id := s.addOutput(&output{name: name, path: path})
	return savedFile{ID: id, Name: filepath.Base(path), DownloadName: name, Path: path, Size: size, Role: role}
}

type folderFile struct {
	Path      string    `json:"path"`
	Timestamp *timeInfo `json:"timestamp"`
}

type signFolderResponse struct {
	Folder             string       `json:"folder"`
	Detached           bool         `json:"detached"`
	Written            []string     `json:"written"`
	Files              []folderFile `json:"files"`
	Warnings           []string     `json:"warnings"`
	Domain             string       `json:"domain"`
	Selector           string       `json:"selector"`
	Algorithm          string       `json:"algorithm"`
	AlgorithmLabel     string       `json:"algorithmLabel"`
	TimestampRequested bool         `json:"timestampRequested"`
	Timestamped        int          `json:"timestamped"`
	Error              string       `json:"error,omitempty"`
}

func (s *server) handleSignFolder(w http.ResponseWriter, r *http.Request) {
	var req signRequest
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
	}
	folder := strings.TrimSpace(req.Folder)
	if folder == "" {
		fail(w, "folder", errors.New("Choose the folder to sign"))
		return
	}
	if st, err := os.Stat(folder); err != nil || !st.IsDir() {
		fail(w, "folder", fmt.Errorf("%s is not a folder", folder))
		return
	}
	urls, roots, field, err := timestampSetup(&req)
	if err != nil {
		fail(w, field, err)
		return
	}
	warnings := []string{}
	warn := func(m string) { warnings = append(warnings, m) }
	key, field, err := s.signingKey(&req, urls != nil, warn)
	if err != nil {
		fail(w, field, err)
		return
	}
	pointers, err := keyPointers(key)
	if err != nil {
		fail(w, "", err)
		return
	}
	written, err := sdpp.SignFolder(folder, key.Domain, key.Selector, key.Key, &sdpp.SignFolderOptions{Detached: !req.Embed, Warn: warn,
		WitnessPointers: pointers})
	if written == nil {
		written = []string{}
	}
	s.mu.Lock()
	for _, p := range written {
		s.written[p] = true
	}
	s.mu.Unlock()
	stamps := map[string]*stampResult{}
	if urls != nil && len(written) > 0 {
		stamps = stampFolder(written, newTSAClient(urls, nil, req.NoDNSEvidence), roots, warn, nil)
	}
	files := []folderFile{}
	for _, p := range written {
		files = append(files, folderFile{Path: p, Timestamp: newTimeInfo(stamps[p])})
	}
	resp := signFolderResponse{Folder: folder, Detached: !req.Embed, Written: written, Files: files, Warnings: warnings, Domain: key.Domain,
		Selector: key.Selector, Algorithm: key.Key.Algorithm(), AlgorithmLabel: guiAlgorithmLabel(key.Key.Algorithm()),
		TimestampRequested: urls != nil, Timestamped: len(stamps)}
	if err != nil {
		resp.Error = friendlyError(err)
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- verifying ---

type detailRow struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

type verifyRecord struct {
	*sdpp.WitnessReport
	Resolvers        []string                 `json:"resolvers,omitempty"`
	DisplayDomain    string                   `json:"displayDomain"`
	AccuracyMs       *float64                 `json:"accuracyMs"`
	Status           string                   `json:"status"`
	Kind             string                   `json:"kind"`
	Reason           string                   `json:"reason"`
	Domain           string                   `json:"domain"`
	Selector         string                   `json:"selector"`
	Algorithm        string                   `json:"algorithm"`
	AlgorithmLabel   string                   `json:"algorithmLabel"`
	Authorization    string                   `json:"authorization"`
	Time             *int64                   `json:"time"`
	TimeText         string                   `json:"timeText"`
	TimeStatus       string                   `json:"timeStatus"`
	Tokens           int                      `json:"tokens"`
	TrustedTime      string                   `json:"trustedTime"`
	Authority        string                   `json:"authority"`
	RenewedTime      string                   `json:"renewedTime"`
	RenewedAuthority string                   `json:"renewedAuthority"`
	RenewBefore      string                   `json:"renewBefore"`
	TimeWarnings     []string                 `json:"timeWarnings"`
	Proofs           []sdpp.TimestampEvidence `json:"proofs"`
	Details          []detailRow              `json:"details"`
	OfflineValid     bool                     `json:"offlineValid"`
	OfflineReason    string                   `json:"offlineReason"`
	Record           string                   `json:"record"`
	RegistrationRows []registrationRow        `json:"registrationRows,omitempty"`
}

type verifyResponse struct {
	Summary        sdpp.VerificationSummary `json:"summary"`
	Name           string                   `json:"name"`
	ExpectedDomain string                   `json:"expectedDomain,omitempty"`
	DomainMismatch bool                     `json:"domainMismatch,omitempty"`
	// Binding is the detected format ("detached" for a sidecar or an unsupported format), also for
	// an unsigned file; Signature says where the signatures are: "embedded", "detached", "unreadable"
	// (a malformed embedded block) or "none".
	Binding          string         `json:"binding"`
	BindingLabel     string         `json:"bindingLabel"`
	Signature        string         `json:"signature"`
	SidecarName      string         `json:"sidecarName"`
	Verified         bool           `json:"verified"`
	Records          []verifyRecord `json:"records"`
	KeyLookups       int            `json:"keyLookups"`
	HTTPSLookups     int            `json:"httpsLookups"`
	Resolver         string         `json:"resolver"`
	RegistrationNote string         `json:"registrationNote,omitempty"`
}

func statusKind(status string) string {
	switch status {
	case sdpp.StatusVerifiedDNSSEC, sdpp.StatusVerifiedDNSHTTPS, sdpp.StatusVerifiedDNS, sdpp.StatusVerifiedPublicRecord:
		return "verified"
	case sdpp.StatusInvalid, sdpp.StatusRevoked:
		return "invalid"
	}
	return "other"
}

// detailRows are the rows of the Details disclosure: the command line's verify rows, with the
// algorithm worded for the app.
func detailRows(r sdpp.Result) []detailRow {
	rows := []detailRow{}
	for _, row := range resultRows(r) {
		if row[0] == "Algorithm" {
			row[1] = guiAlgorithmLabel(r.Algorithm)
		}
		rows = append(rows, detailRow{row[0], row[1]})
	}
	return rows
}

func newVerifyRecord(rec sdpp.Result) verifyRecord {
	vr := verifyRecord{WitnessReport: rec.WitnessReport, Resolvers: rec.Resolvers, Status: rec.Status, Kind: statusKind(rec.Status), Reason: rec.Reason, Domain: rec.Domain, DisplayDomain: sdpp.DisplayDomain(rec.Domain),
		Selector: rec.Selector, Algorithm: rec.Algorithm, Authorization: authorization(rec), Time: rec.Time,
		TimeWarnings: []string{}, Details: detailRows(rec)}
	if rec.Algorithm != "" {
		vr.AlgorithmLabel = guiAlgorithmLabel(rec.Algorithm)
	}
	if rec.Time != nil {
		vr.TimeText = formatTime(*rec.Time)
	}
	if te := rec.TimeEvidence; te != nil {
		vr.AccuracyMs = te.AccuracyMs
		vr.Proofs = te.Proofs
		vr.TimeStatus, vr.Tokens, vr.Authority, vr.RenewedAuthority = te.Status, te.Tokens, te.Authority, te.RenewedAuthority
		if te.TrustedTime != nil {
			vr.TrustedTime = formatTime(*te.TrustedTime)
		}
		if te.RenewedTime != nil {
			vr.RenewedTime = formatTime(*te.RenewedTime)
		}
		if te.RenewBefore != nil {
			vr.RenewBefore = formatTime(*te.RenewBefore)
		}
		if te.Warnings != nil {
			vr.TimeWarnings = te.Warnings
		}
	}
	return vr
}

func (s *server) verificationSidecar(fe *entry, id string) ([]byte, string, error) {
	if id != "" {
		se, err := s.entry(id)
		if err != nil {
			return nil, "", err
		}
		data, err := se.read(sdpp.MaxSDPPData + 1)
		return data, se.name, err
	}
	if fe.path == "" {
		return nil, "", nil
	}
	data, path, err := sidecarFor(fe.path)
	if path != "" {
		path = filepath.Base(path)
	}
	return data, path, err
}

func (s *server) handleVerificationEvidence(w http.ResponseWriter, r *http.Request) {
	var req struct {
		File, Sidecar, Line string
		Record              int
		Renew, Confirm      bool
	}
	if err := decodeJSON(r, &req); err != nil || !req.Confirm {
		fail(w, "", errors.New("Confirm the evidence request first"))
		return
	}
	fe, err := s.entry(req.File)
	if err != nil {
		fail(w, "file", err)
		return
	}
	data, err := fe.read(maxUpload)
	if err != nil {
		fail(w, "file", err)
		return
	}
	sidecar, name, err := s.verificationSidecar(fe, req.Sidecar)
	if err != nil {
		fail(w, "sidecar", err)
		return
	}
	// Files picked through a native dialog may have changed since verification.
	insp, err := inspectData(data, sidecar, fe.name)
	index := req.Record - 1
	if err != nil || insp == nil || index < 0 || index >= len(insp.Records) ||
		insp.Records[index].Record != req.Line || !insp.Records[index].Valid {
		fail(w, "file", errors.New("Verify the selected signature again before saving evidence"))
		return
	}
	roots, err := tsaRoots(nil)
	if err != nil {
		fail(w, "", err)
		return
	}
	updated, stamped, err := recipientStamp(data, sidecar, fe.name, fmt.Sprint(req.Record), req.Renew,
		newTSAClient(defaultTSAURLs, nil, false), roots)
	if err != nil {
		fail(w, "", err)
		return
	}
	if sidecar == nil {
		name = fe.name
	}
	id := s.addOutput(&output{name: name, data: updated})
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "name": name, "renewBefore": formatTime(stamped.Proof.NotAfter)})
}

func (s *server) handleVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ExpectedDomain   string   `json:"expectedDomain"`
		ConfirmPublisher bool     `json:"confirmPublisher"`
		WitnessIDs       []string `json:"witnessIds"`
		MinWitnesses     int      `json:"minWitnesses"`
		LocalDNSSEC      bool     `json:"localDnssec"`
		File             string   `json:"file"`
		Sidecar          string   `json:"sidecar"`
		Resolver         string   `json:"resolver"`
		TSARoots         string   `json:"tsaRoots"`
		// Registration asks when the signing domains were registered (off by default): it contacts
		// IANA and the registries' RDAP servers and never changes the results.
		Registration bool `json:"registration"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
	}
	if req.ExpectedDomain != "" {
		expected, err := sdpp.InputDomain(req.ExpectedDomain)
		req.ExpectedDomain = expected
		if err != nil {
			fail(w, "expectedDomain", errors.New("Enter a lowercase DNS domain, for example example.org"))
			return
		}
	}
	if req.File == "" {
		fail(w, "file", errors.New("Choose a file to verify"))
		return
	}
	fe, err := s.entry(req.File)
	if err != nil {
		fail(w, "file", err)
		return
	}
	data, err := fe.read(maxUpload)
	if err != nil {
		fail(w, "file", err)
		return
	}
	sidecar, sidecarName, err := s.verificationSidecar(fe, req.Sidecar)
	if err != nil {
		fail(w, "sidecar", err)
		return
	}
	resolver := req.Resolver
	if !slices.Contains(sdpp.ResolverNames, resolver) {
		resolver = sdpp.ResolverNames[0]
	}
	var roots []byte
	if req.TSARoots != "none" {
		roots = []byte(builtinTSARoots)
	}
	report, err := sdpp.Verify(data, &sdpp.VerifyOptions{Sidecar: sidecar, Filename: fe.name, Resolver: resolver,
		TSARoots: roots, LocalDNSSEC: req.LocalDNSSEC, LookupTXT: s.lookupTXT,
		Witness:       sdpp.WitnessOptions{IDs: req.WitnessIDs, MinWitnesses: req.MinWitnesses, Get: witnessGet},
		FetchHTTPSKey: publisherConfirmation(req.ConfirmPublisher, s.fetchHTTPSKey)})
	if err != nil {
		fail(w, "", err)
		return
	}
	out := verifyResponse{Name: fe.name, Binding: report.Binding, BindingLabel: formatLabel(report.Binding),
		Verified: sdpp.IsVerified(report), Records: []verifyRecord{}, KeyLookups: report.KeyLookups,
		HTTPSLookups: report.HTTPSLookups, Resolver: resolver, SidecarName: sidecarName, Signature: "none"}
	insp, _ := inspectData(data, sidecar, fe.name)
	switch {
	case insp != nil:
		out.Signature = insp.Signature
	case sidecar != nil:
		out.Signature = "detached"
	case fileLevelFailure(report) && report.Binding != "detached":
		out.Signature = "unreadable"
	}
	out.ExpectedDomain = req.ExpectedDomain
	out.Summary = report.Summary(req.ExpectedDomain)
	for i, rec := range report.Records {
		vr := newVerifyRecord(rec)
		if req.ExpectedDomain != "" && rec.Domain != req.ExpectedDomain {
			out.Verified = false
			out.DomainMismatch = true
		}
		if insp != nil && i < len(insp.Records) && rec.Status != sdpp.StatusUnsigned {
			vr.OfflineValid, vr.OfflineReason, vr.Record = insp.Records[i].Valid, insp.Records[i].Reason, insp.Records[i].Record
		}
		out.Records = append(out.Records, vr)
	}
	if req.Registration {
		records := signedRecords(data, sidecar, fe.name, report.Records)
		signals := lookupSignals(records, s.signalFetch())
		for i := range out.Records {
			out.Records[i].RegistrationRows = signals.view(i)
		}
		out.RegistrationNote = signals.note()
	}
	writeJSON(w, http.StatusOK, out)
}

// signalFetch is the fetches of the informational lookups, with the server's test hooks.
func (s *server) signalFetch() signalFetch {
	return signalFetch{url: s.fetchURL}
}

// --- keys ---

type keygenResponse struct {
	KeyID          string      `json:"keyId"`
	KeyName        string      `json:"keyName"`
	Encrypted      bool        `json:"encrypted"`
	Path           string      `json:"path"`
	Folder         string      `json:"folder"`
	Files          []savedFile `json:"files"`
	Algorithm      string      `json:"algorithm"`
	AlgorithmName  string      `json:"algorithmName"`
	AlgorithmLabel string      `json:"algorithmLabel"`
	Domain         string      `json:"domain"`
	Selector       string      `json:"selector"`
	SignsFor       string      `json:"signsFor"`
	DNSName        string      `json:"dnsName"`
	TXT            string      `json:"txt"`
	ZoneLine       string      `json:"zoneLine"`
	HTTPSURL       string      `json:"httpsUrl"`
	HTTPSBody      string      `json:"httpsBody"`
	PubURL         string      `json:"pubUrl"`
	PubBody        string      `json:"pubBody"`
	Revocation     string      `json:"revocation"`
	PH             string      `json:"ph"`
	Tombstone      string      `json:"httpsRevocation"`
}

func (s *server) handleKeygen(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain     string `json:"domain"`
		Selector   string `json:"selector"`
		Algorithm  string `json:"alg"`
		Passphrase string `json:"passphrase"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
	}
	domain, selector := normalizeDomain(req.Domain), strings.ToLower(strings.TrimSpace(req.Selector))
	if _, field, err := checkSigner(domain, selector); err != nil {
		fail(w, field, err)
		return
	}
	alg := strings.TrimSpace(req.Algorithm)
	if alg == "" {
		alg = sdpp.DefaultAlgorithm
	}
	if !slices.Contains(sdpp.Algorithms, alg) {
		fail(w, "alg", errors.New("Choose ML-DSA-87 or ML-DSA-65"))
		return
	}
	if len([]rune(req.Passphrase)) < 8 {
		fail(w, "passphrase", errors.New("Choose a passphrase of at least 8 characters"))
		return
	}
	if err := os.MkdirAll(s.keysDir, 0o700); err != nil {
		fail(w, "", err)
		return
	}
	base := filepath.Join(s.keysDir, selector)
	k, err := createKey(alg, domain, selector, s.keysDir, base+".pem", []byte(req.Passphrase))
	if err != nil {
		fail(w, "", err)
		return
	}
	ke := &entry{name: filepath.Base(k.KeyFile), path: k.KeyFile, data: []byte(k.pem)}
	s.addEntry(ke)
	revocation, _ := sdpp.RevocationTXTRecord(k.Algorithm)
	writeJSON(w, http.StatusOK, keygenResponse{
		KeyID: ke.id, KeyName: ke.name, Encrypted: true, Path: k.KeyFile, Folder: s.keysDir,
		Files:     []savedFile{s.saved(k.KeyFile, "private"), s.saved(k.HTTPSFile, "record"), s.saved(k.PubFile, "public")},
		Algorithm: k.Algorithm, AlgorithmName: algorithmName(k.Algorithm), AlgorithmLabel: guiAlgorithmLabel(k.Algorithm),
		Domain: domain, Selector: selector, SignsFor: signerName(domain, selector), DNSName: k.DNSName, TXT: k.DNSTXT,
		ZoneLine: fmt.Sprintf("%s. IN TXT \"%s\"", k.DNSName, k.DNSTXT),
		HTTPSURL: k.HTTPSURL, HTTPSBody: k.httpsBody, PubURL: k.PubURL, PubBody: k.pubBody, Revocation: revocation, PH: k.PH, Tombstone: k.Tombstone,
	})
}

func (s *server) handleLoadKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key        string `json:"key"`
		Passphrase string `json:"passphrase"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
	}
	key, field, err := s.loadKeyEntry(req.Key, req.Passphrase)
	if err != nil {
		fail(w, field, err)
		return
	}
	domain, selector, dnsName := key.Domain, key.Selector, key.Selector+"._sdpp."+key.Domain
	ke, _ := s.entry(req.Key)
	k, err := publication(key.Key, domain, selector, "")
	if err != nil {
		fail(w, "key", err)
		return
	}
	alg, txt := k.Algorithm, k.DNSTXT
	revocation, _ := sdpp.RevocationTXTRecord(alg)
	txtBytes, pubBytes := []byte(k.httpsBody), []byte(k.pubBody)
	txtID := s.addOutput(&output{name: k.HTTPSFile, data: txtBytes})
	pubID := s.addOutput(&output{name: k.PubFile, data: pubBytes})
	folder := ""
	if ke.path != "" {
		folder = filepath.Dir(ke.path)
	}
	writeJSON(w, http.StatusOK, keygenResponse{
		KeyID: ke.id, KeyName: ke.name, Encrypted: req.Passphrase != "", Path: ke.path, Folder: folder,
		Files: []savedFile{
			{ID: txtID, Name: k.HTTPSFile, DownloadName: k.HTTPSFile, Size: int64(len(txtBytes)), Role: "record"},
			{ID: pubID, Name: k.PubFile, DownloadName: k.PubFile, Size: int64(len(pubBytes)), Role: "public"},
		},
		Algorithm: alg, AlgorithmName: algorithmName(alg), AlgorithmLabel: guiAlgorithmLabel(alg),
		Domain: domain, Selector: selector, SignsFor: signerName(domain, selector), DNSName: dnsName, TXT: txt,
		ZoneLine: fmt.Sprintf("%s. IN TXT \"%s\"", dnsName, txt),
		HTTPSURL: k.HTTPSURL, HTTPSBody: k.httpsBody, PubURL: k.PubURL, PubBody: k.pubBody, Revocation: revocation, PH: k.PH, Tombstone: k.Tombstone,
	})
}

func (s *server) outputBytes(id, suffix string) ([]byte, error) {
	s.mu.Lock()
	o, ok := s.outputs[id]
	s.mu.Unlock()
	if !ok || (suffix != "" && !strings.HasSuffix(o.name, suffix)) {
		return nil, errors.New("Unknown generated file; create or load your key again")
	}
	if o.path != "" {
		return readHead(o.path, sdpp.MaxPublicKeyFile+1)
	}
	return o.data, nil
}

// handleExportWebFiles writes the generated <stem>.txt and <stem>.pub files directly into
// <folder>/.well-known/sdpp/ so publishers do not have to create nested folders by hand.
func (s *server) handleExportWebFiles(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Folder   string `json:"folder"`
		Selector string `json:"selector"`
		Domain   string `json:"domain"`
		PH       string `json:"ph"`
		TxtID    string `json:"txtId"`
		PubID    string `json:"pubId"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
	}
	folder := strings.TrimSpace(req.Folder)
	if folder == "" {
		fail(w, "folder", errors.New("Choose your website's root folder"))
		return
	}
	st, err := os.Stat(folder)
	if err != nil || !st.IsDir() {
		fail(w, "folder", errors.New("That folder does not exist"))
		return
	}
	stem, err := sdpp.KeyFileStem(req.PH)
	if err != nil {
		fail(w, "", err)
		return
	}
	txtData, err := s.outputBytes(req.TxtID, ".txt")
	if err != nil {
		fail(w, "", err)
		return
	}
	pubData, err := s.outputBytes(req.PubID, ".pub")
	if err != nil {
		fail(w, "", err)
		return
	}
	txt, err := sdpp.ValidateKeyFile(txtData, req.Domain, req.Selector, "", req.PH, stem+".txt")
	if err != nil {
		fail(w, "", err)
		return
	}
	pub, err := sdpp.ValidateKeyFile(pubData, req.Domain, req.Selector, txt.Algorithm, req.PH, stem+".pub")
	if err != nil {
		fail(w, "", err)
		return
	}
	destDir := filepath.Join(folder, ".well-known", "sdpp")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		fail(w, "folder", err)
		return
	}
	txtPath := filepath.Join(destDir, txt.Filename)
	pubPath := filepath.Join(destDir, pub.Filename)
	if err := checkPublication(destDir, req.Domain, req.Selector, txtPath, pubPath); err != nil {
		fail(w, "folder", err)
		return
	}
	if err := writeNew(txtPath, txtData, 0o644); err != nil {
		fail(w, "folder", err)
		return
	}
	if err := writeNew(pubPath, pubData, 0o644); err != nil {
		os.Remove(txtPath)
		fail(w, "folder", err)
		return
	}
	s.mu.Lock()
	s.written[destDir] = true
	s.written[txtPath] = true
	s.written[pubPath] = true
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"dir": destDir,
		"files": []savedFile{
			s.saved(txtPath, "record"),
			s.saved(pubPath, "public"),
		},
	})
}

// The app also displays the command-line registration rows and note.
type checkResponse struct {
	*checkDomainResult
	Kind             string            `json:"kind"`
	RegistrationRows []registrationRow `json:"registrationRows"`
	RegistrationNote string            `json:"registrationNote"`
}

func (s *server) handleInspectKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		File string `json:"file"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
	}
	e, err := s.entry(req.File)
	if err != nil {
		fail(w, "file", err)
		return
	}
	data, err := e.read(sdpp.MaxPublicKeyFile + 1)
	if err != nil {
		fail(w, "file", err)
		return
	}
	f, err := sdpp.InspectKeyFile(data)
	if err != nil {
		fail(w, "file", err)
		return
	}
	writeJSON(w, http.StatusOK, keyDiagnostic(f))
}

func (s *server) handleLookupKey(w http.ResponseWriter, r *http.Request) {
	var q keyLookup
	if err := decodeJSON(r, &q); err != nil {
		fail(w, "", err)
		return
	}
	if q.Domain == "" || q.Selector == "" {
		fail(w, "", errors.New("Enter the expected domain and selector before contacting the publisher"))
		return
	}
	f, err := q.lookup(func(id string) ([]byte, string, error) {
		e, err := s.entry(id)
		if err != nil {
			return nil, "", err
		}
		data, err := e.read(maxUpload + 1)
		return data, e.name, err
	}, s.fetchHTTPSKey)
	if err != nil {
		fail(w, "", err)
		return
	}
	writeJSON(w, http.StatusOK, keyDiagnostic(f))
}

func (s *server) handleCheckDomain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		domainCheckOptions
		Domain   string `json:"domain"`
		Selector string `json:"selector"`
		Resolver string `json:"resolver"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
	}
	domain, selector := normalizeDomain(req.Domain), strings.ToLower(strings.TrimSpace(req.Selector))
	if _, field, err := checkSigner(domain, selector); err != nil {
		fail(w, field, err)
		return
	}
	resolver := req.Resolver
	if !slices.Contains(sdpp.ResolverNames, resolver) {
		resolver = sdpp.ResolverNames[0]
	}
	res, err := checkDomain(domain, selector, resolver, req.domainCheckOptions, s.lookupKey, s.get, s.signalFetch())
	if err != nil {
		fail(w, "domain", err)
		return
	}
	if req.DNSOnly {
		writeJSON(w, http.StatusOK, map[string]any{"dns": res.DNS, "resolver": res.Resolver,
			"not_after": res.NotAfter, "retired": res.Retired, "retirement_warning": res.RetirementWarning})
		return
	}
	kind := "other"
	switch {
	case res.Ready:
		kind = "verified"
	case res.Revoked || res.Retired:
		kind = "invalid"
	}
	writeJSON(w, http.StatusOK, checkResponse{checkDomainResult: res, Kind: kind, RegistrationRows: res.Registration.rows(),
		RegistrationNote: res.note()})
}

func (s *server) handleWitness(w http.ResponseWriter, r *http.Request) {
	var req witnessRequest
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
	}
	if req.Action == "save" {
		if !s.publishing.CompareAndSwap(false, true) {
			fail(w, "", errors.New("Another publication is in progress"))
			return
		}
		defer s.publishing.Store(false)
	}
	res, err := runWitness(r.Context(), req, s.lookupKey, s.get)
	if err != nil {
		fail(w, "", err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleAddWitness(w http.ResponseWriter, r *http.Request) {
	var req struct {
		File string `json:"file"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
	}
	e, err := s.entry(req.File)
	if err != nil {
		fail(w, "file", err)
		return
	}
	data, err := e.read(maxUpload)
	if err != nil {
		fail(w, "file", err)
		return
	}
	updated, err := sdpp.AddWitnesses(data, e.name, storedPointers)
	if err != nil {
		fail(w, "file", err)
		return
	}
	id := s.addOutput(&output{name: e.name, data: updated})
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "name": e.name})
}

// --- run ---

// serve runs the GUI server until Quit, an interrupt, or the page has been closed for a while.
func (s *server) serve(ln net.Listener, stop <-chan os.Signal) error {
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case err := <-errc:
			return err
		case <-stop:
			return srv.Close()
		case <-s.quit:
			return srv.Close()
		case now := <-ticker.C:
			if !s.window.Load() && s.idle(now, 20*time.Second, 5*time.Minute) {
				return srv.Close()
			}
		}
	}
}
