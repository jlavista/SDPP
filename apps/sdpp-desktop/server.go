//go:build !cli

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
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

// entry is a file chosen in the UI: uploaded bytes, or a path picked with a native dialog.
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
	window  atomic.Bool
	saveDir string
	keysDir string

	// Test hooks; nil uses the network.
	lookupTXT     func(name string) (sdpp.Answer, error)
	fetchHTTPSKey func(domain, selector string) ([]byte, error)
	lookupKey     func(domain, selector, resolver string) (sdpp.Answer, error)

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
	s.mux.HandleFunc("POST /api/keygen", s.handleKeygen)
	s.mux.HandleFunc("POST /api/check-domain", s.handleCheckDomain)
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
	msg := strings.TrimPrefix(err.Error(), "sdpp: ")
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
	if e.path == "" {
		if int64(len(e.data)) > limit {
			return nil, fmt.Errorf("%s is too large", e.name)
		}
		return e.data, nil
	}
	return readLimited(e.path, limit)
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
	Version    string   `json:"version"`
	Library    string   `json:"library"`
	Native     bool     `json:"native"`
	Window     bool     `json:"window"`
	SaveDir    string   `json:"saveDir"`
	KeysDir    string   `json:"keysDir"`
	Resolvers  []string `json:"resolvers"`
	DefaultTSA string   `json:"defaultTsa"`
	Formats    []string `json:"formats"`
}

func (s *server) handleInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, infoResponse{version, sdpp.Version, s.native, s.window.Load(), s.saveDir, s.keysDir,
		sdpp.ResolverNames, DefaultTSA, sdpp.SupportedFormats})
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
	Selector    string `json:"selector,omitempty"`
	IsSidecar   bool   `json:"isSidecar"`
}

func describe(e *entry, data []byte) fileInfo {
	info := fileInfo{ID: e.id, Name: e.name, Path: e.path, Size: int64(len(data))}
	info.IsSidecar = strings.HasSuffix(strings.ToLower(e.name), ".sdpp")
	if len(data) <= maxKeyFile && looksLikeKey(data) && !info.IsSidecar {
		lower := strings.ToLower(e.name)
		if strings.Contains(string(data), "PRIVATE KEY-----") || strings.HasSuffix(lower, ".seed") || strings.HasSuffix(lower, ".key") {
			info.IsKey = true
			info.Encrypted = isEncryptedKey(data)
			info.Selector = selectorFromKeyName(e.name)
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
	if err := os.WriteFile(dest, data, 0o644); err != nil {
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
	Domain     string `json:"domain"`
	Selector   string `json:"selector"`
	Embed      bool   `json:"embed"`
	Timestamp  bool   `json:"timestamp"`
	TSAURL     string `json:"tsaUrl"`
	Source     string `json:"source"`
	Folder     string `json:"folder"`
}

type savedFile struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
	Role string `json:"role"`
}

type timeInfo struct {
	Time      int64  `json:"time"`
	Text      string `json:"text"`
	Authority string `json:"authority"`
}

type signResponse struct {
	Mode        string      `json:"mode"`
	Format      string      `json:"format"`
	FormatLabel string      `json:"formatLabel"`
	Domain      string      `json:"domain"`
	Selector    string      `json:"selector"`
	DNSName     string      `json:"dnsName"`
	PublicKey   string      `json:"publicKey"`
	Files       []savedFile `json:"files"`
	Records     string      `json:"records"`
	RecordCount int         `json:"recordCount"`
	SignedBytes int         `json:"signedBytes"`
	Timestamp   *timeInfo   `json:"timestamp"`
	Warnings    []string    `json:"warnings"`
	Folder      string      `json:"folder"`
	NextTo      bool        `json:"nextToOriginal"`
	Updated     bool        `json:"updatedSidecar"`
}

// loadKeyEntry loads the chosen key, reporting which field needs attention.
func (s *server) loadKeyEntry(id, passphrase string) (key ed25519.PrivateKey, field string, err error) {
	if id == "" {
		return nil, "key", errors.New("Choose your private key file (.pem)")
	}
	e, err := s.entry(id)
	if err != nil {
		return nil, "key", err
	}
	data, err := e.read(maxKeyFile)
	if err != nil {
		return nil, "key", errors.New("This does not look like a key file (larger than 16 KiB)")
	}
	if isEncryptedKey(data) {
		if passphrase == "" {
			return nil, "passphrase", errors.New("This key is protected with a passphrase. Enter it to sign")
		}
		k, err := sdpp.LoadPrivateKey(data, []byte(passphrase))
		if err != nil {
			return nil, "passphrase", errors.New("Wrong passphrase, or the key file is not supported")
		}
		return k, "", nil
	}
	k, err := sdpp.LoadPrivateKey(data, nil)
	if err != nil {
		return nil, "key", fmt.Errorf("%s is not a usable private key: %s", e.name, friendlyError(err))
	}
	return k, "", nil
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

// currentLines returns the sidecar's record lines when every one still matches digest.
func currentLines(sidecar []byte, digest []byte) []string {
	lines, err := sdpp.ParseSidecar(sidecar)
	if err != nil {
		return nil
	}
	for _, l := range lines {
		r, err := sdpp.ParseRecord(l)
		if err != nil || !bytes.Equal(r.Digest, digest) {
			return nil
		}
	}
	return lines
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
	domain, selector := normalizeDomain(req.Domain), strings.ToLower(strings.TrimSpace(req.Selector))
	key, field, err := s.loadKeyEntry(req.Key, req.Passphrase)
	if err != nil {
		fail(w, field, err)
		return
	}
	dnsName, field, err := checkSigner(domain, selector)
	if err != nil {
		fail(w, field, err)
		return
	}
	data, err := fe.read(maxUpload)
	if err != nil {
		fail(w, "file", err)
		return
	}
	res, err := sdpp.SignFile(data, domain, selector, key, &sdpp.SignOptions{
		Filename: fe.name, Detached: !req.Embed, Source: strings.TrimSpace(req.Source)})
	if err != nil {
		fail(w, "file", err)
		return
	}
	out := signResponse{Mode: res.Mode, Format: res.Format, FormatLabel: formatLabel(res.Format), Domain: domain,
		Selector: selector, DNSName: dnsName, PublicKey: base64.StdEncoding.EncodeToString(sdpp.PublicKey(key)),
		Warnings: []string{}, Files: []savedFile{}}
	dir := s.saveDir
	if fe.path != "" {
		dir, out.NextTo = filepath.Dir(fe.path), true
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fail(w, "", err)
		return
	}
	out.Folder = dir

	stamp := func(target []byte, name string) []byte {
		if !req.Timestamp {
			return target
		}
		stamped, proof, err := addTimestamp(target, name, strings.TrimSpace(req.TSAURL), nil)
		if err != nil {
			out.Warnings = append(out.Warnings, "The trusted timestamp could not be added, so the file was signed without it: "+friendlyError(err))
			return target
		}
		out.Timestamp = &timeInfo{proof.Time, formatTime(proof.Time), proof.Authority}
		return stamped
	}

	var payload []byte
	if res.Mode == "embedded" {
		signed := stamp(res.File, fe.name)
		found, _ := sdpp.ExtractEmbedded(signed, fe.name)
		if found != nil {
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
		sidecar := res.Sidecar
		var origPath string
		if fe.path != "" {
			origPath = fe.path
			if existing, p, _ := sidecarFor(fe.path); p != "" {
				sum := sha256.Sum256(data)
				if lines := currentLines(existing, sum[:]); lines != nil {
					sidecar = append([]byte(strings.Join(lines, "\n")+"\n"), res.Sidecar...)
				}
				out.Updated = true
			}
		} else {
			if origPath, err = writeFree(dir, fe.name, data, 0o666); err != nil {
				fail(w, "", err)
				return
			}
		}
		sidecar = stamp(sidecar, filepath.Base(origPath)+".sdpp")
		payload = sidecar
		sidecarPath := origPath + ".sdpp"
		if out.Updated {
			err = replaceFile(sidecarPath, sidecar)
		} else {
			err = writeNew(sidecarPath, sidecar, 0o666)
		}
		if err != nil {
			fail(w, "", err)
			return
		}
		out.Files = append(out.Files, s.saved(origPath, "original"), s.saved(sidecarPath, "sidecar"))
	}
	out.Records = string(payload)
	if lines, err := sdpp.ParseSidecar(payload); err == nil {
		out.RecordCount = len(lines)
	}
	writeJSON(w, http.StatusOK, out)
}

func replaceFile(path string, data []byte) error {
	tmp := path + ".tmp-" + randomHex(4)
	if err := writeNew(tmp, data, 0o666); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func (s *server) saved(path, role string) savedFile {
	var size int64
	if st, err := os.Stat(path); err == nil {
		size = st.Size()
	}
	id := s.addOutput(&output{name: filepath.Base(path), path: path})
	return savedFile{ID: id, Name: filepath.Base(path), Path: path, Size: size, Role: role}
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
	key, field, err := s.loadKeyEntry(req.Key, req.Passphrase)
	if err != nil {
		fail(w, field, err)
		return
	}
	domain, selector := normalizeDomain(req.Domain), strings.ToLower(strings.TrimSpace(req.Selector))
	if _, field, err := checkSigner(domain, selector); err != nil {
		fail(w, field, err)
		return
	}
	warnings := []string{}
	written, err := sdpp.SignFolder(folder, domain, selector, key, &sdpp.SignFolderOptions{
		Detached: !req.Embed, Warn: func(m string) { warnings = append(warnings, m) }})
	if written == nil {
		written = []string{}
	}
	s.mu.Lock()
	for _, p := range written {
		s.written[p] = true
	}
	s.mu.Unlock()
	resp := map[string]any{"folder": folder, "written": written, "warnings": warnings, "domain": domain, "selector": selector}
	if err != nil {
		resp["error"] = friendlyError(err)
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- verifying ---

type verifyRecord struct {
	Status        string `json:"status"`
	Kind          string `json:"kind"`
	Reason        string `json:"reason"`
	Domain        string `json:"domain"`
	Selector      string `json:"selector"`
	Time          *int64 `json:"time"`
	TimeText      string `json:"timeText"`
	TimeStatus    string `json:"timeStatus"`
	TrustedTime   string `json:"trustedTime"`
	Authority     string `json:"authority"`
	Tokens        int    `json:"tokens"`
	OfflineValid  bool   `json:"offlineValid"`
	OfflineReason string `json:"offlineReason"`
	Record        string `json:"record"`
}

type verifyResponse struct {
	Name         string         `json:"name"`
	Binding      string         `json:"binding"`
	BindingLabel string         `json:"bindingLabel"`
	Signature    string         `json:"signature"`
	SidecarName  string         `json:"sidecarName"`
	Verified     bool           `json:"verified"`
	Records      []verifyRecord `json:"records"`
	KeyLookups   int            `json:"keyLookups"`
	HTTPSLookups int            `json:"httpsLookups"`
	Resolver     string         `json:"resolver"`
}

func statusKind(status string) string {
	switch status {
	case sdpp.StatusVerifiedDNSSEC, sdpp.StatusVerifiedDNSHTTPS:
		return "verified"
	case sdpp.StatusInvalid, sdpp.StatusRevoked:
		return "invalid"
	}
	return "other"
}

func (s *server) handleVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		File     string `json:"file"`
		Sidecar  string `json:"sidecar"`
		Resolver string `json:"resolver"`
		TSARoots string `json:"tsaRoots"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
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
	var sidecar []byte
	sidecarName := ""
	if req.Sidecar != "" {
		se, err := s.entry(req.Sidecar)
		if err != nil {
			fail(w, "sidecar", err)
			return
		}
		if sidecar, err = se.read(sdpp.MaxSidecar); err != nil {
			fail(w, "sidecar", err)
			return
		}
		sidecarName = se.name
	} else if fe.path != "" {
		var p string
		if sidecar, p, err = sidecarFor(fe.path); err != nil {
			fail(w, "sidecar", err)
			return
		}
		sidecarName = filepath.Base(p)
	}
	resolver := req.Resolver
	if resolver == "" {
		resolver = "cloudflare"
	}
	var roots []byte
	if req.TSARoots != "none" {
		roots = []byte(sdpp.PublicRoots)
	}
	report, err := sdpp.Verify(data, &sdpp.VerifyOptions{Sidecar: sidecar, Filename: fe.name, Resolver: resolver,
		TSARoots: roots, LookupTXT: s.lookupTXT, FetchHTTPSKey: s.fetchHTTPSKey})
	if err != nil {
		fail(w, "", err)
		return
	}
	out := verifyResponse{Name: fe.name, Binding: report.Binding, BindingLabel: formatLabel(report.Binding),
		Verified: sdpp.IsVerified(report), Records: []verifyRecord{}, KeyLookups: report.KeyLookups,
		HTTPSLookups: report.HTTPSLookups, Resolver: resolver, SidecarName: sidecarName, Signature: "none"}
	insp, _ := inspectData(data, sidecar, fe.name)
	if insp != nil {
		out.Signature = insp.Location
	}
	for i, rec := range report.Records {
		vr := verifyRecord{Status: rec.Status, Kind: statusKind(rec.Status), Reason: rec.Reason, Domain: rec.Domain,
			Selector: rec.Selector, Time: rec.Time}
		if rec.Time != nil {
			vr.TimeText = formatTime(*rec.Time)
		}
		if te := rec.TimeEvidence; te != nil {
			vr.TimeStatus, vr.Tokens, vr.Authority = te.Status, te.Tokens, te.Authority
			if te.TrustedTime != nil {
				vr.TrustedTime = formatTime(*te.TrustedTime)
			}
		}
		if insp != nil && i < len(insp.Records) && rec.Status != sdpp.StatusUnsigned {
			vr.OfflineValid, vr.OfflineReason, vr.Record = insp.Records[i].Valid, insp.Records[i].Reason, insp.Records[i].Record
		}
		out.Records = append(out.Records, vr)
	}
	writeJSON(w, http.StatusOK, out)
}

// --- keys ---

func (s *server) handleKeygen(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain     string `json:"domain"`
		Selector   string `json:"selector"`
		Passphrase string `json:"passphrase"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
	}
	domain, selector := normalizeDomain(req.Domain), strings.ToLower(strings.TrimSpace(req.Selector))
	dnsName, field, err := checkSigner(domain, selector)
	if err != nil {
		fail(w, field, err)
		return
	}
	if len([]rune(req.Passphrase)) < 8 {
		fail(w, "passphrase", errors.New("Choose a passphrase of at least 8 characters"))
		return
	}
	key, err := sdpp.GenerateKey()
	if err != nil {
		fail(w, "", err)
		return
	}
	pem, err := sdpp.ExportPrivateKey(key, []byte(req.Passphrase))
	if err != nil {
		fail(w, "", err)
		return
	}
	if err := os.MkdirAll(s.keysDir, 0o700); err != nil {
		fail(w, "", err)
		return
	}
	path, err := writeFree(s.keysDir, selector+"-private.pem", []byte(pem), 0o600)
	if err != nil {
		fail(w, "", err)
		return
	}
	pub := sdpp.PublicKey(key)
	txt, _ := sdpp.DNSTxtRecord(pub)
	url, _ := sdpp.HTTPSKeyURL(domain, selector)
	body, _ := sdpp.HTTPSKeyFile(pub)
	ke := &entry{name: filepath.Base(path), path: path}
	s.addEntry(ke)
	pemID := s.addOutput(&output{name: filepath.Base(path), path: path})
	httpsID := s.addOutput(&output{name: selector + ".txt", data: []byte(body)})
	writeJSON(w, http.StatusOK, map[string]any{
		"keyId": ke.id, "keyName": ke.name, "path": path, "downloadId": pemID, "httpsId": httpsID,
		"dnsName": dnsName, "txt": txt, "zoneLine": fmt.Sprintf("%s. IN TXT \"%s\"", dnsName, txt),
		"httpsUrl": url, "httpsBody": body, "publicKey": base64.StdEncoding.EncodeToString(pub),
		"domain": domain, "selector": selector, "size": len(pem),
	})
}

type checkPart struct {
	Found   bool   `json:"found"`
	Key     string `json:"key,omitempty"`
	Matches *bool  `json:"matches"`
	State   string `json:"state,omitempty"`
	Revoked bool   `json:"revoked,omitempty"`
	Problem string `json:"problem,omitempty"`
	Error   string `json:"error,omitempty"`
}

func (s *server) handleCheckDomain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain    string `json:"domain"`
		Selector  string `json:"selector"`
		Resolver  string `json:"resolver"`
		PublicKey string `json:"publicKey"`
	}
	if err := decodeJSON(r, &req); err != nil {
		fail(w, "", err)
		return
	}
	domain, selector := normalizeDomain(req.Domain), strings.ToLower(strings.TrimSpace(req.Selector))
	dnsName, field, err := checkSigner(domain, selector)
	if err != nil {
		fail(w, field, err)
		return
	}
	expected := strings.TrimSpace(req.PublicKey)
	lookup := s.lookupKey
	if lookup == nil {
		lookup = sdpp.LookupKey
	}
	fetch := s.fetchHTTPSKey
	if fetch == nil {
		fetch = sdpp.FetchHTTPSKey
	}
	match := func(k string) *bool {
		if expected == "" || k == "" {
			return nil
		}
		m := k == expected
		return &m
	}
	var dns, https checkPart
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		ans, err := lookup(domain, selector, req.Resolver)
		if err != nil {
			dns.Error = friendlyError(err)
			return
		}
		dns.State = ans.State
		dns.Key, dns.Revoked, dns.Problem = publishedKey(ans.TXT)
		dns.Found = dns.Key != "" || dns.Revoked
		dns.Matches = match(dns.Key)
	}()
	go func() {
		defer wg.Done()
		raw, err := fetch(domain, selector)
		if err != nil {
			https.Error = friendlyError(err)
			return
		}
		https.Found, https.Key = true, base64.StdEncoding.EncodeToString(raw)
		https.Matches = match(https.Key)
	}()
	wg.Wait()
	httpsURL, _ := sdpp.HTTPSKeyURL(domain, selector)
	kind, title, text := domainVerdict(dns, https, dnsName, httpsURL, expected != "")
	writeJSON(w, http.StatusOK, map[string]any{"dnsName": dnsName, "httpsUrl": httpsURL, "dns": dns, "https": https,
		"kind": kind, "title": title, "text": text})
}

func domainVerdict(dns, https checkPart, dnsName, httpsURL string, haveKey bool) (string, string, string) {
	httpsOK := https.Found && (https.Matches == nil || *https.Matches) && dns.Key != "" && https.Key == dns.Key
	switch {
	case dns.Error != "":
		return "other", "Could not check DNS", "The DNS lookup failed: " + dns.Error
	case dns.Problem != "":
		return "invalid", "Key record problem", dns.Problem
	case dns.Revoked:
		return "invalid", "This key is revoked", dnsName + " publishes an empty key, which revokes every signature made with it."
	case !dns.Found:
		return "other", "No key published yet", "Nothing is published at " + dnsName + " yet. Add the TXT record above to your DNS, wait for it to propagate, then check again."
	case dns.Matches != nil && !*dns.Matches:
		return "invalid", "A different key is published", dnsName + " publishes another key, so signatures from this key will show as Invalid."
	case dns.State == "secure":
		msg := "DNSSEC protects " + dnsName + ". Signatures from this key will show Verified (DNSSEC)."
		if !haveKey {
			msg = "DNSSEC protects " + dnsName + ". Signatures from the published key will show Verified (DNSSEC)."
		}
		return "verified", "Ready: Verified (DNSSEC)", msg
	case dns.State == "insecure" && httpsOK:
		return "verified", "Ready: Verified (DNS + HTTPS)", "The zone is not DNSSEC-signed, but " + httpsURL + " confirms the same key."
	case dns.State == "insecure":
		return "other", "Almost there: publish the HTTPS key file", "The key is in DNS, but the zone is not DNSSEC-signed. Also serve the key at " + httpsURL + " (or enable DNSSEC) so verifiers can confirm it."
	}
	return "other", "DNSSEC status unknown", "The key is published, but the resolver could not prove whether the zone is DNSSEC-signed. Try another resolver or check again later."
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
