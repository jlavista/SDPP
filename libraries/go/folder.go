package sdpp

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

type verifiedRecord struct {
	line []byte
	rec  *Record
}

// Keep independently verified co-signatures in wire order.
func currentRecords(payload, digest []byte, binding string) ([]verifiedRecord, error) {
	if payload == nil {
		return nil, nil
	}
	lines, err := splitSidecar(payload)
	if err != nil {
		return nil, nil
	}
	out := make([]verifiedRecord, 0, len(lines))
	for _, l := range lines {
		r, err := ParseRecord(string(l))
		if errors.Is(err, ErrUnsupported) {
			return nil, err
		}
		if err != nil || !bytes.Equal(r.Digest, digest) || !signatureValid(r, binding) {
			continue
		}
		out = append(out, verifiedRecord{line: l, rec: r})
	}
	return out, nil
}

func replaceFile(path string, data []byte) error {
	info, err := os.Stat(path)
	mode := fs.FileMode(0o600)
	if errors.Is(err, os.ErrNotExist) {
		mode = 0o666 // A new sidecar uses the caller's umask, like a normal file.
	} else if err != nil {
		return err
	}
	name := filepath.Join(filepath.Dir(path), ".sdpp-"+rand.Text())
	tmp, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if info != nil {
		err = tmp.Chmod(info.Mode().Perm())
	}
	if err == nil {
		_, err = tmp.Write(data)
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}

func isMine(r *Record, domain, selector string, pub []byte) bool {
	return r.Domain == domain && r.Selector == selector && bytes.Equal(r.PublicKey, pub)
}

// hasMine reports whether a verified record belongs to this signer (domain, selector, and key).
func hasMine(recs []verifiedRecord, domain, selector string, pub []byte) bool {
	for _, vr := range recs {
		if isMine(vr.rec, domain, selector, pub) {
			return true
		}
	}
	return false
}

// hasOther reports whether a verified record belongs to another signer.
func hasOther(recs []verifiedRecord, domain, selector string, pub []byte) bool {
	for _, vr := range recs {
		if !isMine(vr.rec, domain, selector, pub) {
			return true
		}
	}
	return false
}

func joinLines(lines [][]byte) []byte {
	var out []byte
	for _, l := range lines {
		out = append(append(out, l...), '\n')
	}
	return out
}

func joinVerified(recs []verifiedRecord) []byte {
	var out []byte
	for _, vr := range recs {
		out = append(append(out, vr.line...), '\n')
	}
	return out
}

// readOptional reads at most MaxSDPPData+1 octets of path, which may be missing. Symlinks and
// non-regular files are refused so sidecars can never point outside the folder.
func readOptional(path string) ([]byte, bool, error) {
	st, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxSDPPData+1))
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// folderFiles lists the files under folder in path order (case-insensitive on Windows), skipping
// every name that starts with "." (files and folders), symlinks, and .sdpp files.
func folderFiles(folder string) ([]string, error) {
	type entry struct {
		path  string
		parts []string
	}
	var files []entry
	err := filepath.WalkDir(folder, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == folder {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			st, err := os.Lstat(path)
			if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) == ".sdpp" {
			return nil
		}
		if st, err := os.Lstat(path); err != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(folder, path)
		if err != nil {
			return err
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		if runtime.GOOS == "windows" {
			for i := range parts {
				parts[i] = strings.ToLower(parts[i])
			}
		}
		files = append(files, entry{path, parts})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(files, func(i, j int) bool {
		a, b := files[i].parts, files[j].parts
		for k := 0; k < len(a) && k < len(b); k++ {
			if a[k] != b[k] {
				return a[k] < b[k]
			}
		}
		return len(a) < len(b)
	})
	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = f.path
	}
	return paths, nil
}

// SignFolder signs every file in folder (recursively) that lacks a current record from
// domain/selector, like `sdpp sign-folder`, and returns the written paths (signed files and
// sidecars). Names starting with "." and .sdpp files are skipped.
//
// Sidecar and embedded records are checked independently. A file whose embedded set holds this
// signer's current record is skipped.
// Unless opts.Detached, a supported file whose block is well formed and inside the profile, and
// whose sidecar set holds no other signer's record, gets the new record appended to its embedded
// set, and its sidecar (now only this signer's or stale records) is deleted. Otherwise the file is
// skipped when its sidecar set holds this signer's record, and else the new detached record is
// appended to the sidecar set; when embedding was requested, a warning then says why a supported
// file got a sidecar.
func SignFolder(folder, domain, selector string, key *PrivateKey, opts *SignFolderOptions) ([]string, error) {
	if opts == nil {
		opts = &SignFolderOptions{}
	}
	warn := opts.Warn
	if warn == nil {
		warn = func(m string) { fmt.Fprintln(os.Stderr, "warning: "+m) }
	}
	if st, err := os.Stat(folder); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("%s is not a folder", folder)
	}
	if !key.valid() {
		return nil, formatErr("Expected an ML-DSA private key")
	}
	if _, err := owner(domain, selector); err != nil {
		return nil, err
	}
	if opts.HistoryPointer != "" {
		if err := checkHistoryPointerValue(opts.HistoryPointer); err != nil {
			return nil, err
		}
	}
	embed := !opts.Detached
	pub := key.PublicKey()
	now := when(opts.Time)
	files, err := folderFiles(folder)
	if err != nil {
		return nil, err
	}
	written := []string{}
	for _, path := range files {
		if st, err := os.Lstat(path); err != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			continue
		}
		name := filepath.Base(path)
		data, err := os.ReadFile(path)
		if err != nil {
			return written, err
		}
		sidecar := path + ".sdpp"
		existing, exists, err := readOptional(sidecar)
		if err != nil {
			return written, err
		}
		whole := sha512.Sum512(data)
		// fallback says why a file that could carry an embedded signature gets a sidecar instead.
		fallback := ""
		found, err := extract(data, name)
		if err != nil {
			if !errors.Is(err, ErrFormat) {
				return written, err
			}
			found, fallback = nil, err.Error()
		}
		var digest []byte
		var embedded []verifiedRecord
		detached, err := currentRecords(existing, whole[:], detachedBinding)
		if err == nil && found != nil {
			digest = sha512Of(found.Content)
			embedded, err = currentRecords(found.Payload, digest, found.Format)
		}
		if err != nil {
			warn(fmt.Sprintf("%s: unsupported record; leaving file and sidecar unchanged: %v", path, err))
			continue
		}
		if hasMine(embedded, domain, selector, pub) {
			continue
		}
		if found != nil && !opts.EmbedText && preferSidecar(found.Format) {
			found = nil
		}
		if embed && found != nil && hasOther(detached, domain, selector, pub) {
			found = nil
			fallback = name + ".sdpp holds other signers' signatures, which embedding would invalidate by changing the file"
		}
		if embed && found != nil {
			line, err := signLine(digest, key, domain, selector, now, "", found.Format, opts.Deterministic, opts.HistoryPointer, opts.WitnessPointers...)
			if err != nil {
				return written, err
			}
			signed, err := rewriteEmbedded(data, name, found, append(joinVerified(embedded), append(line, '\n')...))
			if err == nil {
				if err := replaceFile(path, signed); err != nil {
					return written, err
				}
				if exists {
					if err := os.Remove(sidecar); err != nil {
						return written, err
					}
				}
				written = append(written, path)
				continue
			}
			if !errors.Is(err, ErrFormat) {
				return written, err
			}
			fallback = err.Error()
		}
		if hasMine(detached, domain, selector, pub) {
			continue
		}
		if embed && fallback != "" {
			warn(fmt.Sprintf("%s: %s; signing in %s.sdpp instead", path, fallback, name))
		}
		line, err := signLine(whole[:], key, domain, selector, now, "", detachedBinding, opts.Deterministic, opts.HistoryPointer, opts.WitnessPointers...)
		if err != nil {
			return written, err
		}
		out := append(joinVerified(detached), append(line, '\n')...)
		if _, err := splitSidecar(out); err != nil {
			return written, fmt.Errorf("%s: %w", sidecar, err)
		}
		if err := replaceFile(sidecar, out); err != nil {
			return written, err
		}
		written = append(written, sidecar)
	}
	return written, nil
}
