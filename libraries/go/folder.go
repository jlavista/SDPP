package sdpp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// currentRecords mirrors cli._current_records: nil if the payload is missing, unparsable or any
// record is stale.
func currentRecords(payload, contentDigest []byte) [][]byte {
	if payload == nil {
		return nil
	}
	lines, err := splitSidecar(payload)
	if err != nil {
		return nil
	}
	for _, l := range lines {
		r, err := ParseRecord(string(l))
		if err != nil || !bytes.Equal(r.Digest, contentDigest) {
			return nil
		}
	}
	return lines
}

func hasMine(lines [][]byte, mine []byte) bool {
	for _, l := range lines {
		if bytes.Contains(l, mine) {
			return true
		}
	}
	return false
}

func allMine(lines [][]byte, mine []byte) bool {
	for _, l := range lines {
		if !bytes.Contains(l, mine) {
			return false
		}
	}
	return true
}

func joinLines(lines [][]byte) []byte {
	var out []byte
	for _, l := range lines {
		out = append(append(out, l...), '\n')
	}
	return out
}

func readOptional(path string) ([]byte, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	return data, err == nil, err
}

// SignFolder signs every file in folder (recursively) that lacks a current signature from
// domain/selector, like `sdpp sign-folder`, and returns the written paths. Dot-paths and .sdpp files
// are skipped, stale records are dropped, other domains' current records are kept, supported formats
// are embedded in place (unless opts.Detached) with a sidecar fallback, and a now-redundant sidecar is
// removed.
func SignFolder(folder, domain, selector string, key ed25519.PrivateKey, opts *SignFolderOptions) ([]string, error) {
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
	mine := []byte("; d=" + domain + "; s=" + selector + "; ")
	now := when(opts.Time)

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
		if strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() {
			return nil
		}
		if filepath.Ext(path) == ".sdpp" {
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

	written := []string{}
	for _, f := range files {
		path := f.path
		data, err := os.ReadFile(path)
		if err != nil {
			return written, err
		}
		var found *Extracted
		if !opts.Detached {
			found, err = extract(data, filepath.Base(path))
			if err != nil {
				if !errors.Is(err, ErrFormat) {
					return written, err
				}
				warn(fmt.Sprintf("%s: %s; using a .sdpp sidecar instead", path, err))
				found = nil
			}
		}
		if found != nil {
			sum := sha256.Sum256(found.Content)
			lines := currentRecords(found.Payload, sum[:])
			if hasMine(lines, mine) {
				continue
			}
			line, err := signLine(sum[:], key, domain, selector, now, "", found.Format)
			if err != nil {
				return written, err
			}
			payload := append(joinLines(lines), append(line, '\n')...)
			b := detectBinding(data, filepath.Base(path))
			signed, err := b.insert(found.Content, payload)
			var check *Extracted
			if err == nil {
				check, err = extract(signed, filepath.Base(path))
			}
			if err != nil {
				if !errors.Is(err, ErrFormat) {
					return written, err
				}
				warn(fmt.Sprintf("%s: %s; using a .sdpp sidecar instead", path, err))
			} else {
				if check == nil || !bytes.Equal(check.Content, found.Content) {
					return written, fmt.Errorf("%s: embedded signature did not round-trip", path)
				}
				if err := os.WriteFile(path, signed, 0o666); err != nil {
					return written, err
				}
				sidecar := path + ".sdpp"
				existing, ok, err := readOptional(sidecar)
				if err != nil {
					return written, err
				}
				if ok {
					prior := currentRecords(existing, sum[:])
					if prior == nil || allMine(prior, mine) {
						if err := os.Remove(sidecar); err != nil {
							return written, err
						}
					} else {
						warn(fmt.Sprintf("%s has other domains' signatures; keeping it alongside embedded %s", sidecar, path))
					}
				}
				written = append(written, path)
				continue
			}
		}
		sidecar := path + ".sdpp"
		sum := sha256.Sum256(data)
		existing, _, err := readOptional(sidecar)
		if err != nil {
			return written, err
		}
		lines := currentRecords(existing, sum[:])
		if hasMine(lines, mine) {
			continue
		}
		line, err := signLine(sum[:], key, domain, selector, now, "", detachedBinding)
		if err != nil {
			return written, err
		}
		if err := os.WriteFile(sidecar, append(joinLines(lines), append(line, '\n')...), 0o666); err != nil {
			return written, err
		}
		written = append(written, sidecar)
	}
	return written, nil
}
