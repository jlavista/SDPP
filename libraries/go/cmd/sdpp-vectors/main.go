// Command sdpp-vectors writes the SDPP conformance fixtures in the repository's fixtures directory (see
// libraries/API.md, "Conformance"):
//
//	go run ./cmd/sdpp-vectors [-root <repository>] [-only <file>[,<file>...]]
//
// The expected results are written by hand from draft-lavista-sdpp-00; they are never computed by the
// sdpp verifier. Every file except sdpp-timestamp-example-00.json is byte-for-byte reproducible, which
// TestFixturesAreReproducible checks; the timestamp example uses fresh RSA and ML-DSA TSA keys on every run.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type fixture struct {
	name          string
	deterministic bool
	build         func(g *gen) any
}

var fixtures = []fixture{
	{"sdpp-test-vectors-00.json", true, func(*gen) any { return buildTestVectors() }},
	{"sdpp-negative-vectors-00.json", true, buildNegativeVectors},
	{"sdpp-dns-assurance-cases-00.json", true, func(*gen) any { return buildDNSCases() }},
	{"sdpp-live-dnssec-00.json", true, func(*gen) any { return liveProofs() }},
	{"sdpp-embedded-vectors-00.json", true, buildEmbeddedVectors},
	{"sdpp-timestamp-example-00.json", false, buildTimestampExample},
}

// gen gives the builders access to the repository.
type gen struct{ root string }

// input returns a file of fixtures/embedded.
func (g *gen) input(name string) []byte {
	b, err := os.ReadFile(filepath.Join(g.root, "fixtures", "embedded", name))
	must(err)
	return b
}

func generate(root string, f fixture) ([]byte, error) {
	v, err := run(func() any { return f.build(&gen{root}) })
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.name, err)
	}
	return encodeJSON(v)
}

func isRoot(dir string) bool {
	st, err := os.Stat(filepath.Join(dir, "fixtures", "embedded"))
	if err != nil || !st.IsDir() {
		return false
	}
	_, err = os.Stat(filepath.Join(dir, "libraries", "go", "go.mod"))
	return err == nil
}

// findRoot returns the repository root enclosing the working directory.
func findRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for !isRoot(dir) {
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("repository root not found; use -root")
		}
		dir = parent
	}
	return dir, nil
}

func writeFixtures(root, only string) error {
	if root == "" {
		r, err := findRoot()
		if err != nil {
			return err
		}
		root = r
	}
	selected := map[string]bool{}
	for _, name := range strings.Split(only, ",") {
		if name = strings.TrimSpace(name); name != "" {
			selected[name] = true
		}
	}
	for name := range selected {
		known := false
		for _, f := range fixtures {
			known = known || f.name == name
		}
		if !known {
			return fmt.Errorf("unknown fixture %q", name)
		}
	}
	for _, f := range fixtures {
		if len(selected) > 0 && !selected[f.name] {
			continue
		}
		data, err := generate(root, f)
		if err != nil {
			return err
		}
		path := filepath.Join(root, "fixtures", f.name)
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return err
		}
		fmt.Printf("wrote %s (%d octets)\n", path, len(data))
	}
	return nil
}

func main() {
	root := flag.String("root", "", "repository root (default: the repository enclosing the working directory)")
	only := flag.String("only", "", "comma-separated fixture file names to write (default: all)")
	flag.Parse()
	if err := writeFixtures(*root, *only); err != nil {
		fmt.Fprintln(os.Stderr, "sdpp-vectors:", err)
		os.Exit(1)
	}
}
