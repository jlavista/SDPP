package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf8"
)

func committed(t *testing.T, root, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "fixtures", name))
	if err != nil {
		t.Fatal(err)
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, '\r') >= 0 || !bytes.HasSuffix(data, []byte("}\n")) ||
		!bytes.HasPrefix(data, []byte("{\n  \"protocol\": \"draft-lavista-sdpp-00\",\n  \"description\": ")) {
		t.Fatalf("%s: not UTF-8 JSON with LF line endings, a trailing LF and the protocol header", name)
	}
	return data
}

// The committed fixtures are exactly what the generator writes, except the timestamp example, whose
// TSA keys are fresh on every run.
func TestFixturesAreReproducible(t *testing.T) {
	root, err := findRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fixtures {
		t.Run(f.name, func(t *testing.T) {
			want := committed(t, root, f.name)
			got, err := generate(root, f)
			if err != nil {
				t.Fatal(err)
			}
			if !f.deterministic {
				compareShape(t, got, want)
				return
			}
			if !bytes.Equal(got, want) {
				i := 0
				for i < len(got) && i < len(want) && got[i] == want[i] {
					i++
				}
				t.Fatalf("regenerated file differs at octet %d (%d vs %d octets); run go run ./cmd/sdpp-vectors", i, len(got), len(want))
			}
		})
	}
	if _, err := os.Stat(filepath.Join(root, "fixtures", "ed25519-boundaries.json")); err == nil {
		t.Error("fixtures/ed25519-boundaries.json still exists")
	}
}

// Each run generates a fresh TSA. Check each proof against its own root before
// comparing the remaining fields, including their original JSON order.
func normalizeTSAAnchor(t *testing.T, data []byte) []byte {
	t.Helper()
	var f timestampFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	root, rest := pem.Decode([]byte(f.TSARootPEM))
	if root == nil || root.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("expected one TSA root certificate")
	}
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(root.Bytes))
	for _, evidence := range []timeEvidence{f.ExpectedTimeEvidence, f.ExpectedBackdatedEvidence} {
		for _, proof := range evidence.Proofs {
			if proof.AnchorSHA256 != fingerprint {
				t.Fatalf("timestamp %d anchor %q, want %q from tsa_root_pem", proof.Token, proof.AnchorSHA256, fingerprint)
			}
		}
	}
	return bytes.ReplaceAll(data, []byte(`"`+fingerprint+`"`), []byte(`"<tsa-root-sha256>"`))
}

// compareShape checks that two timestamp examples have the same keys in the same order and the same
// values everywhere except in certificates, tokens and the records carrying them.
func compareShape(t *testing.T, got, want []byte) {
	t.Helper()
	variable := map[string]bool{"tsa_root_pem": true, "direct_token_base64": true, "renewal_token_base64": true,
		"backdated_renewal_token_base64": true, "record_with_tokens": true, "record_with_backdated_renewal": true,
		"test_dns_root": true, "record_with_joint_token": true, "record_with_tampered_token": true,
		"token_base64": true, "record_with_token": true}
	var walk func(path string, a, b json.RawMessage)
	walk = func(path string, a, b json.RawMessage) {
		ka, va := members(t, a)
		kb, vb := members(t, b)
		if ka == nil || kb == nil {
			if (ka == nil) != (kb == nil) || !bytes.Equal(compact(t, a), compact(t, b)) {
				t.Errorf("%s: %s, committed %s", path, a, b)
			}
			return
		}
		if len(ka) != len(kb) {
			t.Fatalf("%s: keys %q, committed %q", path, ka, kb)
		}
		for i := range ka {
			if ka[i] != kb[i] {
				t.Fatalf("%s: keys %q, committed %q", path, ka, kb)
			}
			if !variable[ka[i]] {
				walk(path+"."+ka[i], va[i], vb[i])
			}
		}
	}
	walk("$", normalizeTSAAnchor(t, got), normalizeTSAAnchor(t, want))
}

// members returns the keys and values of a JSON object in document order, or nil for another value.
func members(t *testing.T, data json.RawMessage) ([]string, []json.RawMessage) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		t.Fatal(err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, nil
	}
	keys := []string{}
	var values []json.RawMessage
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k.(string))
		values = append(values, v)
	}
	return keys, values
}

func compact(t *testing.T, data json.RawMessage) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, data); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
