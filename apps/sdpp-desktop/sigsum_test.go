package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// Sigsum proofs of key history entries (sigsum.go) against fixtures/sdpp-sigsum-vectors-00.json, written by
// python/tools/sigsum_vectors.py, which checks every case with sigsum-verify from sigsum-go v1.0.0. The
// expectations follow python/tests/test_sigsum.py. TEST MATERIAL ONLY: the seeds of the vectors are public, and
// their logs and witnesses do not exist.

type sigsumVectors struct {
	Keys map[string]struct {
		SeedHex string `json:"seed_hex"`
	} `json:"keys"`
	Policies   map[string]string `json:"policies"`
	Submitters map[string]string `json:"submitters"`
	History    struct {
		Path        string   `json:"path"`
		LogMessages []string `json:"log_messages_hex"`
	} `json:"history"`
	Cases []struct {
		Name       string `json:"name"`
		Proof      string `json:"proof"`
		MessageHex string `json:"message_hex"`
		Submitter  string `json:"submitter"`
		Policy     string `json:"policy"`
		Expect     struct {
			Valid     bool    `json:"valid"`
			Time      *int64  `json:"time"`
			Witnesses [][]any `json:"witnesses"`
			Error     string  `json:"error"`
		} `json:"expect"`
	} `json:"cases"`
	SubmitterCases []struct {
		Name   string `json:"name"`
		Text   string `json:"text"`
		Expect struct {
			Valid     bool     `json:"valid"`
			KeyHashes []string `json:"key_hashes_hex"`
			Policy    *string  `json:"policy"`
		} `json:"expect"`
	} `json:"submitter_cases"`
	PolicyCases []struct {
		Name   string `json:"name"`
		Text   string `json:"text"`
		Expect struct {
			Valid bool `json:"valid"`
		} `json:"expect"`
	} `json:"policy_cases"`
	BuiltinPolicies map[string]struct {
		SHA256    string     `json:"sha256_hex"`
		LogHashes []string   `json:"log_key_hashes_hex"`
		Witnesses [][]string `json:"witnesses"`
	} `json:"builtin_policies"`
}

var (
	vectorsOnce   sync.Once
	vectorsLoaded *sigsumVectors
)

func loadSigsumVectors(t *testing.T) *sigsumVectors {
	t.Helper()
	vectorsOnce.Do(func() {
		v := &sigsumVectors{}
		readFixtureJSON(t, "sdpp-sigsum-vectors-00.json", v)
		vectorsLoaded = v
	})
	if vectorsLoaded == nil {
		t.Fatal("the Sigsum vectors did not load")
	}
	return vectorsLoaded
}

// shown is *p, or nil when p is nil.
func shown[T any](p *T) any {
	if p == nil {
		return nil
	}
	return *p
}

func fromHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// testPolicies are the test policies of the vectors.
func testPolicies(t *testing.T) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for name, text := range loadSigsumVectors(t).Policies {
		out[name] = []byte(text)
	}
	return out
}

// useTestPolicies makes the test policies of the vectors known, as if built in, until the test ends.
func useTestPolicies(t *testing.T) {
	t.Helper()
	policies := maps.Clone(builtinPolicies())
	maps.Copy(policies, testPolicies(t))
	old := sigsumPolicies
	t.Cleanup(func() { sigsumPolicies = old })
	sigsumPolicies = policies
}

// witnessTimes are the [name, time] pairs of the vectors.
func witnessTimes(pairs [][]any) []witnessTime {
	out := []witnessTime{}
	for _, p := range pairs {
		out = append(out, witnessTime{Name: p[0].(string), Time: int64(p[1].(float64))})
	}
	return out
}

func TestSigsumLogMessages(t *testing.T) {
	v := loadSigsumVectors(t)
	lines := strings.Split(string(mustRead(t, filepath.Join("..", "..", filepath.FromSlash(v.History.Path)))), "\n")
	lines = lines[:len(lines)-1]
	if len(lines) != len(v.History.LogMessages) {
		t.Fatalf("%d lines, %d messages", len(lines), len(v.History.LogMessages))
	}
	for i, line := range lines {
		m, err := sdpp.HistoryLogMessage(line)
		if err != nil || hex.EncodeToString(m) != v.History.LogMessages[i] {
			t.Errorf("message %d: %x, %v", i, m, err)
		}
	}
}

func TestSigsumProofs(t *testing.T) {
	v := loadSigsumVectors(t)
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			keys, err := parseSubmitterKeys([]byte(v.Submitters[c.Submitter]))
			if err != nil {
				t.Fatal(err)
			}
			policy, err := parsePolicy([]byte(v.Policies[c.Policy]))
			if err != nil {
				t.Fatal(err)
			}
			var result *proofResult
			proof, err := parseProof([]byte(c.Proof))
			if err == nil {
				result, err = verifyProof(proof, fromHex(t, c.MessageHex), keys.keys, policy)
			}
			if !c.Expect.Valid {
				var e *sigsumError
				if !errors.As(err, &e) || e.code != c.Expect.Error {
					t.Errorf("error %v, want the code %s", err, c.Expect.Error)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(result.time, c.Expect.Time) || !reflect.DeepEqual(result.witnesses, witnessTimes(c.Expect.Witnesses)) {
				t.Errorf("time %v, witnesses %v; want %v, %v", shown(result.time), result.witnesses, shown(c.Expect.Time),
					c.Expect.Witnesses)
			}
		})
	}
}

func TestSigsumSubmitterFiles(t *testing.T) {
	for _, c := range loadSigsumVectors(t).SubmitterCases {
		t.Run(c.Name, func(t *testing.T) {
			parsed, err := parseSubmitterKeys([]byte(c.Text))
			if !c.Expect.Valid {
				var e *sigsumError
				if !errors.As(err, &e) {
					t.Errorf("parsed: %v, %v", parsed, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			hashes := []string{}
			for _, h := range parsed.hashes {
				hashes = append(hashes, hex.EncodeToString([]byte(h)))
			}
			if !slices.Equal(hashes, c.Expect.KeyHashes) || !reflect.DeepEqual(parsed.policy, c.Expect.Policy) {
				t.Errorf("key hashes %v, policy %v; want %v, %v", hashes, shown(parsed.policy), c.Expect.KeyHashes,
					shown(c.Expect.Policy))
			}
		})
	}
}

func TestSigsumPolicies(t *testing.T) {
	for _, c := range loadSigsumVectors(t).PolicyCases {
		t.Run(c.Name, func(t *testing.T) {
			_, err := parsePolicy([]byte(c.Text))
			var e *sigsumError
			if c.Expect.Valid && err != nil || !c.Expect.Valid && !errors.As(err, &e) {
				t.Errorf("valid %v: %v", c.Expect.Valid, err)
			}
		})
	}
}

func TestSigsumBuiltinPolicies(t *testing.T) {
	v := loadSigsumVectors(t)
	builtin := builtinPolicies()
	if !slices.Equal(slices.Sorted(maps.Keys(builtin)), slices.Sorted(maps.Keys(v.BuiltinPolicies))) || builtin[sigsumPolicy] == nil {
		t.Fatalf("built-in policies %v", slices.Sorted(maps.Keys(builtin)))
	}
	for name, want := range v.BuiltinPolicies {
		policy, err := namedPolicy(name, nil)
		if err != nil || policy == nil {
			t.Fatalf("%s: %v", name, err)
		}
		if sum := sha256.Sum256(builtin[name]); hex.EncodeToString(sum[:]) != want.SHA256 {
			t.Errorf("%s: SHA-256 %x", name, sum)
		}
		var logs []string
		for h := range policy.logs {
			logs = append(logs, hex.EncodeToString([]byte(h)))
		}
		var witnesses, wanted []string
		for h, w := range policy.witnesses {
			witnesses = append(witnesses, w.name+" "+hex.EncodeToString([]byte(h)))
		}
		for _, w := range want.Witnesses {
			wanted = append(wanted, w[0]+" "+w[1])
		}
		slices.Sort(logs)
		slices.Sort(witnesses)
		slices.Sort(wanted)
		if !slices.Equal(logs, slices.Sorted(slices.Values(want.LogHashes))) || !slices.Equal(witnesses, wanted) {
			t.Errorf("%s: logs %v, witnesses %v", name, logs, witnesses)
		}
	}
	for _, name := range []string{"Sigsum-Generic-2025-1", "../sdpp-test", "sdpp-test"} {
		if policy, err := namedPolicy(name, nil); policy != nil || err != nil {
			t.Errorf("namedPolicy(%q) = %v, %v", name, policy, err)
		}
	}
}

// TestSigsumBundledCopies checks that the files the desktop app embeds are those of the Python sdpp.
func TestSigsumBundledCopies(t *testing.T) {
	python := filepath.Join("..", "..", "python", "sdpp")
	names := []string{"public_suffix_list.dat", filepath.Join("sigsum_policies", "LICENSE")}
	for name := range builtinPolicies() {
		names = append(names, filepath.Join("sigsum_policies", name+".builtin-policy"))
	}
	for _, name := range names {
		if !bytes.Equal(mustRead(t, name), mustRead(t, filepath.Join(python, name))) {
			t.Errorf("%s differs from %s", name, filepath.Join(python, name))
		}
	}
	entries, err := os.ReadDir(filepath.Join(python, "sigsum_policies"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(builtinPolicies())+1 {
		t.Errorf("python/sdpp/sigsum_policies has %d files", len(entries))
	}
}

// serveNames serves files by name, else fails with "NAME not found"; fetched records each name asked for.
func serveNames(files map[string]string) (func(string) ([]byte, error), *[]string) {
	fetched := &[]string{}
	return func(name string) ([]byte, error) {
		*fetched = append(*fetched, name)
		text, ok := files[name]
		if !ok {
			return nil, fmt.Errorf("%s not found", name)
		}
		return []byte(text), nil
	}, fetched
}

func TestCheckLog(t *testing.T) {
	v := loadSigsumVectors(t)
	proofs := map[string]string{}
	var entry0 []witnessTime
	var entry0Time *int64
	for _, c := range v.Cases {
		proofs[c.Name] = c.Proof
		if c.Name == "entry-0" {
			entry0, entry0Time = witnessTimes(c.Expect.Witnesses), c.Expect.Time
		}
	}
	messages := map[int][]byte{}
	for i, m := range v.History.LogMessages[:3] {
		messages[i] = fromHex(t, m)
	}
	pub := `sigsum-policy="sdpp-test" ` + v.Submitters["submitter"]
	fetch, fetched := serveNames(map[string]string{"submitter.pub": pub, "0.proof": proofs["entry-0"], "1.proof": proofs["entry-2"]})
	check := checkLog(messages, fetch, testPolicies(t))
	want := &logCheck{status: "checked", policy: "sdpp-test", indexes: []int{0, 1, 2}, entries: map[int]*logEntry{
		0: {index: 0, status: "verified", time: entry0Time, witnesses: entry0},
		1: {index: 1, status: "invalid", reason: "The leaf signature does not verify for this entry"},
		2: {index: 2, status: "missing", reason: "2.proof not found"}}}
	if !slices.Equal(*fetched, []string{"submitter.pub", "0.proof", "1.proof", "2.proof"}) || !reflect.DeepEqual(check, want) {
		t.Errorf("checked: fetched %v\n%+v", *fetched, check)
	}

	fetch, _ = serveNames(nil)
	if got := checkLog(messages, fetch, nil); !reflect.DeepEqual(got, &logCheck{status: "unavailable",
		entries: map[int]*logEntry{}, reason: "submitter.pub not found"}) {
		t.Errorf("unavailable: %+v", got)
	}
	fetch, _ = serveNames(map[string]string{"submitter.pub": "ssh-rsa AAAA\n"})
	if got := checkLog(messages, fetch, nil); got.status != "invalid" || got.policy != "" || len(got.entries) != 0 ||
		got.reason == "" {
		t.Errorf("invalid: %+v", got)
	}
	fetch, fetched = serveNames(map[string]string{"submitter.pub": `sigsum-policy="sdpp-nope" ` + v.Submitters["submitter"]})
	if got := checkLog(messages, fetch, testPolicies(t)); !reflect.DeepEqual(got, &logCheck{status: "unknown-policy",
		policy: "sdpp-nope", entries: map[int]*logEntry{}, reason: "unknown Sigsum policy 'sdpp-nope'"}) ||
		!slices.Equal(*fetched, []string{"submitter.pub"}) {
		t.Errorf("unknown policy: %+v, fetched %v", got, *fetched)
	}
	fetch, _ = serveNames(map[string]string{"submitter.pub": pub})
	if got := checkLog(messages, fetch, map[string][]byte{"sdpp-test": []byte("log zz\n")}); got.status != "unknown-policy" ||
		got.policy != "sdpp-test" || !strings.HasPrefix(got.reason, "the Sigsum policy sdpp-test is invalid: ") {
		t.Errorf("invalid policy: %+v", got)
	}

	// Without a sigsum-policy option, submitter.pub means sigsum-generic-2025-1, which does not trust the test log.
	fetch, _ = serveNames(map[string]string{"submitter.pub": v.Submitters["submitter"], "0.proof": proofs["entry-0"]})
	if got := checkLog(map[int][]byte{0: messages[0]}, fetch, nil); !reflect.DeepEqual(got, &logCheck{status: "checked",
		policy: sigsumPolicy, indexes: []int{0}, entries: map[int]*logEntry{
			0: {index: 0, status: "invalid", reason: "The proof is from a log that the policy does not trust"}}}) {
		t.Errorf("default policy: %+v", got)
	}
}

// --- A Sigsum test log --------------------------------------------------------------------------

// sigsumKey is the Ed25519 key of a test log, witness or submitter of the vectors.
func sigsumKey(t *testing.T, name string) ed25519.PrivateKey {
	t.Helper()
	seed := fromHex(t, loadSigsumVectors(t).Keys[name].SeedHex)
	if len(seed) != ed25519.SeedSize {
		t.Fatalf("no seed for %s", name)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func keyHashOf(key ed25519.PrivateKey) []byte {
	h := sha256.Sum256(key.Public().(ed25519.PublicKey))
	return h[:]
}

func sumOf(parts ...[]byte) []byte {
	h := sha256.Sum256(slices.Concat(parts...))
	return h[:]
}

// testLog is a Sigsum test log that writes proofs as sigsum-go v1.0.0 does: a port of the Log class of
// python/tools/sigsum_vectors.py, with the Merkle tree of RFC 9162, section 2.1.
type testLog struct {
	t      *testing.T
	key    ed25519.PrivateKey
	leaves [][3][]byte // checksum, signature, submitter key hash
	hashes [][]byte
}

func newTestLog(t *testing.T, name string) *testLog { return &testLog{t: t, key: sigsumKey(t, name)} }

func (l *testLog) add(message []byte, submitter string) int {
	key := sigsumKey(l.t, submitter)
	checksum := sumOf(message)
	signature := ed25519.Sign(key, slices.Concat([]byte("sigsum.org/v1/tree-leaf\x00"), checksum))
	l.leaves = append(l.leaves, [3][]byte{checksum, signature, keyHashOf(key)})
	l.hashes = append(l.hashes, sumOf([]byte{0}, checksum, signature, keyHashOf(key)))
	return len(l.leaves) - 1
}

func treeSplit(n int) int {
	k := 1
	for k*2 < n {
		k *= 2
	}
	return k
}

func treeRoot(leaves [][]byte) []byte {
	if len(leaves) == 1 {
		return leaves[0]
	}
	k := treeSplit(len(leaves))
	return sumOf([]byte{1}, treeRoot(leaves[:k]), treeRoot(leaves[k:]))
}

func treePath(m int, leaves [][]byte) [][]byte {
	if len(leaves) == 1 {
		return nil
	}
	k := treeSplit(len(leaves))
	if m < k {
		return append(treePath(m, leaves[:k]), treeRoot(leaves[k:]))
	}
	return append(treePath(m-k, leaves[k:]), treeRoot(leaves[:k]))
}

// cosigner is a witness and the time of its cosignature.
type cosigner struct {
	witness string
	time    int64
}

// proof is the version 2 proof of leaf index in the tree head of size leaves, cosigned by each cosigner.
func (l *testLog) proof(index, size int, cosigners []cosigner) string {
	leaf, logHash, root := l.leaves[index], keyHashOf(l.key), treeRoot(l.hashes[:size])
	checkpoint := fmt.Sprintf("sigsum.org/v1/tree/%x\n%d\n%s\n", logHash, size, base64.StdEncoding.EncodeToString(root))
	lines := []string{"version=2", fmt.Sprintf("log=%x", logHash), fmt.Sprintf("leaf=%x %x", leaf[2], leaf[1]), "",
		fmt.Sprintf("size=%d", size), fmt.Sprintf("root_hash=%x", root),
		fmt.Sprintf("signature=%x", ed25519.Sign(l.key, []byte(checkpoint)))}
	for _, c := range cosigners {
		w := sigsumKey(l.t, c.witness)
		signed := fmt.Sprintf("cosignature/v1\ntime %d\n%s", c.time, checkpoint)
		lines = append(lines, fmt.Sprintf("cosignature=%x %d %x", keyHashOf(w), c.time, ed25519.Sign(w, []byte(signed))))
	}
	if size > 1 {
		lines = append(lines, "", fmt.Sprintf("leaf_index=%d", index))
		for _, h := range treePath(index, l.hashes[:size]) {
			lines = append(lines, fmt.Sprintf("node_hash=%x", h))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// sshLine is the key line of a test submitter as sigsum-key writes it, with a sigsum-policy option unless policy
// is "".
func sshLine(t *testing.T, name, comment, policy string) string {
	t.Helper()
	var blob []byte
	for _, part := range [][]byte{[]byte("ssh-ed25519"), sigsumKey(t, name).Public().(ed25519.PublicKey)} {
		blob = binary.BigEndian.AppendUint32(blob, uint32(len(part)))
		blob = append(blob, part...)
	}
	line := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
	if comment != "" {
		line += " " + comment
	}
	if policy != "" {
		line = `sigsum-policy="` + policy + `" ` + line
	}
	return line
}

// loggedHistory is submitter.pub, naming policy, and the proof of each entry of lines in the test log log-a:
// entry #i cosigned by witness-a at histTime + 60 (i + 1) and witness-b at histTime + 90 (i + 1), or by the
// cosigners of cosign(i).
func loggedHistory(t *testing.T, lines []string, cosign func(int) []cosigner, policy string) map[string][]byte {
	t.Helper()
	log := newTestLog(t, "log-a")
	for _, line := range lines {
		m, err := sdpp.HistoryLogMessage(line)
		if err != nil {
			t.Fatal(err)
		}
		log.add(m, "submitter")
	}
	if cosign == nil {
		cosign = func(i int) []cosigner {
			return []cosigner{{"witness-a", histTime + 60*int64(i+1)}, {"witness-b", histTime + 90*int64(i+1)}}
		}
	}
	files := map[string][]byte{"submitter.pub": []byte(sshLine(t, "submitter", "sdpp test submitter", policy) + "\n")}
	for i := range lines {
		files[fmt.Sprintf("%d.proof", i)] = []byte(log.proof(i, len(lines), cosign(i)))
	}
	return files
}

// serveLog serves files beside the key history until the test ends; fetched records the domain and name of each
// request.
func serveLog(t *testing.T, files map[string][]byte) *[]string {
	t.Helper()
	fetched := &[]string{}
	old := fetchHistoryFile
	t.Cleanup(func() { fetchHistoryFile = old })
	fetchHistoryFile = func(domain, name string) ([]byte, error) {
		*fetched = append(*fetched, domain+" "+name)
		data, ok := files[name]
		if !ok {
			return nil, errors.New("Unexpected response (HTTP 404)")
		}
		return data, nil
	}
	return fetched
}

// freezeSignalClock makes now the time of the public log and domain age checks until the test ends.
func freezeSignalClock(t *testing.T, now int64) {
	t.Helper()
	old := signalClock
	t.Cleanup(func() { signalClock = old })
	signalClock = func() time.Time { return time.Unix(now, 0) }
}

// TestTestLog checks the test log against the vectors: the proof of entry #0 after two other leaves, cosigned as
// in the vectors, is the vectors' proof.
func TestTestLog(t *testing.T) {
	v := loadSigsumVectors(t)
	log := newTestLog(t, "log-a")
	for i := range 2 {
		log.add(sumOf([]byte(fmt.Sprintf("another submitter's message %d", i))), "other-submitter")
	}
	log.add(fromHex(t, v.History.LogMessages[0]), "submitter")
	t0 := int64(1768230000)
	for _, c := range v.Cases {
		if c.Name == "entry-0" {
			if got := log.proof(2, 3, []cosigner{{"witness-a", t0 + 20}, {"witness-b", t0 + 25}, {"witness-c", t0 + 60}}); got != c.Proof {
				t.Errorf("proof\n%s\nwant\n%s", got, c.Proof)
			}
			return
		}
	}
	t.Fatal("no entry-0 case")
}
