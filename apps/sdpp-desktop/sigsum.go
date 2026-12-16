package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math/bits"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Sigsum proofs of the key history (draft-lavista-sdpp-00, "Transparency logging"), checked as
// python/sdpp/sigsum.py does, which follows sigsum-verify from sigsum-go v1.0.0: the leaf is signed by a
// key in submitter.pub over the entry's 32-octet log message, the tree head is signed by a log of the trust
// policy and cosigned by the policy's quorum of witnesses, and the leaf is included in that tree. The time
// shown is the earliest at which the cosignatures that verified meet the quorum. Log and witness keys are
// not post-quantum: a proof is public-record evidence, never a substitute for the ML-DSA signatures of
// the entries. Nothing here changes an SDPP verification result.

const (
	maxSigsumFile = 65536
	// maxCosignatureTime is 9999-12-31T23:59:59Z: later cosignature times are malformed (sigsum-go accepts them).
	maxCosignatureTime = 253402300799
	maxNodeHashes      = 63
	leafNamespace      = "sigsum.org/v1/tree-leaf\x00"
	checkpointPrefix   = "sigsum.org/v1/tree/"
	sshEd25519Prefix   = "\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
)

var (
	policyNameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]+$`)
	submitterBlobRe = regexp.MustCompile(`^[A-Za-z0-9+/]{68}$`)
	thresholdRe     = regexp.MustCompile(`^[+-]?[0-9]+$`)
)

// sigsumError is a proof, submitter.pub or policy that does not parse ("malformed"), or the first check of
// a proof that fails, in sigsum-verify's order: unknown-submitter, leaf-signature, unknown-log,
// log-signature, quorum, inclusion.
type sigsumError struct{ code, msg string }

func (e *sigsumError) Error() string { return e.msg }

func sigsumMalformed(format string, args ...any) error {
	return &sigsumError{"malformed", fmt.Sprintf(format, args...)}
}

// sigsumText keeps the input as octets, which keeps sigsum-go's byte-level rules exact.
func sigsumText(data []byte, limit int, what string) (string, error) {
	if len(data) > limit {
		return "", sigsumMalformed("The %s exceeds %d octets", what, limit)
	}
	return string(data), nil
}

// pyDisplay decodes UTF-8 as Python's "replace" error handler does: each maximal invalid subpart
// becomes one U+FFFD.
func pyDisplay(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		c := s[i]
		if c < 0x80 {
			b.WriteByte(c)
			i++
			continue
		}
		need, lo, hi := 0, byte(0x80), byte(0xbf)
		switch {
		case c >= 0xc2 && c <= 0xdf:
			need = 1
		case c == 0xe0:
			need, lo = 2, 0xa0
		case c == 0xed:
			need, hi = 2, 0x9f
		case c >= 0xe1 && c <= 0xef:
			need = 2
		case c == 0xf0:
			need, lo = 3, 0x90
		case c >= 0xf1 && c <= 0xf3:
			need = 3
		case c == 0xf4:
			need, hi = 3, 0x8f
		}
		j, ok := i+1, need > 0
		for k := 0; ok && k < need; k++ {
			first, last := byte(0x80), byte(0xbf)
			if k == 0 {
				first, last = lo, hi
			}
			if j >= len(s) || s[j] < first || s[j] > last {
				ok = false
				break
			}
			j++
		}
		if ok {
			b.WriteString(s[i:j])
		} else {
			b.WriteRune(utf8.RuneError)
		}
		i = j
	}
	return b.String()
}

// pyRepr is Python's repr of a str.
func pyRepr(s string) string {
	quote := '\''
	if strings.ContainsRune(s, '\'') && !strings.ContainsRune(s, '"') {
		quote = '"'
	}
	var b strings.Builder
	b.WriteRune(quote)
	for _, r := range s {
		switch {
		case r == '\\' || r == quote:
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r < 0x80 || unicode.IsPrint(r):
			b.WriteRune(r)
		case r <= 0xff:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r <= 0xffff:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	b.WriteRune(quote)
	return b.String()
}

// scanLines splits as bufio.ScanLines: at LF, one trailing CR dropped, a last line without LF kept.
func scanLines(text string) []string {
	lines := strings.Split(text, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for i, line := range lines {
		lines[i] = strings.TrimSuffix(line, "\r")
	}
	return lines
}

func sigsumFields(line string) []string {
	return strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' })
}

func parseHex(value string, size int, what string) ([]byte, error) {
	if len(value) == 2*size {
		if b, err := hex.DecodeString(value); err == nil {
			return b, nil
		}
	}
	return nil, sigsumMalformed("Invalid %s: expected %d hex digits", what, 2*size)
}

// sigsumDecimal is sigsum-go's IntFromDecimal: digits only, no leading zero, at most 2^63 - 1.
func sigsumDecimal(value, what string) (int64, error) {
	ok := value != "" && (len(value) == 1 || value[0] != '0')
	for i := 0; ok && i < len(value); i++ {
		ok = value[i] >= '0' && value[i] <= '9'
	}
	if ok {
		if n, err := strconv.ParseInt(value, 10, 64); err == nil {
			return n, nil
		}
	}
	return 0, sigsumMalformed("Invalid %s: expected a decimal number without leading zeros", what)
}

func sha256String(data []byte) string {
	sum := sha256.Sum256(data)
	return string(sum[:])
}

func signatureVerifies(key, message, signature []byte) bool {
	return len(key) == ed25519.PublicKeySize && len(signature) == ed25519.SignatureSize &&
		ed25519.Verify(key, message, signature)
}

// --- submitter.pub ----------------------------------------------------------------------------------

// submitterKeys is a parsed submitter.pub: the public keys by key hash (SHA-256 of the key), the key
// hashes in file order, and the sigsum-policy name given with the keys, or nil.
type submitterKeys struct {
	hashes []string
	keys   map[string][]byte
	policy *string
}

func policyOption(field string) (*string, error) {
	quoted, ok := strings.CutPrefix(field, "sigsum-policy=")
	if !ok {
		return nil, nil
	}
	if len(quoted) < 3 || quoted[0] != '"' || !strings.HasSuffix(quoted[1:], `"`) {
		return nil, sigsumMalformed("Invalid sigsum-policy option %s: expected a quoted name", pyRepr(pyDisplay(field)))
	}
	name := quoted[1 : len(quoted)-1]
	if strings.ContainsAny(name, "\"'\\ \n") {
		return nil, sigsumMalformed("Invalid sigsum-policy option %s: forbidden character in the name", pyRepr(pyDisplay(field)))
	}
	return &name, nil
}

// parseSubmitterKeys parses submitter.pub as sigsum-go does: OpenSSH public key lines (ssh-ed25519
// only), each optionally preceded by sigsum-policy="NAME"; lines that start with # and empty lines are
// skipped. Duplicate keys, no key, or keys that disagree on the policy name are errors.
func parseSubmitterKeys(data []byte) (*submitterKeys, error) {
	text, err := sigsumText(data, maxSigsumFile, "submitter key file")
	if err != nil {
		return nil, err
	}
	s := &submitterKeys{keys: map[string][]byte{}}
	var names []*string
	for i, line := range scanLines(text) {
		n := i + 1
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		fields := sigsumFields(line)
		if len(fields) < 2 {
			return nil, sigsumMalformed("Line %d of the submitter key file is not a public key line", n)
		}
		name, err := policyOption(fields[0])
		if err != nil {
			return nil, err
		}
		if name != nil {
			if fields = fields[1:]; len(fields) < 2 {
				return nil, sigsumMalformed("Line %d of the submitter key file has no key after its sigsum-policy option", n)
			}
		}
		if fields[0] != "ssh-ed25519" {
			return nil, sigsumMalformed("Line %d of the submitter key file is not an ssh-ed25519 key", n)
		}
		blobText := strings.ReplaceAll(fields[1], "\r", "")
		var blob []byte
		if submitterBlobRe.MatchString(blobText) {
			blob, _ = base64.StdEncoding.DecodeString(blobText)
		}
		if len(blob) != 51 || !strings.HasPrefix(string(blob), sshEd25519Prefix) {
			return nil, sigsumMalformed("Line %d of the submitter key file does not hold an Ed25519 public key", n)
		}
		key := blob[len(sshEd25519Prefix):]
		h := sha256String(key)
		if _, dup := s.keys[h]; dup {
			return nil, sigsumMalformed("Line %d of the submitter key file repeats a key", n)
		}
		s.keys[h] = key
		s.hashes = append(s.hashes, h)
		names = append(names, name)
	}
	if len(s.keys) == 0 {
		return nil, sigsumMalformed("The submitter key file has no public key")
	}
	for _, name := range names[1:] {
		if (name == nil) != (names[0] == nil) || (name != nil && *name != *names[0]) {
			return nil, sigsumMalformed("The keys of the submitter key file give different sigsum-policy names")
		}
	}
	if names[0] != nil {
		policy := pyDisplay(*names[0])
		s.policy = &policy
	}
	return s, nil
}

// --- Trust policies ---------------------------------------------------------------------------------

// policyNode is a quorum: a witness (by key hash) or a group of which k members must be satisfied.
type policyNode struct {
	witness string
	k       int
	members []*policyNode
}

type policyWitness struct {
	name string
	key  []byte
}

// trustPolicy is a Sigsum trust policy: log keys and witnesses by key hash, and the quorum.
type trustPolicy struct {
	logs      map[string][]byte
	witnesses map[string]policyWitness
	quorum    *policyNode
}

// parsePolicy parses a Sigsum trust policy file as sigsum-go does: "log KEY [URL]", "witness NAME KEY
// [URL]", "group NAME any|all|K MEMBER..." and "quorum NAME" lines, fields separated by spaces or tabs;
// lines whose first field starts with # are comments. "none" is a predefined empty group.
func parsePolicy(data []byte) (*trustPolicy, error) {
	text, err := sigsumText(data, maxSigsumFile, "policy")
	if err != nil {
		return nil, err
	}
	names := map[string]*policyNode{"none": {}}
	used := map[string]bool{"none": true}
	p := &trustPolicy{logs: map[string][]byte{}, witnesses: map[string]policyWitness{}}
	for i, line := range scanLines(text) {
		n := i + 1
		for j := 0; j < len(line); j++ {
			if c := line[j]; !(c >= 0x80 || c == '\t' || (c >= ' ' && c < 0x7f)) {
				return nil, sigsumMalformed("Policy line %d: invalid control character 0x%02x", n, c)
			}
		}
		fields := sigsumFields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		keyword, args := fields[0], fields[1:]
		where := fmt.Sprintf("Policy line %d", n)
		switch keyword {
		case "log":
			if len(args) < 1 || len(args) > 2 {
				return nil, sigsumMalformed("%s: a log line has a key and an optional URL", where)
			}
			key, err := parseHex(args[0], 32, fmt.Sprintf("log key on policy line %d", n))
			if err != nil {
				return nil, err
			}
			h := sha256String(key)
			if _, dup := p.logs[h]; dup {
				return nil, sigsumMalformed("%s: duplicate log", where)
			}
			p.logs[h] = key
		case "witness":
			if len(args) < 2 || len(args) > 3 {
				return nil, sigsumMalformed("%s: a witness line has a name, a key and an optional URL", where)
			}
			name := args[0]
			key, err := parseHex(args[1], 32, fmt.Sprintf("witness key on policy line %d", n))
			if err != nil {
				return nil, err
			}
			if _, dup := names[name]; dup {
				return nil, sigsumMalformed("%s: duplicate name %s", where, pyRepr(pyDisplay(name)))
			}
			h := sha256String(key)
			if _, dup := p.witnesses[h]; dup {
				return nil, sigsumMalformed("%s: duplicate witness", where)
			}
			p.witnesses[h] = policyWitness{pyDisplay(name), key}
			names[name] = &policyNode{witness: h}
		case "group":
			if len(args) < 3 {
				return nil, sigsumMalformed("%s: a group line has a name, a threshold and at least one member", where)
			}
			name, threshold, members := args[0], args[1], args[2:]
			var k int64
			switch {
			case threshold == "any":
				k = 1
			case threshold == "all":
				k = int64(len(members))
			case thresholdRe.MatchString(threshold):
				if k, err = strconv.ParseInt(threshold, 10, 64); err != nil {
					k = -1 // beyond 64 bits: out of range either way
				}
			default:
				return nil, sigsumMalformed("%s: invalid threshold %s", where, pyRepr(pyDisplay(threshold)))
			}
			if k < 1 || k > int64(len(members)) {
				return nil, sigsumMalformed("%s: threshold out of range", where)
			}
			if _, dup := names[name]; dup {
				return nil, sigsumMalformed("%s: duplicate name %s", where, pyRepr(pyDisplay(name)))
			}
			group := &policyNode{k: int(k)}
			for _, member := range members {
				if used[member] {
					return nil, sigsumMalformed("%s: %s cannot be a member here", where, pyRepr(pyDisplay(member)))
				}
				node, ok := names[member]
				if !ok {
					return nil, sigsumMalformed("%s: undefined name %s", where, pyRepr(pyDisplay(member)))
				}
				used[member] = true
				group.members = append(group.members, node)
			}
			names[name] = group
		case "quorum":
			if len(args) != 1 {
				return nil, sigsumMalformed("%s: a quorum line names one group or witness", where)
			}
			if p.quorum != nil {
				return nil, sigsumMalformed("%s: the quorum can only be set once", where)
			}
			node, ok := names[args[0]]
			if !ok {
				return nil, sigsumMalformed("%s: undefined name %s", where, pyRepr(pyDisplay(args[0])))
			}
			p.quorum = node
		default:
			return nil, sigsumMalformed("%s: unknown keyword %s", where, pyRepr(pyDisplay(keyword)))
		}
	}
	if p.quorum == nil {
		return nil, sigsumMalformed("The policy defines no quorum")
	}
	return p, nil
}

// The named policies built into sigsum-go v1.0.0 (BSD-2-Clause, see sigsum_policies/LICENSE):
// sigsum-generic-2025-1 (the production logs and witnesses), sigsum-test-2025-3, sigsum-test1-2025 and
// sigsum-test2-2025.
//
//go:embed sigsum_policies/*.builtin-policy
var sigsumPolicyFiles embed.FS

var builtinPolicies = sync.OnceValue(func() map[string][]byte {
	entries, err := fs.ReadDir(sigsumPolicyFiles, "sigsum_policies")
	if err != nil {
		panic(err)
	}
	out := map[string][]byte{}
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".builtin-policy"); ok {
			data, err := fs.ReadFile(sigsumPolicyFiles, "sigsum_policies/"+e.Name())
			if err != nil {
				panic(err)
			}
			out[name] = data
		}
	}
	return out
})

// sigsumPolicies are the policies a log check can name; nil means the built-in policies. Tests add theirs.
var sigsumPolicies map[string][]byte

// namedPolicy returns the policy called name (lowercase letters, digits and hyphens) among policies (nil
// for the built-in policies), or nil when there is none.
func namedPolicy(name string, policies map[string][]byte) (*trustPolicy, error) {
	if policies == nil {
		policies = builtinPolicies()
	}
	text, ok := policies[name]
	if !policyNameRe.MatchString(name) || !ok {
		return nil, nil
	}
	return parsePolicy(text)
}

func (q *policyNode) satisfied(verified map[string]bool) bool {
	if q.witness != "" {
		return verified[q.witness]
	}
	count := 0
	for _, m := range q.members {
		if m.satisfied(verified) {
			count++
		}
	}
	return count >= q.k
}

// quorumTime is the earliest cosignature time at which the verified cosignatures meet the quorum, or nil
// when the quorum needs no witness.
func quorumTime(q *policyNode, verified map[string]int64) *int64 {
	if q.satisfied(nil) {
		return nil
	}
	var times []int64
	for _, t := range verified {
		times = append(times, t)
	}
	slices.Sort(times)
	for _, when := range slices.Compact(times) {
		met := map[string]bool{}
		for h, t := range verified {
			met[h] = t <= when
		}
		if q.satisfied(met) {
			return &when
		}
	}
	return nil
}

// --- Proofs -----------------------------------------------------------------------------------------

type cosignature struct {
	keyHash   string
	time      int64
	signature []byte
}

// sigsumProof is a parsed proof. Version 1 proofs also carried two octets of the leaf checksum, which
// are not kept.
type sigsumProof struct {
	version          int64
	logKeyHash       string
	submitterKeyHash string
	leafSignature    []byte
	size             int64
	rootHash         []byte
	signature        []byte
	cosignatures     []cosignature
	leafIndex        int64
	path             [][]byte
}

// proofLines is sigsum-go's line reader: LF-terminated lines, CR kept.
type proofLines struct {
	lines []string
	pos   int
}

func (l *proofLines) line() (string, bool) {
	if l.pos == len(l.lines) {
		return "", false
	}
	l.pos++
	return l.lines[l.pos-1], true
}

func (l *proofLines) value(name string) (string, error) {
	line, ok := l.line()
	return proofValue(name, line, ok)
}

func proofValue(name, line string, ok bool) (string, error) {
	if !ok {
		return "", sigsumMalformed("The proof ends where %s= was expected", name)
	}
	key, value, found := strings.Cut(line, "=")
	if !found || key != name {
		return "", sigsumMalformed("Expected %s= in the proof", name)
	}
	return value, nil
}

func proofValues(name string, count int, line string, ok bool) ([]string, error) {
	value, err := proofValue(name, line, ok)
	if err != nil {
		return nil, err
	}
	values := strings.Split(value, " ")
	if len(values) != count {
		return nil, sigsumMalformed("Expected %d values for %s= in the proof", count, name)
	}
	return values, nil
}

// parseProof parses a proof as sigsum-go v1.0.0 does (version 2, or version 1 with its short checksum).
func parseProof(data []byte) (*sigsumProof, error) {
	text, err := sigsumText(data, maxSigsumFile, "proof")
	if err != nil {
		return nil, err
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		return nil, sigsumMalformed("The proof does not end with a line feed")
	}
	l := &proofLines{}
	if text != "" {
		parts := strings.Split(text, "\n")
		l.lines = parts[:len(parts)-1]
	}
	p := &sigsumProof{}
	hexValue := func(name string, size int, what string) ([]byte, error) {
		value, err := l.value(name)
		if err != nil {
			return nil, err
		}
		return parseHex(value, size, what)
	}
	decimalValue := func(name, what string) (int64, error) {
		value, err := l.value(name)
		if err != nil {
			return 0, err
		}
		return sigsumDecimal(value, what)
	}
	if p.version, err = decimalValue("version", "version"); err != nil {
		return nil, err
	}
	if p.version != 1 && p.version != 2 {
		return nil, sigsumMalformed("Unknown proof version %d", p.version)
	}
	logKeyHash, err := hexValue("log", 32, "log key hash")
	if err != nil {
		return nil, err
	}
	p.logKeyHash = string(logKeyHash)
	count := 2
	if p.version == 1 {
		count = 3
	}
	line, ok := l.line()
	leaf, err := proofValues("leaf", count, line, ok)
	if err != nil {
		return nil, err
	}
	if p.version == 1 {
		if _, err := parseHex(leaf[0], 2, "version 1 short checksum"); err != nil {
			return nil, err
		}
		leaf = leaf[1:]
	}
	submitterKeyHash, err := parseHex(leaf[0], 32, "submitter key hash")
	if err != nil {
		return nil, err
	}
	p.submitterKeyHash = string(submitterKeyHash)
	if p.leafSignature, err = parseHex(leaf[1], 64, "leaf signature"); err != nil {
		return nil, err
	}
	if line, ok := l.line(); !ok || line != "" {
		return nil, sigsumMalformed("Expected an empty line after the leaf in the proof")
	}
	if p.size, err = decimalValue("size", "tree size"); err != nil {
		return nil, err
	}
	if p.rootHash, err = hexValue("root_hash", 32, "root hash"); err != nil {
		return nil, err
	}
	if p.signature, err = hexValue("signature", 64, "tree head signature"); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for {
		if line, ok = l.line(); !ok || line == "" {
			break
		}
		values, err := proofValues("cosignature", 3, line, true)
		if err != nil {
			return nil, err
		}
		keyHash, err := parseHex(values[0], 32, "witness key hash")
		if err != nil {
			return nil, err
		}
		when, err := sigsumDecimal(values[1], "cosignature time")
		if err != nil {
			return nil, err
		}
		if when > maxCosignatureTime {
			return nil, sigsumMalformed("Cosignature time after the year 9999")
		}
		if seen[string(keyHash)] {
			return nil, sigsumMalformed("Duplicate cosignature key hash")
		}
		signature, err := parseHex(values[2], 64, "cosignature")
		if err != nil {
			return nil, err
		}
		seen[string(keyHash)] = true
		p.cosignatures = append(p.cosignatures, cosignature{string(keyHash), when, signature})
	}
	if p.size == 0 {
		return nil, sigsumMalformed("Invalid tree: empty")
	}
	if p.size == 1 {
		if ok {
			return nil, sigsumMalformed("A proof in a tree of one leaf ends after the cosignatures")
		}
		return p, nil
	}
	if !ok {
		return nil, sigsumMalformed("Missing inclusion proof")
	}
	if p.leafIndex, err = decimalValue("leaf_index", "leaf index"); err != nil {
		return nil, err
	}
	for {
		line, ok := l.line()
		if !ok {
			break
		}
		if line == "" {
			return nil, sigsumMalformed("Unexpected empty line in the inclusion path")
		}
		value, err := proofValue("node_hash", line, true)
		if err != nil {
			return nil, err
		}
		node, err := parseHex(value, 32, "node hash")
		if err != nil {
			return nil, err
		}
		if len(p.path) >= maxNodeHashes {
			return nil, sigsumMalformed("Too many node hashes")
		}
		p.path = append(p.path, node)
	}
	if len(p.path) == 0 {
		return nil, sigsumMalformed("Invalid path, empty")
	}
	return p, nil
}

func merkleNode(left, right []byte) []byte {
	sum := sha256.Sum256(slices.Concat([]byte{1}, left, right))
	return sum[:]
}

// verifyInclusion is RFC 9162, section 2.1.3.2, as sigsum-go's merkle.VerifyInclusion.
func verifyInclusion(leaf []byte, index, size int64, root []byte, path [][]byte) error {
	fail := func(msg string) error { return &sigsumError{"inclusion", msg} }
	if index >= size {
		return fail("The leaf index is outside the tree")
	}
	fn, sn := uint64(index), uint64(size-1)
	k := bits.Len64(fn ^ sn)
	if len(path) != k+bits.OnesCount64(fn>>k) {
		return fail("The inclusion path has the wrong length")
	}
	next := 0
	for ; sn > 0; fn, sn = fn>>1, sn>>1 {
		if fn&1 == 0 && fn >= sn {
			continue
		}
		if next == len(path) {
			return fail("The inclusion path has the wrong length")
		}
		if fn&1 == 1 {
			leaf = merkleNode(path[next], leaf)
		} else {
			leaf = merkleNode(leaf, path[next])
		}
		next++
	}
	if !bytes.Equal(leaf, root) {
		return fail("The inclusion proof does not lead to the root hash")
	}
	return nil
}

// checkpointBody is the signed checkpoint of a tree head: origin, size and Base64 root hash, each on its
// own line.
func checkpointBody(logKeyHash string, size int64, rootHash []byte) string {
	return fmt.Sprintf("%s%x\n%d\n%s\n", checkpointPrefix, logKeyHash, size, base64.StdEncoding.EncodeToString(rootHash))
}

// witnessTime is a policy witness whose cosignature verified, and its cosignature time.
type witnessTime struct {
	Name string
	Time int64
}

// proofResult is a proof that verifies: since when the entry has been on public record (nil when the
// quorum needs no witness), and the witnesses whose cosignatures verified, by time and then name.
type proofResult struct {
	time      *int64
	witnesses []witnessTime
}

// verifyProof verifies a proof for the 32-octet log message of an entry (sdpp.HistoryLogMessage), as
// sigsum-verify --raw-hash does with the submitter keys and the policy.
func verifyProof(p *sigsumProof, message []byte, keys map[string][]byte, policy *trustPolicy) (*proofResult, error) {
	if len(message) != 32 {
		return nil, errors.New("A Sigsum log message is 32 octets")
	}
	checksum := sha256.Sum256(message)
	key, ok := keys[p.submitterKeyHash]
	if !ok {
		return nil, &sigsumError{"unknown-submitter", "The leaf was signed by a key that is not in submitter.pub"}
	}
	if !signatureVerifies(key, slices.Concat([]byte(leafNamespace), checksum[:]), p.leafSignature) {
		return nil, &sigsumError{"leaf-signature", "The leaf signature does not verify for this entry"}
	}
	logKey, ok := policy.logs[p.logKeyHash]
	if !ok {
		return nil, &sigsumError{"unknown-log", "The proof is from a log that the policy does not trust"}
	}
	body := checkpointBody(p.logKeyHash, p.size, p.rootHash)
	if !signatureVerifies(logKey, []byte(body), p.signature) {
		return nil, &sigsumError{"log-signature", "The log's tree head signature does not verify"}
	}
	verified := map[string]int64{}
	met := map[string]bool{}
	for _, c := range p.cosignatures {
		w, ok := policy.witnesses[c.keyHash]
		if ok && signatureVerifies(w.key, []byte(fmt.Sprintf("cosignature/v1\ntime %d\n%s", c.time, body)), c.signature) {
			verified[c.keyHash], met[c.keyHash] = c.time, true
		}
	}
	if !policy.quorum.satisfied(met) {
		return nil, &sigsumError{"quorum", "Not enough witness cosignatures for the policy's quorum"}
	}
	leaf := sha256.Sum256(slices.Concat([]byte{0}, checksum[:], p.leafSignature, []byte(p.submitterKeyHash)))
	if err := verifyInclusion(leaf[:], p.leafIndex, p.size, p.rootHash, p.path); err != nil {
		return nil, err
	}
	witnesses := []witnessTime{}
	for h, t := range verified {
		witnesses = append(witnesses, witnessTime{policy.witnesses[h].name, t})
	}
	sort.Slice(witnesses, func(i, j int) bool {
		if witnesses[i].Time != witnesses[j].Time {
			return witnesses[i].Time < witnesses[j].Time
		}
		return witnesses[i].Name < witnesses[j].Name
	})
	return &proofResult{quorumTime(policy.quorum, verified), witnesses}, nil
}

// --- Checking a key history -------------------------------------------------------------------------

// logEntry is the log check of one key history entry: verified (with the proof's time and witnesses),
// missing (no proof could be fetched) or invalid (the proof does not verify), with the reason for the
// last two.
type logEntry struct {
	index     int
	status    string
	time      *int64
	witnesses []witnessTime
	reason    string
}

// logCheck is the log check of a key history: checked, with an entry per requested index (indexes in
// order), or unavailable (no submitter.pub), invalid (submitter.pub does not parse) or unknown-policy
// (its sigsum-policy is not a known policy), with the reason. policy is "" when there is none.
type logCheck struct {
	status  string
	policy  string
	indexes []int
	entries map[int]*logEntry
	reason  string
}

// checkLog checks the proofs of the entries in messages (entry index to log message). fetch(name)
// returns the file name of the history folder ("submitter.pub", "N.proof") or fails. The policy is the
// sigsum-policy of submitter.pub, else sigsum-generic-2025-1, from policies (nil for the built-in ones).
func checkLog(messages map[int][]byte, fetch func(string) ([]byte, error), policies map[string][]byte) *logCheck {
	c := &logCheck{entries: map[int]*logEntry{}}
	data, err := fetch("submitter.pub")
	if err != nil {
		c.status, c.reason = "unavailable", reasonText(err)
		return c
	}
	submitter, err := parseSubmitterKeys(data)
	if err != nil {
		c.status, c.reason = "invalid", reasonText(err)
		return c
	}
	c.policy = sigsumPolicy
	if submitter.policy != nil {
		c.policy = *submitter.policy
	}
	policy, err := namedPolicy(c.policy, policies)
	if err != nil || policy == nil {
		c.status, c.reason = "unknown-policy", "unknown Sigsum policy "+pyRepr(c.policy)
		if err != nil {
			c.reason = fmt.Sprintf("the Sigsum policy %s is invalid: %s", c.policy, err)
		}
		return c
	}
	c.status = "checked"
	for i := range messages {
		c.indexes = append(c.indexes, i)
	}
	sort.Ints(c.indexes)
	for _, i := range c.indexes {
		data, err := fetch(fmt.Sprintf("%d.proof", i))
		if err != nil {
			c.entries[i] = &logEntry{index: i, status: "missing", reason: reasonText(err)}
			continue
		}
		var result *proofResult
		proof, err := parseProof(data)
		if err == nil {
			result, err = verifyProof(proof, messages[i], submitter.keys, policy)
		}
		if err != nil {
			c.entries[i] = &logEntry{index: i, status: "invalid", reason: reasonText(err)}
			continue
		}
		c.entries[i] = &logEntry{index: i, status: "verified", time: result.time, witnesses: result.witnesses}
	}
	return c
}
