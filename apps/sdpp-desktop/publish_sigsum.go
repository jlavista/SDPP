package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"

	sdpp "github.com/jlavista/SDPP/libraries/go"
	"golang.org/x/crypto/ssh"
	"sigsum.org/sigsum-go/pkg/crypto"
	"sigsum.org/sigsum-go/pkg/key"
	siglog "sigsum.org/sigsum-go/pkg/log"
	"sigsum.org/sigsum-go/pkg/policy"
	"sigsum.org/sigsum-go/pkg/submit"
)

type sigsumResult struct {
	Policy     string   `json:"policy"`
	Folder     string   `json:"folder"`
	CreatedKey string   `json:"created_key,omitempty"`
	Added      int      `json:"added"`
	Existing   int      `json:"existing"`
	Files      []string `json:"files"`
	Error      string   `json:"error,omitempty"`
}

type sigsumEntry struct {
	name    string
	message crypto.Hash
}

type sigsumBatch struct {
	config  submit.Config
	signer  crypto.Signer
	policy  *trustPolicy
	keys    map[string][]byte
	missing []sigsumEntry
	result  sigsumResult
}

func optionalLogFile(path string, limit int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return readLimited(path, limit)
}

// Do not let a public key select an ssh-agent identity, or treat an arbitrary
// hex string as a signing key. SDPP keys are PKCS#8, never OpenSSH.
func logSigner(data []byte, role string) (crypto.Signer, error) {
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN OPENSSH PRIVATE KEY-----")) {
		if signer, _, err := key.ParsePrivateKey(string(data)); err == nil {
			return signer, nil
		}
	}
	return nil, fmt.Errorf("use a dedicated, unencrypted OpenSSH Ed25519 private key for the Sigsum %s, never an SDPP key", role)
}

// A missing private key is fine for recovering existing proofs. Only create a
// new identity if a submitter has not already been named.
func managedSubmitter(domain string, existing bool) ([]byte, string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, "", err
	}
	path := filepath.Join(home, "sdpp-keys", "sigsum-"+domain)
	data, err := optionalLogFile(path, maxKeyFile)
	if err != nil || data != nil || existing {
		return data, "", err
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	block, err := ssh.MarshalPrivateKey(private, "SDPP Sigsum "+domain)
	if err != nil {
		return nil, "", err
	}
	return pem.EncodeToMemory(block), path, nil
}

func (b *sigsumBatch) configureToken() error {
	domain, path := os.Getenv("SIGSUM_TOKEN_DOMAIN"), os.Getenv("SIGSUM_TOKEN_KEY_FILE")
	if domain == "" && path == "" {
		return nil
	}
	domain, err := sdpp.InputDomain(domain)
	if err != nil || path == "" {
		return errors.New("set both SIGSUM_TOKEN_DOMAIN and SIGSUM_TOKEN_KEY_FILE for Sigsum rate-limit tokens")
	}
	data, err := readLimited(path, maxKeyFile)
	if err != nil {
		return err
	}
	signer, err := logSigner(data, "rate-limit token")
	if err != nil {
		return err
	}
	if signer.Public() == b.signer.Public() {
		return errors.New("the Sigsum rate-limit token needs a separate key, not the submitter key")
	}
	b.config.Domain, b.config.RateLimitSigner = domain, signer
	return nil
}

func (b *sigsumBatch) checkProof(e sigsumEntry, data []byte) error {
	p, err := parseProof(data)
	if err == nil {
		_, err = verifyProof(p, e.message[:], b.keys, b.policy)
	}
	if err != nil {
		return fmt.Errorf("%s does not verify: %w", e.name, err)
	}
	return nil
}

func (b *sigsumBatch) save(name string, data []byte) error {
	if err := writeNew(filepath.Join(b.result.Folder, name), data, 0o644); err != nil {
		return err
	}
	b.result.Files = append(b.result.Files, name)
	return nil
}

func prepareSigsum(ctx context.Context, report *sdpp.HistoryReport, private []byte, folder string,
	fetch func(string) ([]byte, error)) (*sigsumBatch, error) {
	policies := sigsumPolicies
	if policies == nil {
		policies = builtinPolicies()
	}
	p, err := policy.ParseConfig(bytes.NewReader(policies[sigsumPolicy]))
	if err != nil {
		return nil, err
	}
	b := &sigsumBatch{
		config: submit.Config{Policy: p, HTTPClient: publishClient, UserAgent: "sdpp/" + version},
		result: sigsumResult{Policy: sigsumPolicy, Folder: folder, Files: []string{}},
	}
	b.policy, err = parsePolicy(policies[sigsumPolicy])
	if err != nil {
		return nil, err
	}
	local, err := optionalLogFile(filepath.Join(folder, "submitter.pub"), maxSigsumFile)
	if err != nil {
		return nil, err
	}
	live, err := fetch("submitter.pub")
	if err != nil && !errors.Is(err, errHTTPNotFound) {
		return nil, fmt.Errorf("cannot check the published submitter.pub: %w", err)
	}
	for _, data := range [][]byte{local, live} {
		if data == nil {
			continue
		}
		s, err := parseSubmitterKeys(data)
		if err != nil || (s.policy != nil && *s.policy != sigsumPolicy) {
			return nil, fmt.Errorf("submitter.pub must contain valid Sigsum keys for %s", sigsumPolicy)
		}
		if b.keys != nil && !maps.EqualFunc(b.keys, s.keys, bytes.Equal) {
			return nil, errors.New("local and published submitter.pub name different keys; reconcile them before submitting")
		}
		b.keys = s.keys
	}
	if private == nil {
		private, b.result.CreatedKey, err = managedSubmitter(report.Domain, b.keys != nil)
		if err != nil {
			return nil, err
		}
	}
	if private != nil {
		b.signer, err = logSigner(private, "submitter")
		if err != nil {
			return nil, err
		}
		pub := b.signer.Public()
		hash := sha256String(pub[:])
		if b.keys == nil {
			b.keys = map[string][]byte{hash: pub[:]}
		} else if !bytes.Equal(b.keys[hash], pub[:]) {
			return nil, errors.New("the Sigsum signing key does not match submitter.pub; refusing to change submitters")
		}
	}
	// Check each missing proof even when submitter.pub was not deployed. Only a
	// definite 404 permits a new submission, never a failed fetch or a bad proof.
	recovered := map[string][]byte{}
	for i, entry := range report.Entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		message, err := sdpp.HistoryLogMessage(entry.Line)
		if err != nil {
			return nil, err
		}
		e := sigsumEntry{fmt.Sprintf("%d.proof", i), crypto.Hash(message)}
		data, err := optionalLogFile(filepath.Join(folder, e.name), maxSigsumFile)
		if err != nil {
			return nil, err
		}
		if data == nil {
			data, err = fetch(e.name)
			if err != nil && !errors.Is(err, errHTTPNotFound) {
				return nil, fmt.Errorf("cannot check the published %s: %w", e.name, err)
			}
			if data != nil {
				recovered[e.name] = data
			}
		}
		if data == nil {
			b.missing = append(b.missing, e)
			continue
		}
		if b.result.CreatedKey != "" {
			return nil, fmt.Errorf("found %s without submitter.pub; restore the original Sigsum submitter key before publishing", e.name)
		}
		if err := b.checkProof(e, data); err != nil {
			return nil, err
		}
		b.result.Existing++
	}
	if len(b.missing) != 0 {
		if b.signer == nil {
			return nil, errors.New("submitter.pub already exists; choose the matching private Sigsum submitter key")
		}
		if err := b.configureToken(); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return nil, err
	}
	if path := b.result.CreatedKey; path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		if err := writeNew(path, private, 0o600); err != nil {
			return nil, err
		}
	}
	if local == nil {
		data := live
		if data == nil {
			pub := b.signer.Public()
			blob := append([]byte(sshEd25519Prefix), pub[:]...)
			data = []byte("ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + "\n")
		}
		if err := b.save("submitter.pub", data); err != nil {
			return nil, err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(recovered)) {
		if err := b.save(name, recovered[name]); err != nil {
			return nil, err
		}
	}
	return b, nil
}

func (b *sigsumBatch) publish(ctx context.Context) *sigsumResult {
	// The library's default logger prints remote response bodies to stderr.
	siglog.SetLevel(siglog.FatalLevel)
	ctx, cancel := context.WithTimeout(ctx, submit.DefaultTimeout)
	defer cancel()
	for _, e := range b.missing {
		receipt, err := submit.SubmitMessage(ctx, &b.config, b.signer, &e.message)
		if err != nil {
			b.result.Error = fmt.Sprintf("no confirmed %s (%s); check log availability and rate-limit token settings. The entry may already be public", e.name, err)
			break
		}
		var data bytes.Buffer
		if err = receipt.ToASCII(&data); err == nil {
			err = b.checkProof(e, data.Bytes())
		}
		if err == nil {
			err = b.save(e.name, data.Bytes())
		}
		if err != nil {
			b.result.Error = fmt.Sprintf("submitted but could not save a verified %s: %s", e.name, err)
			break
		}
		b.result.Added++
	}
	return &b.result
}
