package sdpp

import "errors"

// Error kinds. Every error returned by this package for a protocol-level
// problem matches one or more of these with errors.Is, mirroring the Python
// reference exception hierarchy.
var (
	// ErrFormat: malformed input (record, sidecar, key, domain, embedded block, ...).
	ErrFormat = errors.New("sdpp: format error")
	// ErrUnsupported: a well-framed record this library cannot evaluate (status Unable to verify, no
	// lookup). Matched by every ErrUnsupportedVersion and ErrUnsupportedAlgorithm error.
	ErrUnsupported = errors.New("sdpp: unsupported record")
	// ErrUnsupportedVersion: a well-framed record with a future version (v=2 ...). Also matches ErrUnsupported.
	ErrUnsupportedVersion = errors.New("sdpp: unsupported version")
	// ErrUnsupportedAlgorithm: a well-formed v=1 record whose a= names an algorithm this library does
	// not implement. Also matches ErrUnsupported.
	ErrUnsupportedAlgorithm = errors.New("sdpp: unsupported algorithm")
	// ErrEmbed: an embedded SDPP block is malformed, duplicated or misplaced (status Invalid). Also matches ErrFormat.
	ErrEmbed = errors.New("sdpp: invalid embedded block")
	// ErrUnsupportedProfile: a signed file's content is outside its binding profile (status Unable to verify).
	// Also matches ErrEmbed and ErrFormat.
	ErrUnsupportedProfile = errors.New("sdpp: unsupported embedded profile")
	// ErrUnsupportedContainer: the file is not a supported container or outside its structural profile.
	// Also matches ErrFormat.
	ErrUnsupportedContainer = errors.New("sdpp: unsupported container")
	// ErrDiscovery: key discovery (DNS / HTTPS) failed.
	ErrDiscovery            = errors.New("sdpp: discovery error")
	ErrDomainMismatch       = errors.New("sdpp: public file domain mismatch")
	ErrSelectorMismatch     = errors.New("sdpp: public file selector mismatch")
	ErrKeyHashMismatch      = errors.New("sdpp: public key hash mismatch")
	ErrKeyAlgorithmMismatch = errors.New("sdpp: public key algorithm mismatch")
	ErrKeyFilenameMismatch  = errors.New("sdpp: public file name mismatch")
	// ErrNoName: DNS answered that the name does not exist (NXDOMAIN). Also matches ErrDiscovery.
	ErrNoName = errors.New("sdpp: no such name")
	// ErrRevoked: DNS explicitly revokes the selector. Also matches ErrDiscovery.
	ErrRevoked = errors.New("sdpp: revoked")
	// ErrEvidence: an RFC 3161 timestamp token or exchange is unusable.
	ErrEvidence = errors.New("sdpp: unusable timestamp evidence")
)

// Error is the concrete error type returned by this package.
type Error struct {
	Msg   string
	kinds []error
}

func (e *Error) Error() string { return e.Msg }

// Is reports whether the error belongs to the given kind.
func (e *Error) Is(target error) bool {
	for _, k := range e.kinds {
		if k == target {
			return true
		}
	}
	return false
}

func newErr(msg string, kinds ...error) *Error { return &Error{Msg: msg, kinds: kinds} }

func formatErr(msg string) error      { return newErr(msg, ErrFormat) }
func unsupportedErr(msg string) error { return newErr(msg, ErrUnsupportedVersion, ErrUnsupported) }
func algorithmErr(msg string) error   { return newErr(msg, ErrUnsupportedAlgorithm, ErrUnsupported) }
func embedErr(msg string) error       { return newErr(msg, ErrEmbed, ErrFormat) }
func profileErr(msg string) error     { return newErr(msg, ErrUnsupportedProfile, ErrEmbed, ErrFormat) }
func containerErr(msg string) error   { return newErr(msg, ErrUnsupportedContainer, ErrFormat) }
func discoveryErr(msg string) error   { return newErr(msg, ErrDiscovery) }
func revokedErr(msg string) error     { return newErr(msg, ErrRevoked, ErrDiscovery) }
func evidenceErr(msg string) error    { return newErr(msg, ErrEvidence) }

func isContainer(err error) bool { return errors.Is(err, ErrUnsupportedContainer) }
