package sdpp

import (
	"bytes"
	"regexp"
)

// MaxKeyFile is the maximum size in octets of a private key file.
const MaxKeyFile = 16384

// KeyLabel is what a private key file says about itself while it is still locked. The label is not
// authenticated; only the published key record proves that a key belongs to a domain and selector.
type KeyLabel struct {
	Domain, Selector string
	Encrypted        bool
}

// KeyFile is an unlocked private key file: the key and the domain and selector it signs for.
type KeyFile struct {
	Domain, Selector string
	Key              *PrivateKey
}

var (
	keyLabelRe = regexp.MustCompile(`\ASDPP-Domain: ([^\n]*)\nSDPP-Selector: ([^\n]*)\n\n`)
	keyBlockRe = regexp.MustCompile(`\A-----BEGIN ((?:ENCRYPTED )?PRIVATE KEY)-----\n(?:[A-Za-z0-9+/=]+\n)+` +
		`-----END ((?:ENCRYPTED )?PRIVATE KEY)-----\n*\z`)
)

// parseKeyFile splits a key file into its label and its PEM block, without decoding the block.
func parseKeyFile(data []byte) (KeyLabel, []byte, error) {
	if len(data) > MaxKeyFile {
		return KeyLabel{}, nil, formatErr("The key file is larger than 16384 octets")
	}
	text := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	m := keyLabelRe.FindSubmatch(text)
	if m == nil {
		return KeyLabel{}, nil, formatErr(`The key file must begin with the lines "SDPP-Domain: <domain>" and ` +
			`"SDPP-Selector: <selector>", then an empty line. They say what the key signs for`)
	}
	label := KeyLabel{Domain: string(m[1]), Selector: string(m[2])}
	if _, err := owner(label.Domain, label.Selector); err != nil {
		return KeyLabel{}, nil, formatErr("The key file names an invalid domain or selector: " + err.Error())
	}
	block := text[len(m[0]):]
	b := keyBlockRe.FindSubmatch(block)
	if b == nil || !bytes.Equal(b[1], b[2]) {
		return KeyLabel{}, nil, formatErr("After its SDPP-Domain and SDPP-Selector lines, the key file must contain " +
			"one PEM private key and nothing else")
	}
	label.Encrypted = len(b[1]) > len("PRIVATE KEY")
	return label, block, nil
}

// KeyFileLabel reads the domain and selector of a private key file, and whether it is encrypted. It
// needs no passphrase and does not check the key itself. The file must be exactly
//
//	SDPP-Domain: example.org
//	SDPP-Selector: key1
//
//	-----BEGIN ENCRYPTED PRIVATE KEY-----
//	...
//	-----END ENCRYPTED PRIVATE KEY-----
//
// or the same with "PRIVATE KEY", with LF or CRLF line ends. Every failure matches ErrFormat.
func KeyFileLabel(data []byte) (KeyLabel, error) {
	label, _, err := parseKeyFile(data)
	return label, err
}

// LoadKeyFile reads a labeled private key file: its label like KeyFileLabel, then its key like
// LoadPrivateKey. Label errors are reported before a missing passphrase.
func LoadKeyFile(data, passphrase []byte) (*KeyFile, error) {
	label, block, err := parseKeyFile(data)
	if err != nil {
		return nil, err
	}
	key, err := LoadPrivateKey(block, passphrase)
	if err != nil {
		return nil, err
	}
	return &KeyFile{label.Domain, label.Selector, key}, nil
}

func keyFileText(domain, selector, pem string) string {
	return "SDPP-Domain: " + domain + "\nSDPP-Selector: " + selector + "\n\n" + pem
}
