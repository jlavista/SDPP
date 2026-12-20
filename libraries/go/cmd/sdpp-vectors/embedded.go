package main

import (
	"bytes"
	"encoding/base64"
	"strings"

	sdpp "github.com/jlavista/SDPP/libraries/go"
)

// The embedded vectors are the one place where the generator calls the sdpp package: SignEmbedded places
// the payload in each container (HTML uses an initial UTF-8 comment). The generator still builds every record line itself and checks that the
// signed file carries it, and it builds the JPEG APP15 segments itself (API.md, "JPEG segmentation") and
// checks that the library wrote exactly the same bytes. The negative cases are built by hand.

type embeddedFile struct {
	Protocol    string            `json:"protocol"`
	Description string            `json:"description"`
	Caveat      string            `json:"caveat"`
	Vector      string            `json:"vector"`
	DNSOwner    string            `json:"dns_owner"`
	DNSTXT      string            `json:"dns_txt"`
	Cases       []any             `json:"cases"`
	Profiles    []embeddedProfile `json:"profiles"`
}

type embeddedCase struct {
	ID                  string   `json:"id"`
	Binding             string   `json:"binding"`
	Filename            string   `json:"filename"`
	ContentSHA512Base64 string   `json:"content_sha512_base64"`
	Records             []string `json:"records"`
	UnsignedBase64      string   `json:"unsigned_base64"`
	SignedBase64        string   `json:"signed_base64"`
}

type embeddedNegative struct {
	ID           string `json:"id"`
	Binding      string `json:"binding"`
	Filename     string `json:"filename"`
	SignedBase64 string `json:"signed_base64"`
	Expect       string `json:"expect"`
}

// embeddedInputs lists the 16 bindings in registry order with the input file name.
var embeddedInputs = []struct{ binding, filename string }{
	{"png", "sample.png"}, {"jpeg", "sample.jpg"}, {"webp", "sample.webp"}, {"gif", "sample.gif"},
	{"pdf", "sample.pdf"}, {"mov", "sample.mov"}, {"mp4", "sample.mp4"}, {"webm", "sample.webm"},
	{"mp3", "sample.mp3"}, {"docx", "sample.docx"}, {"xlsx", "sample.xlsx"}, {"pptx", "sample.pptx"},
	{"html", "sample.html"}, {"js", "sample.js"}, {"css", "sample.css"}, {"json", "sample.json"},
}

const (
	embeddedSelector = "key1"
	multiRecords     = 7
	// jpegChunkSize is the chunk of every APP15 segment except the last: 65535 - 2 - 7.
	jpegChunkSize = 65526
)

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// unsignedInput returns a document input from inputs.go or a media input from fixtures/embedded.
func (g *gen) unsignedInput(binding, filename string) []byte {
	if s, ok := documentInputs[binding]; ok {
		b, err := base64.StdEncoding.Strict().DecodeString(s)
		must(err)
		return b
	}
	return g.input(filename)
}

// embedRecords signs unsigned n times with the library, at referenceTime, referenceTime+1, ..., and
// returns the signed file and the record lines built by the generator.
func embedRecords(k *mlKey, lib *sdpp.PrivateKey, binding, filename string, unsigned []byte, n int) ([]byte, []string) {
	signed := unsigned
	var records []string
	for i := 0; i < n; i++ {
		t := int64(referenceTime + i)
		out, err := sdpp.SignEmbedded(signed, exampleDomain, embeddedSelector, lib,
			&sdpp.SignOptions{Time: &t, Deterministic: true, Filename: filename})
		must(err)
		check(len(out) > len(signed), "%s: SignEmbedded did not grow the file", binding)
		signed = out
		records = append(records, newRec(k, exampleDomain, embeddedSelector, t, "", unsigned).signed(k, binding))
	}
	return signed, records
}

func payloadOf(records []string) []byte {
	var p []byte
	for _, r := range records {
		p = append(append(p, r...), '\n')
	}
	return p
}

// carried returns the bytes that must appear verbatim in a file carrying records: the payload itself,
// except for HTML (Base64), GIF, where it is split into data sub-blocks of at most 255 octets inside the
// "SDPP    1.0" application extension, and JSON, where it is the "$sdpp" array of record strings.
func carried(binding string, records []string) []byte {
	payload := payloadOf(records)
	switch binding {
	case "html":
		return []byte(b64(payload))
	case "json":
		return []byte(`"$sdpp":["` + strings.Join(records, `","`) + `"]`)
	case "gif":
		ext := concat([]byte{0x21, 0xFF, 0x0B}, []byte("SDPP    1.0"))
		for len(payload) > 0 {
			n := min(len(payload), 255)
			ext = append(append(ext, byte(n)), payload[:n]...)
			payload = payload[n:]
		}
		return append(ext, 0)
	}
	return payload
}

// --- JPEG, built by hand ---

// jpegMarkers returns the offsets of the segments between SOI and the first SOS.
func jpegMarkers(b []byte) []int {
	check(bytes.HasPrefix(b, []byte{0xFF, 0xD8}), "not a JPEG file")
	var at []int
	for pos := 2; ; {
		check(pos+4 <= len(b) && b[pos] == 0xFF, "malformed JPEG input")
		at = append(at, pos)
		if b[pos+1] == 0xDA {
			return at
		}
		pos += 2 + int(b[pos+2])<<8 + int(b[pos+3])
	}
}

func isAPPn(marker byte) bool { return marker >= 0xE0 && marker <= 0xEF }

func app15(seq, count int, chunk []byte) []byte {
	n := 2 + 5 + 2 + len(chunk)
	check(n <= 0xFFFF && seq <= 0xFF && count <= 0xFF, "APP15 segment too large")
	return concat([]byte{0xFF, 0xEF, byte(n >> 8), byte(n)}, []byte("SDPP\x00"), []byte{byte(seq), byte(count)}, chunk)
}

func jpegChunks(payload []byte) [][]byte {
	var chunks [][]byte
	for len(payload) > jpegChunkSize {
		chunks = append(chunks, payload[:jpegChunkSize])
		payload = payload[jpegChunkSize:]
	}
	return append(chunks, payload)
}

// jpegLayout is an unsigned JPEG with the offsets that the segmentation rule refers to.
type jpegLayout struct {
	unsigned []byte
	markers  []int
	at       int // index in markers of the first segment that is not APPn: the block position
}

func newJPEGLayout(unsigned []byte) jpegLayout {
	l := jpegLayout{unsigned: unsigned, markers: jpegMarkers(unsigned)}
	for l.at < len(l.markers) && isAPPn(unsigned[l.markers[l.at]+1]) {
		l.at++
	}
	check(l.at >= 2 && l.at+1 < len(l.markers), "sample.jpg needs two leading APPn segments and two more segments")
	return l
}

// insert writes the parts at the given segment offsets: parts[i] goes before markers[where[i]].
func (l jpegLayout) insert(where []int, parts ...[]byte) []byte {
	var out []byte
	prev := 0
	for i, w := range where {
		out = append(append(out, l.unsigned[prev:l.markers[w]]...), parts[i]...)
		prev = l.markers[w]
	}
	return append(out, l.unsigned[prev:]...)
}

// canonical returns the file with the records' payload in canonical segments at the block position.
func (l jpegLayout) canonical(records []string) []byte {
	chunks := jpegChunks(payloadOf(records))
	var block []byte
	for i, c := range chunks {
		block = append(block, app15(i+1, len(chunks), c)...)
	}
	return l.insert([]int{l.at}, block)
}

func buildEmbeddedVectors(g *gen) any {
	k := key87()
	lib, err := sdpp.NewPrivateKey(k.alg, k.seed)
	must(err)
	check(bytes.Equal(lib.PublicKey(), k.pk), "library key differs")
	f := embeddedFile{
		Protocol: protocol,
		Description: "Embedded-signature vectors for the 16 bindings, signed with the mldsa87-detached test key " +
			"(example.org, selector key1) at time 1795284000 with deterministic ML-DSA. Every case has " +
			"extractEmbedded(signed).content == unsigned; each record verifies offline and, with dns_txt as a " +
			"DNSSEC-secure answer for dns_owner, as Verified (DNSSEC). jpeg-multisegment carries seven records " +
			"(times 1795284000 to 1795284006) in two APP15 segments. Cases with an expect field instead have " +
			"malformed framing or damaged structure. Profiles give detection and default signing results for unsigned inputs.",
		Caveat:   caveat,
		Vector:   "mldsa87-detached",
		DNSOwner: "key1._sdpp.example.org",
		DNSTXT:   k.dnsLine(),
		Profiles: embeddedProfiles(g),
	}
	addCase := func(id, binding, filename string, unsigned, signed []byte, records []string) {
		f.Cases = append(f.Cases, embeddedCase{ID: id, Binding: binding, Filename: filename,
			ContentSHA512Base64: b64(sha512Of(unsigned)), Records: records,
			UnsignedBase64: b64(unsigned), SignedBase64: b64(signed)})
	}
	var jpeg jpegLayout
	for _, in := range embeddedInputs {
		unsigned := g.unsignedInput(in.binding, in.filename)
		signed, records := embedRecords(k, lib, in.binding, in.filename, unsigned, 1)
		check(bytes.Contains(signed, carried(in.binding, records)), "%s: the signed file does not carry the record", in.binding)
		if in.binding == "jpeg" {
			jpeg = newJPEGLayout(unsigned)
			check(bytes.Equal(signed, jpeg.canonical(records)), "jpeg: library segments differ")
		}
		addCase(in.binding, in.binding, in.filename, unsigned, signed, records)
		if in.binding == "html" {
			header := []byte("\xef\xbb\xbf<!--SDPP-HTML1:0:" + b64(payloadOf(records)) + "-->")
			check(bytes.Equal(signed, concat(header, unsigned)), "noncanonical HTML header")
			withBOM := concat(header[:3], unsigned)
			stamped, lines := embedRecords(k, lib, in.binding, in.filename, withBOM, 1)
			check(bytes.Equal(stamped, concat([]byte("\xef\xbb\xbf<!--SDPP-HTML1:1:"+b64(payloadOf(lines))+"-->"), unsigned)), "wrong HTML BOM handling")
			addCase("html-bom", in.binding, in.filename, withBOM, stamped, lines)
			bad := func(id string, data []byte) {
				f.Cases = append(f.Cases, embeddedNegative{ID: "html-" + id, Binding: "html",
					Filename: in.filename, SignedBase64: b64(data), Expect: statusInvalid})
			}
			bad("truncated", header[:40])
			bad("missing-bom", signed[3:])
			bad("misplaced", concat(unsigned, header))
			bad("duplicate", concat(header, signed[3:]))
			bad("double-bom", concat(header, withBOM))
			bad("unknown-flag", bytes.Replace(signed, []byte(":0:"), []byte(":2:"), 1))
			bad("empty", concat([]byte("\xef\xbb\xbf<!--SDPP-HTML1:0:-->"), unsigned))
			bad("padding", bytes.Replace(signed, []byte("-->"), []byte("=-->"), 1))
			bad("whitespace", bytes.Replace(signed, []byte("-->"), []byte(" -->"), 1))
			bad("non-base64", bytes.Replace(signed, []byte("-->"), []byte("<p>-->"), 1))
			bad("newline", bytes.Replace(signed, []byte("-->"), []byte("\r\n-->"), 1))
			bad("missing-colon", bytes.Replace(signed, []byte(":0:"), []byte(":0"), 1))
			bad("wrong-terminator", bytes.Replace(signed, []byte("-->"), []byte("--!>"), 1))
			bad("before-bom", concat([]byte(" "), signed))
			bad("before-doctype", concat(header, []byte("added"), unsigned))
			bad("after-document", concat(signed, []byte("added")))
			bad("invalid-utf8", concat(header, []byte("<html>\xff</html>")))
			bad("second-header", concat(header, []byte("<html><!--SDPP-HTML1:0:QQ==--></html>")))
		} else if in.binding != "jpeg" {
			at := bytes.Index(signed, []byte("; a=mldsa87;"))
			check(at >= 0, "%s: expected record prefix", in.binding)
			f.Cases = append(f.Cases, embeddedNegative{ID: in.binding + "-truncated", Binding: in.binding,
				Filename: in.filename, SignedBase64: b64(signed[:at+20]), Expect: statusInvalid})
		}
		switch in.binding {
		case "docx", "xlsx", "pptx":
			end := bytes.LastIndex(signed, []byte("PK\x05\x06")) + 20
			comment := signed[end+2:]
			for _, extra := range []struct {
				id     string
				suffix []byte
			}{
				{"duplicate", comment}, {"misplaced", []byte("extra")},
			} {
				n := len(comment) + len(extra.suffix)
				data := concat(signed[:end], []byte{byte(n), byte(n >> 8)}, comment, extra.suffix)
				f.Cases = append(f.Cases, embeddedNegative{ID: in.binding + "-" + extra.id, Binding: in.binding,
					Filename: in.filename, SignedBase64: b64(data), Expect: statusInvalid})
			}
		case "mp3":
			f.Cases = append(f.Cases, embeddedNegative{ID: "mp3-truncated-audio", Binding: in.binding,
				Filename: in.filename, SignedBase64: b64(signed[:len(signed)-len(unsigned)+80]), Expect: statusInvalid})
		}
	}

	signed, records := embedRecords(k, lib, "jpeg", "sample.jpg", jpeg.unsigned, multiRecords)
	chunks := jpegChunks(payloadOf(records))
	check(len(chunks) == 2, "jpeg-multisegment needs two segments, not %d", len(chunks))
	check(bytes.Equal(signed, jpeg.canonical(records)), "jpeg-multisegment: library segments differ")
	addCase("jpeg-multisegment", "jpeg", "sample.jpg", jpeg.unsigned, signed, records)

	c1, c2 := chunks[0], chunks[1]
	negative := func(id string, file []byte) {
		check(!bytes.Equal(file, signed), "%s is the valid file", id)
		f.Cases = append(f.Cases, embeddedNegative{ID: id, Binding: "jpeg", Filename: "sample.jpg",
			SignedBase64: b64(file), Expect: statusInvalid})
	}
	at := jpeg.at
	// Sequence numbers 1 and 3: number 2 is missing.
	negative("jpeg-segment-gap", jpeg.insert([]int{at}, concat(app15(1, 2, c1), app15(3, 2, c2))))
	// The first segment written twice.
	negative("jpeg-segment-duplicate", jpeg.insert([]int{at}, concat(app15(1, 2, c1), app15(1, 2, c1), app15(2, 2, c2))))
	// The segments disagree on the count.
	negative("jpeg-segment-count-mismatch", jpeg.insert([]int{at}, concat(app15(1, 2, c1), app15(2, 3, c2))))
	// Both segments claim three, but there are two.
	negative("jpeg-segment-count-exceeds-segments", jpeg.insert([]int{at}, concat(app15(1, 3, c1), app15(2, 3, c2))))
	// Segment 1 before the file's APP1 segment and segment 2 after it: both in the leading APPn run but not adjacent.
	negative("jpeg-segments-not-adjacent", jpeg.insert([]int{at - 1, at}, app15(1, 2, c1), app15(2, 2, c2)))
	// The same payload, but the non-final chunk is one octet short.
	short := concat(c1, c2)
	negative("jpeg-segment-short-non-final-chunk", jpeg.insert([]int{at},
		concat(app15(1, 2, short[:jpegChunkSize-1]), app15(2, 2, short[jpegChunkSize-1:]))))
	// The segments in reverse order.
	negative("jpeg-segments-out-of-order", jpeg.insert([]int{at}, concat(app15(2, 2, c2), app15(1, 2, c1))))
	// The block after the first non-APPn segment (a DQT) instead of before it.
	negative("jpeg-segments-misplaced", jpeg.insert([]int{at + 1}, concat(app15(1, 2, c1), app15(2, 2, c2))))
	return f
}
