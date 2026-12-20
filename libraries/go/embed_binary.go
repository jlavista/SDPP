package sdpp

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// sl is a Python-style clamped slice data[a:b].
func sl(data []byte, a, b int) []byte {
	n := len(data)
	if a < 0 {
		a = 0
	}
	if b > n {
		b = n
	}
	if a > n {
		a = n
	}
	if b < a {
		b = a
	}
	return data[a:b]
}

func cat(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func be32(v int) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, uint32(v)); return b }

type splitFunc func([]byte) (content, payload []byte, found bool, err error)
type insertFunc func(content, payload []byte) ([]byte, error)

type bindingDef struct {
	name   string
	detect func([]byte) bool
	split  splitFunc
	insert insertFunc
	hint   []byte
}

// --- PNG ---

var pngSignature = []byte("\x89PNG\r\n\x1a\n")
var pngChunk = []byte("sdPP")

type pngC struct {
	ctype      string
	start, end int
}

func isAlpha4(b []byte) bool {
	if len(b) != 4 {
		return false
	}
	for _, c := range b {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
			return false
		}
	}
	return true
}

func pngChunks(data []byte) ([]pngC, error) {
	if !bytes.HasPrefix(data, pngSignature) {
		return nil, containerErr("Not a PNG file")
	}
	pos := len(pngSignature)
	var chunks []pngC
	for {
		if pos+12 > len(data) {
			return nil, containerErr("Truncated PNG chunk")
		}
		length := int(binary.BigEndian.Uint32(data[pos:]))
		end := pos + 12 + length
		ctype := data[pos+4 : pos+8]
		if length > 0x7FFFFFFF || end > len(data) || !isAlpha4(ctype) {
			return nil, containerErr("Malformed PNG chunk")
		}
		if crc32.ChecksumIEEE(data[pos+4:end-4]) != binary.BigEndian.Uint32(data[end-4:]) {
			return nil, containerErr("PNG chunk CRC mismatch")
		}
		chunks = append(chunks, pngC{string(ctype), pos, end})
		pos = end
		if string(ctype) == "IEND" {
			break
		}
	}
	if chunks[0].ctype != "IHDR" || pos != len(data) {
		return nil, containerErr("PNG must start with IHDR and end with IEND")
	}
	return chunks, nil
}

func pngSplit(data []byte) ([]byte, []byte, bool, error) {
	chunks, err := pngChunks(data)
	if err != nil {
		return nil, nil, false, err
	}
	var found []pngC
	for _, c := range chunks {
		if c.ctype == "sdPP" {
			found = append(found, c)
		}
	}
	if len(found) == 0 {
		return data, nil, false, nil
	}
	if len(found) > 1 {
		return nil, nil, false, embedErr("Multiple SDPP chunks in PNG")
	}
	c := found[0]
	return cat(data[:c.start], data[c.end:]), cat(data[c.start+8 : c.end-4]), true, nil
}

func pngInsert(content, payload []byte) ([]byte, error) {
	chunks, err := pngChunks(content)
	if err != nil {
		return nil, err
	}
	for _, c := range chunks {
		if c.ctype == "sdPP" {
			return nil, containerErr("PNG already contains an SDPP chunk")
		}
	}
	body := cat(pngChunk, payload)
	chunk := cat(be32(len(payload)), body, be32(int(crc32.ChecksumIEEE(body))))
	at := chunks[len(chunks)-1].start
	return cat(content[:at], chunk, content[at:]), nil
}

// --- JPEG ---

var jpegID = []byte("SDPP\x00")

// jpegChunk is the payload carried by every APP15 segment except the last: 65535 - 2 - 7 octets
// (length field, "SDPP\0", sequence number and count).
const jpegChunk = 0xFFFF - 2 - 7

type seg struct{ marker, start, end int }

func jpegSegments(data []byte) ([]seg, error) {
	if !bytes.HasPrefix(data, []byte{0xFF, 0xD8}) {
		return nil, containerErr("Not a JPEG file")
	}
	pos := 2
	var segs []seg
	for {
		if pos+4 > len(data) || data[pos] != 0xFF {
			return nil, containerErr("Malformed JPEG header")
		}
		marker := int(data[pos+1])
		if marker == 0 || marker == 1 || marker == 0xFF || (marker >= 0xD0 && marker <= 0xD9) {
			return nil, containerErr("Unexpected JPEG marker before the first scan")
		}
		length := int(binary.BigEndian.Uint16(data[pos+2:]))
		end := pos + 2 + length
		if length < 2 || end > len(data) {
			return nil, containerErr("Truncated JPEG segment")
		}
		segs = append(segs, seg{marker, pos, end})
		if marker == 0xDA {
			return segs, nil
		}
		pos = end
	}
}

func isAPPn(marker int) bool { return marker >= 0xE0 && marker <= 0xEF }

// isJpegBlock reports whether a segment is an APP15 segment whose data starts with "SDPP\0".
func isJpegBlock(data []byte, s seg) bool {
	return s.marker == 0xEF && s.end-s.start-4 >= len(jpegID) && bytes.Equal(data[s.start+4:s.start+4+len(jpegID)], jpegID)
}

// jpegSplit reassembles the SDPP block: one or more adjacent APP15 "SDPP\0" segments, each with a
// 1-based sequence number and the segment count, at the end of the leading run of APPn segments.
func jpegSplit(data []byte) ([]byte, []byte, bool, error) {
	segs, err := jpegSegments(data)
	if err != nil {
		return nil, nil, false, err
	}
	first, last := -1, -1
	for i, s := range segs {
		if isJpegBlock(data, s) {
			if first < 0 {
				first = i
			}
			last = i
		}
	}
	if first < 0 {
		return data, nil, false, nil
	}
	block := segs[first : last+1]
	if len(block) > 16 {
		return nil, nil, false, embedErr("Too many JPEG SDPP segments")
	}
	var payload []byte
	for i, s := range block {
		if !isJpegBlock(data, s) {
			return nil, nil, false, embedErr("SDPP segments in JPEG are not adjacent")
		}
		body := data[s.start+4 : s.end]
		if len(body) < len(jpegID)+3 {
			return nil, nil, false, embedErr("Truncated SDPP segment in JPEG")
		}
		if int(body[len(jpegID)+1]) != len(block) {
			return nil, nil, false, embedErr("SDPP segment count mismatch in JPEG")
		}
		if int(body[len(jpegID)]) != i+1 {
			return nil, nil, false, embedErr("SDPP segments in JPEG are out of sequence")
		}
		chunk := body[len(jpegID)+2:]
		if i < len(block)-1 && len(chunk) != jpegChunk {
			return nil, nil, false, embedErr("Short non-final SDPP segment in JPEG")
		}
		payload = append(payload, chunk...)
	}
	for _, s := range segs[:first] {
		if !isAPPn(s.marker) {
			return nil, nil, false, embedErr("SDPP segments in JPEG are not at the end of the leading APPn segments")
		}
	}
	if isAPPn(segs[last+1].marker) {
		return nil, nil, false, embedErr("SDPP segments in JPEG are not at the end of the leading APPn segments")
	}
	return cat(data[:block[0].start], data[block[len(block)-1].end:]), payload, true, nil
}

func jpegInsert(content, payload []byte) ([]byte, error) {
	segs, err := jpegSegments(content)
	if err != nil {
		return nil, err
	}
	for _, s := range segs {
		if isJpegBlock(content, s) {
			return nil, containerErr("JPEG already contains an SDPP segment")
		}
	}
	n := (len(payload) + jpegChunk - 1) / jpegChunk
	if n == 0 || n > 16 || len(payload)+11*n > MaxSDPPData {
		return nil, containerErr("JPEG SDPP payload exceeds 16 APP15 segments or the framed size limit")
	}
	at := 0
	for _, s := range segs {
		if !isAPPn(s.marker) {
			at = s.start
			break
		}
	}
	block := make([]byte, 0, len(payload)+n*(4+len(jpegID)+2))
	for i := 0; i < n; i++ {
		chunk := payload[i*jpegChunk : min((i+1)*jpegChunk, len(payload))]
		l := 2 + len(jpegID) + 2 + len(chunk)
		block = append(block, 0xFF, 0xEF, byte(l>>8), byte(l))
		block = append(block, jpegID...)
		block = append(block, byte(i+1), byte(n))
		block = append(block, chunk...)
	}
	return cat(content[:at], block, content[at:]), nil
}

// --- WebP ---

type riffC struct {
	fourcc             string
	start, end, length int
}

func webpChunks(data []byte) ([]riffC, error) {
	if len(data) < 12 || string(data[:4]) != "RIFF" || string(data[8:12]) != "WEBP" {
		return nil, containerErr("Not a WebP file")
	}
	riffSize := int(binary.LittleEndian.Uint32(data[4:]))
	if riffSize < 4 || 8+riffSize != len(data) {
		return nil, containerErr("Malformed WebP RIFF size")
	}
	pos := 12
	var chunks []riffC
	for pos < len(data) {
		if pos+8 > len(data) {
			return nil, containerErr("Truncated WebP chunk")
		}
		fourcc := data[pos : pos+4]
		for _, b := range fourcc {
			if b < 0x20 || b > 0x7E {
				return nil, containerErr("Malformed WebP chunk FourCC")
			}
		}
		length := int(binary.LittleEndian.Uint32(data[pos+4:]))
		pad := length & 1
		end := pos + 8 + length + pad
		if end > len(data) {
			return nil, containerErr("Truncated WebP chunk payload")
		}
		if pad == 1 && data[pos+8+length] != 0 {
			return nil, containerErr("Non-zero padding byte in WebP chunk")
		}
		chunks = append(chunks, riffC{string(fourcc), pos, end, length})
		pos = end
	}
	if len(chunks) == 0 || (chunks[0].fourcc != "VP8 " && chunks[0].fourcc != "VP8L" && chunks[0].fourcc != "VP8X") {
		return nil, containerErr("WebP must start with a VP8, VP8L or VP8X chunk")
	}
	return chunks, nil
}

func le32(v uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, v); return b }

func webpSplit(data []byte) ([]byte, []byte, bool, error) {
	chunks, err := webpChunks(data)
	if err != nil {
		return nil, nil, false, err
	}
	var found []riffC
	for _, c := range chunks {
		if c.fourcc == "SDPP" {
			found = append(found, c)
		}
	}
	if len(found) == 0 {
		return data, nil, false, nil
	}
	if len(found) > 1 {
		return nil, nil, false, embedErr("Multiple SDPP chunks in WebP")
	}
	c := found[0]
	newSize := binary.LittleEndian.Uint32(data[4:]) - uint32(c.end-c.start)
	content := cat([]byte("RIFF"), le32(newSize), data[8:c.start], data[c.end:])
	return content, cat(data[c.start+8 : c.start+8+c.length]), true, nil
}

func webpInsert(content, payload []byte) ([]byte, error) {
	chunks, err := webpChunks(content)
	if err != nil {
		return nil, err
	}
	for _, c := range chunks {
		if c.fourcc == "SDPP" {
			return nil, containerErr("WebP already contains an SDPP chunk")
		}
	}
	var pad []byte
	if len(payload)&1 == 1 {
		pad = []byte{0}
	}
	chunk := cat([]byte("SDPP"), le32(uint32(len(payload))), payload, pad)
	newSize := uint64(binary.LittleEndian.Uint32(content[4:])) + uint64(len(chunk))
	if newSize > 0xFFFFFFFF {
		return nil, containerErr("WebP file exceeds 4 GiB RIFF limit")
	}
	return cat([]byte("RIFF"), le32(uint32(newSize)), content[8:], chunk), nil
}

// --- GIF ---

var gifAppID = []byte("SDPP    1.0")

type gifB struct {
	kind       string
	start, end int
	payload    []byte
}

func gifSkipSubblocks(data []byte, pos int) (int, error) {
	for {
		if pos >= len(data) {
			return 0, containerErr("Truncated GIF sub-block")
		}
		size := int(data[pos])
		pos++
		if size == 0 {
			return pos, nil
		}
		if pos+size > len(data) {
			return 0, containerErr("Truncated GIF sub-block data")
		}
		pos += size
	}
}

func gifBlocks(data []byte) (int, []gifB, error) {
	if len(data) < 14 || (string(data[:6]) != "GIF87a" && string(data[:6]) != "GIF89a") {
		return 0, nil, containerErr("Not a GIF file")
	}
	pos := 13
	packed := data[10]
	if packed&0x80 != 0 {
		pos += 3 * (1 << ((packed & 0x07) + 1))
		if pos > len(data) {
			return 0, nil, containerErr("Truncated GIF global color table")
		}
	}
	var blocks []gifB
	hasImage := false
	for pos < len(data) {
		intro := data[pos]
		switch intro {
		case 0x3B:
			if pos+1 != len(data) {
				return 0, nil, containerErr("Trailing bytes after GIF trailer")
			}
			if !hasImage {
				return 0, nil, containerErr("GIF contains no image descriptor")
			}
			return pos, blocks, nil
		case 0x2C:
			if pos+10 > len(data) {
				return 0, nil, containerErr("Truncated GIF image descriptor")
			}
			p := pos + 10
			lct := data[pos+9]
			if lct&0x80 != 0 {
				p += 3 * (1 << ((lct & 0x07) + 1))
			}
			if p+1 > len(data) {
				return 0, nil, containerErr("Truncated GIF image data")
			}
			q, err := gifSkipSubblocks(data, p+1)
			if err != nil {
				return 0, nil, err
			}
			hasImage = true
			blocks = append(blocks, gifB{"img", pos, q, nil})
			pos = q
		case 0x21:
			if pos+3 > len(data) {
				return 0, nil, containerErr("Truncated GIF extension")
			}
			label := data[pos+1]
			p := pos + 2
			if label == 0xFF && data[p] == 11 && p+12 <= len(data) && bytes.Equal(data[p+1:p+12], gifAppID) {
				q := p + 12
				parts := []byte{}
				for {
					if q >= len(data) {
						return 0, nil, embedErr("Truncated SDPP application extension in GIF")
					}
					sz := int(data[q])
					q++
					if sz == 0 {
						break
					}
					if q+sz > len(data) {
						return 0, nil, embedErr("Truncated SDPP application extension in GIF")
					}
					parts = append(parts, data[q:q+sz]...)
					q += sz
				}
				blocks = append(blocks, gifB{"sdpp", pos, q, parts})
				pos = q
			} else {
				q, err := gifSkipSubblocks(data, p)
				if err != nil {
					return 0, nil, err
				}
				blocks = append(blocks, gifB{"ext", pos, q, nil})
				pos = q
			}
		default:
			return 0, nil, containerErr(fmt.Sprintf("Unexpected GIF block introducer 0x%02x", intro))
		}
	}
	return 0, nil, containerErr("Missing GIF trailer")
}

func gifSplit(data []byte) ([]byte, []byte, bool, error) {
	_, blocks, err := gifBlocks(data)
	if err != nil {
		return nil, nil, false, err
	}
	var found []gifB
	for _, b := range blocks {
		if b.kind == "sdpp" {
			found = append(found, b)
		}
	}
	if len(found) == 0 {
		return data, nil, false, nil
	}
	if len(found) > 1 {
		return nil, nil, false, embedErr("Multiple SDPP extensions in GIF")
	}
	b := found[0]
	return cat(data[:b.start], data[b.end:]), b.payload, true, nil
}

func gifInsert(content, payload []byte) ([]byte, error) {
	trailer, blocks, err := gifBlocks(content)
	if err != nil {
		return nil, err
	}
	for _, b := range blocks {
		if b.kind == "sdpp" {
			return nil, containerErr("GIF already contains an SDPP extension")
		}
	}
	sub := []byte{}
	for i := 0; i < len(payload); i += 255 {
		chunk := sl(payload, i, i+255)
		sub = append(sub, byte(len(chunk)))
		sub = append(sub, chunk...)
	}
	sub = append(sub, 0)
	ext := cat([]byte{0x21, 0xFF, 0x0B}, gifAppID, sub)
	return cat(content[:trailer], ext, content[trailer:]), nil
}

// --- PDF ---

var (
	pdfBegin    = []byte("%SDPP-BEGIN\n")
	pdfEnd      = []byte("%SDPP-END\n")
	pdfLine     = []byte("%SDPP ")
	pdfTail     = regexp.MustCompile(`(?:\r\n|\r|\n)(startxref(?:\r\n|\r|\n)([0-9]{1,20})(?:\r\n|\r|\n)%%EOF(?:\r\n|\n)?)\z`)
	pdfHeaderRe = regexp.MustCompile(`\A%PDF-[12]\.[0-9]`)
	pdfBlockRe  = regexp.MustCompile(`(?:\A|[\r\n])%SDPP-BEGIN\n`)
)

func pdfAnchor(data []byte) (int, uint64, error) {
	if !pdfHeaderRe.Match(data) {
		return 0, 0, containerErr("Not a PDF file")
	}
	window := len(data) - 1024
	if window < 0 {
		window = 0
	}
	m := pdfTail.FindSubmatchIndex(data[window:])
	if m == nil {
		return 0, 0, containerErr("PDF must end with startxref, an offset and %%EOF on separate lines")
	}
	return window + m[2], parseSaturating(data[window+m[4] : window+m[5]]), nil
}

func parseSaturating(digits []byte) uint64 {
	var v uint64
	for _, c := range digits {
		d := uint64(c - '0')
		if v > (^uint64(0)-d)/10 {
			return ^uint64(0)
		}
		v = v*10 + d
	}
	return v
}

func pdfProfile(content []byte) (int, error) {
	anchor, offset, err := pdfAnchor(content)
	if err != nil {
		return 0, err
	}
	if bytes.Contains(content, []byte("/Encrypt")) {
		return 0, containerErr("Encrypted PDFs are not supported")
	}
	if bytes.Contains(content, []byte("/ByteRange")) {
		return 0, containerErr("PDFs with existing digital signatures are not supported")
	}
	if pdfBlockRe.Match(content) {
		return 0, containerErr("PDF already contains an SDPP block")
	}
	if err := checkPDFProfile(content, anchor, offset); err != nil {
		var pe *profileError
		if errors.As(err, &pe) {
			return 0, containerErr(err.Error())
		}
		return 0, err
	}
	return anchor, nil
}

func pdfSplit(data []byte) ([]byte, []byte, bool, error) {
	anchor, _, err := pdfAnchor(data)
	if err != nil {
		return nil, nil, false, err
	}
	if !bytes.HasSuffix(data[:anchor], pdfEnd) {
		if pdfBlockRe.Match(data) {
			return nil, nil, false, embedErr("SDPP block is not directly before the final startxref (was the PDF changed after signing?)")
		}
		return data, nil, false, nil
	}
	begin := bytes.LastIndex(data[:anchor], pdfBegin)
	if begin < 0 || (begin > 0 && data[begin-1] != '\n' && data[begin-1] != '\r') {
		return nil, nil, false, embedErr("Malformed SDPP block framing in PDF")
	}
	payload, ok := unprefixLines(sl(data, begin+len(pdfBegin), anchor-len(pdfEnd)), pdfLine)
	if !ok {
		return nil, nil, false, embedErr("Malformed SDPP block framing in PDF")
	}
	content := cat(data[:begin], data[anchor:])
	if pdfBlockRe.Match(content) {
		return nil, nil, false, embedErr("Multiple SDPP blocks in PDF")
	}
	return content, payload, true, nil
}

// unprefixLines ports the shared "split on LF, drop the empty last item, require the prefix on every line" framing.
func unprefixLines(body, prefix []byte) ([]byte, bool) {
	if len(body) == 0 {
		return nil, false
	}
	lines := bytes.Split(body, []byte("\n"))
	if len(lines[len(lines)-1]) != 0 {
		return nil, false
	}
	lines = lines[:len(lines)-1]
	out := []byte{}
	for _, l := range lines {
		if !bytes.HasPrefix(l, prefix) {
			return nil, false
		}
		out = append(out, l[len(prefix):]...)
		out = append(out, '\n')
	}
	return out, true
}

func prefixLines(payload, prefix []byte) []byte {
	lines := bytes.Split(payload[:len(payload)-1], []byte("\n"))
	out := []byte{}
	for _, l := range lines {
		out = append(out, prefix...)
		out = append(out, l...)
		out = append(out, '\n')
	}
	return out
}

func pdfInsert(content, payload []byte) ([]byte, error) {
	at, err := pdfProfile(content)
	if err != nil {
		return nil, err
	}
	if !bytes.HasSuffix(payload, []byte("\n")) {
		return nil, containerErr("Payload must end with LF")
	}
	block := cat(pdfBegin, prefixLines(payload, pdfLine), pdfEnd)
	return cat(content[:at], block, content[at:]), nil
}

// --- MOV / MP4 ---

var (
	movUUID = []byte{0x79, 0x48, 0xf0, 0xdf, 0x1b, 0x76, 0x54, 0x49, 0x8c, 0x0e, 0xfc, 0xd2, 0xc2, 0x95, 0xa8, 0x90}
	mp4UUID = []byte{0x79, 0xea, 0x1f, 0x05, 0x46, 0xb7, 0x5b, 0x3d, 0xbf, 0x65, 0x6f, 0xa4, 0x2e, 0xbc, 0x3d, 0xaf}
)

func movLegacy(kind []byte) bool {
	switch string(kind) {
	case "wide", "moov", "mdat", "free", "skip", "pnot":
		return true
	}
	return false
}

type box struct {
	kind               string
	start, end, header int
}

func isoBoxes(data []byte, label string) ([]box, error) {
	pos := 0
	var boxes []box
	for pos < len(data) {
		if pos+8 > len(data) {
			return nil, containerErr("Truncated " + label + " box")
		}
		size := uint64(binary.BigEndian.Uint32(data[pos:]))
		kind := string(data[pos+4 : pos+8])
		header := uint64(8)
		if size == 1 {
			if pos+16 > len(data) {
				return nil, containerErr("Truncated " + label + " box")
			}
			size, header = binary.BigEndian.Uint64(data[pos+8:]), 16
		} else if size == 0 {
			return nil, containerErr(label + " boxes that extend to the end of the file are not supported")
		}
		if size < header || size > uint64(len(data)-pos) {
			return nil, containerErr("Malformed " + label + " box size")
		}
		boxes = append(boxes, box{kind, pos, pos + int(size), int(header)})
		pos += int(size)
	}
	return boxes, nil
}

func movBoxes(data []byte) ([]box, error) {
	boxes, err := isoBoxes(data, "MOV")
	if err != nil {
		return nil, err
	}
	if len(boxes) == 0 {
		return nil, containerErr("Empty MOV file")
	}
	first := boxes[0].kind
	if first == "ftyp" {
		if len(data) < 12 || string(data[8:12]) != "qt  " {
			return nil, containerErr("MOV ftyp box must declare major brand 'qt  '")
		}
	} else if movLegacy([]byte(first)) {
		has := false
		for _, b := range boxes {
			has = has || b.kind == "moov"
		}
		if !has {
			return nil, containerErr("MOV without ftyp must contain a moov atom")
		}
	} else {
		return nil, containerErr("Not a QuickTime MOV file")
	}
	return boxes, nil
}

func movDetect(data []byte) bool {
	if len(data) >= 12 && string(data[4:8]) == "ftyp" && string(data[8:12]) == "qt  " {
		return true
	}
	if len(data) >= 8 && movLegacy(data[4:8]) {
		if _, err := movBoxes(data); err == nil {
			return true
		}
		return bytes.Contains(data, movUUID)
	}
	return false
}

func isUUIDBlock(data []byte, b box, target []byte) bool {
	return b.kind == "uuid" && b.end-b.start >= b.header+16 && bytes.Equal(data[b.start+b.header:b.start+b.header+16], target)
}

func uuidSplit(boxes []box, err error, data, uuid []byte, label string) ([]byte, []byte, bool, error) {
	if err != nil {
		return nil, nil, false, err
	}
	var found []box
	for _, b := range boxes {
		if isUUIDBlock(data, b, uuid) {
			found = append(found, b)
		}
	}
	if len(found) == 0 {
		return data, nil, false, nil
	}
	if len(found) > 1 {
		return nil, nil, false, embedErr("Multiple SDPP boxes in " + label)
	}
	b := found[0]
	return cat(data[:b.start], data[b.end:]), cat(data[b.start+b.header+16 : b.end]), true, nil
}

func uuidInsert(boxes []box, err error, content, payload, uuid []byte, label string) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	for _, b := range boxes {
		if isUUIDBlock(content, b, uuid) {
			return nil, containerErr(label + " already contains an SDPP box")
		}
	}
	return cat(content, be32(24+len(payload)), []byte("uuid"), uuid, payload), nil
}

func movSplit(data []byte) ([]byte, []byte, bool, error) {
	boxes, err := movBoxes(data)
	return uuidSplit(boxes, err, data, movUUID, "MOV")
}

func movInsert(content, payload []byte) ([]byte, error) {
	boxes, err := movBoxes(content)
	return uuidInsert(boxes, err, content, payload, movUUID, "MOV")
}

func mp4Detect(data []byte) bool {
	return string(sl(data, 4, 8)) == "ftyp" && string(sl(data, 8, 12)) != "qt  "
}

func mp4Boxes(data []byte) ([]box, error) {
	boxes, err := isoBoxes(data, "MP4")
	if err != nil {
		return nil, err
	}
	if len(boxes) == 0 || boxes[0].kind != "ftyp" {
		return nil, containerErr("MP4 must start with an ftyp box")
	}
	if len(data) >= 12 && string(data[8:12]) == "qt  " {
		return nil, containerErr("QuickTime MOV files use the mov binding, not mp4")
	}
	return boxes, nil
}

func mp4Split(data []byte) ([]byte, []byte, bool, error) {
	boxes, err := mp4Boxes(data)
	return uuidSplit(boxes, err, data, mp4UUID, "MP4")
}

func mp4Insert(content, payload []byte) ([]byte, error) {
	boxes, err := mp4Boxes(content)
	return uuidInsert(boxes, err, content, payload, mp4UUID, "MP4")
}

// --- WebM ---

var (
	ebmlHeaderID  = []byte{0x1a, 0x45, 0xdf, 0xa3}
	ebmlDoctypeID = []byte{0x42, 0x82}
	ebmlSegmentID = []byte{0x18, 0x53, 0x80, 0x67}
	ebmlVoidID    = []byte{0xec}
	webmPrefix    = []byte("SDPP\x00")
)

func ebmlReadID(data []byte, pos int) ([]byte, int, error) {
	if pos >= len(data) || data[pos] == 0 {
		return nil, 0, containerErr("Malformed EBML element ID")
	}
	b0 := data[pos]
	width, mask := 1, byte(0x80)
	for width <= 4 && b0&mask == 0 {
		width++
		mask >>= 1
	}
	if width > 4 || pos+width > len(data) {
		return nil, 0, containerErr("Malformed EBML element ID")
	}
	return data[pos : pos+width], pos + width, nil
}

// ebmlReadSize returns size (-1 = unknown) and the position after it.
func ebmlReadSize(data []byte, pos int) (int, int, error) {
	if pos >= len(data) || data[pos] == 0 {
		return 0, 0, containerErr("Malformed EBML VINT size")
	}
	b0 := data[pos]
	width, mask := 1, 0x80
	for width <= 8 && int(b0)&mask == 0 {
		width++
		mask >>= 1
	}
	if width > 8 || pos+width > len(data) {
		return 0, 0, containerErr("Truncated EBML VINT size")
	}
	val := uint64(int(b0) & (mask - 1))
	for i := 1; i < width; i++ {
		val = val<<8 | uint64(data[pos+i])
	}
	if val == (uint64(1)<<(7*width))-1 {
		return -1, pos + width, nil
	}
	return int(val), pos + width, nil
}

func ebmlEncodeSize(val int) ([]byte, error) {
	for width := 1; width <= 8; width++ {
		if uint64(val) <= (uint64(1)<<(7*width))-2 {
			raw := make([]byte, width)
			v := uint64(val)
			for i := width - 1; i >= 0; i-- {
				raw[i] = byte(v)
				v >>= 8
			}
			raw[0] |= 1 << (8 - width)
			return raw, nil
		}
	}
	return nil, containerErr("EBML element size overflow")
}

func ebmlHeaderDoctype(data []byte) ([]byte, int, error) {
	if !bytes.HasPrefix(data, ebmlHeaderID) {
		return nil, 0, containerErr("Not an EBML file")
	}
	size, start, err := ebmlReadSize(data, 4)
	if err != nil {
		return nil, 0, err
	}
	if size < 0 || size > 65536 || start+size > len(data) {
		return nil, 0, containerErr("Malformed EBML header size")
	}
	end := start + size
	pos := start
	var doctype []byte
	for pos < end {
		eid, afterID, err := ebmlReadID(data, pos)
		if err != nil {
			return nil, 0, err
		}
		esize, estart, err := ebmlReadSize(data, afterID)
		if err != nil {
			return nil, 0, err
		}
		if esize < 0 || estart+esize > end {
			return nil, 0, containerErr("Malformed element in EBML header")
		}
		if bytes.Equal(eid, ebmlDoctypeID) {
			doctype = bytes.TrimRight(data[estart:estart+esize], "\x00")
		}
		pos = estart + esize
	}
	return doctype, end, nil
}

func webmDetect(data []byte) bool {
	if !bytes.HasPrefix(data, ebmlHeaderID) {
		return false
	}
	doctype, _, err := ebmlHeaderDoctype(data)
	if err != nil {
		return bytes.Contains(data, webmPrefix) && bytes.Contains(sl(data, 0, 128), []byte("webm"))
	}
	return doctype != nil && string(doctype) == "webm"
}

type webmB struct {
	start, end int
	payload    []byte
}

func webmBlocks(data []byte) ([]webmB, error) {
	doctype, pos, err := ebmlHeaderDoctype(data)
	if err != nil {
		return nil, err
	}
	if doctype == nil || string(doctype) != "webm" {
		return nil, containerErr("EBML DocType must be 'webm'")
	}
	var blocks []webmB
	hasSegment := false
	for pos < len(data) {
		elemStart := pos
		eid, afterID, err := ebmlReadID(data, pos)
		if err != nil {
			return nil, err
		}
		size, bodyStart, err := ebmlReadSize(data, afterID)
		if err != nil {
			return nil, err
		}
		switch {
		case bytes.Equal(eid, ebmlSegmentID):
			hasSegment = true
			if size < 0 {
				cpos := bodyStart
				for cpos < len(data) {
					cid, cafter, err := ebmlReadID(data, cpos)
					if err != nil {
						return nil, err
					}
					csize, cbody, err := ebmlReadSize(data, cafter)
					if err != nil {
						return nil, err
					}
					if csize < 0 {
						return nil, containerErr("WebM files with unknown-size elements inside an unknown-size Segment are not supported")
					}
					cend := cbody + csize
					if cend > len(data) {
						return nil, containerErr("Truncated WebM Segment child element")
					}
					if bytes.Equal(cid, ebmlVoidID) && bytes.Equal(sl(data, cbody, cbody+len(webmPrefix)), webmPrefix) {
						blocks = append(blocks, webmB{cpos, cend, cat(sl(data, cbody+len(webmPrefix), cend))})
					}
					cpos = cend
				}
				pos = cpos
			} else {
				end := bodyStart + size
				if end > len(data) {
					return nil, containerErr("Truncated WebM Segment")
				}
				cpos := bodyStart
				for cpos < end {
					cid, cafter, err := ebmlReadID(data, cpos)
					if err != nil {
						break
					}
					csize, cbody, err := ebmlReadSize(data, cafter)
					if err != nil {
						break
					}
					if csize < 0 || cbody+csize > end {
						break
					}
					if bytes.Equal(cid, ebmlVoidID) && bytes.Equal(sl(data, cbody, cbody+len(webmPrefix)), webmPrefix) {
						return nil, embedErr("SDPP element must be a top-level trailing Void after a finite WebM Segment")
					}
					cpos = cbody + csize
				}
				pos = end
			}
		case bytes.Equal(eid, ebmlVoidID):
			if size < 0 || bodyStart+size > len(data) {
				return nil, containerErr("Malformed WebM Void element")
			}
			end := bodyStart + size
			if bytes.Equal(sl(data, bodyStart, bodyStart+len(webmPrefix)), webmPrefix) {
				blocks = append(blocks, webmB{elemStart, end, cat(sl(data, bodyStart+len(webmPrefix), end))})
			}
			pos = end
		case bytes.Equal(eid, ebmlHeaderID):
			if size < 0 || bodyStart+size > len(data) {
				return nil, containerErr("Malformed WebM EBML header")
			}
			pos = bodyStart + size
		default:
			return nil, containerErr("Unexpected top-level EBML element in WebM")
		}
	}
	if !hasSegment {
		return nil, containerErr("WebM file must contain a Segment element")
	}
	return blocks, nil
}

func webmSplit(data []byte) ([]byte, []byte, bool, error) {
	found, err := webmBlocks(data)
	if err != nil {
		return nil, nil, false, err
	}
	if len(found) == 0 {
		return data, nil, false, nil
	}
	if len(found) > 1 {
		return nil, nil, false, embedErr("Multiple SDPP elements in WebM")
	}
	b := found[0]
	return cat(data[:b.start], data[b.end:]), b.payload, true, nil
}

func webmInsert(content, payload []byte) ([]byte, error) {
	blocks, err := webmBlocks(content)
	if err != nil {
		return nil, err
	}
	if len(blocks) > 0 {
		return nil, containerErr("WebM already contains an SDPP element")
	}
	body := cat(webmPrefix, payload)
	size, err := ebmlEncodeSize(len(body))
	if err != nil {
		return nil, err
	}
	return cat(content, ebmlVoidID, size, body), nil
}

// --- MP3 ---

var (
	mp3Owner  = []byte("https://sdpp.net\x00")
	mp3Header = []byte("ID3\x04\x00\x00")
)

const mp3MaxLeadingTags = 16

func synchsafe(v int) ([]byte, error) {
	if v >= 1<<28 {
		return nil, containerErr("ID3 tag too large")
	}
	return []byte{byte(v>>21) & 0x7F, byte(v>>14) & 0x7F, byte(v>>7) & 0x7F, byte(v) & 0x7F}, nil
}

func unsynchsafe(raw []byte) (int, error) {
	for _, b := range raw {
		if b&0x80 != 0 {
			return 0, embedErr("Malformed ID3 size")
		}
	}
	return int(raw[0])<<21 | int(raw[1])<<14 | int(raw[2])<<7 | int(raw[3]), nil
}

func layer3(d []byte) bool {
	// Two complete frames at calculated offsets. VBR and padding may vary.
	first := d
	for range 2 {
		if len(d) < 4 || d[0] != 0xFF || d[1]&0xE6 != 0xE2 {
			return false
		}
		version, rate, index := d[1]>>3&3, d[2]>>2&3, d[2]>>4
		if version == 1 || rate == 3 || index == 0 || index == 15 || d[3]&3 == 2 ||
			(first[1]^d[1])&24 != 0 || (first[2]^d[2])&12 != 0 {
			return false
		}
		hz := [...]int{44100, 48000, 32000}[rate] >> [...]int{2, 0, 1, 0}[version]
		bits := 72000 * [...]int{0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160}[index]
		if version == 3 {
			bits = 144000 * [...]int{0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320}[index]
		}
		size := bits/hz + int(d[2]>>1&1)
		if size > len(d) {
			return false
		}
		d = d[size:]
	}
	return true
}

func mp3Detect(data []byte) bool {
	return (len(data) >= 6 && string(data[:3]) == "ID3" && data[3] >= 2 && data[3] <= 4 && data[4] == 0) ||
		layer3(data)
}

type mp3T struct {
	start, end int
	payload    []byte
	has        bool
}

func mp3Tags(data []byte) ([]mp3T, error) {
	if !mp3Detect(data) {
		return nil, containerErr("Not an MP3 file")
	}
	pos := 0
	var tags []mp3T
	for string(sl(data, pos, pos+3)) == "ID3" {
		if len(tags) >= mp3MaxLeadingTags || pos+10 > len(data) || data[pos+3] < 2 || data[pos+3] > 4 ||
			data[pos+4] != 0 || data[pos+5]&(255>>data[pos+3]) != 0 {
			return nil, containerErr("Malformed leading ID3v2 tags")
		}
		size, err := unsynchsafe(data[pos+6 : pos+10])
		if err != nil {
			return nil, containerErr("Malformed ID3v2 size")
		}
		end := pos + 10 + size
		if data[pos+5]&0x10 != 0 {
			end += 10
		}
		if end > len(data) {
			return nil, containerErr("Truncated ID3v2 tag")
		}
		t := mp3T{start: pos, end: end}
		frame := data[pos+10 : end]
		if bytes.Equal(data[pos:pos+6], mp3Header) && string(sl(frame, 0, 4)) == "PRIV" &&
			bytes.Equal(sl(frame, 10, 10+len(mp3Owner)), mp3Owner) {
			if string(frame[8:10]) != "\x00\x00" {
				return nil, embedErr("Malformed SDPP ID3 frame")
			}
			fsize, err := unsynchsafe(frame[4:8])
			if err != nil {
				return nil, err
			}
			if 10+fsize != len(frame) {
				return nil, embedErr("Malformed SDPP ID3 frame")
			}
			t.payload, t.has = cat(frame[10+len(mp3Owner):]), true
		}
		tags = append(tags, t)
		pos = end
	}
	if !layer3(data[pos:]) {
		return nil, containerErr("Expected MPEG Layer III audio after ID3 tags")
	}
	return tags, nil
}

func mp3Split(data []byte) ([]byte, []byte, bool, error) {
	tags, err := mp3Tags(data)
	if err != nil {
		return nil, nil, false, err
	}
	var found []mp3T
	for _, t := range tags {
		if t.has {
			found = append(found, t)
		}
	}
	if len(found) == 0 {
		return data, nil, false, nil
	}
	if len(found) > 1 {
		return nil, nil, false, embedErr("Multiple SDPP tags in MP3")
	}
	t := found[0]
	return cat(data[:t.start], data[t.end:]), t.payload, true, nil
}

func mp3Insert(content, payload []byte) ([]byte, error) {
	tags, err := mp3Tags(content)
	if err != nil {
		return nil, err
	}
	if len(tags) >= mp3MaxLeadingTags {
		return nil, containerErr("Too many leading ID3v2 tags to add a signature")
	}
	for _, t := range tags {
		if t.has {
			return nil, containerErr("MP3 already contains an SDPP tag")
		}
	}
	body := cat(mp3Owner, payload)
	bs, err := synchsafe(len(body))
	if err != nil {
		return nil, err
	}
	frame := cat([]byte("PRIV"), bs, []byte{0, 0}, body)
	fs, err := synchsafe(len(frame))
	if err != nil {
		return nil, err
	}
	at := 0
	if len(tags) > 0 {
		at = tags[len(tags)-1].end
	}
	return cat(content[:at], mp3Header, fs, frame, content[at:]), nil
}

// --- OOXML ---

var (
	zipLFH      = []byte("PK\x03\x04")
	zipDD       = []byte("PK\x07\x08")
	zipCDH      = []byte("PK\x01\x02")
	zipEOCD     = []byte("PK\x05\x06")
	zipZip64Loc = []byte("PK\x06\x07")
	zipBegin    = []byte("SDPP-BEGIN\n")
	zipEnd      = []byte("SDPP-END\n")
	ooxmlParts  = [][2]string{{"docx", "word/document.xml"}, {"xlsx", "xl/workbook.xml"}, {"pptx", "ppt/presentation.xml"}}
)

var officeMainTypes = map[string]string{
	"word/document.xml":    "wordprocessingml.document",
	"xl/workbook.xml":      "spreadsheetml.sheet",
	"ppt/presentation.xml": "presentationml.presentation",
}

var officeName = regexp.MustCompile(`^[a-zA-Z0-9._~/-]+$`)

func officePath(name string) bool {
	if name == "[Content_Types].xml" {
		return true
	}
	if !officeName.MatchString(name) {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || strings.HasSuffix(part, ".") {
			return false
		}
	}
	return true
}

func officeManifest(raw []byte, e zipEntry) (string, error) {
	bad := containerErr("Malformed or unsupported OOXML content types")
	if e.uncomp > MaxSDPPData || len(raw) > MaxSDPPData {
		return "", bad
	}
	if e.method == 8 {
		source := bytes.NewReader(raw)
		reader := flate.NewReader(source)
		defer reader.Close()
		var err error
		raw, err = io.ReadAll(io.LimitReader(reader, int64(e.uncomp)+1))
		if err != nil || source.Len() != 0 {
			return "", bad
		}
	}
	if uint32(len(raw)) != e.uncomp || crc32.ChecksumIEEE(raw) != e.crc {
		return "", bad
	}
	const ns = "http://schemas.openxmlformats.org/package/2006/content-types"
	dec := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))))
	seen := map[string]bool{}
	main, depth, root := "", 0, false
	for {
		token, err := dec.Token()
		if err == io.EOF && root && main != "" && depth == 0 {
			return main, nil
		}
		if err != nil {
			return "", bad
		}
		switch t := token.(type) {
		case xml.Directive:
			return "", bad
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return "", bad
			}
		case xml.EndElement:
			depth--
		case xml.StartElement:
			depth++
			if t.Name.Space != ns || depth > 2 {
				return "", bad
			}
			if depth == 1 {
				if root || t.Name.Local != "Types" {
					return "", bad
				}
				root = true
				continue
			}
			override := t.Name.Local == "Override"
			if !override && t.Name.Local != "Default" {
				return "", bad
			}
			var part, mime string
			for _, attr := range t.Attr {
				if attr.Name.Space == "xmlns" || attr.Name.Local == "xmlns" {
					continue
				}
				if attr.Name.Space != "" {
					return "", bad
				}
				switch {
				case attr.Name.Local == "ContentType" && mime == "":
					mime = strings.ToLower(attr.Value)
				case (override && attr.Name.Local == "PartName" || !override && attr.Name.Local == "Extension") && part == "":
					part = attr.Value
				default:
					return "", bad
				}
			}
			low := strings.ToLower(part)
			if part == "" || seen[low] || mime == "" || strings.Contains(mime, "macro") || strings.Contains(mime, "vba") ||
				strings.Contains(mime, "digital-signature") || override && (part[0] != '/' || !officePath(part[1:])) ||
				!override && strings.Contains(part, "/") {
				return "", bad
			}
			seen[low] = true
			if officeMainTypes[low[1:]] != "" || strings.HasSuffix(mime, ".main+xml") {
				expected := officeMainTypes[part[1:]]
				if main != "" || !override || expected == "" || mime != "application/vnd.openxmlformats-officedocument."+expected+".main+xml" {
					return "", bad
				}
				main = part[1:]
			}
		}
	}
}

func unsupportedZipExtra(extra []byte) bool {
	pos := 0
	for pos+4 <= len(extra) {
		hid := binary.LittleEndian.Uint16(extra[pos:])
		size := int(binary.LittleEndian.Uint16(extra[pos+2:]))
		if hid == 1 || hid == 0x7075 { // ZIP64 or Unicode path alias
			return true
		}
		pos += 4 + size
	}
	return pos != len(extra)
}

type zipEntry struct {
	lfhOff, flags, method int
	crc, comp, uncomp     uint32
	nameBytes             []byte
}

func u16(d []byte, p int) int    { return int(binary.LittleEndian.Uint16(d[p:])) }
func u32(d []byte, p int) uint32 { return binary.LittleEndian.Uint32(d[p:]) }

func ooxmlParse(data []byte, expected string) (string, int, []byte, error) {
	n := len(data)
	if n < 22 || !bytes.Equal(data[:4], zipLFH) {
		return "", 0, nil, containerErr("Not an OOXML ZIP archive")
	}
	minEOCD := n - 22 - 0xFFFF
	if minEOCD < 0 {
		minEOCD = 0
	}
	eocd := -1
	pos := n - 22
	for pos >= minEOCD {
		idx := bytes.LastIndex(sl(data, minEOCD, pos+4), zipEOCD)
		if idx < 0 {
			break
		}
		idx += minEOCD
		cdSize, cdOff, comLen := u32(data, idx+12), u32(data, idx+16), u16(data, idx+20)
		if idx+22+comLen == n && (uint64(cdOff)+uint64(cdSize) == uint64(idx) || cdOff == 0xFFFFFFFF) {
			eocd = idx
			break
		}
		pos = idx - 1
	}
	if eocd < 0 {
		return "", 0, nil, containerErr("Malformed or trailing data around ZIP end-of-central-directory")
	}
	if bytes.Contains(data[eocd+22:], zipEOCD) {
		return "", 0, nil, containerErr("Ambiguous ZIP end-of-central-directory")
	}
	disk, cdDisk, nDisk, nTot := u16(data, eocd+4), u16(data, eocd+6), u16(data, eocd+8), u16(data, eocd+10)
	cdSize, cdOff32 := u32(data, eocd+12), u32(data, eocd+16)
	if (eocd >= 20 && bytes.Equal(data[eocd-20:eocd-16], zipZip64Loc)) ||
		disk == 0xFFFF || cdDisk == 0xFFFF || nDisk == 0xFFFF || nTot == 0xFFFF || cdSize == 0xFFFFFFFF || cdOff32 == 0xFFFFFFFF {
		return "", 0, nil, containerErr("ZIP64 OOXML archives are not supported")
	}
	if disk != 0 || cdDisk != 0 || nDisk != nTot || nTot == 0 {
		return "", 0, nil, containerErr("Multi-disk or empty OOXML archives are not supported")
	}
	if uint64(cdOff32)+uint64(cdSize) != uint64(eocd) {
		return "", 0, nil, containerErr("Malformed OOXML central directory bounds")
	}
	cdOff := int(cdOff32)
	var entries []zipEntry
	names := map[string]bool{}
	folded := map[string]bool{}
	cpos := cdOff
	for i := 0; i < nTot; i++ {
		if cpos+46 > eocd || !bytes.Equal(data[cpos:cpos+4], zipCDH) {
			return "", 0, nil, containerErr("Malformed OOXML central directory header")
		}
		flags, method := u16(data, cpos+8), u16(data, cpos+10)
		crc, comp, uncomp := u32(data, cpos+16), u32(data, cpos+20), u32(data, cpos+24)
		nlen, elen, clen := u16(data, cpos+28), u16(data, cpos+30), u16(data, cpos+32)
		lfhOff := u32(data, cpos+42)
		end := cpos + 46 + nlen + elen + clen
		if end > eocd {
			return "", 0, nil, containerErr("Truncated OOXML central directory entry")
		}
		if flags&^0x080E != 0 || method != 0 && method != 8 || method == 0 && comp != uncomp || u16(data, cpos+34) != 0 {
			return "", 0, nil, containerErr("Unsupported OOXML ZIP flags, method or disk")
		}
		extra := data[cpos+46+nlen : cpos+46+nlen+elen]
		if comp == 0xFFFFFFFF || uncomp == 0xFFFFFFFF || lfhOff == 0xFFFFFFFF || unsupportedZipExtra(extra) {
			return "", 0, nil, containerErr("Unsupported OOXML ZIP entry metadata")
		}
		nameBytes := data[cpos+46 : cpos+46+nlen]
		if len(nameBytes) == 0 || bytes.IndexByte(nameBytes, 0) >= 0 {
			return "", 0, nil, containerErr("Invalid OOXML entry name")
		}
		if !utf8.Valid(nameBytes) {
			return "", 0, nil, containerErr("Non-UTF-8 OOXML entry name")
		}
		name := string(nameBytes)
		lower := pyLower(name)
		if !officePath(name) || folded[lower] || officeMainTypes[lower] != "" && lower != name ||
			strings.HasSuffix("/"+lower, "/vbaproject.bin") || strings.HasSuffix("/"+lower, "/vbadata.xml") ||
			strings.Contains(lower, "/macrosheets/") {
			return "", 0, nil, containerErr("Unsafe or duplicate OOXML entry name")
		}
		folded[lower] = true
		if lower == "_xmlsignatures" || strings.HasPrefix(lower, "_xmlsignatures/") {
			return "", 0, nil, containerErr("OOXML files with existing digital signatures are not supported")
		}
		names[name] = true
		entries = append(entries, zipEntry{int(lfhOff), flags, method, crc, comp, uncomp, nameBytes})
		cpos = end
	}
	if cpos != eocd {
		return "", 0, nil, containerErr("Unexpected gap between OOXML central directory and EOCD")
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].lfhOff < entries[j].lfhOff })
	lpos := 0
	main := ""
	for _, e := range entries {
		if e.lfhOff != lpos {
			return "", 0, nil, containerErr("Unreferenced gap or overlap between OOXML entries")
		}
		if lpos+30 > cdOff || !bytes.Equal(data[lpos:lpos+4], zipLFH) {
			return "", 0, nil, containerErr("Malformed OOXML local file header")
		}
		lflags, lmethod := u16(data, lpos+6), u16(data, lpos+8)
		lcrc, lcomp, luncomp := u32(data, lpos+14), u32(data, lpos+18), u32(data, lpos+22)
		lnlen, lelen := u16(data, lpos+26), u16(data, lpos+28)
		hdrEnd := lpos + 30 + lnlen + lelen
		if hdrEnd > cdOff {
			return "", 0, nil, containerErr("Truncated OOXML local file header")
		}
		if lflags != e.flags || lmethod != e.method || !bytes.Equal(data[lpos+30:lpos+30+lnlen], e.nameBytes) {
			return "", 0, nil, containerErr("OOXML local header does not match central directory")
		}
		lextra := data[lpos+30+lnlen : hdrEnd]
		if lcomp == 0xFFFFFFFF || luncomp == 0xFFFFFFFF || unsupportedZipExtra(lextra) {
			return "", 0, nil, containerErr("Unsupported OOXML ZIP local metadata")
		}
		lpos = hdrEnd + int(e.comp)
		if lpos > cdOff {
			return "", 0, nil, containerErr("OOXML entry data overflows central directory")
		}
		if string(e.nameBytes) == "[Content_Types].xml" {
			var err error
			main, err = officeManifest(data[hdrEnd:lpos], e)
			if err != nil {
				return "", 0, nil, err
			}
		}
		if e.flags&8 != 0 {
			if (lcrc|lcomp|luncomp) != 0 && (lcrc != e.crc || lcomp != e.comp || luncomp != e.uncomp) {
				return "", 0, nil, containerErr("Conflicting OOXML descriptor metadata")
			}
			if lpos+16 <= cdOff && bytes.Equal(data[lpos:lpos+4], zipDD) &&
				u32(data, lpos+4) == e.crc && u32(data, lpos+8) == e.comp && u32(data, lpos+12) == e.uncomp {
				lpos += 16
			} else if lpos+12 <= cdOff && u32(data, lpos) == e.crc && u32(data, lpos+4) == e.comp && u32(data, lpos+8) == e.uncomp {
				lpos += 12
			} else {
				return "", 0, nil, containerErr("Malformed OOXML data descriptor")
			}
		} else if lcrc != e.crc || lcomp != e.comp || luncomp != e.uncomp {
			return "", 0, nil, containerErr("OOXML local header size/CRC mismatch")
		}
	}
	if lpos != cdOff {
		return "", 0, nil, containerErr("Unreferenced bytes between OOXML entries and central directory")
	}
	if !names["[Content_Types].xml"] {
		return "", 0, nil, containerErr("ZIP archive is not an OOXML document")
	}
	var matched []string
	for _, p := range ooxmlParts {
		if names[p[1]] {
			matched = append(matched, p[0])
		}
	}
	if len(matched) != 1 || !names[main] {
		return "", 0, nil, containerErr("ZIP archive does not uniquely identify DOCX, XLSX or PPTX")
	}
	kind := matched[0]
	if expected != "" && kind != expected {
		return "", 0, nil, containerErr(fmt.Sprintf("Expected %s archive, found %s", strings.ToUpper(expected), strings.ToUpper(kind)))
	}
	return kind, eocd, data[eocd+22:], nil
}

func ooxmlDetectKind(data []byte) string {
	if len(data) < 22 || !bytes.Equal(data[:4], zipLFH) {
		return ""
	}
	kind, _, _, err := ooxmlParse(data, "")
	if err == nil {
		return kind
	}
	if bytes.Contains(data, zipBegin) && bytes.Contains(data, []byte("[Content_Types].xml")) {
		var matched []string
		for _, p := range ooxmlParts {
			if bytes.Contains(data, []byte(p[1])) {
				matched = append(matched, p[0])
			}
		}
		if len(matched) == 1 {
			return matched[0]
		}
	}
	return ""
}

func le16(v int) []byte { return []byte{byte(v), byte(v >> 8)} }

func ooxmlSplit(kind string) splitFunc {
	up := strings.ToUpper(kind)
	return func(data []byte) ([]byte, []byte, bool, error) {
		_, eocd, comment, err := ooxmlParse(data, kind)
		if err != nil {
			return nil, nil, false, err
		}
		if !bytes.HasSuffix(comment, zipEnd) {
			if bytes.Contains(comment, zipBegin) {
				return nil, nil, false, embedErr("SDPP block is not at the end of the " + up + " ZIP comment")
			}
			return data, nil, false, nil
		}
		begin := bytes.LastIndex(comment, zipBegin)
		if begin < 0 {
			return nil, nil, false, embedErr("Malformed SDPP block framing in " + up + " ZIP comment")
		}
		orig := comment[:begin]
		if bytes.Contains(orig, zipBegin) || bytes.Contains(orig, zipEnd) {
			return nil, nil, false, embedErr("Multiple SDPP blocks in " + up + " ZIP comment")
		}
		payload := cat(sl(comment, begin+len(zipBegin), len(comment)-len(zipEnd)))
		return cat(data[:eocd+20], le16(len(orig)), orig), payload, true, nil
	}
}

func ooxmlInsert(kind string) insertFunc {
	up := strings.ToUpper(kind)
	return func(content, payload []byte) ([]byte, error) {
		_, eocd, comment, err := ooxmlParse(content, kind)
		if err != nil {
			return nil, err
		}
		if bytes.Contains(comment, zipBegin) || bytes.Contains(comment, zipEnd) {
			return nil, containerErr(up + " already contains an SDPP block")
		}
		if !bytes.HasSuffix(payload, []byte("\n")) || bytes.Contains(payload, zipBegin) || bytes.Contains(payload, zipEnd) {
			return nil, containerErr("Invalid SDPP payload for OOXML ZIP comment")
		}
		nc := cat(comment, zipBegin, payload, zipEnd)
		if len(nc) > 0xFFFF {
			return nil, containerErr(up + " ZIP comment exceeds 65535 bytes")
		}
		return cat(content[:eocd+20], le16(len(nc)), nc), nil
	}
}
