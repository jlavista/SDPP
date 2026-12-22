package sdpp

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"
)

// SupportedFormats lists the embedded binding identifiers, in dispatch order.
var SupportedFormats = []string{"png", "jpeg", "webp", "gif", "pdf", "mov", "mp4", "webm", "mp3",
	"docx", "xlsx", "pptx", "html", "js", "css", "json"}

const supportedFormatsText = "PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3, " +
	"DOCX, XLSX, PPTX, HTML, JavaScript, CSS and JSON"

// Extracted is the result of ExtractEmbedded.
type Extracted struct {
	// Format is the binding identifier, for example "png".
	Format string
	// Content is C, the exact signed bytes (the file without its SDPP block).
	Content []byte
	// Payload holds the record lines, or nil when the file has no SDPP block.
	Payload []byte
}

// --- HTML ---

var (
	htmlBOM   = []byte{0xef, 0xbb, 0xbf}
	htmlHint  = []byte("<!--SDPP-HTML1:")
	htmlBegin = cat(htmlBOM, htmlHint)
	htmlEnd   = []byte("-->")
	jsBegin   = []byte("\n//SDPP-BEGIN\n")
	jsHint    = []byte("//SDPP-BEGIN\n")
	jsLine    = []byte("//SDPP ")
	jsEnd     = []byte("//SDPP-END\n")
	jsBlockRe = regexp.MustCompile(`(?:\A|[\r\n])//SDPP-BEGIN\n`)
	cssBegin  = []byte("\n/*SDPP-BEGIN\n")
	cssHint   = []byte("/*SDPP-BEGIN\n")
	cssEnd    = []byte("SDPP-END*/\n")
	jsonHint  = []byte(`"$sdpp":[`)
)

const jsonKey = "$sdpp"

func htmlSplit(data []byte) ([]byte, []byte, bool, error) {
	if !bytes.HasPrefix(data, htmlBegin) {
		if bytes.Contains(data, htmlHint) {
			return nil, nil, false, embedErr("Misplaced HTML signature")
		}
		return data, nil, false, nil
	}
	header := data[len(htmlBegin):]
	end := bytes.Index(header[:min(len(header), MaxSDPPData-len(htmlHint))], htmlEnd)
	if end <= 2 || (header[0] != '0' && header[0] != '1') || header[1] != ':' {
		return nil, nil, false, embedErr("Malformed HTML signature header")
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(string(header[2:end]))
	if err != nil {
		return nil, nil, false, embedErr("Invalid HTML signature Base64")
	}
	body := header[end+len(htmlEnd):]
	if bytes.Contains(body, htmlHint) || bytes.HasPrefix(body, htmlBOM) {
		return nil, nil, false, embedErr("Duplicate HTML signature or BOM")
	}
	if header[0] == '1' {
		body = cat(htmlBOM, body)
	}
	return body, payload, true, nil
}

// Conservative signing policy, not an HTML tokenizer. The prefix forces UTF-8.
var htmlCharset = regexp.MustCompile(`(?i)charset[\t\n\f\r ]*=[\t\n\f\r ]*["']?([^\t\n\f\r "';/>]*)`)

func htmlInsert(content, payload []byte) ([]byte, error) {
	body := bytes.TrimPrefix(content, htmlBOM)
	if bytes.Contains(body, htmlHint) || bytes.HasPrefix(body, htmlBOM) || !htmlSniff(content) {
		return nil, containerErr("Expected a complete UTF-8 HTML document")
	}
	flag := []byte("0:")
	if len(content) != len(body) {
		flag[0] = '1'
	} else {
		matches := htmlCharset.FindAllSubmatch(body[:min(len(body), 1024)], -1)
		if len(matches) == 0 && bytes.IndexFunc(body, func(r rune) bool { return r > 127 }) != -1 {
			return nil, containerErr("No UTF-8 declaration; use a sidecar")
		}
		for _, match := range matches {
			if !bytes.EqualFold(match[1], []byte("utf-8")) && !bytes.EqualFold(match[1], []byte("utf8")) {
				return nil, containerErr("Conflicting HTML encoding; use a sidecar")
			}
		}
	}
	return cat(htmlBegin, flag, base64.StdEncoding.AppendEncode(nil, payload), htmlEnd, body), nil
}

func jsSplit(data []byte) ([]byte, []byte, bool, error) {
	if !bytes.HasSuffix(data, jsEnd) {
		if jsBlockRe.Match(data) {
			return nil, nil, false, embedErr("SDPP block is not at the end of the JavaScript file")
		}
		return data, nil, false, nil
	}
	begin := bytes.LastIndex(data, jsBegin)
	if begin < 0 {
		return nil, nil, false, embedErr("Malformed SDPP block framing in JavaScript")
	}
	content := data[:begin]
	if jsBlockRe.Match(content) {
		return nil, nil, false, embedErr("Multiple SDPP blocks in JavaScript")
	}
	body := sl(data, begin+len(jsBegin), len(data)-len(jsEnd))
	lines := bytes.Split(body, []byte("\n"))
	last := lines[len(lines)-1]
	lines = lines[:len(lines)-1]
	ok := len(body) > 0 && len(last) == 0
	for _, l := range lines {
		ok = ok && bytes.HasPrefix(l, jsLine)
	}
	if !ok {
		return nil, nil, false, embedErr("Malformed SDPP block framing in JavaScript")
	}
	var payload []byte
	for _, l := range lines {
		payload = append(payload, l[len(jsLine):]...)
		payload = append(payload, '\n')
	}
	if payload == nil {
		payload = []byte{}
	}
	return content, payload, true, nil
}

func jsInsert(content, payload []byte) ([]byte, error) {
	if jsBlockRe.Match(content) {
		return nil, containerErr("JavaScript already contains an SDPP block")
	}
	if err := checkJS(content); err != nil {
		return nil, containerErr(err.Error())
	}
	if !bytes.HasSuffix(payload, []byte("\n")) {
		return nil, containerErr("Payload must end with LF")
	}
	out := cat(content, jsBegin)
	for _, l := range bytes.Split(payload[:len(payload)-1], []byte("\n")) {
		out = append(out, jsLine...)
		out = append(out, l...)
		out = append(out, '\n')
	}
	return append(out, jsEnd...), nil
}

func cssSplit(data []byte) ([]byte, []byte, bool, error) {
	if !bytes.HasSuffix(data, cssEnd) {
		if bytes.Contains(data, cssHint) {
			return nil, nil, false, embedErr("SDPP block is not at the end of the CSS file")
		}
		return data, nil, false, nil
	}
	begin := bytes.LastIndex(data, cssBegin)
	if begin < 0 {
		return nil, nil, false, embedErr("Malformed SDPP block framing in CSS")
	}
	content := data[:begin]
	if bytes.Contains(content, cssHint) {
		return nil, nil, false, embedErr("Multiple SDPP blocks in CSS")
	}
	return content, sl(data, begin+len(cssBegin), len(data)-len(cssEnd)), true, nil
}

func cssInsert(content, payload []byte) ([]byte, error) {
	if bytes.Contains(content, cssHint) {
		return nil, containerErr("CSS already contains an SDPP block")
	}
	if err := checkCSS(content); err != nil {
		return nil, containerErr(err.Error())
	}
	if !bytes.HasSuffix(payload, []byte("\n")) || bytes.Contains(payload, []byte("*/")) || bytes.Contains(payload, []byte("/*")) {
		return nil, containerErr("Invalid SDPP payload for CSS comment")
	}
	return cat(content, cssBegin, payload, cssEnd), nil
}

func badJSONRecordByte(b byte) bool { return b < 0x20 || b > 0x7E || b == '"' || b == '\\' }

func jsonSplit(data []byte) ([]byte, []byte, bool, error) {
	layout, err := parseJSONObject(data)
	if err != nil {
		var te *textFormatError
		if errors.As(err, &te) && te.dupKey != nil && *te.dupKey == jsonKey {
			return nil, nil, false, embedErr(`Multiple "$sdpp" keys in JSON`)
		}
		return nil, nil, false, containerErr(err.Error())
	}
	idx := -1
	for i, m := range layout.members {
		if m.key == jsonKey {
			idx = i
			break
		}
	}
	if idx < 0 {
		return data, nil, false, nil
	}
	if idx != len(layout.members)-1 {
		return nil, nil, false, embedErr(`"$sdpp" member must be the final top-level property`)
	}
	member := layout.members[idx]
	items, err := parseJSONStringArray(data, member.valStart, member.valEnd)
	if err != nil {
		return nil, nil, false, embedErr(err.Error())
	}
	if len(items) == 0 {
		return nil, nil, false, embedErr(`"$sdpp" array must not be empty`)
	}
	var payload []byte
	for _, item := range items {
		for _, r := range item {
			if r >= 0x80 {
				return nil, nil, false, embedErr(`"$sdpp" records must be ASCII`)
			}
		}
		for i := 0; i < len(item); i++ {
			if badJSONRecordByte(item[i]) {
				return nil, nil, false, embedErr(`Malformed character in JSON "$sdpp" record`)
			}
		}
		payload = append(payload, item...)
		payload = append(payload, '\n')
	}
	sliceStart := member.keyStart
	if len(layout.members) > 1 {
		sliceStart = layout.members[len(layout.members)-2].valEnd
	}
	return cat(data[:sliceStart], data[member.valEnd:]), payload, true, nil
}

func jsonInsert(content, payload []byte) ([]byte, error) {
	layout, err := parseJSONObject(content)
	if err != nil {
		return nil, containerErr(err.Error())
	}
	for _, m := range layout.members {
		if m.key == jsonKey {
			return nil, containerErr(`JSON already contains a "$sdpp" property`)
		}
	}
	if !bytes.HasSuffix(payload, []byte("\n")) {
		return nil, containerErr("Payload must end with LF")
	}
	lines := bytes.Split(payload[:len(payload)-1], []byte("\n"))
	for _, l := range lines {
		bad := len(l) == 0
		for _, b := range l {
			bad = bad || badJSONRecordByte(b)
		}
		if bad {
			return nil, containerErr("Invalid SDPP payload for JSON")
		}
	}
	arr := []byte("[")
	for i, l := range lines {
		if i > 0 {
			arr = append(arr, ',')
		}
		arr = append(arr, '"')
		arr = append(arr, l...)
		arr = append(arr, '"')
	}
	arr = append(arr, ']')
	var at int
	var block []byte
	if len(layout.members) > 0 {
		at = layout.members[len(layout.members)-1].valEnd
		block = cat([]byte(`,"$sdpp":`), arr)
	} else {
		at = layout.closeBrace
		block = cat([]byte(`"$sdpp":`), arr)
	}
	return cat(content[:at], block, content[at:]), nil
}

// --- dispatch ---

func htmlSniff(data []byte) bool {
	if bytes.Contains(data, htmlHint) {
		return true
	}
	if len(data) == 0 || bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return false
	}
	text := strings.Trim(string(bytes.TrimPrefix(data, htmlBOM)), " \t\r\n\f")
	low := pyLower(text)
	return (strings.HasPrefix(low, "<!doctype html") || strings.HasPrefix(low, "<html")) && strings.HasSuffix(low, "</html>")
}

func jsonSniff(data []byte) bool {
	stripped := bytes.TrimLeft(data, " \t\r\n")
	if !bytes.HasPrefix(stripped, []byte("{")) {
		return false
	}
	if bytes.Contains(data, jsonHint) {
		return true
	}
	if !bytes.HasSuffix(bytes.TrimRight(stripped, " \t\r\n"), []byte("}")) {
		return false
	}
	_, err := parseJSONObject(data)
	return err == nil
}

func ooxmlBinding(kind string) *bindingDef {
	return &bindingDef{kind, func(d []byte) bool { return ooxmlDetectKind(d) == kind }, ooxmlSplit(kind), ooxmlInsert(kind), zipBegin}
}

var (
	binaryBindings = []*bindingDef{
		{"png", func(d []byte) bool { return bytes.HasPrefix(d, pngSignature) }, pngSplit, pngInsert, pngChunk},
		{"jpeg", func(d []byte) bool { return bytes.HasPrefix(d, []byte("\xff\xd8\xff")) }, jpegSplit, jpegInsert, jpegID},
		{"webp", func(d []byte) bool {
			return len(d) >= 12 && string(d[:4]) == "RIFF" && string(d[8:12]) == "WEBP"
		}, webpSplit, webpInsert, []byte("SDPP")},
		{"gif", func(d []byte) bool { s := string(sl(d, 0, 6)); return s == "GIF87a" || s == "GIF89a" }, gifSplit, gifInsert, gifAppID},
		{"pdf", func(d []byte) bool { return bytes.HasPrefix(d, []byte("%PDF-")) }, pdfSplit, pdfInsert, pdfBegin},
		{"mov", movDetect, movSplit, movInsert, movUUID},
		{"mp4", mp4Detect, mp4Split, mp4Insert, mp4UUID},
		{"webm", webmDetect, webmSplit, webmInsert, webmPrefix},
		{"mp3", mp3Detect, mp3Split, mp3Insert, mp3Owner},
		ooxmlBinding("docx"),
		ooxmlBinding("xlsx"),
		ooxmlBinding("pptx"),
	}
	htmlBinding = &bindingDef{"html", htmlSniff, htmlSplit, htmlInsert, htmlHint}
	jsBinding   = &bindingDef{"js", func(d []byte) bool { return jsBlockRe.Match(d) }, jsSplit, jsInsert, jsHint}
	cssBinding  = &bindingDef{"css", func(d []byte) bool { return bytes.Contains(d, cssHint) }, cssSplit, cssInsert, cssHint}
	jsonBinding = &bindingDef{"json", jsonSniff, jsonSplit, jsonInsert, jsonHint}
	textByExt   = map[string]*bindingDef{
		".html": htmlBinding, ".htm": htmlBinding, ".js": jsBinding, ".mjs": jsBinding, ".cjs": jsBinding,
		".css": cssBinding, ".json": jsonBinding,
	}
)

// pathSuffix mirrors pathlib.Path(filename).suffix.lower() (Windows separators included).
func pathSuffix(filename string) string {
	name := filename
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	i := strings.LastIndex(name, ".")
	if 0 < i && i < len(name)-1 {
		return pyLower(name[i:])
	}
	return ""
}

func preferSidecar(binding string) bool {
	return binding == "js" || binding == "css" || binding == "json"
}

func detectBinding(data []byte, filename string) *bindingDef {
	if len(data) >= 22 && bytes.HasPrefix(data, zipLFH) {
		if kind := ooxmlDetectKind(data); kind != "" {
			for _, b := range binaryBindings {
				if b.name == kind {
					return b
				}
			}
		}
		return nil
	}
	for _, b := range binaryBindings[:9] {
		if b.name == "mp3" && !bytes.HasPrefix(data, []byte("ID3")) && pathSuffix(filename) != ".mp3" {
			continue
		}
		if b.detect(data) {
			return b
		}
	}
	if bytes.HasPrefix(data, htmlBegin) {
		return htmlBinding
	}
	if bytes.HasSuffix(data, jsEnd) && bytes.Contains(data, jsBegin) {
		return jsBinding
	}
	if bytes.HasSuffix(data, cssEnd) && bytes.Contains(data, cssBegin) {
		return cssBinding
	}
	stripped := bytes.TrimLeft(data, " \t\r\n")
	if bytes.Contains(data, jsonHint) && bytes.HasPrefix(stripped, []byte("{")) &&
		bytes.HasSuffix(bytes.TrimRight(stripped, " \t\r\n"), []byte("}")) {
		return jsonBinding
	}
	if filename != "" {
		if b, ok := textByExt[pathSuffix(filename)]; ok {
			return b
		}
	}
	if bytes.Contains(data, htmlHint) {
		return htmlBinding
	}
	if jsBlockRe.Match(data) {
		return jsBinding
	}
	if bytes.Contains(data, cssHint) {
		return cssBinding
	}
	if bytes.Contains(data, jsonHint) && bytes.HasPrefix(stripped, []byte("{")) {
		return jsonBinding
	}
	if filename == "" {
		if htmlSniff(data) {
			return htmlBinding
		}
		if jsonSniff(data) {
			return jsonBinding
		}
	}
	return nil
}

func extract(data []byte, filename string) (*Extracted, error) {
	b := detectBinding(data, filename)
	if b == nil {
		return nil, nil
	}
	content, payload, found, err := b.split(data)
	if err != nil {
		if isContainer(err) {
			if bytes.Contains(data, b.hint) {
				return nil, embedErr("Malformed " + strings.ToUpper(b.name) + " structure around an SDPP block: " + err.Error())
			}
			return &Extracted{b.name, data, nil}, nil
		}
		return nil, err
	}
	if !found {
		return &Extracted{b.name, data, nil}, nil
	}
	if len(payload) == 0 {
		return nil, embedErr("Empty embedded SDPP payload")
	}
	if len(data)-len(content) > MaxSDPPData {
		return nil, embedErr("SDPP data exceeds 1048576 octets")
	}
	canonical, err := b.insert(content, payload)
	if err != nil {
		if isContainer(err) {
			if b == htmlBinding {
				return nil, embedErr("Malformed signed HTML document: " + err.Error())
			}
			return nil, profileErr("Signed " + strings.ToUpper(b.name) + " content is outside the supported profile: " + err.Error())
		}
		return nil, err
	}
	if !bytes.Equal(canonical, data) {
		return nil, embedErr("SDPP block is not in its canonical position")
	}
	return &Extracted{b.name, content, payload}, nil
}

func signEmbedded(data []byte, key *PrivateKey, domain, selector string, timestamp int64, source, filename string, deterministic bool, historyPointer string, witnessPointers ...string) ([]byte, error) {
	if historyPointer != "" {
		if err := checkHistoryPointerValue(historyPointer); err != nil {
			return nil, err
		}
	}
	found, err := extract(data, filename)
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, containerErr("Embedding supports " + supportedFormatsText + " files")
	}
	digest := sha512.Sum512(found.Content)
	line, err := signLine(digest[:], key, domain, selector, timestamp, source, found.Format, deterministic, historyPointer, witnessPointers...)
	if err != nil {
		return nil, err
	}
	return rewriteEmbedded(data, filename, found, cat(found.Payload, line, []byte("\n")))
}

// rewriteEmbedded returns data with its SDPP block replaced by payload (record lines), checked to
// round-trip exactly; found is extract(data, filename). Every failure is an ErrFormat.
func rewriteEmbedded(data []byte, filename string, found *Extracted, payload []byte) ([]byte, error) {
	if _, err := splitSidecar(payload); err != nil {
		if len(payload) > MaxSDPPData || strings.Contains(err.Error(), "More than") {
			return nil, containerErr(err.Error())
		}
		return nil, err
	}
	b := detectBinding(data, filename)
	if b == nil || b.name != found.Format {
		return nil, containerErr("Cannot rewrite the SDPP block of this file")
	}
	signed, err := b.insert(found.Content, payload)
	if err != nil {
		return nil, err
	}
	if len(signed)-len(found.Content) > MaxSDPPData {
		return nil, containerErr("The SDPP data would exceed 1048576 octets")
	}
	check, err := extract(signed, filename)
	if err != nil {
		return nil, err
	}
	if check == nil || !bytes.Equal(check.Content, found.Content) || !bytes.Equal(check.Payload, payload) {
		return nil, embedErr("Embedded signature did not round-trip")
	}
	return signed, nil
}
