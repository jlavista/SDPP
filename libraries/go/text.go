package sdpp

import (
	"bytes"
	"strings"
	"unicode"
	"unicode/utf8"
)

// textFormatError mirrors text_formats.TextFormatError; dupKey is set for duplicate JSON keys.
type textFormatError struct {
	msg    string
	dupKey *string
}

func (e *textFormatError) Error() string { return e.msg }

func terr(msg string) error { return &textFormatError{msg: msg} }

// --- Python str predicates. isalpha, isalnum and isdigit use Go's unicode tables (unicode.Version), so code
// points assigned after the Unicode version of the Python reference's interpreter may classify differently. ---

func pyIsSpace(r rune) bool {
	switch {
	case r >= 0x09 && r <= 0x0D, r >= 0x1C && r <= 0x20, r == 0x85, r == 0xA0, r == 0x1680,
		r >= 0x2000 && r <= 0x200A, r == 0x2028, r == 0x2029, r == 0x202F, r == 0x205F, r == 0x3000:
		return true
	}
	return false
}

func pyIsAlpha(r rune) bool { return unicode.IsLetter(r) }

func pyIsAlnum(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) }

var pyDigitExtra = [][2]rune{
	{178, 179}, {185, 185}, {4969, 4977}, {6618, 6618}, {8304, 8304}, {8308, 8313}, {8320, 8329},
	{9312, 9320}, {9332, 9340}, {9352, 9360}, {9450, 9450}, {9461, 9469}, {9471, 9471},
	{10102, 10110}, {10112, 10120}, {10122, 10130}, {68160, 68163}, {69216, 69224}, {69714, 69722},
	{127232, 127242},
}

func pyIsDigit(r rune) bool {
	if unicode.Is(unicode.Nd, r) {
		return true
	}
	for _, g := range pyDigitExtra {
		if r >= g[0] && r <= g[1] {
			return true
		}
	}
	return false
}

// pyLower approximates Python str.lower (full lowercase mapping; final-sigma is irrelevant here).
func pyLower(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == 0x130 {
			b.WriteString("i\u0307")
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

func decodeUTF8NoNul(data []byte, label string) ([]rune, error) {
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, terr(label + " must not contain NUL bytes")
	}
	if !utf8.Valid(data) {
		return nil, terr(label + " must be valid UTF-8")
	}
	return []rune(string(data)), nil
}

func runeFind(text []rune, sub string, from int) int {
	s := []rune(sub)
	if from < 0 {
		from = 0
	}
	for i := from; i+len(s) <= len(text); i++ {
		ok := true
		for j := range s {
			if text[i+j] != s[j] {
				ok = false
				break
			}
		}
		if ok {
			return i
		}
	}
	return -1
}

func runeStarts(text []rune, i int, sub string) bool {
	s := []rune(sub)
	if i < 0 || i+len(s) > len(text) {
		return false
	}
	for j := range s {
		if text[i+j] != s[j] {
			return false
		}
	}
	return true
}

// --- HTML ---

func isHTMLWS(r rune) bool { return r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '\f' }

func asciiLowerRune(r rune) rune {
	if r >= 'A' && r <= 'Z' {
		return r + 32
	}
	return r
}

// reFoldEq mirrors Python re IGNORECASE matching of an ASCII lowercase pattern letter.
func reFoldEq(r rune, c rune) bool {
	if asciiLowerRune(r) == c {
		return true
	}
	switch c {
	case 'i':
		return r == 0x130 || r == 0x131
	case 's':
		return r == 0x17F
	case 'k':
		return r == 0x212A
	}
	return false
}

func matchDoctype(text []rune, i int) bool {
	p := i
	for _, c := range "<!doctype" {
		if p >= len(text) || !reFoldEq(text[p], c) {
			return false
		}
		p++
	}
	if p >= len(text) || !pyIsSpace(text[p]) {
		return false
	}
	for p < len(text) && pyIsSpace(text[p]) {
		p++
	}
	for _, c := range "html" {
		if p >= len(text) || !reFoldEq(text[p], c) {
			return false
		}
		p++
	}
	return p < len(text) && (pyIsSpace(text[p]) || text[p] == '>')
}

func matchTagName(text []rune, i int) int {
	if i >= len(text) {
		return 0
	}
	r := text[i]
	if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z') {
		return 0
	}
	p := i + 1
	for p < len(text) {
		r = text[p]
		if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == ':' || r == '-' {
			p++
			continue
		}
		break
	}
	return p - i
}

func checkHTML(data []byte) error {
	text, err := decodeUTF8NoNul(data, "HTML")
	if err != nil {
		return err
	}
	if len(text) > 0 && text[0] == 0xFEFF {
		text = text[1:]
	}
	n := len(text)
	i := 0
	firstSig, lastSig := "", ""
	const begin = "HTML must begin with <!DOCTYPE html> or <html>"
	for i < n {
		if isHTMLWS(text[i]) {
			i++
			continue
		}
		if text[i] != '<' {
			if firstSig == "" {
				return terr(begin)
			}
			j := runeFind(text, "<", i)
			if j < 0 {
				j = n
			}
			for _, r := range text[i:j] {
				if !isHTMLWS(r) {
					lastSig = "text"
					break
				}
			}
			i = j
			continue
		}
		if runeStarts(text, i, "<!--") {
			bs := i + 4
			if runeStarts(text, bs, ">") {
				i = bs + 1
				continue
			}
			if runeStarts(text, bs, "->") {
				i = bs + 2
				continue
			}
			i = bs
			for i < n && !runeStarts(text, i, "-->") && !runeStarts(text, i, "--!>") {
				i++
			}
			if i == n {
				return terr("Unclosed HTML comment")
			}
			if text[i+2] == '!' {
				i++
			}
			i += 3
			continue
		}
		if i+1 < n && text[i+1] == '!' && matchDoctype(text, i) {
			gt := runeFind(text, ">", i+2)
			if gt < 0 {
				return terr("Unclosed HTML DOCTYPE declaration")
			}
			if firstSig == "" {
				firstSig = "doctype"
			}
			lastSig = "doctype"
			i = gt + 1
			continue
		}
		if runeStarts(text, i, "</") {
			l := matchTagName(text, i+2)
			if l == 0 {
				return terr("Malformed HTML closing tag")
			}
			tag := strings.ToLower(string(text[i+2 : i+2+l]))
			gt := runeFind(text, ">", i+2+l)
			if gt < 0 {
				return terr("Unclosed HTML closing tag")
			}
			if firstSig == "" {
				return terr(begin)
			}
			lastSig = "/" + tag
			i = gt + 1
			continue
		}
		l := matchTagName(text, i+1)
		if l == 0 {
			if firstSig == "" {
				return terr(begin)
			}
			lastSig = "text"
			i++
			continue
		}
		tag := strings.ToLower(string(text[i+1 : i+1+l]))
		p := i + 1 + l
		var quote rune
		for p < n {
			ch := text[p]
			if quote != 0 {
				if ch == quote {
					quote = 0
				}
			} else if ch == '\'' || ch == '"' {
				quote = ch
			} else if ch == '>' {
				break
			}
			p++
		}
		if p >= n || quote != 0 {
			return terr("Unclosed HTML tag")
		}
		if firstSig == "" {
			if tag != "html" {
				return terr(begin)
			}
			firstSig = "html"
		}
		if tag == "plaintext" {
			return terr("HTML plaintext consumes the rest of the document")
		}
		lastSig = tag
		i = p + 1
		switch tag {
		case "script", "style", "textarea", "title", "iframe", "xmp", "noembed", "noframes", "noscript":
			cmEnd := -1
			tr := []rune(tag)
			for k := i; k+2+len(tr) < n; k++ {
				if text[k] != '<' || text[k+1] != '/' {
					continue
				}
				ok := true
				for j, c := range tr {
					if !reFoldEq(text[k+2+j], c) {
						ok = false
						break
					}
				}
				if !ok {
					continue
				}
				f := text[k+2+len(tr)]
				if isHTMLWS(f) || f == '/' || f == '>' {
					cmEnd = k + 2 + len(tr)
					break
				}
			}
			if cmEnd < 0 {
				return terr("Unclosed <" + tag + "> element in HTML")
			}
			gt := runeFind(text, ">", cmEnd)
			if gt < 0 {
				return terr("Unclosed </" + tag + "> tag in HTML")
			}
			lastSig = "/" + tag
			i = gt + 1
		}
	}
	if firstSig != "doctype" && firstSig != "html" {
		return terr(begin)
	}
	if lastSig != "/html" {
		return terr("HTML must end with </html>")
	}
	return nil
}

// --- JavaScript ---

var jsRegexKeywords = map[string]bool{
	"return": true, "case": true, "throw": true, "in": true, "of": true, "typeof": true, "void": true,
	"delete": true, "new": true, "yield": true, "await": true, "else": true, "do": true, "export": true, "default": true,
}

func isJSLineTerm(r rune) bool { return r == '\n' || r == '\r' || r == 0x2028 || r == 0x2029 }

func checkJS(data []byte) error {
	if len(data) == 0 {
		return terr("JavaScript file is empty")
	}
	text, err := decodeUTF8NoNul(data, "JavaScript")
	if err != nil {
		return err
	}
	if len(text) > 0 && text[0] == 0xFEFF {
		text = text[1:]
	}
	n := len(text)
	i := 0
	if runeStarts(text, 0, "#!") {
		for i < n && !isJSLineTerm(text[i]) {
			i++
		}
	}
	regexAllowed := true
	prevWord := ""
	var templateBraces []int
	var parenStmt []bool
	braceDepth := 0

	scanTemplate := func(pos int) (int, error) {
		for pos < n {
			ch := text[pos]
			if ch == '\\' {
				pos += 2
				if pos > n {
					return 0, terr("Unterminated escape in JavaScript template literal")
				}
				continue
			}
			if ch == '`' {
				regexAllowed = false
				prevWord = ""
				return pos + 1, nil
			}
			if ch == '$' && pos+1 < n && text[pos+1] == '{' {
				templateBraces = append(templateBraces, braceDepth)
				braceDepth++
				regexAllowed = true
				prevWord = ""
				return pos + 2, nil
			}
			pos++
		}
		return 0, terr("Unclosed template literal in JavaScript")
	}

	for i < n {
		ch := text[i]
		if pyIsSpace(ch) {
			i++
			continue
		}
		if ch == '/' {
			var nxt rune = -1
			if i+1 < n {
				nxt = text[i+1]
			}
			if nxt == '/' {
				i += 2
				for i < n && !isJSLineTerm(text[i]) {
					i++
				}
				continue
			}
			if nxt == '*' {
				end := runeFind(text, "*/", i+2)
				if end < 0 {
					return terr("Unclosed block comment in JavaScript")
				}
				i = end + 2
				continue
			}
			if regexAllowed {
				i++
				inClass, closed := false, false
				for i < n {
					rc := text[i]
					if isJSLineTerm(rc) {
						return terr("Unterminated regular expression in JavaScript")
					}
					if rc == '\\' {
						i += 2
						if i > n {
							return terr("Unterminated regular expression escape in JavaScript")
						}
						continue
					}
					if rc == '[' {
						inClass = true
					} else if rc == ']' && inClass {
						inClass = false
					} else if rc == '/' && !inClass {
						i++
						for i < n && pyIsAlpha(text[i]) {
							i++
						}
						closed = true
						break
					}
					i++
				}
				if !closed {
					return terr("Unclosed regular expression in JavaScript")
				}
				regexAllowed = false
				prevWord = ""
				continue
			}
			if nxt == '=' {
				i += 2
			} else {
				i++
			}
			regexAllowed = true
			prevWord = ""
			continue
		}
		if ch == '\'' || ch == '"' {
			quote := ch
			i++
			closed := false
			for i < n {
				sc := text[i]
				if sc == '\\' {
					i += 2
					if i > n {
						return terr("Unterminated string escape in JavaScript")
					}
					if text[i-1] == '\r' && i < n && text[i] == '\n' {
						i++
					}
					continue
				}
				if sc == '\n' || sc == '\r' {
					return terr("Unterminated string literal in JavaScript")
				}
				if sc == quote {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return terr("Unclosed string literal in JavaScript")
			}
			regexAllowed = false
			prevWord = ""
			continue
		}
		if ch == '`' {
			i, err = scanTemplate(i + 1)
			if err != nil {
				return err
			}
			continue
		}
		if ch == '{' {
			braceDepth++
			regexAllowed = true
			prevWord = ""
			i++
			continue
		}
		if ch == '}' {
			braceDepth--
			if len(templateBraces) > 0 && braceDepth == templateBraces[len(templateBraces)-1] {
				templateBraces = templateBraces[:len(templateBraces)-1]
				i, err = scanTemplate(i + 1)
				if err != nil {
					return err
				}
				continue
			}
			regexAllowed = true
			prevWord = ""
			i++
			continue
		}
		if pyIsAlpha(ch) || ch == '_' || ch == '$' {
			start := i
			i++
			for i < n && (pyIsAlnum(text[i]) || text[i] == '_' || text[i] == '$') {
				i++
			}
			word := string(text[start:i])
			regexAllowed = jsRegexKeywords[word]
			prevWord = word
			continue
		}
		if pyIsDigit(ch) {
			i++
			for i < n && (pyIsAlnum(text[i]) || text[i] == '.' || text[i] == '_') {
				i++
			}
			regexAllowed = false
			prevWord = ""
			continue
		}
		if ch == '(' {
			parenStmt = append(parenStmt, prevWord == "if" || prevWord == "while" || prevWord == "for" || prevWord == "with")
			regexAllowed = true
			prevWord = ""
			i++
			continue
		}
		if ch == ')' {
			if len(parenStmt) > 0 {
				regexAllowed = parenStmt[len(parenStmt)-1]
				parenStmt = parenStmt[:len(parenStmt)-1]
			} else {
				regexAllowed = false
			}
			prevWord = ""
			i++
			continue
		}
		if ch == ']' {
			regexAllowed = false
			prevWord = ""
			i++
			continue
		}
		if (ch == '+' || ch == '-') && i+1 < n && text[i+1] == ch {
			prevWord = ""
			i += 2
			continue
		}
		regexAllowed = strings.ContainsRune("([{,;:=!?&|^~+*%<>", ch) || ch == '-'
		prevWord = ""
		i++
	}
	if len(templateBraces) > 0 {
		return terr("Unclosed template expression in JavaScript")
	}
	return nil
}

// --- CSS ---

func checkCSS(data []byte) error {
	if len(data) == 0 {
		return terr("CSS file is empty")
	}
	text, err := decodeUTF8NoNul(data, "CSS")
	if err != nil {
		return err
	}
	if len(text) > 0 && text[0] == 0xFEFF {
		text = text[1:]
	}
	n := len(text)
	i, braceDepth, parenDepth := 0, 0, 0
	for i < n {
		ch := text[i]
		if ch == '/' && i+1 < n && text[i+1] == '*' {
			end := runeFind(text, "*/", i+2)
			if end < 0 {
				return terr("Unclosed comment in CSS")
			}
			i = end + 2
			continue
		}
		if ch == '\'' || ch == '"' {
			quote := ch
			i++
			closed := false
			for i < n {
				sc := text[i]
				if sc == '\\' {
					i += 2
					if i > n {
						return terr("Unterminated escape in CSS string")
					}
					if text[i-1] == '\r' && i < n && text[i] == '\n' {
						i++
					}
					continue
				}
				if sc == '\n' || sc == '\r' || sc == '\f' {
					return terr("Unterminated string in CSS")
				}
				if sc == quote {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return terr("Unclosed string in CSS")
			}
			continue
		}
		if ch == '\\' {
			if i+1 >= n {
				return terr("Dangling escape at end of CSS")
			}
			i += 2
			continue
		}
		switch ch {
		case '{':
			braceDepth++
		case '}':
			braceDepth--
			if braceDepth < 0 {
				return terr("Unbalanced '}' in CSS")
			}
		case '(':
			parenDepth++
		case ')':
			parenDepth--
			if parenDepth < 0 {
				return terr("Unbalanced ')' in CSS")
			}
		}
		i++
	}
	if braceDepth != 0 || parenDepth != 0 {
		return terr("Unclosed block or parentheses in CSS")
	}
	return nil
}

// --- JSON (strict RFC 8259 object, byte offsets) ---

const jsonMaxDepth = 256

type jsonMember struct {
	key                        string
	keyStart, valStart, valEnd int
}

type jsonLayout struct {
	openBrace, closeBrace int
	members               []jsonMember
}

func isJSONWS(b byte) bool { return b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D }

func jsonSkipWS(data []byte, pos int) int {
	for pos < len(data) && isJSONWS(data[pos]) {
		pos++
	}
	return pos
}

func allHex(b []byte, want int) bool {
	if len(b) != want {
		return false
	}
	for _, c := range b {
		if !isHex(c) {
			return false
		}
	}
	return true
}

func hex4(b []byte) int {
	v := 0
	for _, c := range b {
		v = v<<4 | int(hexVal(c))
	}
	return v
}

func jsonParseString(data []byte, pos int) (string, int, error) {
	n := len(data)
	if pos >= n || data[pos] != '"' {
		return "", 0, terr("Expected JSON string")
	}
	pos++
	var out strings.Builder
	segStart := pos
	for pos < n {
		b := data[pos]
		if b == '"' {
			out.Write(data[segStart:pos])
			return out.String(), pos + 1, nil
		}
		if b < 0x20 {
			return "", 0, terr("Unescaped control character in JSON string")
		}
		if b == '\\' {
			out.Write(data[segStart:pos])
			pos++
			if pos >= n {
				return "", 0, terr("Unterminated JSON string escape")
			}
			switch esc := data[pos]; esc {
			case '"', '\\', '/':
				out.WriteByte(esc)
				pos++
			case 'b':
				out.WriteByte('\b')
				pos++
			case 'f':
				out.WriteByte('\f')
				pos++
			case 'n':
				out.WriteByte('\n')
				pos++
			case 'r':
				out.WriteByte('\r')
				pos++
			case 't':
				out.WriteByte('\t')
				pos++
			case 'u':
				if pos+5 > n || !allHex(data[pos+1:pos+5], 4) {
					return "", 0, terr("Invalid \\u escape in JSON string")
				}
				code := hex4(data[pos+1 : pos+5])
				pos += 5
				if code >= 0xD800 && code <= 0xDBFF {
					if pos+6 > n || data[pos] != '\\' || data[pos+1] != 'u' || !allHex(data[pos+2:pos+6], 4) {
						return "", 0, terr("Unpaired high surrogate in JSON string")
					}
					low := hex4(data[pos+2 : pos+6])
					if low < 0xDC00 || low > 0xDFFF {
						return "", 0, terr("Invalid surrogate pair in JSON string")
					}
					pos += 6
					out.WriteRune(rune(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)))
				} else if code >= 0xDC00 && code <= 0xDFFF {
					return "", 0, terr("Unpaired low surrogate in JSON string")
				} else {
					out.WriteRune(rune(code))
				}
			default:
				return "", 0, terr("Invalid escape sequence in JSON string")
			}
			segStart = pos
			continue
		}
		pos++
	}
	return "", 0, terr("Unterminated JSON string")
}

func jsonParseNumber(data []byte, pos int) (int, error) {
	n := len(data)
	if pos < n && data[pos] == '-' {
		pos++
	}
	if pos >= n || !isDigit(data[pos]) {
		return 0, terr("Invalid JSON number")
	}
	if data[pos] == '0' {
		pos++
		if pos < n && isDigit(data[pos]) {
			return 0, terr("Leading zero in JSON number")
		}
	} else {
		for pos < n && isDigit(data[pos]) {
			pos++
		}
	}
	if pos < n && data[pos] == '.' {
		pos++
		if pos >= n || !isDigit(data[pos]) {
			return 0, terr("Invalid fractional part in JSON number")
		}
		for pos < n && isDigit(data[pos]) {
			pos++
		}
	}
	if pos < n && (data[pos] == 'e' || data[pos] == 'E') {
		pos++
		if pos < n && (data[pos] == '+' || data[pos] == '-') {
			pos++
		}
		if pos >= n || !isDigit(data[pos]) {
			return 0, terr("Invalid exponent in JSON number")
		}
		for pos < n && isDigit(data[pos]) {
			pos++
		}
	}
	return pos, nil
}

func jsonParseValue(data []byte, pos, depth int) (int, error) {
	if depth > jsonMaxDepth {
		return 0, terr("JSON nesting exceeds maximum depth")
	}
	n := len(data)
	if pos >= n {
		return 0, terr("Unexpected end of JSON")
	}
	b := data[pos]
	switch {
	case b == '{':
		_, end, err := jsonParseObjectInner(data, pos, depth+1, false)
		return end, err
	case b == '[':
		pos = jsonSkipWS(data, pos+1)
		if pos < n && data[pos] == ']' {
			return pos + 1, nil
		}
		for {
			var err error
			pos, err = jsonParseValue(data, pos, depth+1)
			if err != nil {
				return 0, err
			}
			pos = jsonSkipWS(data, pos)
			if pos >= n {
				return 0, terr("Unterminated JSON array")
			}
			if data[pos] == ']' {
				return pos + 1, nil
			}
			if data[pos] != ',' {
				return 0, terr("Expected ',' or ']' in JSON array")
			}
			pos = jsonSkipWS(data, pos+1)
		}
	case b == '"':
		_, end, err := jsonParseString(data, pos)
		return end, err
	case b == 't' && bytes.HasPrefix(data[pos:], []byte("true")):
		return pos + 4, nil
	case b == 'f' && bytes.HasPrefix(data[pos:], []byte("false")):
		return pos + 5, nil
	case b == 'n' && bytes.HasPrefix(data[pos:], []byte("null")):
		return pos + 4, nil
	case b == '-' || isDigit(b):
		return jsonParseNumber(data, pos)
	}
	return 0, terr("Invalid JSON value")
}

func pyRepr(s string) string {
	// Python repr of a str: prefer single quotes unless the string contains ' and not ".
	quote := byte('\'')
	if strings.Contains(s, "'") && !strings.Contains(s, "\"") {
		quote = '"'
	}
	var b strings.Builder
	b.WriteByte(quote)
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == rune(quote):
			b.WriteByte('\\')
			b.WriteByte(quote)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7F:
			b.WriteString(`\x` + hex2(int(r)))
		case r < 0x7F:
			b.WriteRune(r)
		case !pyPrintable(r):
			switch {
			case r <= 0xFF:
				b.WriteString(`\x` + hex2(int(r)))
			case r <= 0xFFFF:
				b.WriteString(`\u` + hex2(int(r>>8)) + hex2(int(r&0xFF)))
			default:
				b.WriteString(`\U` + hex2(int(r>>24)) + hex2(int(r>>16&0xFF)) + hex2(int(r>>8&0xFF)) + hex2(int(r&0xFF)))
			}
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte(quote)
	return b.String()
}

func hex2(v int) string {
	const h = "0123456789abcdef"
	return string([]byte{h[v>>4&0xF], h[v&0xF]})
}

// pyPrintable approximates Python str.isprintable for one non-ASCII code point.
func pyPrintable(r rune) bool {
	if r == ' ' {
		return true
	}
	if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Cs, unicode.Co, unicode.Zl, unicode.Zp, unicode.Zs) {
		return false
	}
	return unicode.IsGraphic(r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) || unicode.Is(unicode.Me, r)
}

func jsonParseObjectInner(data []byte, pos, depth int, collect bool) ([]jsonMember, int, error) {
	if depth > jsonMaxDepth {
		return nil, 0, terr("JSON nesting exceeds maximum depth")
	}
	n := len(data)
	if pos >= n || data[pos] != '{' {
		return nil, 0, terr("JSON root must be an object {...}")
	}
	pos = jsonSkipWS(data, pos+1)
	var members []jsonMember
	seen := map[string]bool{}
	if pos < n && data[pos] == '}' {
		return members, pos + 1, nil
	}
	for {
		keyStart := pos
		key, p, err := jsonParseString(data, pos)
		if err != nil {
			return nil, 0, err
		}
		pos = p
		if seen[key] {
			k := key
			return nil, 0, &textFormatError{msg: "Duplicate JSON object key: " + pyRepr(key), dupKey: &k}
		}
		seen[key] = true
		pos = jsonSkipWS(data, pos)
		if pos >= n || data[pos] != ':' {
			return nil, 0, terr("Expected ':' after JSON object key")
		}
		valStart := jsonSkipWS(data, pos+1)
		valEnd, err := jsonParseValue(data, valStart, depth)
		if err != nil {
			return nil, 0, err
		}
		if collect {
			members = append(members, jsonMember{key, keyStart, valStart, valEnd})
		}
		pos = jsonSkipWS(data, valEnd)
		if pos >= n {
			return nil, 0, terr("Unterminated JSON object")
		}
		if data[pos] == '}' {
			return members, pos + 1, nil
		}
		if data[pos] != ',' {
			return nil, 0, terr("Expected ',' or '}' in JSON object")
		}
		pos = jsonSkipWS(data, pos+1)
	}
}

func parseJSONObject(data []byte) (*jsonLayout, error) {
	if bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) {
		return nil, terr("JSON must not include a UTF-8 BOM")
	}
	if !utf8.Valid(data) {
		return nil, terr("JSON must be valid UTF-8")
	}
	start := jsonSkipWS(data, 0)
	if start >= len(data) || data[start] != '{' {
		return nil, terr("JSON root must be an object {...}")
	}
	members, end, err := jsonParseObjectInner(data, start, 1, true)
	if err != nil {
		return nil, err
	}
	if jsonSkipWS(data, end) != len(data) {
		return nil, terr("Trailing characters after JSON object")
	}
	return &jsonLayout{start, end - 1, members}, nil
}

func parseJSONStringArray(data []byte, start, end int) ([]string, error) {
	pos := start
	if pos >= end || data[pos] != '[' {
		return nil, terr(`"$sdpp" value must be a JSON array of strings`)
	}
	pos = jsonSkipWS(data, pos+1)
	var items []string
	if pos < end && data[pos] == ']' {
		if pos+1 != end {
			return nil, terr(`Malformed "$sdpp" array`)
		}
		return items, nil
	}
	for {
		s, p, err := jsonParseString(data, pos)
		if err != nil {
			return nil, err
		}
		items = append(items, s)
		pos = jsonSkipWS(data, p)
		if pos >= end {
			return nil, terr(`Unterminated "$sdpp" array`)
		}
		if data[pos] == ']' {
			if pos+1 != end {
				return nil, terr(`Malformed "$sdpp" array`)
			}
			return items, nil
		}
		if data[pos] != ',' {
			return nil, terr(`Expected "," or "]" in "$sdpp" array`)
		}
		pos = jsonSkipWS(data, pos+1)
	}
}
