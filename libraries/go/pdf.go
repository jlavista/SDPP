package sdpp

import (
	"bytes"
	"compress/zlib"
	"errors"
	"io"
	"sort"
	"strconv"
)

// Strict PDF structure profile for the embedded PDF binding (port of pdf.py).

const (
	pdfMaxRevisions = 64
	pdfMaxEntries   = 1000000
	pdfMaxDepth     = 64
	pdfMaxInflate   = 64 * 1024 * 1024
	pdfIntCap       = int64(1) << 62
)

type profileError struct{ msg string }

func (e *profileError) Error() string { return e.msg }

func perr(msg string) error { return &profileError{msg} }

type pdfName string
type pdfString struct{}
type pdfRef struct{ num, gen int64 }

type pdfDict struct {
	keys []string
	m    map[string]any
}

func (d *pdfDict) get(k string) (any, bool) {
	v, ok := d.m[k]
	return v, ok
}

func (d *pdfDict) has(k string) bool { _, ok := d.m[k]; return ok }

func isWS(c byte) bool {
	return c == 0 || c == '\t' || c == '\n' || c == 0x0c || c == '\r' || c == ' '
}

func isDelim(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func satInt(digits []byte) int64 {
	var v int64
	for _, c := range digits {
		v = v*10 + int64(c-'0')
		if v >= pdfIntCap {
			return pdfIntCap
		}
	}
	return v
}

func satAdd(a, b int64) int64 {
	if a+b >= pdfIntCap || a+b < 0 {
		return pdfIntCap
	}
	return a + b
}

// pyInt mirrors isinstance(v, int) (bool included).
func pyInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

// pyEq mirrors Python v == n for an int n.
func pyEq(v any, n int64) bool {
	if i, ok := pyInt(v); ok {
		return i == n
	}
	if f, ok := v.(float64); ok {
		return f == float64(n)
	}
	return false
}

func isName(v any, name string) bool {
	n, ok := v.(pdfName)
	return ok && string(n) == name
}

type pdfParser struct {
	d   []byte
	end int
}

func (p *pdfParser) skip(pos int) int {
	d, end := p.d, p.end
	for pos < end {
		c := d[pos]
		if isWS(c) {
			pos++
		} else if c == '%' {
			i := bytes.IndexAny(d[pos:end], "\r\n")
			if i < 0 {
				pos = end
			} else {
				pos += i
			}
		} else {
			break
		}
	}
	return pos
}

func startsAt(d []byte, pos int, s string) bool {
	return pos >= 0 && pos <= len(d) && bytes.HasPrefix(d[pos:], []byte(s))
}

func isHexWS(c byte) bool {
	return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || isWS(c)
}

func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

func isHex(c byte) bool { return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

func (p *pdfParser) value(pos, depth int) (any, int, error) {
	if depth > pdfMaxDepth {
		return nil, 0, perr("PDF objects nested too deeply")
	}
	d, end := p.d, p.end
	pos = p.skip(pos)
	if pos >= end {
		return nil, 0, perr("Unexpected end of PDF object")
	}
	if startsAt(d, pos, "<<") {
		out := &pdfDict{m: map[string]any{}}
		pos += 2
		for {
			pos = p.skip(pos)
			if startsAt(d, pos, ">>") {
				return out, pos + 2, nil
			}
			key, np, err := p.value(pos, depth+1)
			if err != nil {
				return nil, 0, err
			}
			name, ok := key.(pdfName)
			if !ok {
				return nil, 0, perr("PDF dictionary key is not a name")
			}
			val, np2, err := p.value(np, depth+1)
			if err != nil {
				return nil, 0, err
			}
			if _, exists := out.m[string(name)]; exists {
				return nil, 0, perr("Duplicate PDF dictionary key")
			}
			out.keys = append(out.keys, string(name))
			out.m[string(name)] = val
			pos = np2
		}
	}
	c := d[pos]
	switch c {
	case '[':
		items := []any{}
		pos++
		for {
			pos = p.skip(pos)
			if pos < end && d[pos] == ']' {
				return items, pos + 1, nil
			}
			item, np, err := p.value(pos, depth+1)
			if err != nil {
				return nil, 0, err
			}
			items = append(items, item)
			pos = np
		}
	case '<':
		i := bytes.IndexByte(sl(d, pos+1, end), '>')
		if i < 0 {
			return nil, 0, perr("Malformed PDF hex string")
		}
		closeAt := pos + 1 + i
		for _, ch := range d[pos+1 : closeAt] {
			if !isHexWS(ch) {
				return nil, 0, perr("Malformed PDF hex string")
			}
		}
		return pdfString{}, closeAt + 1, nil
	case '(':
		level := 1
		pos++
		for pos < end && level != 0 {
			ch := d[pos]
			if ch == '\\' {
				pos += 2
			} else {
				pos++
			}
			if ch == '(' {
				level++
			} else if ch == ')' {
				level--
			}
		}
		if level != 0 {
			return nil, 0, perr("Unterminated PDF string")
		}
		return pdfString{}, pos, nil
	case '/':
		stop := pos + 1
		for stop < end && !isWS(d[stop]) && !isDelim(d[stop]) {
			stop++
		}
		raw := d[pos+1 : stop]
		name := make([]byte, 0, len(raw))
		for i := 0; i < len(raw); i++ {
			if raw[i] == '#' && i+2 < len(raw) && isHex(raw[i+1]) && isHex(raw[i+2]) {
				name = append(name, hexVal(raw[i+1])<<4|hexVal(raw[i+2]))
				i += 2
				continue
			}
			name = append(name, raw[i])
		}
		return pdfName(name), stop, nil
	}
	if text, after, ok := matchNumber(d, pos, end); ok {
		allDigits := true
		for _, ch := range text {
			allDigits = allDigits && isDigit(ch)
		}
		if allDigits {
			if gen, rend, ok := matchRef(d, after, end); ok {
				return pdfRef{satInt(text), gen}, rend, nil
			}
			return satInt(text), after, nil
		}
		f, _ := strconv.ParseFloat(string(text), 64)
		return f, after, nil
	}
	for _, w := range []struct {
		word string
		val  any
	}{{"true", true}, {"false", false}, {"null", nil}} {
		if startsAt(d, pos, w.word) {
			return w.val, pos + len(w.word), nil
		}
	}
	return nil, 0, perr("Unexpected token in PDF object")
}

// matchNumber matches [+-]?(?:\d+(?:\.\d*)?|\.\d+) at pos (bounded by end).
func matchNumber(d []byte, pos, end int) ([]byte, int, bool) {
	i := pos
	if i < end && (d[i] == '+' || d[i] == '-') {
		i++
	}
	j := i
	for j < end && isDigit(d[j]) {
		j++
	}
	if j > i {
		if j < end && d[j] == '.' {
			j++
			for j < end && isDigit(d[j]) {
				j++
			}
		}
		return d[pos:j], j, true
	}
	if j < end && d[j] == '.' {
		k := j + 1
		for k < end && isDigit(d[k]) {
			k++
		}
		if k > j+1 {
			return d[pos:k], k, true
		}
	}
	return nil, 0, false
}

func isRefFollow(c byte) bool { return isWS(c) || isDelim(c) }

// matchRef matches [ws]+(\d+)[ws]+R(?=[ws delim]|$) at pos (bounded by end).
func matchRef(d []byte, pos, end int) (int64, int, bool) {
	i := pos
	for i < end && isWS(d[i]) {
		i++
	}
	if i == pos {
		return 0, 0, false
	}
	j := i
	for j < end && isDigit(d[j]) {
		j++
	}
	if j == i {
		return 0, 0, false
	}
	k := j
	for k < end && isWS(d[k]) {
		k++
	}
	if k == j || k >= end || d[k] != 'R' {
		return 0, 0, false
	}
	k++
	if k < end && !isRefFollow(d[k]) {
		return 0, 0, false
	}
	return satInt(d[i:j]), k, true
}

// matchObjHeader matches (\d{1,10})[ws]+(\d{1,5})[ws]+obj(?=[ws delim]) at pos (bounded by end).
func matchObjHeader(d []byte, pos, end int) (int64, int64, int, bool) {
	digits := func(i, max int) (int, bool) {
		j := i
		for j < end && isDigit(d[j]) {
			j++
		}
		return j, j > i && j-i <= max
	}
	ws := func(i int) (int, bool) {
		j := i
		for j < end && isWS(d[j]) {
			j++
		}
		return j, j > i
	}
	a, ok := digits(pos, 10)
	if !ok {
		return 0, 0, 0, false
	}
	b, ok := ws(a)
	if !ok {
		return 0, 0, 0, false
	}
	c, ok := digits(b, 5)
	if !ok {
		return 0, 0, 0, false
	}
	e, ok := ws(c)
	if !ok {
		return 0, 0, 0, false
	}
	if e+3 >= end || string(d[e:e+3]) != "obj" || !isRefFollow(d[e+3]) {
		return 0, 0, 0, false
	}
	return satInt(d[pos:a]), satInt(d[b:c]), e + 3, true
}

func pdfInflate(data []byte, parms any) ([]byte, error) {
	var out []byte
	r, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		// Python's decompressobj returns no output, not an error, for a truncated header.
		if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, perr("Corrupt FlateDecode stream")
		}
		out = []byte{}
	} else {
		out, err = io.ReadAll(io.LimitReader(r, pdfMaxInflate+1))
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, perr("Corrupt FlateDecode stream")
		}
	}
	if len(out) > pdfMaxInflate {
		return nil, perr("Cross-reference stream too large")
	}
	dict, ok := parms.(*pdfDict)
	if !ok {
		return out, nil
	}
	predictor, has := dict.get("Predictor")
	if !has {
		predictor = int64(1)
	}
	if pyEq(predictor, 1) {
		return out, nil
	}
	if pi, ok := pyInt(predictor); !ok || pi < 10 || pi > 15 {
		return nil, perr("Unsupported cross-reference stream predictor")
	}
	colors, has := dict.get("Colors")
	if !has {
		colors = int64(1)
	}
	bpc, has := dict.get("BitsPerComponent")
	if !has {
		bpc = int64(8)
	}
	if !pyEq(colors, 1) || !pyEq(bpc, 8) {
		return nil, perr("Unsupported cross-reference stream predictor parameters")
	}
	colV, has := dict.get("Columns")
	if !has {
		colV = int64(1)
	}
	columns64, ok := pyInt(colV)
	if !ok || columns64 < 1 || columns64 > pdfMaxInflate || int64(len(out))/(columns64+1) > pdfMaxEntries || int64(len(out))%(columns64+1) != 0 {
		return nil, perr("Malformed predicted cross-reference stream")
	}
	if len(out) == 0 {
		return []byte{}, nil
	}
	columns := int(columns64)
	rows := make([]byte, 0, len(out))
	prev := make([]byte, columns)
	for i := 0; i < len(out); i += columns + 1 {
		kind := out[i]
		row := append([]byte(nil), out[i+1:i+1+columns]...)
		for x := 0; x < columns; x++ {
			var left, upLeft int
			if x > 0 {
				left, upLeft = int(row[x-1]), int(prev[x-1])
			}
			up := int(prev[x])
			switch kind {
			case 0:
			case 1:
				row[x] = byte(int(row[x]) + left)
			case 2:
				row[x] = byte(int(row[x]) + up)
			case 3:
				row[x] = byte(int(row[x]) + (left+up)>>1)
			case 4:
				pp := left + up - upLeft
				pa, pb, pc := abs(pp-left), abs(pp-up), abs(pp-upLeft)
				pred := upLeft
				if pa <= pb && pa <= pc {
					pred = left
				} else if pb <= pc {
					pred = up
				}
				row[x] = byte(int(row[x]) + pred)
			default:
				return nil, perr("Malformed PNG predictor row")
			}
		}
		rows = append(rows, row...)
		prev = row
	}
	return rows, nil
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

type xrefEntry struct{ kind, a, b int64 }

type entryMap struct {
	keys []int64
	m    map[int64]xrefEntry
}

func newEntryMap() *entryMap { return &entryMap{m: map[int64]xrefEntry{}} }

func (e *entryMap) set(k int64, v xrefEntry) {
	if _, ok := e.m[k]; !ok {
		e.keys = append(e.keys, k)
	}
	e.m[k] = v
}

type pdfObj struct {
	num, gen  int64
	end       int
	val       any
	stream    [2]int
	hasStream bool
}

type pdfWalker struct {
	d       []byte
	anchor  int
	p       *pdfParser
	objects map[int64]*pdfObj
	order   []int64
}

func (w *pdfWalker) objectAt(off int64, num, gen *int64, view *entryMap, resolveLength bool) (*pdfObj, error) {
	if o, ok := w.objects[off]; ok {
		if (num != nil && o.num != *num) || (gen != nil && o.gen != *gen) {
			return nil, perr("Cross-reference offset points to a different object")
		}
		return o, nil
	}
	d := w.d
	if !(off > 0 && off < int64(w.anchor)) {
		return nil, perr("Cross-reference offset outside the PDF or not at an object boundary")
	}
	pos := int(off)
	for pos < w.anchor && isWS(d[pos]) {
		pos++
	}
	if pos >= w.anchor || !isWS(d[pos-1]) {
		return nil, perr("Cross-reference offset outside the PDF or not at an object boundary")
	}
	n, g, mend, ok := matchObjHeader(d, pos, w.anchor)
	if !ok || (num != nil && n != *num) || (gen != nil && g != *gen) {
		return nil, perr("Cross-reference offset does not point to the expected object")
	}
	val, pos, err := w.p.value(mend, 0)
	if err != nil {
		return nil, err
	}
	pos = w.p.skip(pos)
	obj := &pdfObj{num: n, gen: g, val: val}
	if startsAt(d, pos, "stream") {
		dict, ok := val.(*pdfDict)
		if !ok {
			return nil, perr("PDF stream without a dictionary")
		}
		eolEnd := -1
		if s := pos + 6; s < w.anchor {
			if d[s] == '\r' && s+1 < w.anchor && d[s+1] == '\n' {
				eolEnd = s + 2
			} else if d[s] == '\n' {
				eolEnd = s + 1
			}
		}
		if eolEnd < 0 {
			return nil, perr("Malformed PDF stream keyword")
		}
		length, _ := dict.get("Length")
		if ref, isRef := length.(pdfRef); isRef && resolveLength {
			entry, ok := view.m[ref.num]
			if !ok || entry.kind != 1 {
				return nil, perr("PDF stream /Length refers to a missing object")
			}
			rn, rg := ref.num, entry.b
			lo, err := w.objectAt(entry.a, &rn, &rg, view, false)
			if err != nil {
				return nil, err
			}
			length = lo.val
		}
		l, ok := length.(int64)
		if !ok || l < 0 {
			return nil, perr("PDF stream /Length must be a non-negative integer")
		}
		if l > int64(w.anchor-eolEnd) {
			return nil, perr("PDF stream extends past the end of the file")
		}
		pos = eolEnd + int(l)
		obj.stream, obj.hasStream = [2]int{eolEnd, pos}, true
		for pos < w.anchor && isWS(d[pos]) {
			pos++
		}
		if !startsAt(d, pos, "endstream") {
			return nil, perr("PDF stream /Length does not end at endstream")
		}
		pos = w.p.skip(pos + 9)
	}
	if !startsAt(d, pos, "endobj") {
		return nil, perr("PDF object does not end with endobj")
	}
	obj.end = pos + 6
	w.objects[off] = obj
	w.order = append(w.order, off)
	return obj, nil
}

// matchSubsection matches (\d{1,10}) +(\d{1,10})[ \t]*(?:\r\n|\n|\r) at pos.
func matchSubsection(d []byte, pos, end int) (int64, int64, int, bool) {
	digits := func(i int) (int, bool) {
		j := i
		for j < end && isDigit(d[j]) {
			j++
		}
		return j, j > i && j-i <= 10
	}
	a, ok := digits(pos)
	if !ok {
		return 0, 0, 0, false
	}
	b := a
	for b < end && d[b] == ' ' {
		b++
	}
	if b == a {
		return 0, 0, 0, false
	}
	c, ok := digits(b)
	if !ok {
		return 0, 0, 0, false
	}
	e := c
	for e < end && (d[e] == ' ' || d[e] == '\t') {
		e++
	}
	switch {
	case e+1 < end && d[e] == '\r' && d[e+1] == '\n':
		e += 2
	case e < end && (d[e] == '\n' || d[e] == '\r'):
		e++
	default:
		return 0, 0, 0, false
	}
	return satInt(d[pos:a]), satInt(d[b:c]), e, true
}

func matchEntry(d []byte, pos int) (int64, int64, byte, bool) {
	if pos+20 > len(d) {
		return 0, 0, 0, false
	}
	e := d[pos : pos+20]
	for i := 0; i < 10; i++ {
		if !isDigit(e[i]) {
			return 0, 0, 0, false
		}
	}
	if e[10] != ' ' {
		return 0, 0, 0, false
	}
	for i := 11; i < 16; i++ {
		if !isDigit(e[i]) {
			return 0, 0, 0, false
		}
	}
	if e[16] != ' ' || (e[17] != 'n' && e[17] != 'f') {
		return 0, 0, 0, false
	}
	tail := string(e[18:20])
	if tail != " \r" && tail != " \n" && tail != "\r\n" {
		return 0, 0, 0, false
	}
	return satInt(e[0:10]), satInt(e[11:16]), e[17], true
}

func (w *pdfWalker) table(off int) (*entryMap, *pdfDict, int, error) {
	d := w.d
	pos := off + 4
	entries := newEntryMap()
	if pos >= len(d) || !isWS(d[pos]) {
		return nil, nil, 0, perr("Malformed xref keyword")
	}
	for pos < w.anchor && isWS(d[pos]) {
		pos++
	}
	for {
		first, count, np, ok := matchSubsection(d, pos, w.anchor)
		if !ok {
			break
		}
		pos = np
		if int64(len(entries.keys))+count > pdfMaxEntries || int64(pos)+20*count > int64(w.anchor) {
			return nil, nil, 0, perr("Cross-reference table too large")
		}
		for i := int64(0); i < count; i++ {
			a, b, kind, ok := matchEntry(d[:w.anchor], pos)
			num := satAdd(first, i)
			if _, dup := entries.m[num]; !ok || dup {
				return nil, nil, 0, perr("Malformed cross-reference entry")
			}
			if kind == 'n' {
				entries.set(num, xrefEntry{1, a, b})
			} else {
				entries.set(num, xrefEntry{0, 0, 0})
			}
			pos += 20
		}
	}
	for pos < w.anchor && isWS(d[pos]) {
		pos++
	}
	if !startsAt(d, pos, "trailer") {
		return nil, nil, 0, perr("Cross-reference table must be followed by a trailer")
	}
	trailer, pos, err := w.p.value(pos+7, 0)
	if err != nil {
		return nil, nil, 0, err
	}
	td, ok := trailer.(*pdfDict)
	if !ok {
		return nil, nil, 0, perr("PDF trailer is not a dictionary")
	}
	return entries, td, pos, nil
}

func (w *pdfWalker) stream(off int) (*entryMap, *pdfDict, int, error) {
	pos := off
	for pos < w.anchor && isWS(w.d[pos]) {
		pos++
	}
	if _, _, _, ok := matchObjHeader(w.d, pos, w.anchor); !ok {
		return nil, nil, 0, perr("startxref does not point to a cross-reference section")
	}
	obj, err := w.objectAt(int64(off), nil, nil, newEntryMap(), false)
	if err != nil {
		return nil, nil, 0, err
	}
	val, isDict := obj.val.(*pdfDict)
	if isDict {
		t, _ := val.get("Type")
		isDict = isName(t, "XRef")
	}
	if !obj.hasStream || !isDict {
		return nil, nil, 0, perr("startxref does not point to a cross-reference stream")
	}
	data := w.d[obj.stream[0]:obj.stream[1]]
	filt, hasFilt := val.get("Filter")
	if l, ok := filt.([]any); ok && len(l) == 1 {
		filt = l[0]
	}
	parms, _ := val.get("DecodeParms")
	if l, ok := parms.([]any); ok && len(l) == 1 {
		parms = l[0]
	}
	if isName(filt, "FlateDecode") {
		data, err = pdfInflate(data, parms)
		if err != nil {
			return nil, nil, 0, err
		}
	} else if hasFilt && filt != nil {
		return nil, nil, 0, perr("Unsupported cross-reference stream filter")
	}
	wv, _ := val.get("W")
	sv, _ := val.get("Size")
	widthsL, ok := wv.([]any)
	size, sizeOK := pyInt(sv)
	var widths [3]int64
	good := ok && len(widthsL) == 3 && sizeOK
	if good {
		for i, x := range widthsL {
			v, isInt := pyInt(x)
			if !isInt || v < 0 || v > 8 {
				good = false
				break
			}
			widths[i] = v
		}
	}
	if !good {
		return nil, nil, 0, perr("Malformed cross-reference stream /W or /Size")
	}
	iv, has := val.get("Index")
	var index []int64
	if !has {
		index = []int64{0, size}
	} else {
		l, ok := iv.([]any)
		good := ok && len(l)%2 == 0
		if good {
			for _, x := range l {
				v, isInt := pyInt(x)
				if !isInt || v < 0 {
					good = false
					break
				}
				index = append(index, v)
			}
		}
		if !good {
			return nil, nil, 0, perr("Malformed cross-reference stream /Index")
		}
	}
	row := widths[0] + widths[1] + widths[2]
	var total int64
	for i := 1; i < len(index); i += 2 {
		total = satAdd(total, index[i])
	}
	if row == 0 || total > pdfMaxEntries || int64(len(data)) != row*total {
		return nil, nil, 0, perr("Cross-reference stream length does not match /W and /Index")
	}
	entries := newEntryMap()
	at := 0
	field := func(width, def int64) int64 {
		if width == 0 {
			return def
		}
		var v uint64
		for _, c := range data[at : at+int(width)] {
			v = v<<8 | uint64(c)
		}
		at += int(width)
		if v >= uint64(pdfIntCap) {
			return pdfIntCap
		}
		return int64(v)
	}
	for i := 0; i+1 < len(index); i += 2 {
		first, count := index[i], index[i+1]
		for k := int64(0); k < count; k++ {
			num := satAdd(first, k)
			kind, a, b := field(widths[0], 1), field(widths[1], 0), field(widths[2], 0)
			if _, dup := entries.m[num]; dup || kind < 0 || kind > 2 {
				return nil, nil, 0, perr("Malformed cross-reference stream entry")
			}
			entries.set(num, xrefEntry{kind, a, b})
		}
	}
	return entries, val, obj.end, nil
}

type pdfSection struct {
	at, end int
	entries *entryMap
	trailer *pdfDict
}

func (w *pdfWalker) run(start uint64) error {
	var sections []pdfSection
	at := int64(pdfIntCap)
	if start < uint64(pdfIntCap) {
		at = int64(start)
	}
	seen := map[int64]bool{}
	for {
		if seen[at] || len(sections) >= pdfMaxRevisions || !(at > 0 && at < int64(w.anchor)) {
			return perr("Invalid or looping /Prev cross-reference chain")
		}
		seen[at] = true
		var entries *entryMap
		var trailer *pdfDict
		var end int
		var err error
		if startsAt(w.d, int(at), "xref") {
			entries, trailer, end, err = w.table(int(at))
		} else {
			entries, trailer, end, err = w.stream(int(at))
		}
		if err != nil {
			return err
		}
		if trailer.has("XRefStm") {
			return perr("Hybrid-reference PDFs are not supported")
		}
		if trailer.has("Encrypt") {
			return perr("Encrypted PDFs are not supported")
		}
		sv, _ := trailer.get("Size")
		size, ok := pyInt(sv)
		if !ok {
			return perr("Cross-reference entries exceed the trailer /Size")
		}
		for _, num := range entries.keys {
			if num >= size {
				return perr("Cross-reference entries exceed the trailer /Size")
			}
		}
		sections = append(sections, pdfSection{int(at), end, entries, trailer})
		prev, _ := trailer.get("Prev")
		if prev == nil {
			break
		}
		pv, ok := pyInt(prev)
		if !ok {
			return perr("Malformed /Prev")
		}
		at = pv
	}
	intervals := map[int64]int{}
	for _, s := range sections {
		intervals[int64(s.at)] = s.end
	}
	view := newEntryMap()
	for i := len(sections) - 1; i >= 0; i-- {
		entries := sections[i].entries
		merged := newEntryMap()
		for _, k := range view.keys {
			merged.set(k, view.m[k])
		}
		for _, k := range entries.keys {
			merged.set(k, entries.m[k])
		}
		view = merged
		for _, num := range entries.keys {
			e := entries.m[num]
			if e.kind == 1 && num != 0 {
				n, g := num, e.b
				obj, err := w.objectAt(e.a, &n, &g, view, true)
				if err != nil {
					return err
				}
				if prior, ok := intervals[e.a]; ok {
					if prior != obj.end {
						return perr("Overlapping PDF structures")
					}
				} else {
					intervals[e.a] = obj.end
				}
			}
		}
	}
	objStms := map[int64][]int64{}
	for _, off := range w.order {
		obj := w.objects[off]
		if dict, ok := obj.val.(*pdfDict); ok {
			if t, _ := dict.get("Type"); isName(t, "ObjStm") {
				nums, err := w.inspectObjStm(obj)
				if err != nil {
					return err
				}
				objStms[off] = nums
			}
		}
	}
	for _, num := range view.keys {
		e := view.m[num]
		if e.kind == 2 {
			holder, ok := view.m[e.a]
			if !ok || holder.kind != 1 {
				return perr("Compressed object refers to a missing object stream")
			}
			nums, ok := objStms[holder.a]
			if !ok {
				return perr("Compressed object refers to a non-object-stream")
			}
			if e.b < 0 || e.b >= int64(len(nums)) || nums[e.b] != num {
				return perr("Compressed object index does not match object stream")
			}
		}
	}
	rootV, _ := sections[0].trailer.get("Root")
	root, ok := rootV.(pdfRef)
	if !ok {
		return perr("PDF /Root is missing or not in use")
	}
	if e, ok := view.m[root.num]; !ok || e.kind == 0 {
		return perr("PDF /Root is missing or not in use")
	}
	for _, off := range w.order {
		if err := rejectFeatures(w.objects[off].val, 0); err != nil {
			return err
		}
	}
	type iv struct {
		start int64
		end   int
	}
	var ivs []iv
	for s, e := range intervals {
		ivs = append(ivs, iv{s, e})
	}
	sort.Slice(ivs, func(i, j int) bool { return ivs[i].start < ivs[j].start })
	pos := 0
	for _, x := range ivs {
		if x.start < int64(pos) || !gapOK(w.d, pos, int(x.start)) {
			return perr("PDF contains overlapping or unreferenced data")
		}
		pos = x.end
	}
	if !gapOK(w.d, pos, w.anchor) {
		return perr("PDF contains unreferenced data after the last revision")
	}
	return nil
}

func (w *pdfWalker) inspectObjStm(obj *pdfObj) ([]int64, error) {
	dict, ok := obj.val.(*pdfDict)
	if !ok || !obj.hasStream {
		return nil, perr("PDF object stream must be a stream with a dictionary")
	}
	if dict.has("Extends") {
		return nil, perr("Chained PDF object streams (/Extends) are not supported")
	}
	data := w.d[obj.stream[0]:obj.stream[1]]
	filt, hasFilt := dict.get("Filter")
	if l, ok := filt.([]any); ok && len(l) == 1 {
		filt = l[0]
	}
	parms, _ := dict.get("DecodeParms")
	if l, ok := parms.([]any); ok && len(l) == 1 {
		parms = l[0]
	}
	var err error
	if isName(filt, "FlateDecode") {
		data, err = pdfInflate(data, parms)
		if err != nil {
			return nil, err
		}
	} else if hasFilt && filt != nil {
		return nil, perr("Unsupported PDF object stream filter")
	} else if len(data) > pdfMaxInflate {
		return nil, perr("PDF object stream exceeds the size limit")
	}
	nv, _ := dict.get("N")
	fv, _ := dict.get("First")
	n, nOK := pyInt(nv)
	first, fOK := pyInt(fv)
	if !nOK || !fOK || n < 0 || n > pdfMaxEntries || first < 0 || first > int64(len(data)) {
		return nil, perr("Malformed PDF object stream /N or /First")
	}
	hp := &pdfParser{d: data, end: int(first)}
	pos := 0
	nums := make([]int64, 0, n)
	offs := make([]int64, 0, n)
	for i := int64(0); i < n; i++ {
		numV, p1, err := hp.value(pos, 0)
		if err != nil {
			return nil, perr("Malformed PDF object stream header")
		}
		offV, p2, err := hp.value(p1, 0)
		if err != nil {
			return nil, perr("Malformed PDF object stream header")
		}
		num, ok1 := pyInt(numV)
		rel, ok2 := pyInt(offV)
		if !ok1 || !ok2 || num <= 0 || rel < 0 || first+rel >= int64(len(data)) {
			return nil, perr("Malformed PDF object stream header")
		}
		if len(offs) > 0 && rel < offs[len(offs)-1] {
			return nil, perr("PDF object stream offsets must be non-decreasing")
		}
		nums = append(nums, num)
		offs = append(offs, rel)
		pos = p2
	}
	if hp.skip(pos) != int(first) {
		return nil, perr("Malformed PDF object stream header")
	}
	bp := &pdfParser{d: data, end: len(data)}
	prevEnd := int(first)
	for i := int64(0); i < n; i++ {
		start := int(first + offs[i])
		if start < prevEnd || !gapOK(data, prevEnd, start) {
			return nil, perr("Overlapping or unreferenced data in PDF object stream")
		}
		val, endPos, err := bp.value(start, 0)
		if err != nil {
			return nil, err
		}
		if err := rejectFeatures(val, 0); err != nil {
			return nil, err
		}
		prevEnd = endPos
	}
	if !gapOK(data, prevEnd, len(data)) {
		return nil, perr("Trailing unreferenced data in PDF object stream")
	}
	return nums, nil
}

func rejectFeatures(val any, depth int) error {
	if depth > pdfMaxDepth {
		return nil
	}
	switch v := val.(type) {
	case *pdfDict:
		if v.has("Linearized") {
			return perr("Linearized PDFs are not supported")
		}
		if v.has("Encrypt") {
			return perr("Encrypted PDFs are not supported")
		}
		t, _ := v.get("Type")
		if v.has("ByteRange") || isName(t, "Sig") || isName(t, "DocTimeStamp") {
			return perr("PDFs with existing digital signatures are not supported")
		}
		for _, k := range v.keys {
			if err := rejectFeatures(v.m[k], depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := rejectFeatures(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func gapOK(d []byte, pos, end int) bool {
	for pos < end {
		c := d[pos]
		switch {
		case isWS(c):
			pos++
		case c == '%':
			i := bytes.IndexAny(d[pos:end], "\r\n")
			if i < 0 {
				pos = end
			} else {
				pos += i
			}
		case startsAt(d, pos, "startxref"):
			j := pos + 9
			k := j
			for k < end && isWS(d[k]) {
				k++
			}
			if k == j {
				return false
			}
			m := k
			for m < end && m-k < 20 && isDigit(d[m]) {
				m++
			}
			if m == k {
				return false
			}
			pos = m
		default:
			return false
		}
	}
	return true
}

// checkPDFProfile returns a *profileError unless content satisfies the strict structure profile.
func checkPDFProfile(content []byte, anchor int, start uint64) error {
	w := &pdfWalker{d: content, anchor: anchor, p: &pdfParser{content, anchor}, objects: map[int64]*pdfObj{}}
	return w.run(start)
}
