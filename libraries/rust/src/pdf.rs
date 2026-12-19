//! Strict PDF structure profile for the embedded SDPP PDF binding
//! (a port of `python/sdpp/pdf.py`).

use indexmap::IndexMap;
use std::collections::{BTreeMap, HashSet};

const WS: &[u8] = b"\x00\t\n\x0c\r ";
const DELIM: &[u8] = b"()<>[]{}/%";
const MAX_REVISIONS: usize = 64;
const MAX_ENTRIES: i128 = 1_000_000;
const MAX_DEPTH: usize = 64;
const MAX_INFLATE: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileError(pub String);

type R<T> = Result<T, ProfileError>;

fn fail<T>(msg: &str) -> R<T> {
    Err(ProfileError(msg.to_string()))
}

fn is_ws(c: u8) -> bool {
    WS.contains(&c)
}

fn is_delim(c: u8) -> bool {
    DELIM.contains(&c)
}

fn starts_with(d: &[u8], pos: usize, pat: &[u8]) -> bool {
    d.get(pos..).is_some_and(|s| s.starts_with(pat))
}

#[derive(Debug, Clone)]
enum Value {
    Dict(IndexMap<Vec<u8>, Value>),
    Array(Vec<Value>),
    Str,
    Name(Vec<u8>),
    Int(i128),
    Float(f64),
    Bool(bool),
    Null,
    #[allow(dead_code)]
    Ref(i128, i128),
}

impl Value {
    /// Python `isinstance(v, int)` (bools included).
    fn as_int(&self) -> Option<i128> {
        match self {
            Value::Int(i) => Some(*i),
            Value::Bool(b) => Some(*b as i128),
            _ => None,
        }
    }

    /// Python `v == k` for an integer `k`.
    fn eq_int(&self, k: i128) -> bool {
        match self {
            Value::Float(f) => *f == k as f64,
            _ => self.as_int() == Some(k),
        }
    }

    fn is_name(&self, name: &[u8]) -> bool {
        matches!(self, Value::Name(n) if n == name)
    }

    fn dict(&self) -> Option<&IndexMap<Vec<u8>, Value>> {
        match self {
            Value::Dict(d) => Some(d),
            _ => None,
        }
    }
}

/// Python `dict.get(key)`: missing and null both map to `None`.
fn get<'a>(d: &'a IndexMap<Vec<u8>, Value>, key: &[u8]) -> Option<&'a Value> {
    match d.get(key) {
        None | Some(Value::Null) => None,
        Some(v) => Some(v),
    }
}

fn parse_digits(s: &[u8]) -> i128 {
    let mut v: i128 = 0;
    for &c in s {
        v = v.saturating_mul(10).saturating_add((c - b'0') as i128);
    }
    v
}

fn digit_run(d: &[u8], pos: usize, end: usize) -> usize {
    let mut i = pos;
    while i < end && d[i].is_ascii_digit() {
        i += 1;
    }
    i - pos
}

fn ws_run(d: &[u8], pos: usize, end: usize) -> usize {
    let mut i = pos;
    while i < end && is_ws(d[i]) {
        i += 1;
    }
    i - pos
}

/// `(\d{1,10})WS+(\d{1,5})WS+obj(?=WS|DELIM)` anchored at `pos`, bounded by `end`.
fn obj_header(d: &[u8], pos: usize, end: usize) -> Option<(i128, i128, usize)> {
    let l1 = digit_run(d, pos, end);
    if l1 == 0 || l1 > 10 {
        return None;
    }
    let mut p = pos + l1;
    let w1 = ws_run(d, p, end);
    if w1 == 0 {
        return None;
    }
    p += w1;
    let l2 = digit_run(d, p, end);
    if l2 == 0 || l2 > 5 {
        return None;
    }
    let g = p;
    p += l2;
    let w2 = ws_run(d, p, end);
    if w2 == 0 {
        return None;
    }
    p += w2;
    if p + 3 > end || &d[p..p + 3] != b"obj" {
        return None;
    }
    p += 3;
    if p >= end || !(is_ws(d[p]) || is_delim(d[p])) {
        return None;
    }
    Some((parse_digits(&d[pos..pos + l1]), parse_digits(&d[g..g + l2]), p))
}

fn find_eol(d: &[u8], pos: usize, end: usize) -> usize {
    (pos..end).find(|&i| d[i] == b'\r' || d[i] == b'\n').unwrap_or(end)
}

struct Parser<'a> {
    d: &'a [u8],
    end: usize,
}

impl Parser<'_> {
    fn skip(&self, mut pos: usize) -> usize {
        while pos < self.end {
            let c = self.d[pos];
            if is_ws(c) {
                pos += 1;
            } else if c == b'%' {
                pos = find_eol(self.d, pos, self.end);
            } else {
                break;
            }
        }
        pos
    }

    fn value(&self, pos: usize, depth: usize) -> R<(Value, usize)> {
        if depth > MAX_DEPTH {
            return fail("PDF objects nested too deeply");
        }
        let (d, end) = (self.d, self.end);
        let mut pos = self.skip(pos);
        if pos >= end {
            return fail("Unexpected end of PDF object");
        }
        if starts_with(d, pos, b"<<") {
            let mut out = IndexMap::new();
            pos += 2;
            loop {
                pos = self.skip(pos);
                if starts_with(d, pos, b">>") {
                    return Ok((Value::Dict(out), pos + 2));
                }
                let (key, p) = self.value(pos, depth + 1)?;
                let Value::Name(key) = key else {
                    return fail("PDF dictionary key is not a name");
                };
                let (val, p) = self.value(p, depth + 1)?;
                if out.contains_key(&key) {
                    return fail("Duplicate key in PDF dictionary");
                }
                out.insert(key, val);
                pos = p;
            }
        }
        let c = d[pos];
        if c == b'[' {
            let mut items = vec![];
            pos += 1;
            loop {
                pos = self.skip(pos);
                if pos < end && d[pos] == b']' {
                    return Ok((Value::Array(items), pos + 1));
                }
                let (item, p) = self.value(pos, depth + 1)?;
                items.push(item);
                pos = p;
            }
        }
        if c == b'<' {
            let close = (pos + 1..end).find(|&i| d[i] == b'>');
            match close {
                Some(close) if d[pos + 1..close].iter().all(|&b| b.is_ascii_hexdigit() || is_ws(b)) => {
                    return Ok((Value::Str, close + 1));
                }
                _ => return fail("Malformed PDF hex string"),
            }
        }
        if c == b'(' {
            let mut level = 1i64;
            pos += 1;
            while pos < end && level != 0 {
                let ch = d[pos];
                pos += if ch == b'\\' { 2 } else { 1 };
                level += match ch {
                    b'(' => 1,
                    b')' => -1,
                    _ => 0,
                };
            }
            if level != 0 {
                return fail("Unterminated PDF string");
            }
            return Ok((Value::Str, pos));
        }
        if c == b'/' {
            let mut stop = pos + 1;
            while stop < end && !is_ws(d[stop]) && !is_delim(d[stop]) {
                stop += 1;
            }
            let raw = &d[pos + 1..stop];
            let mut name = Vec::with_capacity(raw.len());
            let mut i = 0;
            while i < raw.len() {
                if raw[i] == b'#' && i + 3 <= raw.len() && raw[i + 1].is_ascii_hexdigit() && raw[i + 2].is_ascii_hexdigit() {
                    let hex = std::str::from_utf8(&raw[i + 1..i + 3]).expect("ascii");
                    name.push(u8::from_str_radix(hex, 16).expect("hex"));
                    i += 3;
                    continue;
                }
                name.push(raw[i]);
                i += 1;
            }
            return Ok((Value::Name(name), stop));
        }
        if let Some(after) = number(d, pos, end) {
            let text = &d[pos..after];
            if text.iter().all(u8::is_ascii_digit) {
                if let Some((gen, ref_end)) = ref_suffix(d, after, end) {
                    return Ok((Value::Ref(parse_digits(text), gen), ref_end));
                }
                return Ok((Value::Int(parse_digits(text)), after));
            }
            return Ok((Value::Float(parse_float(text)), after));
        }
        for (word, val) in [(&b"true"[..], Value::Bool(true)), (b"false", Value::Bool(false)), (b"null", Value::Null)] {
            if starts_with(d, pos, word) {
                return Ok((val, pos + word.len()));
            }
        }
        fail("Unexpected token in PDF object")
    }
}

/// `[+-]?(?:\d+(?:\.\d*)?|\.\d+)` anchored at `pos`; returns the match end.
fn number(d: &[u8], pos: usize, end: usize) -> Option<usize> {
    let mut p = pos;
    if p < end && (d[p] == b'+' || d[p] == b'-') {
        p += 1;
    }
    let n = digit_run(d, p, end);
    if n > 0 {
        p += n;
        if p < end && d[p] == b'.' {
            p += 1;
            p += digit_run(d, p, end);
        }
        return Some(p);
    }
    if p < end && d[p] == b'.' {
        let n = digit_run(d, p + 1, end);
        if n > 0 {
            return Some(p + 1 + n);
        }
    }
    None
}

fn parse_float(text: &[u8]) -> f64 {
    let mut s = String::from_utf8_lossy(text).into_owned();
    if s.ends_with('.') {
        s.push('0');
    }
    let (sign, rest) = match s.strip_prefix(['+', '-']) {
        Some(rest) => (&s[..1], rest.to_string()),
        None => ("", s.clone()),
    };
    let rest = if rest.starts_with('.') { format!("0{rest}") } else { rest };
    format!("{sign}{rest}").parse().unwrap_or(f64::NAN)
}

/// `WS+(\d+)WS+R(?=WS|DELIM|$)` anchored at `pos`, bounded by `end`.
fn ref_suffix(d: &[u8], pos: usize, end: usize) -> Option<(i128, usize)> {
    let mut p = pos;
    let w = ws_run(d, p, end);
    if w == 0 {
        return None;
    }
    p += w;
    let n = digit_run(d, p, end);
    if n == 0 {
        return None;
    }
    let gen = parse_digits(&d[p..p + n]);
    p += n;
    let w = ws_run(d, p, end);
    if w == 0 {
        return None;
    }
    p += w;
    if p >= end || d[p] != b'R' {
        return None;
    }
    p += 1;
    if p == end || is_ws(d[p]) || is_delim(d[p]) {
        return Some((gen, p));
    }
    None
}

fn inflate(data: &[u8], parms: Option<&Value>) -> R<Vec<u8>> {
    let mut z = flate2::Decompress::new(true);
    let mut out: Vec<u8> = Vec::with_capacity(data.len().saturating_mul(4).clamp(1024, MAX_INFLATE));
    let mut ended = false;
    loop {
        let before_in = z.total_in();
        let before_out = z.total_out();
        if out.len() == out.capacity() {
            let want = (out.capacity() * 2).min(MAX_INFLATE);
            if want <= out.len() {
                break;
            }
            out.reserve_exact(want - out.len());
        }
        let consumed = z.total_in() as usize;
        match z.decompress_vec(&data[consumed..], &mut out, flate2::FlushDecompress::None) {
            Ok(flate2::Status::StreamEnd) => {
                ended = true;
                break;
            }
            Ok(_) => {}
            Err(_) => return fail("Corrupt FlateDecode stream"),
        }
        if z.total_in() == before_in && z.total_out() == before_out && out.len() < out.capacity() {
            break;
        }
    }
    if !ended && out.len() >= MAX_INFLATE {
        return fail("Cross-reference stream too large");
    }
    let Some(Value::Dict(parms)) = parms else {
        return Ok(out);
    };
    let predictor = match parms.get(&b"Predictor"[..]) {
        None => return Ok(out),
        Some(p) => p,
    };
    if predictor.eq_int(1) {
        return Ok(out);
    }
    if !predictor.as_int().is_some_and(|p| (10..=15).contains(&p)) {
        return fail("Unsupported cross-reference stream predictor");
    }
    let colors_ok = parms.get(&b"Colors"[..]).map_or(true, |v| v.eq_int(1));
    let bpc_ok = parms.get(&b"BitsPerComponent"[..]).map_or(true, |v| v.eq_int(8));
    if !colors_ok || !bpc_ok {
        return fail("Unsupported cross-reference stream predictor parameters");
    }
    let columns = match parms.get(&b"Columns"[..]) {
        None => Some(1),
        Some(v) => v.as_int(),
    };
    let Some(columns) = columns.filter(|&c| (1..=MAX_INFLATE as i128).contains(&c)) else {
        return fail("Malformed predicted cross-reference stream");
    };
    if (out.len() as i128) / (columns + 1) > MAX_ENTRIES || (out.len() as i128) % (columns + 1) != 0 {
        return fail("Malformed predicted cross-reference stream");
    }
    if out.is_empty() {
        return Ok(out);
    }
    let columns = columns as usize;
    let mut rows = Vec::with_capacity(out.len());
    let mut prev = vec![0u8; columns];
    for chunk in out.chunks(columns + 1) {
        let kind = chunk[0];
        let mut row = chunk[1..].to_vec();
        for x in 0..columns {
            let left = if x > 0 { row[x - 1] as i32 } else { 0 };
            let up = prev[x] as i32;
            let up_left = if x > 0 { prev[x - 1] as i32 } else { 0 };
            let add = match kind {
                0 => 0,
                1 => left,
                2 => up,
                3 => (left + up) >> 1,
                4 => {
                    let p = left + up - up_left;
                    let (pa, pb, pc) = ((p - left).abs(), (p - up).abs(), (p - up_left).abs());
                    if pa <= pb && pa <= pc {
                        left
                    } else if pb <= pc {
                        up
                    } else {
                        up_left
                    }
                }
                _ => return fail("Malformed PNG predictor row"),
            };
            row[x] = ((row[x] as i32 + add) & 255) as u8;
        }
        rows.extend_from_slice(&row);
        prev = row;
    }
    Ok(rows)
}

type Entries = IndexMap<i128, (i128, i128, i128)>;

struct ObjInfo {
    num: i128,
    gen: i128,
    end: usize,
    val: Value,
    stream: Option<(usize, usize)>,
}

struct Walker<'a> {
    d: &'a [u8],
    anchor: usize,
    p: Parser<'a>,
    objects: IndexMap<usize, ObjInfo>,
}

impl<'a> Walker<'a> {
    fn object_at(
        &mut self,
        off: i128,
        num: Option<i128>,
        gen: Option<i128>,
        view: &Entries,
        resolve_length: bool,
    ) -> R<(Value, usize, Option<(usize, usize)>)> {
        if off >= 0 && (off as u128) < usize::MAX as u128 {
            if let Some(o) = self.objects.get(&(off as usize)) {
                if num.is_some_and(|n| n != o.num) || gen.is_some_and(|g| g != o.gen) {
                    return fail("Cross-reference offset points to a different object");
                }
                return Ok((o.val.clone(), o.end, o.stream));
            }
        }
        let d = self.d;
        if !(0 < off && off < self.anchor as i128) {
            return fail("Cross-reference offset outside the PDF or not at an object boundary");
        }
        let off = off as usize;
        let mut pos = off;
        while pos < self.anchor && is_ws(d[pos]) {
            pos += 1;
        }
        if pos >= self.anchor || !is_ws(d[pos - 1]) {
            return fail("Cross-reference offset outside the PDF or not at an object boundary");
        }
        let header = obj_header(d, pos, self.anchor);
        let Some((hnum, hgen, hend)) = header.filter(|&(n, g, _)| num.map_or(true, |x| x == n) && gen.map_or(true, |x| x == g)) else {
            return fail("Cross-reference offset does not point to the expected object");
        };
        let (val, p) = self.p.value(hend, 0)?;
        let mut pos = self.p.skip(p);
        let mut stream = None;
        if starts_with(d, pos, b"stream") {
            let Value::Dict(dict) = &val else {
                return fail("PDF stream without a dictionary");
            };
            let eol_start = pos + 6;
            let eol_end = if eol_start + 1 < self.anchor && d[eol_start] == b'\r' && d[eol_start + 1] == b'\n' {
                eol_start + 2
            } else if eol_start < self.anchor && d[eol_start] == b'\n' {
                eol_start + 1
            } else {
                return fail("Malformed PDF stream keyword");
            };
            let mut length = dict.get(&b"Length"[..]).cloned();
            if let (Some(Value::Ref(lnum, _)), true) = (&length, resolve_length) {
                let lnum = *lnum;
                match view.get(&lnum) {
                    Some(&(1, eoff, egen)) => {
                        let (v, _, _) = self.object_at(eoff, Some(lnum), Some(egen), view, false)?;
                        length = Some(v);
                    }
                    _ => return fail("PDF stream /Length refers to a missing object"),
                }
            }
            let length = match length {
                Some(Value::Int(l)) if l >= 0 => l,
                _ => return fail("PDF stream /Length must be a non-negative integer"),
            };
            let stop = eol_end as i128 + length;
            if stop > self.anchor as i128 {
                return fail("PDF stream extends past the end of the file");
            }
            pos = stop as usize;
            stream = Some((eol_end, pos));
            while pos < self.anchor && is_ws(d[pos]) {
                pos += 1;
            }
            if !starts_with(d, pos, b"endstream") {
                return fail("PDF stream /Length does not end at endstream");
            }
            pos = self.p.skip(pos + 9);
        }
        if !starts_with(d, pos, b"endobj") {
            return fail("PDF object does not end with endobj");
        }
        let end = pos + 6;
        self.objects.insert(off, ObjInfo { num: hnum, gen: hgen, end, val: val.clone(), stream });
        Ok((val, end, stream))
    }

    fn table(&mut self, off: usize) -> R<(Entries, IndexMap<Vec<u8>, Value>, usize)> {
        let d = self.d;
        let mut pos = off + 4;
        let mut entries = Entries::new();
        if pos >= d.len() || !is_ws(d[pos]) {
            return fail("Malformed xref keyword");
        }
        while pos < self.anchor && is_ws(d[pos]) {
            pos += 1;
        }
        while let Some((first, count, m_end)) = subsection(d, pos, self.anchor) {
            pos = m_end;
            if entries.len() as i128 + count > MAX_ENTRIES || pos as i128 + 20 * count > self.anchor as i128 {
                return fail("Cross-reference table too large");
            }
            for i in 0..count {
                let e = &d[pos..pos + 20];
                let ok = e[..10].iter().all(u8::is_ascii_digit)
                    && e[10] == b' '
                    && e[11..16].iter().all(u8::is_ascii_digit)
                    && e[16] == b' '
                    && (e[17] == b'n' || e[17] == b'f')
                    && matches!(&e[18..20], b" \r" | b" \n" | b"\r\n");
                if !ok || entries.contains_key(&(first + i)) {
                    return fail("Malformed cross-reference entry");
                }
                let entry = if e[17] == b'n' { (1, parse_digits(&e[..10]), parse_digits(&e[11..16])) } else { (0, 0, 0) };
                entries.insert(first + i, entry);
                pos += 20;
            }
        }
        while pos < self.anchor && is_ws(d[pos]) {
            pos += 1;
        }
        if !starts_with(d, pos, b"trailer") {
            return fail("Cross-reference table must be followed by a trailer");
        }
        let (trailer, pos) = self.p.value(pos + 7, 0)?;
        let Value::Dict(trailer) = trailer else {
            return fail("PDF trailer is not a dictionary");
        };
        Ok((entries, trailer, pos))
    }

    fn stream(&mut self, off: usize) -> R<(Entries, IndexMap<Vec<u8>, Value>, usize)> {
        let mut pos = off;
        while pos < self.anchor && is_ws(self.d[pos]) {
            pos += 1;
        }
        if obj_header(self.d, pos, self.anchor).is_none() {
            return fail("startxref does not point to a cross-reference section");
        }
        let (val, end, stream) = self.object_at(off as i128, None, None, &Entries::new(), false)?;
        let (Some(stream), Value::Dict(val)) = (stream, val) else {
            return fail("startxref does not point to a cross-reference stream");
        };
        if !get(&val, b"Type").is_some_and(|t| t.is_name(b"XRef")) {
            return fail("startxref does not point to a cross-reference stream");
        }
        let mut data = self.d[stream.0..stream.1].to_vec();
        let single = |v: Option<&Value>| -> Option<Value> {
            match v {
                Some(Value::Array(a)) if a.len() == 1 => Some(a[0].clone()),
                Some(v) => Some(v.clone()),
                None => None,
            }
        };
        let filt = single(get(&val, b"Filter"));
        let parms = single(get(&val, b"DecodeParms"));
        match &filt {
            Some(f) if f.is_name(b"FlateDecode") => data = inflate(&data, parms.as_ref())?,
            None | Some(Value::Null) => {}
            Some(_) => return fail("Unsupported cross-reference stream filter"),
        }
        let widths: Option<Vec<i128>> = match get(&val, b"W") {
            Some(Value::Array(w)) if w.len() == 3 => {
                w.iter().map(|x| x.as_int().filter(|v| (0..=8).contains(v))).collect()
            }
            _ => None,
        };
        let size = get(&val, b"Size").and_then(Value::as_int);
        let (Some(widths), Some(size)) = (widths, size) else {
            return fail("Malformed cross-reference stream /W or /Size");
        };
        let index: Option<Vec<i128>> = match val.get(&b"Index"[..]) {
            None => Some(vec![0, size]),
            Some(Value::Array(ix)) if ix.len() % 2 == 0 => ix.iter().map(|x| x.as_int().filter(|v| *v >= 0)).collect(),
            _ => None,
        };
        let Some(index) = index else {
            return fail("Malformed cross-reference stream /Index");
        };
        let row: i128 = widths.iter().sum();
        let total = index.iter().skip(1).step_by(2).fold(0i128, |a, b| a.saturating_add(*b));
        if row == 0 || total > MAX_ENTRIES || data.len() as i128 != row * total {
            return fail("Cross-reference stream length does not match /W and /Index");
        }
        let mut entries = Entries::new();
        let mut at = 0usize;
        let mut field = |width: i128, default: i128| -> i128 {
            if width == 0 {
                return default;
            }
            let w = width as usize;
            let v = data[at..at + w].iter().fold(0i128, |a, &b| (a << 8) | b as i128);
            at += w;
            v
        };
        for pair in index.chunks(2) {
            let (first, count) = (pair[0], pair[1]);
            for k in 0..count {
                let num = first.saturating_add(k);
                let kind = field(widths[0], 1);
                let a = field(widths[1], 0);
                let b = field(widths[2], 0);
                if entries.contains_key(&num) || !(0..=2).contains(&kind) {
                    return fail("Malformed cross-reference stream entry");
                }
                entries.insert(num, (kind, a, b));
            }
        }
        Ok((entries, val, end))
    }

    fn run(&mut self, start: i128) -> R<()> {
        let mut sections: Vec<(usize, usize, Entries, IndexMap<Vec<u8>, Value>)> = vec![];
        let mut at = start;
        let mut seen = HashSet::new();
        loop {
            if seen.contains(&at) || sections.len() >= MAX_REVISIONS || !(0 < at && at < self.anchor as i128) {
                return fail("Invalid or looping /Prev cross-reference chain");
            }
            seen.insert(at);
            let off = at as usize;
            let (entries, trailer, end) =
                if starts_with(self.d, off, b"xref") { self.table(off)? } else { self.stream(off)? };
            if trailer.contains_key(&b"XRefStm"[..]) {
                return fail("Hybrid-reference PDFs are not supported");
            }
            if trailer.contains_key(&b"Encrypt"[..]) {
                return fail("Encrypted PDFs are not supported");
            }
            let size = get(&trailer, b"Size").and_then(Value::as_int);
            if size.map_or(true, |size| entries.keys().any(|&num| num >= size)) {
                return fail("Cross-reference entries exceed the trailer /Size");
            }
            let prev = get(&trailer, b"Prev").cloned();
            sections.push((off, end, entries, trailer));
            match prev {
                None => break,
                Some(p) => match p.as_int() {
                    Some(p) => at = p,
                    None => return fail("Malformed /Prev"),
                },
            }
        }

        let mut intervals: IndexMap<i128, usize> = sections.iter().map(|s| (s.0 as i128, s.1)).collect();
        let mut view = Entries::new();
        for (_, _, entries, _) in sections.iter().rev() {
            for (k, v) in entries {
                view.insert(*k, *v);
            }
            for (&num, &(kind, a, b)) in entries {
                if kind == 1 && num != 0 {
                    let (_, end, _) = self.object_at(a, Some(num), Some(b), &view, true)?;
                    if *intervals.entry(a).or_insert(end) != end {
                        return fail("Overlapping PDF structures");
                    }
                }
            }
        }
        let mut objstms: IndexMap<usize, Vec<i128>> = IndexMap::new();
        for (&off, obj) in &self.objects {
            if obj.val.dict().is_some_and(|d| get(d, b"Type").is_some_and(|t| t.is_name(b"ObjStm"))) {
                objstms.insert(off, inspect_objstm(self.d, obj)?);
            }
        }
        for (&num, &(kind, a, b)) in &view {
            if kind == 2 {
                let holder = match view.get(&a) {
                    Some(h) if h.0 == 1 && h.1 >= 0 => h,
                    _ => return fail("Compressed object refers to a missing object stream"),
                };
                let Some(nums) = objstms.get(&(holder.1 as usize)) else {
                    return fail("Compressed object refers to a non-object-stream");
                };
                if b < 0 || nums.get(b as usize) != Some(&num) {
                    return fail("Compressed object index does not match object stream");
                }
            }
        }

        let root = get(&sections[0].3, b"Root");
        let ok = match root {
            Some(Value::Ref(n, _)) => view.get(n).is_some_and(|e| e.0 != 0),
            _ => false,
        };
        if !ok {
            return fail("PDF /Root is missing or not in use");
        }
        for o in self.objects.values() {
            reject_features(&o.val, 0)?;
        }

        let sorted: BTreeMap<i128, usize> = intervals.into_iter().collect();
        let mut pos = 0usize;
        for (start_at, end) in sorted {
            if start_at < pos as i128 || !gap_ok(self.d, pos, start_at as usize) {
                return fail("PDF contains overlapping or unreferenced data");
            }
            pos = end;
        }
        if !gap_ok(self.d, pos, self.anchor) {
            return fail("PDF contains unreferenced data after the last revision");
        }
        Ok(())
    }
}

/// `(\d{1,10}) +(\d{1,10})[ \t]*(?:\r\n|\n|\r)` anchored at `pos`.
fn subsection(d: &[u8], pos: usize, end: usize) -> Option<(i128, i128, usize)> {
    let l1 = digit_run(d, pos, end);
    if l1 == 0 || l1 > 10 {
        return None;
    }
    let mut p = pos + l1;
    let sp = (p..end).take_while(|&i| d[i] == b' ').count();
    if sp == 0 {
        return None;
    }
    p += sp;
    let l2 = digit_run(d, p, end);
    if l2 == 0 || l2 > 10 {
        return None;
    }
    let s2 = p;
    p += l2;
    while p < end && (d[p] == b' ' || d[p] == b'\t') {
        p += 1;
    }
    if p + 1 < end && d[p] == b'\r' && d[p + 1] == b'\n' {
        p += 2;
    } else if p < end && (d[p] == b'\n' || d[p] == b'\r') {
        p += 1;
    } else {
        return None;
    }
    Some((parse_digits(&d[pos..pos + l1]), parse_digits(&d[s2..s2 + l2]), p))
}

fn inspect_objstm(pdf: &[u8], obj: &ObjInfo) -> R<Vec<i128>> {
    let Some(dict) = obj.val.dict() else {
        return fail("Object stream without a dictionary");
    };
    if dict.contains_key(&b"Extends"[..]) {
        return fail("Extended object streams are not supported");
    }
    let Some(stream) = obj.stream else {
        return fail("Object stream has no stream data");
    };
    let single = |v: Option<&Value>| -> Option<Value> {
        match v {
            Some(Value::Array(a)) if a.len() == 1 => Some(a[0].clone()),
            Some(v) => Some(v.clone()),
            None => None,
        }
    };
    let mut data = pdf[stream.0..stream.1].to_vec();
    let filt = single(get(dict, b"Filter"));
    let parms = single(get(dict, b"DecodeParms"));
    match &filt {
        Some(f) if f.is_name(b"FlateDecode") => data = inflate(&data, parms.as_ref())?,
        None | Some(Value::Null) => {
            if data.len() > MAX_INFLATE {
                return fail("Object stream too large");
            }
        }
        Some(_) => return fail("Unsupported object stream filter"),
    }
    let n = match get(dict, b"N") {
        Some(Value::Int(n)) if (0..=MAX_ENTRIES).contains(n) => *n as usize,
        _ => return fail("Malformed object stream /N"),
    };
    let first = match get(dict, b"First") {
        Some(Value::Int(f)) if *f >= 0 && (*f as u128) <= data.len() as u128 => *f as usize,
        _ => return fail("Malformed object stream /First"),
    };
    let hp = Parser { d: &data, end: first };
    let mut pos = 0usize;
    let mut pairs: Vec<(i128, usize)> = Vec::with_capacity(n);
    for _ in 0..n {
        let (v_num, p1) = hp.value(pos, 0)?;
        let (v_off, p2) = hp.value(p1, 0)?;
        let (Value::Int(obj_num), Value::Int(rel_off)) = (v_num, v_off) else {
            return fail("Malformed object stream index");
        };
        if obj_num < 1 || rel_off < 0 || (first as i128).saturating_add(rel_off) > data.len() as i128 {
            return fail("Malformed object stream index");
        }
        pairs.push((obj_num, first + rel_off as usize));
        pos = p2;
    }
    if hp.skip(pos) != first {
        return fail("Malformed object stream index");
    }
    let bp = Parser { d: &data, end: data.len() };
    let mut nums = Vec::with_capacity(n);
    for (obj_num, abs_off) in pairs {
        let (val, end_pos) = bp.value(abs_off, 0)?;
        if starts_with(&data, bp.skip(end_pos), b"stream") {
            return fail("Object stream cannot contain a stream object");
        }
        if val.dict().is_some_and(|d| get(d, b"Type").is_some_and(|t| t.is_name(b"ObjStm") || t.is_name(b"XRef"))) {
            return fail("Malformed compressed object type in object stream");
        }
        reject_features(&val, 0)?;
        nums.push(obj_num);
    }
    Ok(nums)
}

fn reject_features(val: &Value, depth: usize) -> R<()> {
    if depth > MAX_DEPTH {
        return Ok(());
    }
    match val {
        Value::Dict(d) => {
            if d.contains_key(&b"Encrypt"[..]) {
                return fail("Encrypted PDFs are not supported");
            }
            if d.contains_key(&b"Linearized"[..]) {
                return fail("Linearized PDFs are not supported");
            }
            if d.contains_key(&b"ByteRange"[..])
                || get(d, b"Type").is_some_and(|t| t.is_name(b"Sig") || t.is_name(b"DocTimeStamp"))
            {
                return fail("PDFs with existing digital signatures are not supported");
            }
            for item in d.values() {
                reject_features(item, depth + 1)?;
            }
        }
        Value::Array(a) => {
            for item in a {
                reject_features(item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn gap_ok(d: &[u8], mut pos: usize, end: usize) -> bool {
    while pos < end {
        let c = d[pos];
        if is_ws(c) {
            pos += 1;
        } else if c == b'%' {
            pos = find_eol(d, pos, end);
        } else if starts_with(d, pos, b"startxref") {
            let mut p = pos + 9;
            let w = if p <= end { ws_run(d, p, end) } else { 0 };
            if p > end || w == 0 {
                return false;
            }
            p += w;
            let n = digit_run(d, p, end);
            if n == 0 {
                return false;
            }
            pos = p + n.min(20);
        } else {
            return false;
        }
    }
    true
}

/// Fail unless `content` satisfies the strict structure profile.
pub fn check_profile(content: &[u8], anchor: usize, start: i128) -> Result<(), ProfileError> {
    let mut w = Walker { d: content, anchor, p: Parser { d: content, end: anchor }, objects: IndexMap::new() };
    w.run(start)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    fn flate(data: &[u8]) -> Vec<u8> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn build_xref_table_pdf(objects: &[(usize, &[u8])]) -> (Vec<u8>, usize, i128) {
        let mut out = b"%PDF-1.7\n".to_vec();
        let max_num = objects.iter().map(|(n, _)| *n).max().unwrap_or(0);
        let mut offsets = vec![0usize; max_num + 1];
        for (num, body) in objects {
            offsets[*num] = out.len();
            out.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref_off = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", max_num + 1).as_bytes());
        for off in &offsets[1..] {
            out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R >>\n", max_num + 1).as_bytes());
        let anchor = out.len();
        out.extend_from_slice(format!("startxref\n{xref_off}\n%%EOF\n").as_bytes());
        (out, anchor, xref_off as i128)
    }

    fn build_objstm_pdf(
        compressed_body: &[u8],
        stm_extra_dict: &str,
        filter_name: Option<&str>,
        compressed_obj_num: usize,
        xref_obj_num: usize,
    ) -> (Vec<u8>, usize, i128) {
        let mut out = b"%PDF-1.5\n".to_vec();
        let hdr = format!("{compressed_obj_num} 0 ");
        let mut stm_plain = hdr.as_bytes().to_vec();
        stm_plain.extend_from_slice(compressed_body);
        let first = hdr.len();
        let (stm_bytes, filt_entry) = match filter_name {
            Some("FlateDecode") => (flate(&stm_plain), "/Filter /FlateDecode ".to_string()),
            Some(other) => (stm_plain.clone(), format!("/Filter /{other} ")),
            None => (stm_plain.clone(), String::new()),
        };

        // 1 0 obj: Catalog; 2 0 obj: ObjStm; 3 0 obj: compressed inside 2; 4 0 obj: XRef stream.
        let off1 = out.len();
        out.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 3 0 R >>\nendobj\n");

        let off2 = out.len();
        out.extend_from_slice(
            format!(
                "2 0 obj\n<< /Type /ObjStm /N 1 /First {first} {filt_entry}{stm_extra_dict}/Length {} >>\nstream\n",
                stm_bytes.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&stm_bytes);
        out.extend_from_slice(b"\nendstream\nendobj\n");

        let off4 = out.len();
        // XRef entries for objects 0..5, /W [1 4 1]
        let mut xref_data = Vec::new();
        let push = |buf: &mut Vec<u8>, kind: u8, a: u32, b: u8| {
            buf.push(kind);
            buf.extend_from_slice(&a.to_be_bytes());
            buf.push(b);
        };
        push(&mut xref_data, 0, 0, 255); // 0: free
        push(&mut xref_data, 1, off1 as u32, 0); // 1: catalog
        push(&mut xref_data, 1, off2 as u32, 0); // 2: ObjStm
        push(&mut xref_data, 2, 2, 0); // xref_obj_num (3): compressed in ObjStm 2 index 0
        push(&mut xref_data, 1, off4 as u32, 0); // 4: XRef stream
        assert_eq!(xref_obj_num, 3);
        let xref_z = flate(&xref_data);
        out.extend_from_slice(
            format!(
                "4 0 obj\n<< /Type /XRef /Size 5 /W [1 4 1] /Root 1 0 R /Filter /FlateDecode /Length {} >>\nstream\n",
                xref_z.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&xref_z);
        out.extend_from_slice(b"\nendstream\nendobj\n");

        let anchor = out.len();
        out.extend_from_slice(format!("startxref\n{off4}\n%%EOF\n").as_bytes());
        (out, anchor, off4 as i128)
    }

    #[test]
    fn duplicate_dictionary_key_is_rejected() {
        let (ok, anchor, start) =
            build_xref_table_pdf(&[(1, b"<< /Type /Catalog /Pages 2 0 R >>"), (2, b"<< /Type /Pages /Kids [] /Count 0 >>")]);
        check_profile(&ok, anchor, start).unwrap();

        let (dup, anchor, start) = build_xref_table_pdf(&[
            (1, b"<< /Type /Catalog /Pages 2 0 R /Pages 2 0 R >>"),
            (2, b"<< /Type /Pages /Kids [] /Count 0 >>"),
        ]);
        let err = check_profile(&dup, anchor, start).unwrap_err();
        assert!(err.0.contains("Duplicate key"), "{}", err.0);
    }

    #[test]
    fn objstm_is_decompressed_and_inspected() {
        // Valid FlateDecode /ObjStm passes.
        let (good, anchor, start) =
            build_objstm_pdf(b"<< /Type /Pages /Kids [] /Count 0 >>", "", Some("FlateDecode"), 3, 3);
        check_profile(&good, anchor, start).unwrap();

        // Hidden /Encrypt inside compressed /ObjStm is rejected.
        let (enc, anchor, start) =
            build_objstm_pdf(b"<< /Type /Pages /Encrypt << /V 4 >> >>", "", Some("FlateDecode"), 3, 3);
        let err = check_profile(&enc, anchor, start).unwrap_err();
        assert!(err.0.contains("Encrypted"), "{}", err.0);

        // Hidden /ByteRange inside compressed /ObjStm is rejected.
        let (sig, anchor, start) =
            build_objstm_pdf(b"<< /Type /Pages /ByteRange [0 1 2 3] >>", "", Some("FlateDecode"), 3, 3);
        let err = check_profile(&sig, anchor, start).unwrap_err();
        assert!(err.0.contains("digital signatures"), "{}", err.0);

        // Duplicate dict key inside compressed /ObjStm is rejected.
        let (dup, anchor, start) =
            build_objstm_pdf(b"<< /Type /Pages /Count 0 /Count 1 >>", "", Some("FlateDecode"), 3, 3);
        let err = check_profile(&dup, anchor, start).unwrap_err();
        assert!(err.0.contains("Duplicate key"), "{}", err.0);

        // /Extends on /ObjStm is rejected.
        let (ext, anchor, start) =
            build_objstm_pdf(b"<< /Type /Pages /Kids [] /Count 0 >>", "/Extends 9 0 R ", Some("FlateDecode"), 3, 3);
        let err = check_profile(&ext, anchor, start).unwrap_err();
        assert!(err.0.contains("Extended object streams"), "{}", err.0);

        // Unsupported /Filter on /ObjStm is rejected.
        let (flt, anchor, start) =
            build_objstm_pdf(b"<< /Type /Pages /Kids [] /Count 0 >>", "", Some("ASCIIHexDecode"), 3, 3);
        let err = check_profile(&flt, anchor, start).unwrap_err();
        assert!(err.0.contains("Unsupported object stream filter"), "{}", err.0);

        // Mismatched compressed object number in /ObjStm index is rejected.
        let (mis, anchor, start) =
            build_objstm_pdf(b"<< /Type /Pages /Kids [] /Count 0 >>", "", Some("FlateDecode"), 99, 3);
        assert!(check_profile(&mis, anchor, start).is_err());
    }
}
