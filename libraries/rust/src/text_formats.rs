//! Strict structural validators for the HTML, JavaScript, CSS and JSON bindings
//! (a port of `python/sdpp/text_formats.py`).

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextError {
    Format(String),
    DuplicateKey(String, String),
}

impl TextError {
    pub fn message(&self) -> String {
        match self {
            TextError::Format(m) | TextError::DuplicateKey(m, _) => m.clone(),
        }
    }
}

type R<T> = Result<T, TextError>;

fn fail<T>(msg: impl Into<String>) -> R<T> {
    Err(TextError::Format(msg.into()))
}

/// Python's `str.isspace`.
pub fn py_isspace(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

fn decode_utf8_no_nul(data: &[u8], label: &str) -> R<Vec<char>> {
    if data.contains(&0) {
        return fail(format!("{label} must not contain NUL bytes"));
    }
    match std::str::from_utf8(data) {
        Ok(s) => {
            let mut chars: Vec<char> = s.chars().collect();
            if chars.first() == Some(&'\u{feff}') {
                chars.remove(0);
            }
            Ok(chars)
        }
        Err(_) => fail(format!("{label} must be valid UTF-8")),
    }
}

fn starts_with(text: &[char], at: usize, pat: &str) -> bool {
    let mut i = at;
    for p in pat.chars() {
        if i >= text.len() || text[i] != p {
            return false;
        }
        i += 1;
    }
    true
}

fn find(text: &[char], pat: &str, from: usize) -> Option<usize> {
    let first = pat.chars().next()?;
    (from..text.len()).find(|&i| text[i] == first && starts_with(text, i, pat))
}

const HTML_WS: [char; 5] = [' ', '\t', '\r', '\n', '\x0c'];
const HTML_RAW_TAGS: [&str; 9] = ["script", "style", "textarea", "title", "iframe", "xmp", "noembed", "noframes", "noscript"];

/// Python `re.IGNORECASE` equality of a text character with a lowercase ASCII pattern letter.
fn ci_eq(ch: char, pat: char) -> bool {
    if ch.to_ascii_lowercase() == pat {
        return true;
    }
    matches!((pat, ch), ('s', '\u{17f}') | ('k', '\u{212a}') | ('i', '\u{130}') | ('i', '\u{131}'))
}

fn ci_starts_with(text: &[char], at: usize, pat: &str) -> bool {
    let mut i = at;
    for p in pat.chars() {
        if i >= text.len() || !ci_eq(text[i], p) {
            return false;
        }
        i += 1;
    }
    true
}

/// `^<!doctype\s+html(?:\s|>)` with IGNORECASE at `at`.
fn doctype_match(text: &[char], at: usize) -> bool {
    if !ci_starts_with(text, at, "<!doctype") {
        return false;
    }
    let mut i = at + 9;
    let start = i;
    while i < text.len() && py_isspace(text[i]) {
        i += 1;
    }
    if i == start {
        return false;
    }
    // `\s+` backtracking cannot help: "html" never starts with whitespace.
    if !ci_starts_with(text, i, "html") {
        return false;
    }
    i += 4;
    i < text.len() && (py_isspace(text[i]) || text[i] == '>')
}

/// `^[A-Za-z][A-Za-z0-9:-]*` at `at`; returns the match length.
fn tag_name(text: &[char], at: usize) -> usize {
    if at >= text.len() || !text[at].is_ascii_alphabetic() {
        return 0;
    }
    let mut i = at + 1;
    while i < text.len() && (text[i].is_ascii_alphanumeric() || text[i] == ':' || text[i] == '-') {
        i += 1;
    }
    i - at
}

pub fn check_html(data: &[u8]) -> R<()> {
    let text = decode_utf8_no_nul(data, "HTML")?;
    let n = text.len();
    let mut i = 0;
    let mut first_sig: Option<String> = None;
    let mut last_sig: Option<String> = None;
    let begin_err = "HTML must begin with <!DOCTYPE html> or <html>";
    while i < n {
        if HTML_WS.contains(&text[i]) {
            i += 1;
            continue;
        }
        if text[i] != '<' {
            if first_sig.is_none() {
                return fail(begin_err);
            }
            let j = find(&text, "<", i).unwrap_or(n);
            if text[i..j].iter().any(|c| !HTML_WS.contains(c)) {
                last_sig = Some("text".into());
            }
            i = j;
            continue;
        }
        if starts_with(&text, i, "<!--") {
            let body_start = i + 4;
            if starts_with(&text, body_start, ">") {
                i = body_start + 1;
                continue;
            }
            if starts_with(&text, body_start, "->") {
                i = body_start + 2;
                continue;
            }
            let Some(end) = (body_start..n).find(|&k| {
                text[k..].starts_with(&['-', '-', '>']) || text[k..].starts_with(&['-', '-', '!', '>'])
            }) else {
                return fail("Unclosed HTML comment");
            };
            i = end + if text[end + 2] == '!' { 4 } else { 3 };
            continue;
        }
        if i + 1 < n && text[i + 1] == '!' && doctype_match(&text, i) {
            let Some(gt) = find(&text, ">", i + 2) else {
                return fail("Unclosed HTML DOCTYPE declaration");
            };
            if first_sig.is_none() {
                first_sig = Some("doctype".into());
            }
            last_sig = Some("doctype".into());
            i = gt + 1;
            continue;
        }
        if starts_with(&text, i, "</") {
            let len = tag_name(&text, i + 2);
            if len == 0 {
                return fail("Malformed HTML closing tag");
            }
            let tag: String = text[i + 2..i + 2 + len].iter().collect::<String>().to_ascii_lowercase();
            let Some(gt) = find(&text, ">", i + 2 + len) else {
                return fail("Unclosed HTML closing tag");
            };
            if first_sig.is_none() {
                return fail(begin_err);
            }
            last_sig = Some(format!("/{tag}"));
            i = gt + 1;
            continue;
        }
        let len = tag_name(&text, i + 1);
        if len == 0 {
            if first_sig.is_none() {
                return fail(begin_err);
            }
            last_sig = Some("text".into());
            i += 1;
            continue;
        }
        let tag: String = text[i + 1..i + 1 + len].iter().collect::<String>().to_ascii_lowercase();
        let mut p = i + 1 + len;
        let mut quote: Option<char> = None;
        while p < n {
            let ch = text[p];
            if let Some(q) = quote {
                if ch == q {
                    quote = None;
                }
            } else if ch == '\'' || ch == '"' {
                quote = Some(ch);
            } else if ch == '>' {
                break;
            }
            p += 1;
        }
        if p >= n || quote.is_some() {
            return fail("Unclosed HTML tag");
        }
        if first_sig.is_none() {
            if tag != "html" {
                return fail(begin_err);
            }
            first_sig = Some("html".into());
        }
        if tag == "plaintext" {
            return fail("HTML plaintext consumes the rest of the document");
        }
        last_sig = Some(tag.clone());
        i = p + 1;
        if HTML_RAW_TAGS.contains(&tag.as_str()) {
            let mut close_end = None;
            let mut q = i;
            while q < n {
                if text[q] == '<' && q + 1 < n && text[q + 1] == '/' && ci_starts_with(&text, q + 2, &tag) {
                    let after = q + 2 + tag.len();
                    if after < n && (HTML_WS.contains(&text[after]) || text[after] == '/' || text[after] == '>') {
                        close_end = Some(after);
                        break;
                    }
                }
                q += 1;
            }
            let Some(end) = close_end else {
                return fail(format!("Unclosed <{tag}> element in HTML"));
            };
            let Some(gt) = find(&text, ">", end) else {
                return fail(format!("Unclosed </{tag}> tag in HTML"));
            };
            last_sig = Some(format!("/{tag}"));
            i = gt + 1;
        }
    }
    if !matches!(first_sig.as_deref(), Some("doctype") | Some("html")) {
        return fail(begin_err);
    }
    if last_sig.as_deref() != Some("/html") {
        return fail("HTML must end with </html>");
    }
    Ok(())
}

const JS_REGEX_KEYWORDS: [&str; 15] =
    ["return", "case", "throw", "in", "of", "typeof", "void", "delete", "new", "yield", "await", "else", "do", "export", "default"];
const JS_REGEX_PUNCT: &str = "([{,;:=!?&|^~+*%<>";

fn is_line_term(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

/// Python `str.isalpha` (approximated by the Unicode Alphabetic property).
fn py_isalpha(c: char) -> bool {
    c.is_alphabetic()
}

/// Python `str.isalnum` (approximated).
fn py_isalnum(c: char) -> bool {
    c.is_alphanumeric()
}

/// Python `str.isdigit` (approximated by Unicode numeric characters).
fn py_isdigit(c: char) -> bool {
    c.is_numeric()
}

struct Js {
    text: Vec<char>,
    regex_allowed: bool,
    prev_word: String,
    template_braces: Vec<i64>,
    brace_depth: i64,
}

impl Js {
    fn scan_template(&mut self, mut pos: usize) -> R<usize> {
        let n = self.text.len();
        while pos < n {
            let ch = self.text[pos];
            if ch == '\\' {
                pos += 2;
                if pos > n {
                    return fail("Unterminated escape in JavaScript template literal");
                }
                continue;
            }
            if ch == '`' {
                self.regex_allowed = false;
                self.prev_word.clear();
                return Ok(pos + 1);
            }
            if ch == '$' && pos + 1 < n && self.text[pos + 1] == '{' {
                self.template_braces.push(self.brace_depth);
                self.brace_depth += 1;
                self.regex_allowed = true;
                self.prev_word.clear();
                return Ok(pos + 2);
            }
            pos += 1;
        }
        fail("Unclosed template literal in JavaScript")
    }
}

pub fn check_js(data: &[u8]) -> R<()> {
    if data.is_empty() {
        return fail("JavaScript file is empty");
    }
    let text = decode_utf8_no_nul(data, "JavaScript")?;
    let n = text.len();
    let mut i = 0;
    if starts_with(&text, 0, "#!") {
        while i < n && !is_line_term(text[i]) {
            i += 1;
        }
    }
    let mut s = Js { text, regex_allowed: true, prev_word: String::new(), template_braces: vec![], brace_depth: 0 };
    let mut paren_stmt: Vec<bool> = vec![];
    while i < n {
        let ch = s.text[i];
        if py_isspace(ch) {
            i += 1;
            continue;
        }
        if ch == '/' {
            let nxt = if i + 1 < n { Some(s.text[i + 1]) } else { None };
            if nxt == Some('/') {
                i += 2;
                while i < n && !is_line_term(s.text[i]) {
                    i += 1;
                }
                continue;
            }
            if nxt == Some('*') {
                let Some(end) = find(&s.text, "*/", i + 2) else {
                    return fail("Unclosed block comment in JavaScript");
                };
                i = end + 2;
                continue;
            }
            if s.regex_allowed {
                i += 1;
                let mut in_class = false;
                let mut closed = false;
                while i < n {
                    let rc = s.text[i];
                    if is_line_term(rc) {
                        return fail("Unterminated regular expression in JavaScript");
                    }
                    if rc == '\\' {
                        i += 2;
                        if i > n {
                            return fail("Unterminated regular expression escape in JavaScript");
                        }
                        continue;
                    }
                    if rc == '[' {
                        in_class = true;
                    } else if rc == ']' && in_class {
                        in_class = false;
                    } else if rc == '/' && !in_class {
                        i += 1;
                        while i < n && py_isalpha(s.text[i]) {
                            i += 1;
                        }
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return fail("Unclosed regular expression in JavaScript");
                }
                s.regex_allowed = false;
                s.prev_word.clear();
                continue;
            }
            i += if nxt == Some('=') { 2 } else { 1 };
            s.regex_allowed = true;
            s.prev_word.clear();
            continue;
        }
        if ch == '\'' || ch == '"' {
            let quote = ch;
            i += 1;
            let mut closed = false;
            while i < n {
                let sc = s.text[i];
                if sc == '\\' {
                    i += 2;
                    if i > n {
                        return fail("Unterminated string escape in JavaScript");
                    }
                    if s.text[i - 1] == '\r' && i < n && s.text[i] == '\n' {
                        i += 1;
                    }
                    continue;
                }
                if sc == '\n' || sc == '\r' {
                    return fail("Unterminated string literal in JavaScript");
                }
                if sc == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return fail("Unclosed string literal in JavaScript");
            }
            s.regex_allowed = false;
            s.prev_word.clear();
            continue;
        }
        if ch == '`' {
            i = s.scan_template(i + 1)?;
            continue;
        }
        if ch == '{' {
            s.brace_depth += 1;
            s.regex_allowed = true;
            s.prev_word.clear();
            i += 1;
            continue;
        }
        if ch == '}' {
            s.brace_depth -= 1;
            if s.template_braces.last() == Some(&s.brace_depth) {
                s.template_braces.pop();
                i = s.scan_template(i + 1)?;
                continue;
            }
            s.regex_allowed = true;
            s.prev_word.clear();
            i += 1;
            continue;
        }
        if py_isalpha(ch) || ch == '_' || ch == '$' {
            let start = i;
            i += 1;
            while i < n && (py_isalnum(s.text[i]) || s.text[i] == '_' || s.text[i] == '$') {
                i += 1;
            }
            let word: String = s.text[start..i].iter().collect();
            s.regex_allowed = JS_REGEX_KEYWORDS.contains(&word.as_str());
            s.prev_word = word;
            continue;
        }
        if py_isdigit(ch) {
            i += 1;
            while i < n && (py_isalnum(s.text[i]) || s.text[i] == '.' || s.text[i] == '_') {
                i += 1;
            }
            s.regex_allowed = false;
            s.prev_word.clear();
            continue;
        }
        if ch == '(' {
            paren_stmt.push(matches!(s.prev_word.as_str(), "if" | "while" | "for" | "with"));
            s.regex_allowed = true;
            s.prev_word.clear();
            i += 1;
            continue;
        }
        if ch == ')' {
            s.regex_allowed = paren_stmt.pop().unwrap_or(false);
            s.prev_word.clear();
            i += 1;
            continue;
        }
        if ch == ']' {
            s.regex_allowed = false;
            s.prev_word.clear();
            i += 1;
            continue;
        }
        if (ch == '+' || ch == '-') && i + 1 < n && s.text[i + 1] == ch {
            s.prev_word.clear();
            i += 2;
            continue;
        }
        s.regex_allowed = JS_REGEX_PUNCT.contains(ch) || ch == '-';
        s.prev_word.clear();
        i += 1;
    }
    if !s.template_braces.is_empty() {
        return fail("Unclosed template expression in JavaScript");
    }
    Ok(())
}

pub fn check_css(data: &[u8]) -> R<()> {
    if data.is_empty() {
        return fail("CSS file is empty");
    }
    let text = decode_utf8_no_nul(data, "CSS")?;
    let n = text.len();
    let mut i = 0;
    let mut brace_depth = 0i64;
    let mut paren_depth = 0i64;
    while i < n {
        let ch = text[i];
        if ch == '/' && i + 1 < n && text[i + 1] == '*' {
            let Some(end) = find(&text, "*/", i + 2) else {
                return fail("Unclosed comment in CSS");
            };
            i = end + 2;
            continue;
        }
        if ch == '\'' || ch == '"' {
            let quote = ch;
            i += 1;
            let mut closed = false;
            while i < n {
                let sc = text[i];
                if sc == '\\' {
                    i += 2;
                    if i > n {
                        return fail("Unterminated escape in CSS string");
                    }
                    if text[i - 1] == '\r' && i < n && text[i] == '\n' {
                        i += 1;
                    }
                    continue;
                }
                if sc == '\n' || sc == '\r' || sc == '\x0c' {
                    return fail("Unterminated string in CSS");
                }
                if sc == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return fail("Unclosed string in CSS");
            }
            continue;
        }
        if ch == '\\' {
            if i + 1 >= n {
                return fail("Dangling escape at end of CSS");
            }
            i += 2;
            continue;
        }
        match ch {
            '{' => brace_depth += 1,
            '}' => {
                brace_depth -= 1;
                if brace_depth < 0 {
                    return fail("Unbalanced '}' in CSS");
                }
            }
            '(' => paren_depth += 1,
            ')' => {
                paren_depth -= 1;
                if paren_depth < 0 {
                    return fail("Unbalanced ')' in CSS");
                }
            }
            _ => {}
        }
        i += 1;
    }
    if brace_depth != 0 || paren_depth != 0 {
        return fail("Unclosed block or parentheses in CSS");
    }
    Ok(())
}

// --- Strict RFC 8259 JSON object parser (exact UTF-8 byte offsets) ---

const JSON_MAX_DEPTH: usize = 256;

#[derive(Debug, Clone)]
pub struct JsonMember {
    pub key: String,
    pub key_start: usize,
    pub val_start: usize,
    pub val_end: usize,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct JsonObjectLayout {
    pub open_brace: usize,
    pub close_brace: usize,
    pub members: Vec<JsonMember>,
}

fn json_ws(b: u8) -> bool {
    matches!(b, 0x20 | 0x09 | 0x0a | 0x0d)
}

fn skip_ws(data: &[u8], mut pos: usize) -> usize {
    while pos < data.len() && json_ws(data[pos]) {
        pos += 1;
    }
    pos
}

fn hex4(data: &[u8], pos: usize) -> Option<u32> {
    let s = data.get(pos..pos + 4)?;
    if !s.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u32::from_str_radix(std::str::from_utf8(s).ok()?, 16).ok()
}

fn parse_string(data: &[u8], mut pos: usize) -> R<(String, usize)> {
    let n = data.len();
    if pos >= n || data[pos] != b'"' {
        return fail("Expected JSON string");
    }
    pos += 1;
    let mut out = String::new();
    let mut seg = pos;
    let utf8 = |s: &[u8]| String::from_utf8_lossy(s).into_owned();
    while pos < n {
        let b = data[pos];
        if b == b'"' {
            out.push_str(&utf8(&data[seg..pos]));
            return Ok((out, pos + 1));
        }
        if b < 0x20 {
            return fail("Unescaped control character in JSON string");
        }
        if b == b'\\' {
            out.push_str(&utf8(&data[seg..pos]));
            pos += 1;
            if pos >= n {
                return fail("Unterminated JSON string escape");
            }
            let esc = data[pos];
            let simple = match esc {
                b'"' => Some('"'),
                b'\\' => Some('\\'),
                b'/' => Some('/'),
                b'b' => Some('\u{8}'),
                b'f' => Some('\u{c}'),
                b'n' => Some('\n'),
                b'r' => Some('\r'),
                b't' => Some('\t'),
                _ => None,
            };
            if let Some(c) = simple {
                out.push(c);
                pos += 1;
            } else if esc == b'u' {
                let Some(code) = (if pos + 5 > n { None } else { hex4(data, pos + 1) }) else {
                    return fail("Invalid \\u escape in JSON string");
                };
                pos += 5;
                if (0xd800..=0xdbff).contains(&code) {
                    let low = if pos + 6 > n || &data[pos..pos + 2] != b"\\u" { None } else { hex4(data, pos + 2) };
                    let Some(low) = low else {
                        return fail("Unpaired high surrogate in JSON string");
                    };
                    if !(0xdc00..=0xdfff).contains(&low) {
                        return fail("Invalid surrogate pair in JSON string");
                    }
                    pos += 6;
                    out.push(char::from_u32(0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00)).expect("valid"));
                } else if (0xdc00..=0xdfff).contains(&code) {
                    return fail("Unpaired low surrogate in JSON string");
                } else {
                    out.push(char::from_u32(code).expect("valid"));
                }
            } else {
                return fail("Invalid escape sequence in JSON string");
            }
            seg = pos;
            continue;
        }
        pos += 1;
    }
    fail("Unterminated JSON string")
}

fn parse_number(data: &[u8], mut pos: usize) -> R<usize> {
    let n = data.len();
    let digit = |p: usize| p < n && data[p].is_ascii_digit();
    if pos < n && data[pos] == b'-' {
        pos += 1;
    }
    if !digit(pos) {
        return fail("Invalid JSON number");
    }
    if data[pos] == b'0' {
        pos += 1;
        if digit(pos) {
            return fail("Leading zero in JSON number");
        }
    } else {
        while digit(pos) {
            pos += 1;
        }
    }
    if pos < n && data[pos] == b'.' {
        pos += 1;
        if !digit(pos) {
            return fail("Invalid fractional part in JSON number");
        }
        while digit(pos) {
            pos += 1;
        }
    }
    if pos < n && (data[pos] == b'e' || data[pos] == b'E') {
        pos += 1;
        if pos < n && (data[pos] == b'+' || data[pos] == b'-') {
            pos += 1;
        }
        if !digit(pos) {
            return fail("Invalid exponent in JSON number");
        }
        while digit(pos) {
            pos += 1;
        }
    }
    Ok(pos)
}

fn parse_value(data: &[u8], mut pos: usize, depth: usize) -> R<usize> {
    if depth > JSON_MAX_DEPTH {
        return fail("JSON nesting exceeds maximum depth");
    }
    let n = data.len();
    if pos >= n {
        return fail("Unexpected end of JSON");
    }
    let b = data[pos];
    if b == b'{' {
        return Ok(parse_object_inner(data, pos, depth + 1, false)?.1);
    }
    if b == b'[' {
        pos = skip_ws(data, pos + 1);
        if pos < n && data[pos] == b']' {
            return Ok(pos + 1);
        }
        loop {
            pos = parse_value(data, pos, depth + 1)?;
            pos = skip_ws(data, pos);
            if pos >= n {
                return fail("Unterminated JSON array");
            }
            if data[pos] == b']' {
                return Ok(pos + 1);
            }
            if data[pos] != b',' {
                return fail("Expected ',' or ']' in JSON array");
            }
            pos = skip_ws(data, pos + 1);
        }
    }
    if b == b'"' {
        return Ok(parse_string(data, pos)?.1);
    }
    if data[pos..].starts_with(b"true") || data[pos..].starts_with(b"null") {
        return Ok(pos + 4);
    }
    if data[pos..].starts_with(b"false") {
        return Ok(pos + 5);
    }
    if b == b'-' || b.is_ascii_digit() {
        return parse_number(data, pos);
    }
    fail("Invalid JSON value")
}

fn parse_object_inner(data: &[u8], mut pos: usize, depth: usize, collect: bool) -> R<(Vec<JsonMember>, usize)> {
    if depth > JSON_MAX_DEPTH {
        return fail("JSON nesting exceeds maximum depth");
    }
    let n = data.len();
    if pos >= n || data[pos] != b'{' {
        return fail("JSON root must be an object {...}");
    }
    pos = skip_ws(data, pos + 1);
    let mut members = vec![];
    let mut seen = std::collections::HashSet::new();
    if pos < n && data[pos] == b'}' {
        return Ok((members, pos + 1));
    }
    loop {
        let key_start = pos;
        let (key, p) = parse_string(data, pos)?;
        pos = p;
        if !seen.insert(key.clone()) {
            return Err(TextError::DuplicateKey(format!("Duplicate JSON object key: {}", py_repr(&key)), key));
        }
        pos = skip_ws(data, pos);
        if pos >= n || data[pos] != b':' {
            return fail("Expected ':' after JSON object key");
        }
        let val_start = skip_ws(data, pos + 1);
        let val_end = parse_value(data, val_start, depth)?;
        if collect {
            members.push(JsonMember { key, key_start, val_start, val_end });
        }
        pos = skip_ws(data, val_end);
        if pos >= n {
            return fail("Unterminated JSON object");
        }
        if data[pos] == b'}' {
            return Ok((members, pos + 1));
        }
        if data[pos] != b',' {
            return fail("Expected ',' or '}' in JSON object");
        }
        pos = skip_ws(data, pos + 1);
    }
}

/// Python `repr()` of a string (enough for error messages).
fn py_repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::from(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

pub fn parse_json_object(data: &[u8]) -> R<JsonObjectLayout> {
    if data.starts_with(b"\xef\xbb\xbf") {
        return fail("JSON must not include a UTF-8 BOM");
    }
    if std::str::from_utf8(data).is_err() {
        return fail("JSON must be valid UTF-8");
    }
    let start = skip_ws(data, 0);
    if start >= data.len() || data[start] != b'{' {
        return fail("JSON root must be an object {...}");
    }
    let (members, end) = parse_object_inner(data, start, 1, true)?;
    if skip_ws(data, end) != data.len() {
        return fail("Trailing characters after JSON object");
    }
    Ok(JsonObjectLayout { open_brace: start, close_brace: end - 1, members })
}

pub fn parse_json_string_array(data: &[u8], start: usize, end: usize) -> R<Vec<String>> {
    let mut pos = start;
    if pos >= end || data[pos] != b'[' {
        return fail("\"$sdpp\" value must be a JSON array of strings");
    }
    pos = skip_ws(data, pos + 1);
    let mut items = vec![];
    if pos < end && data[pos] == b']' {
        if pos + 1 != end {
            return fail("Malformed \"$sdpp\" array");
        }
        return Ok(items);
    }
    loop {
        let (s, p) = parse_string(data, pos)?;
        items.push(s);
        pos = skip_ws(data, p);
        if pos >= end {
            return fail("Unterminated \"$sdpp\" array");
        }
        if data[pos] == b']' {
            if pos + 1 != end {
                return fail("Malformed \"$sdpp\" array");
            }
            return Ok(items);
        }
        if data[pos] != b',' {
            return fail("Expected \",\" or \"]\" in \"$sdpp\" array");
        }
        pos = skip_ws(data, pos + 1);
    }
}
