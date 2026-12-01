// Strict structural validators and parsers for text-based SDPP embedded bindings.
// Mirrors python/sdpp/text_formats.py.
// All JSON offsets are raw UTF-8 byte offsets so splicing preserves original formatting
// byte for byte, including non-ASCII UTF-8 content, indentation and line endings.

export class TextFormatError extends Error {}

export class TextDuplicateKeyError extends TextFormatError {
  readonly key: string;
  constructor(message: string, key: string) {
    super(message);
    this.key = key;
  }
}

const utf8Strict = new TextDecoder('utf-8', { fatal: true });

function decodeUtf8NoNul(data: Uint8Array, label: string): string {
  if (data.includes(0)) throw new TextFormatError(`${label} must not contain NUL bytes`);
  try {
    return utf8Strict.decode(data);
  } catch {
    throw new TextFormatError(`${label} must be valid UTF-8`);
  }
}

// --- HTML structural validator ------------------------------------------------

const HTML_WS = new Set([' ', '\t', '\r', '\n', '\f']);
const HTML_RAW_TAGS = new Set(['script', 'style', 'textarea', 'title']);
const HTML_DOCTYPE_RE = /^<!doctype\s+html(?:\s|>)/i;
const HTML_TAG_NAME_RE = /^[A-Za-z][A-Za-z0-9:-]*/;

export function checkHtml(data: Uint8Array): void {
  let text = decodeUtf8NoNul(data, 'HTML');
  if (text.startsWith('\ufeff')) text = text.slice(1);
  const n = text.length;
  let i = 0;
  let firstSig: string | undefined;
  let lastSig: string | undefined;

  while (i < n) {
    if (HTML_WS.has(text[i])) { i++; continue; }
    if (text[i] !== '<') {
      if (!firstSig) throw new TextFormatError('HTML must begin with <!DOCTYPE html> or <html>');
      let j = text.indexOf('<', i);
      if (j < 0) j = n;
      if (text.slice(i, j).replace(/[ \t\r\n\f]+/g, '')) lastSig = 'text';
      i = j;
      continue;
    }

    if (text.startsWith('<!--', i)) {
      const bodyStart = i + 4;
      if (text.startsWith('>', bodyStart)) { i = bodyStart + 1; continue; }
      if (text.startsWith('->', bodyStart)) { i = bodyStart + 2; continue; }
      const endStd = text.indexOf('-->', bodyStart);
      const endAlt = text.indexOf('--!>', bodyStart);
      if (endStd < 0 && endAlt < 0) throw new TextFormatError('Unclosed HTML comment');
      if (endStd >= 0 && (endAlt < 0 || endStd < endAlt)) i = endStd + 3;
      else i = endAlt + 4;
      continue;
    }

    if (text.slice(i, i + 2).toLowerCase() === '<!' && HTML_DOCTYPE_RE.test(text.slice(i))) {
      const gt = text.indexOf('>', i + 2);
      if (gt < 0) throw new TextFormatError('Unclosed HTML DOCTYPE declaration');
      if (!firstSig) firstSig = 'doctype';
      lastSig = 'doctype';
      i = gt + 1;
      continue;
    }

    if (text.startsWith('</', i)) {
      const m = HTML_TAG_NAME_RE.exec(text.slice(i + 2));
      if (!m) throw new TextFormatError('Malformed HTML closing tag');
      const tag = m[0].toLowerCase();
      const gt = text.indexOf('>', i + 2 + tag.length);
      if (gt < 0) throw new TextFormatError('Unclosed HTML closing tag');
      if (!firstSig) throw new TextFormatError('HTML must begin with <!DOCTYPE html> or <html>');
      lastSig = `/${tag}`;
      i = gt + 1;
      continue;
    }

    const m = HTML_TAG_NAME_RE.exec(text.slice(i + 1));
    if (!m) {
      if (!firstSig) throw new TextFormatError('HTML must begin with <!DOCTYPE html> or <html>');
      lastSig = 'text';
      i++;
      continue;
    }

    const tag = m[0].toLowerCase();
    let p = i + 1 + tag.length;
    let quote: string | undefined;
    while (p < n) {
      const ch = text[p];
      if (quote) {
        if (ch === quote) quote = undefined;
      } else {
        if (ch === "'" || ch === '"') quote = ch;
        else if (ch === '>') break;
      }
      p++;
    }
    if (p >= n || quote) throw new TextFormatError('Unclosed HTML tag');
    if (!firstSig) {
      if (tag !== 'html') throw new TextFormatError('HTML must begin with <!DOCTYPE html> or <html>');
      firstSig = 'html';
    }
    const selfClosing = text[p - 1] === '/';
    lastSig = tag;
    i = p + 1;

    if (HTML_RAW_TAGS.has(tag) && !selfClosing) {
      const closeRe = new RegExp(`</${tag}(?=[\\s/>])`, 'gi');
      closeRe.lastIndex = i;
      const cm = closeRe.exec(text);
      if (!cm) throw new TextFormatError(`Unclosed <${tag}> element in HTML`);
      const gt = text.indexOf('>', cm.index + cm[0].length);
      if (gt < 0) throw new TextFormatError(`Unclosed </${tag}> tag in HTML`);
      lastSig = `/${tag}`;
      i = gt + 1;
    }
  }

  if (firstSig !== 'doctype' && firstSig !== 'html') {
    throw new TextFormatError('HTML must begin with <!DOCTYPE html> or <html>');
  }
  if (lastSig !== '/html') throw new TextFormatError('HTML must end with </html>');
}

// --- JavaScript lexical validator ---------------------------------------------

const JS_REGEX_KEYWORDS = new Set([
  'return', 'case', 'throw', 'in', 'of', 'typeof', 'void',
  'delete', 'new', 'yield', 'await', 'else', 'do', 'export', 'default',
]);
const JS_REGEX_PUNCT = new Set('([{,;:=!?&|^~+*%<>'.split(''));
const JS_LINE_TERMS = new Set(['\n', '\r', '\u2028', '\u2029']);
const IS_LETTER = /^\p{L}$/u;
const IS_ALNUM = /^[\p{L}\p{N}]$/u;
const IS_SPACE = /^\s$/;
const IS_DIGIT = /^[0-9]$/;

const isJsIdentStart = (ch: string) => ch === '_' || ch === '$' || IS_LETTER.test(ch);
const isJsIdentPart = (ch: string) => ch === '_' || ch === '$' || IS_ALNUM.test(ch);

export function checkJs(data: Uint8Array): void {
  if (!data.length) throw new TextFormatError('JavaScript file is empty');
  let text = decodeUtf8NoNul(data, 'JavaScript');
  if (text.startsWith('\ufeff')) text = text.slice(1);
  const n = text.length;
  let i = 0;
  if (text.startsWith('#!')) {
    while (i < n && !JS_LINE_TERMS.has(text[i])) i++;
  }

  let regexAllowed = true;
  let prevWord = '';
  const templateBraces: number[] = [];
  const parenStmt: boolean[] = [];
  let braceDepth = 0;

  function scanTemplate(pos: number): number {
    while (pos < n) {
      const ch = text[pos];
      if (ch === '\\') {
        pos += 2;
        if (pos > n) throw new TextFormatError('Unterminated escape in JavaScript template literal');
        continue;
      }
      if (ch === '`') {
        regexAllowed = false;
        prevWord = '';
        return pos + 1;
      }
      if (ch === '$' && pos + 1 < n && text[pos + 1] === '{') {
        templateBraces.push(braceDepth);
        braceDepth++;
        regexAllowed = true;
        prevWord = '';
        return pos + 2;
      }
      pos++;
    }
    throw new TextFormatError('Unclosed template literal in JavaScript');
  }

  while (i < n) {
    const ch = text[i];
    if (IS_SPACE.test(ch)) { i++; continue; }

    if (ch === '/') {
      const nxt = i + 1 < n ? text[i + 1] : '';
      if (nxt === '/') {
        i += 2;
        while (i < n && !JS_LINE_TERMS.has(text[i])) i++;
        continue;
      }
      if (nxt === '*') {
        const end = text.indexOf('*/', i + 2);
        if (end < 0) throw new TextFormatError('Unclosed block comment in JavaScript');
        i = end + 2;
        continue;
      }
      if (regexAllowed) {
        i++;
        let inClass = false;
        let closed = false;
        while (i < n) {
          const rc = text[i];
          if (JS_LINE_TERMS.has(rc)) throw new TextFormatError('Unterminated regular expression in JavaScript');
          if (rc === '\\') {
            i += 2;
            if (i > n) throw new TextFormatError('Unterminated regular expression escape in JavaScript');
            continue;
          }
          if (rc === '[') inClass = true;
          else if (rc === ']' && inClass) inClass = false;
          else if (rc === '/' && !inClass) {
            i++;
            while (i < n && IS_LETTER.test(text[i])) i++;
            closed = true;
            break;
          }
          i++;
        }
        if (!closed) throw new TextFormatError('Unclosed regular expression in JavaScript');
        regexAllowed = false;
        prevWord = '';
        continue;
      }
      i += nxt === '=' ? 2 : 1;
      regexAllowed = true;
      prevWord = '';
      continue;
    }

    if (ch === "'" || ch === '"') {
      const quote = ch;
      i++;
      let closed = false;
      while (i < n) {
        const sc = text[i];
        if (sc === '\\') {
          i += 2;
          if (i > n) throw new TextFormatError('Unterminated string escape in JavaScript');
          if (text[i - 1] === '\r' && i < n && text[i] === '\n') i++;
          continue;
        }
        if (sc === '\n' || sc === '\r') throw new TextFormatError('Unterminated string literal in JavaScript');
        if (sc === quote) { i++; closed = true; break; }
        i++;
      }
      if (!closed) throw new TextFormatError('Unclosed string literal in JavaScript');
      regexAllowed = false;
      prevWord = '';
      continue;
    }

    if (ch === '`') { i = scanTemplate(i + 1); continue; }

    if (ch === '{') {
      braceDepth++;
      regexAllowed = true;
      prevWord = '';
      i++;
      continue;
    }
    if (ch === '}') {
      braceDepth--;
      if (templateBraces.length && braceDepth === templateBraces[templateBraces.length - 1]) {
        templateBraces.pop();
        i = scanTemplate(i + 1);
        continue;
      }
      regexAllowed = true;
      prevWord = '';
      i++;
      continue;
    }

    if (isJsIdentStart(ch)) {
      const start = i++;
      while (i < n && isJsIdentPart(text[i])) i++;
      const word = text.slice(start, i);
      regexAllowed = JS_REGEX_KEYWORDS.has(word);
      prevWord = word;
      continue;
    }

    if (IS_DIGIT.test(ch)) {
      i++;
      while (i < n && (IS_ALNUM.test(text[i]) || text[i] === '.' || text[i] === '_')) i++;
      regexAllowed = false;
      prevWord = '';
      continue;
    }

    if (ch === '(') {
      parenStmt.push(prevWord === 'if' || prevWord === 'while' || prevWord === 'for' || prevWord === 'with');
      regexAllowed = true;
      prevWord = '';
      i++;
      continue;
    }
    if (ch === ')') {
      regexAllowed = parenStmt.length ? parenStmt.pop()! : false;
      prevWord = '';
      i++;
      continue;
    }
    if (ch === ']') {
      regexAllowed = false;
      prevWord = '';
      i++;
      continue;
    }
    if ((ch === '+' || ch === '-') && i + 1 < n && text[i + 1] === ch) {
      prevWord = '';
      i += 2;
      continue;
    }
    regexAllowed = JS_REGEX_PUNCT.has(ch) || ch === '-';
    prevWord = '';
    i++;
  }

  if (templateBraces.length) throw new TextFormatError('Unclosed template expression in JavaScript');
}

// --- CSS lexical validator ----------------------------------------------------

export function checkCss(data: Uint8Array): void {
  if (!data.length) throw new TextFormatError('CSS file is empty');
  let text = decodeUtf8NoNul(data, 'CSS');
  if (text.startsWith('\ufeff')) text = text.slice(1);
  const n = text.length;
  let i = 0;
  let braceDepth = 0;
  let parenDepth = 0;

  while (i < n) {
    const ch = text[i];
    if (ch === '/' && i + 1 < n && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      if (end < 0) throw new TextFormatError('Unclosed comment in CSS');
      i = end + 2;
      continue;
    }
    if (ch === "'" || ch === '"') {
      const quote = ch;
      i++;
      let closed = false;
      while (i < n) {
        const sc = text[i];
        if (sc === '\\') {
          i += 2;
          if (i > n) throw new TextFormatError('Unterminated escape in CSS string');
          if (text[i - 1] === '\r' && i < n && text[i] === '\n') i++;
          continue;
        }
        if (sc === '\n' || sc === '\r' || sc === '\f') throw new TextFormatError('Unterminated string in CSS');
        if (sc === quote) { i++; closed = true; break; }
        i++;
      }
      if (!closed) throw new TextFormatError('Unclosed string in CSS');
      continue;
    }
    if (ch === '\\') {
      if (i + 1 >= n) throw new TextFormatError('Dangling escape at end of CSS');
      i += 2;
      continue;
    }
    if (ch === '{') braceDepth++;
    else if (ch === '}') {
      braceDepth--;
      if (braceDepth < 0) throw new TextFormatError("Unbalanced '}' in CSS");
    } else if (ch === '(') parenDepth++;
    else if (ch === ')') {
      parenDepth--;
      if (parenDepth < 0) throw new TextFormatError("Unbalanced ')' in CSS");
    }
    i++;
  }

  if (braceDepth !== 0 || parenDepth !== 0) {
    throw new TextFormatError('Unclosed block or parentheses in CSS');
  }
}

// --- Strict RFC 8259 JSON object parser (exact UTF-8 byte offsets) ------------

const JSON_MAX_DEPTH = 256;

export interface JsonMember {
  key: string;
  keyStart: number;
  valStart: number;
  valEnd: number;
}

export interface JsonObjectLayout {
  openBrace: number;
  closeBrace: number;
  members: JsonMember[];
}

const isJsonWs = (b: number) => b === 0x20 || b === 0x09 || b === 0x0A || b === 0x0D;
const isHex = (b: number) => (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46) || (b >= 0x61 && b <= 0x66);
const hexVal = (b: number) => b <= 0x39 ? b - 0x30 : (b <= 0x46 ? b - 0x37 : b - 0x57);

function jsonSkipWs(data: Uint8Array, pos: number): number {
  while (pos < data.length && isJsonWs(data[pos])) pos++;
  return pos;
}

function readHex4(data: Uint8Array, pos: number): number {
  if (pos + 4 > data.length) throw new TextFormatError('Invalid \\u escape in JSON string');
  let v = 0;
  for (let i = 0; i < 4; i++) {
    const b = data[pos + i];
    if (!isHex(b)) throw new TextFormatError('Invalid \\u escape in JSON string');
    v = (v << 4) | hexVal(b);
  }
  return v;
}

function jsonParseString(data: Uint8Array, pos: number): [string, number] {
  const n = data.length;
  if (pos >= n || data[pos] !== 0x22) throw new TextFormatError('Expected JSON string');
  pos++;
  const out: string[] = [];
  let segStart = pos;
  while (pos < n) {
    const b = data[pos];
    if (b === 0x22) {
      if (pos > segStart) out.push(utf8Strict.decode(data.subarray(segStart, pos)));
      return [out.join(''), pos + 1];
    }
    if (b < 0x20) throw new TextFormatError('Unescaped control character in JSON string');
    if (b === 0x5C) {
      if (pos > segStart) out.push(utf8Strict.decode(data.subarray(segStart, pos)));
      pos++;
      if (pos >= n) throw new TextFormatError('Unterminated JSON string escape');
      const esc = data[pos];
      if (esc === 0x22) { out.push('"'); pos++; }
      else if (esc === 0x5C) { out.push('\\'); pos++; }
      else if (esc === 0x2F) { out.push('/'); pos++; }
      else if (esc === 0x62) { out.push('\b'); pos++; }
      else if (esc === 0x66) { out.push('\f'); pos++; }
      else if (esc === 0x6E) { out.push('\n'); pos++; }
      else if (esc === 0x72) { out.push('\r'); pos++; }
      else if (esc === 0x74) { out.push('\t'); pos++; }
      else if (esc === 0x75) {
        const code = readHex4(data, pos + 1);
        pos += 5;
        if (code >= 0xD800 && code <= 0xDBFF) {
          if (pos + 6 > n || data[pos] !== 0x5C || data[pos + 1] !== 0x75) {
            throw new TextFormatError('Unpaired high surrogate in JSON string');
          }
          const low = readHex4(data, pos + 2);
          if (low < 0xDC00 || low > 0xDFFF) throw new TextFormatError('Invalid surrogate pair in JSON string');
          pos += 6;
          out.push(String.fromCodePoint(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)));
        } else if (code >= 0xDC00 && code <= 0xDFFF) {
          throw new TextFormatError('Unpaired low surrogate in JSON string');
        } else {
          out.push(String.fromCharCode(code));
        }
      } else {
        throw new TextFormatError('Invalid escape sequence in JSON string');
      }
      segStart = pos;
      continue;
    }
    pos++;
  }
  throw new TextFormatError('Unterminated JSON string');
}

function jsonParseNumber(data: Uint8Array, pos: number): number {
  const n = data.length;
  if (pos < n && data[pos] === 0x2D) pos++;
  if (pos >= n || data[pos] < 0x30 || data[pos] > 0x39) throw new TextFormatError('Invalid JSON number');
  if (data[pos] === 0x30) {
    pos++;
    if (pos < n && data[pos] >= 0x30 && data[pos] <= 0x39) throw new TextFormatError('Leading zero in JSON number');
  } else {
    while (pos < n && data[pos] >= 0x30 && data[pos] <= 0x39) pos++;
  }
  if (pos < n && data[pos] === 0x2E) {
    pos++;
    if (pos >= n || data[pos] < 0x30 || data[pos] > 0x39) throw new TextFormatError('Invalid fractional part in JSON number');
    while (pos < n && data[pos] >= 0x30 && data[pos] <= 0x39) pos++;
  }
  if (pos < n && (data[pos] === 0x65 || data[pos] === 0x45)) {
    pos++;
    if (pos < n && (data[pos] === 0x2B || data[pos] === 0x2D)) pos++;
    if (pos >= n || data[pos] < 0x30 || data[pos] > 0x39) throw new TextFormatError('Invalid exponent in JSON number');
    while (pos < n && data[pos] >= 0x30 && data[pos] <= 0x39) pos++;
  }
  return pos;
}

function jsonParseValue(data: Uint8Array, pos: number, depth: number): number {
  if (depth > JSON_MAX_DEPTH) throw new TextFormatError('JSON nesting exceeds maximum depth');
  const n = data.length;
  if (pos >= n) throw new TextFormatError('Unexpected end of JSON');
  const b = data[pos];
  if (b === 0x7B) return jsonParseObjectInner(data, pos, depth + 1, false)[1];
  if (b === 0x5B) {
    pos = jsonSkipWs(data, pos + 1);
    if (pos < n && data[pos] === 0x5D) return pos + 1;
    for (;;) {
      pos = jsonParseValue(data, pos, depth + 1);
      pos = jsonSkipWs(data, pos);
      if (pos >= n) throw new TextFormatError('Unterminated JSON array');
      if (data[pos] === 0x5D) return pos + 1;
      if (data[pos] !== 0x2C) throw new TextFormatError("Expected ',' or ']' in JSON array");
      pos = jsonSkipWs(data, pos + 1);
    }
  }
  if (b === 0x22) return jsonParseString(data, pos)[1];
  if (b === 0x74 && data[pos + 1] === 0x72 && data[pos + 2] === 0x75 && data[pos + 3] === 0x65) return pos + 4;
  if (b === 0x66 && data[pos + 1] === 0x61 && data[pos + 2] === 0x6C && data[pos + 3] === 0x73 && data[pos + 4] === 0x65) return pos + 5;
  if (b === 0x6E && data[pos + 1] === 0x75 && data[pos + 2] === 0x6C && data[pos + 3] === 0x6C) return pos + 4;
  if (b === 0x2D || (b >= 0x30 && b <= 0x39)) return jsonParseNumber(data, pos);
  throw new TextFormatError('Invalid JSON value');
}

function jsonParseObjectInner(data: Uint8Array, pos: number, depth: number, collect: boolean): [JsonMember[], number] {
  if (depth > JSON_MAX_DEPTH) throw new TextFormatError('JSON nesting exceeds maximum depth');
  const n = data.length;
  if (pos >= n || data[pos] !== 0x7B) throw new TextFormatError('JSON root must be an object {...}');
  pos = jsonSkipWs(data, pos + 1);
  const members: JsonMember[] = [];
  const seen = new Set<string>();
  if (pos < n && data[pos] === 0x7D) return [members, pos + 1];
  for (;;) {
    const keyStart = pos;
    const [key, afterKey] = jsonParseString(data, pos);
    pos = afterKey;
    if (seen.has(key)) throw new TextDuplicateKeyError(`Duplicate JSON object key: ${JSON.stringify(key)}`, key);
    seen.add(key);
    pos = jsonSkipWs(data, pos);
    if (pos >= n || data[pos] !== 0x3A) throw new TextFormatError("Expected ':' after JSON object key");
    const valStart = jsonSkipWs(data, pos + 1);
    const valEnd = jsonParseValue(data, valStart, depth);
    if (collect) members.push({ key, keyStart, valStart, valEnd });
    pos = jsonSkipWs(data, valEnd);
    if (pos >= n) throw new TextFormatError('Unterminated JSON object');
    if (data[pos] === 0x7D) return [members, pos + 1];
    if (data[pos] !== 0x2C) throw new TextFormatError("Expected ',' or '}' in JSON object");
    pos = jsonSkipWs(data, pos + 1);
  }
}

export function parseJsonObject(data: Uint8Array): JsonObjectLayout {
  if (data.length >= 3 && data[0] === 0xEF && data[1] === 0xBB && data[2] === 0xBF) {
    throw new TextFormatError('JSON must not include a UTF-8 BOM');
  }
  try {
    utf8Strict.decode(data);
  } catch {
    throw new TextFormatError('JSON must be valid UTF-8');
  }
  const start = jsonSkipWs(data, 0);
  if (start >= data.length || data[start] !== 0x7B) throw new TextFormatError('JSON root must be an object {...}');
  const [members, end] = jsonParseObjectInner(data, start, 1, true);
  if (jsonSkipWs(data, end) !== data.length) throw new TextFormatError('Trailing characters after JSON object');
  return { openBrace: start, closeBrace: end - 1, members };
}

export function parseJsonStringArray(data: Uint8Array, start: number, end: number): string[] {
  let pos = start;
  if (pos >= end || data[pos] !== 0x5B) throw new TextFormatError('"$sdpp" value must be a JSON array of strings');
  pos = jsonSkipWs(data, pos + 1);
  const items: string[] = [];
  if (pos < end && data[pos] === 0x5D) {
    if (pos + 1 !== end) throw new TextFormatError('Malformed "$sdpp" array');
    return items;
  }
  for (;;) {
    const [s, after] = jsonParseString(data, pos);
    items.push(s);
    pos = jsonSkipWs(data, after);
    if (pos >= end) throw new TextFormatError('Unterminated "$sdpp" array');
    if (data[pos] === 0x5D) {
      if (pos + 1 !== end) throw new TextFormatError('Malformed "$sdpp" array');
      return items;
    }
    if (data[pos] !== 0x2C) throw new TextFormatError('Expected "," or "]" in "$sdpp" array');
    pos = jsonSkipWs(data, pos + 1);
  }
}
