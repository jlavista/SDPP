"""Strict structural validators and parsers for text-based SDPP embedded bindings.

Covers HTML, JavaScript, CSS and RFC 8259 JSON objects. Mirrors web/text-formats.ts.
All JSON offsets are raw UTF-8 byte offsets so splicing preserves original formatting
byte for byte, including non-ASCII UTF-8 content, indentation and line endings.
"""
from __future__ import annotations

from dataclasses import dataclass
import re


class TextFormatError(ValueError):
    """The text content is outside the supported structural profile for its binding."""


class TextDuplicateKeyError(TextFormatError):
    """A JSON object contains a duplicate key."""

    def __init__(self, message: str, key: str) -> None:
        super().__init__(message)
        self.key = key


def _decode_utf8_no_nul(data: bytes, label: str) -> str:
    if b"\x00" in data:
        raise TextFormatError(f"{label} must not contain NUL bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TextFormatError(f"{label} must be valid UTF-8") from exc


# --- HTML structural validator ------------------------------------------------

_HTML_WS = " \t\r\n\f"
_HTML_RAW_TAGS = frozenset(("script", "style", "textarea", "title"))
_HTML_DOCTYPE_RE = re.compile(r"^<!doctype\s+html(?:\s|>)", re.IGNORECASE)
_HTML_TAG_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9:-]*")


def check_html(data: bytes) -> None:
    """Validate that data is a complete UTF-8 HTML document ending cleanly with </html>."""
    text = _decode_utf8_no_nul(data, "HTML")
    if text.startswith("\ufeff"):
        text = text[1:]
    n = len(text)
    i = 0
    first_sig: str | None = None
    last_sig: str | None = None

    while i < n:
        if text[i] in _HTML_WS:
            i += 1
            continue
        if text[i] != "<":
            # Text content outside tags
            if first_sig is None:
                raise TextFormatError("HTML must begin with <!DOCTYPE html> or <html>")
            j = text.find("<", i)
            if j < 0:
                j = n
            if text[i:j].strip(_HTML_WS):
                last_sig = "text"
            i = j
            continue

        # HTML comment <!-- ... --> or --!>
        if text.startswith("<!--", i):
            body_start = i + 4
            # HTML5 special short comments <!--> and <!--->
            if text.startswith(">", body_start):
                i = body_start + 1
                continue
            if text.startswith("->", body_start):
                i = body_start + 2
                continue
            end_std = text.find("-->", body_start)
            end_alt = text.find("--!>", body_start)
            if end_std < 0 and end_alt < 0:
                raise TextFormatError("Unclosed HTML comment")
            if end_std >= 0 and (end_alt < 0 or end_std < end_alt):
                i = end_std + 3
            else:
                i = end_alt + 4
            continue

        # DOCTYPE declaration
        if text[i:i + 2].lower() == "<!" and _HTML_DOCTYPE_RE.match(text[i:]):
            gt = text.find(">", i + 2)
            if gt < 0:
                raise TextFormatError("Unclosed HTML DOCTYPE declaration")
            if first_sig is None:
                first_sig = "doctype"
            last_sig = "doctype"
            i = gt + 1
            continue

        # Closing tag </name ...>
        if text.startswith("</", i):
            m = _HTML_TAG_NAME_RE.match(text[i + 2:])
            if not m:
                raise TextFormatError("Malformed HTML closing tag")
            tag = m.group(0).lower()
            gt = text.find(">", i + 2 + len(tag))
            if gt < 0:
                raise TextFormatError("Unclosed HTML closing tag")
            if first_sig is None:
                raise TextFormatError("HTML must begin with <!DOCTYPE html> or <html>")
            last_sig = f"/{tag}"
            i = gt + 1
            continue

        # Opening tag <name ...>
        m = _HTML_TAG_NAME_RE.match(text[i + 1:])
        if not m:
            # Bare '<' in text (e.g. "a < b")
            if first_sig is None:
                raise TextFormatError("HTML must begin with <!DOCTYPE html> or <html>")
            last_sig = "text"
            i += 1
            continue

        tag = m.group(0).lower()
        p = i + 1 + len(tag)
        quote: str | None = None
        while p < n:
            ch = text[p]
            if quote is not None:
                if ch == quote:
                    quote = None
            else:
                if ch in ("'", '"'):
                    quote = ch
                elif ch == ">":
                    break
            p += 1
        if p >= n or quote is not None:
            raise TextFormatError("Unclosed HTML tag")
        if first_sig is None:
            if tag != "html":
                raise TextFormatError("HTML must begin with <!DOCTYPE html> or <html>")
            first_sig = "html"
        self_closing = text[p - 1] == "/"
        last_sig = tag
        i = p + 1

        # Raw text elements (<script>, <style>, <textarea>, <title>)
        if tag in _HTML_RAW_TAGS and not self_closing:
            close_re = re.compile(rf"</{tag}(?=[\s/>])", re.IGNORECASE)
            cm = close_re.search(text, i)
            if cm is None:
                raise TextFormatError(f"Unclosed <{tag}> element in HTML")
            gt = text.find(">", cm.end())
            if gt < 0:
                raise TextFormatError(f"Unclosed </{tag}> tag in HTML")
            last_sig = f"/{tag}"
            i = gt + 1

    if first_sig not in ("doctype", "html"):
        raise TextFormatError("HTML must begin with <!DOCTYPE html> or <html>")
    if last_sig != "/html":
        raise TextFormatError("HTML must end with </html>")


# --- JavaScript lexical validator ---------------------------------------------

_JS_REGEX_KEYWORDS = frozenset((
    "return", "case", "throw", "in", "of", "typeof", "void",
    "delete", "new", "yield", "await", "else", "do", "export", "default",
))
_JS_REGEX_PUNCT = frozenset("([{,;:=!?&|^~+*%<>")
_JS_LINE_TERMS = frozenset("\n\r\u2028\u2029")


def _is_js_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch in ("_", "$")


def _is_js_ident_part(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "$")


def check_js(data: bytes) -> None:
    """Validate that data is UTF-8 JavaScript with clean top-level lexical state at EOF."""
    if not data:
        raise TextFormatError("JavaScript file is empty")
    text = _decode_utf8_no_nul(data, "JavaScript")
    if text.startswith("\ufeff"):
        text = text[1:]
    n = len(text)
    i = 0
    if text.startswith("#!"):
        while i < n and text[i] not in _JS_LINE_TERMS:
            i += 1

    regex_allowed = True
    prev_word = ""
    # Stack of brace depths for nested `${ ... }` expressions inside template literals.
    template_braces: list[int] = []
    # For each open '(', whether its closing ')' starts a new statement (e.g. if (...) /re/).
    paren_stmt: list[bool] = []
    brace_depth = 0

    def scan_template(pos: int) -> int:
        nonlocal brace_depth, regex_allowed, prev_word
        while pos < n:
            ch = text[pos]
            if ch == "\\":
                pos += 2
                if pos > n:
                    raise TextFormatError("Unterminated escape in JavaScript template literal")
                continue
            if ch == "`":
                regex_allowed = False
                prev_word = ""
                return pos + 1
            if ch == "$" and pos + 1 < n and text[pos + 1] == "{":
                template_braces.append(brace_depth)
                brace_depth += 1
                regex_allowed = True
                prev_word = ""
                return pos + 2
            pos += 1
        raise TextFormatError("Unclosed template literal in JavaScript")

    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue

        # Comments and regex/division
        if ch == "/":
            nxt = text[i + 1] if i + 1 < n else ""
            if nxt == "/":
                i += 2
                while i < n and text[i] not in _JS_LINE_TERMS:
                    i += 1
                continue
            if nxt == "*":
                end = text.find("*/", i + 2)
                if end < 0:
                    raise TextFormatError("Unclosed block comment in JavaScript")
                i = end + 2
                continue
            if regex_allowed:
                i += 1
                in_class = False
                closed = False
                while i < n:
                    rc = text[i]
                    if rc in _JS_LINE_TERMS:
                        raise TextFormatError("Unterminated regular expression in JavaScript")
                    if rc == "\\":
                        i += 2
                        if i > n:
                            raise TextFormatError("Unterminated regular expression escape in JavaScript")
                        continue
                    if rc == "[":
                        in_class = True
                    elif rc == "]" and in_class:
                        in_class = False
                    elif rc == "/" and not in_class:
                        i += 1
                        while i < n and text[i].isalpha():
                            i += 1
                        closed = True
                        break
                    i += 1
                if not closed:
                    raise TextFormatError("Unclosed regular expression in JavaScript")
                regex_allowed = False
                prev_word = ""
                continue
            # Division operator
            if nxt == "=":
                i += 2
            else:
                i += 1
            regex_allowed = True
            prev_word = ""
            continue

        # Strings
        if ch in ("'", '"'):
            quote = ch
            i += 1
            closed = False
            while i < n:
                sc = text[i]
                if sc == "\\":
                    i += 2
                    if i > n:
                        raise TextFormatError("Unterminated string escape in JavaScript")
                    if text[i - 1] == "\r" and i < n and text[i] == "\n":
                        i += 1
                    continue
                if sc in ("\n", "\r"):
                    raise TextFormatError("Unterminated string literal in JavaScript")
                if sc == quote:
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise TextFormatError("Unclosed string literal in JavaScript")
            regex_allowed = False
            prev_word = ""
            continue

        # Template literals
        if ch == "`":
            i = scan_template(i + 1)
            continue

        # Braces (tracking template `${ ... }` expressions)
        if ch == "{":
            brace_depth += 1
            regex_allowed = True
            prev_word = ""
            i += 1
            continue
        if ch == "}":
            brace_depth -= 1
            if template_braces and brace_depth == template_braces[-1]:
                template_braces.pop()
                i = scan_template(i + 1)
                continue
            regex_allowed = True
            prev_word = ""
            i += 1
            continue

        # Identifiers / keywords
        if _is_js_ident_start(ch):
            start = i
            i += 1
            while i < n and _is_js_ident_part(text[i]):
                i += 1
            word = text[start:i]
            regex_allowed = word in _JS_REGEX_KEYWORDS
            prev_word = word
            continue

        # Numbers
        if ch.isdigit():
            i += 1
            while i < n and (text[i].isalnum() or text[i] in (".", "_")):
                i += 1
            regex_allowed = False
            prev_word = ""
            continue

        # Punctuators
        if ch == "(":
            paren_stmt.append(prev_word in ("if", "while", "for", "with"))
            regex_allowed = True
            prev_word = ""
            i += 1
            continue
        if ch == ")":
            regex_allowed = paren_stmt.pop() if paren_stmt else False
            prev_word = ""
            i += 1
            continue
        if ch == "]":
            regex_allowed = False
            prev_word = ""
            i += 1
            continue
        if ch in ("+", "-") and i + 1 < n and text[i + 1] == ch:
            prev_word = ""
            i += 2
            continue
        regex_allowed = ch in _JS_REGEX_PUNCT or ch == "-"
        prev_word = ""
        i += 1

    if template_braces:
        raise TextFormatError("Unclosed template expression in JavaScript")


# --- CSS lexical validator ----------------------------------------------------

def check_css(data: bytes) -> None:
    """Validate that data is UTF-8 CSS with clean top-level lexical state at EOF."""
    if not data:
        raise TextFormatError("CSS file is empty")
    text = _decode_utf8_no_nul(data, "CSS")
    if text.startswith("\ufeff"):
        text = text[1:]
    n = len(text)
    i = 0
    brace_depth = 0
    paren_depth = 0

    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end < 0:
                raise TextFormatError("Unclosed comment in CSS")
            i = end + 2
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            closed = False
            while i < n:
                sc = text[i]
                if sc == "\\":
                    i += 2
                    if i > n:
                        raise TextFormatError("Unterminated escape in CSS string")
                    if text[i - 1] == "\r" and i < n and text[i] == "\n":
                        i += 1
                    continue
                if sc in ("\n", "\r", "\f"):
                    raise TextFormatError("Unterminated string in CSS")
                if sc == quote:
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise TextFormatError("Unclosed string in CSS")
            continue
        if ch == "\\":
            if i + 1 >= n:
                raise TextFormatError("Dangling escape at end of CSS")
            i += 2
            continue
        if ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth -= 1
            if brace_depth < 0:
                raise TextFormatError("Unbalanced '}' in CSS")
        elif ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth -= 1
            if paren_depth < 0:
                raise TextFormatError("Unbalanced ')' in CSS")
        i += 1

    if brace_depth != 0 or paren_depth != 0:
        raise TextFormatError("Unclosed block or parentheses in CSS")


# --- Strict RFC 8259 JSON object parser (exact UTF-8 byte offsets) ------------

JSON_MAX_DEPTH = 256
_JSON_WS = frozenset((0x20, 0x09, 0x0A, 0x0D))
_JSON_HEX = frozenset(b"0123456789abcdefABCDEF")


@dataclass(frozen=True)
class JsonMember:
    key: str
    key_start: int
    val_start: int
    val_end: int


@dataclass(frozen=True)
class JsonObjectLayout:
    open_brace: int
    close_brace: int
    members: tuple[JsonMember, ...]


def _json_skip_ws(data: bytes, pos: int) -> int:
    n = len(data)
    while pos < n and data[pos] in _JSON_WS:
        pos += 1
    return pos


def _json_parse_string(data: bytes, pos: int) -> tuple[str, int]:
    n = len(data)
    if pos >= n or data[pos] != 0x22:
        raise TextFormatError("Expected JSON string")
    pos += 1
    out: list[str] = []
    seg_start = pos
    while pos < n:
        b = data[pos]
        if b == 0x22:
            if pos > seg_start:
                out.append(data[seg_start:pos].decode("utf-8"))
            return "".join(out), pos + 1
        if b < 0x20:
            raise TextFormatError("Unescaped control character in JSON string")
        if b == 0x5C:
            if pos > seg_start:
                out.append(data[seg_start:pos].decode("utf-8"))
            pos += 1
            if pos >= n:
                raise TextFormatError("Unterminated JSON string escape")
            esc = data[pos]
            if esc == 0x22:
                out.append('"')
                pos += 1
            elif esc == 0x5C:
                out.append("\\")
                pos += 1
            elif esc == 0x2F:
                out.append("/")
                pos += 1
            elif esc == 0x62:
                out.append("\b")
                pos += 1
            elif esc == 0x66:
                out.append("\f")
                pos += 1
            elif esc == 0x6E:
                out.append("\n")
                pos += 1
            elif esc == 0x72:
                out.append("\r")
                pos += 1
            elif esc == 0x74:
                out.append("\t")
                pos += 1
            elif esc == 0x75:
                if pos + 5 > n or not all(c in _JSON_HEX for c in data[pos + 1:pos + 5]):
                    raise TextFormatError("Invalid \\u escape in JSON string")
                code = int(data[pos + 1:pos + 5].decode("ascii"), 16)
                pos += 5
                if 0xD800 <= code <= 0xDBFF:
                    if (pos + 6 > n or data[pos:pos + 2] != b"\\u"
                            or not all(c in _JSON_HEX for c in data[pos + 2:pos + 6])):
                        raise TextFormatError("Unpaired high surrogate in JSON string")
                    low = int(data[pos + 2:pos + 6].decode("ascii"), 16)
                    if not (0xDC00 <= low <= 0xDFFF):
                        raise TextFormatError("Invalid surrogate pair in JSON string")
                    pos += 6
                    out.append(chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)))
                elif 0xDC00 <= code <= 0xDFFF:
                    raise TextFormatError("Unpaired low surrogate in JSON string")
                else:
                    out.append(chr(code))
            else:
                raise TextFormatError("Invalid escape sequence in JSON string")
            seg_start = pos
            continue
        pos += 1
    raise TextFormatError("Unterminated JSON string")


def _json_parse_number(data: bytes, pos: int) -> int:
    n = len(data)
    if pos < n and data[pos] == 0x2D:  # '-'
        pos += 1
    if pos >= n or not (0x30 <= data[pos] <= 0x39):
        raise TextFormatError("Invalid JSON number")
    if data[pos] == 0x30:  # '0'
        pos += 1
        if pos < n and 0x30 <= data[pos] <= 0x39:
            raise TextFormatError("Leading zero in JSON number")
    else:
        while pos < n and 0x30 <= data[pos] <= 0x39:
            pos += 1
    if pos < n and data[pos] == 0x2E:  # '.'
        pos += 1
        if pos >= n or not (0x30 <= data[pos] <= 0x39):
            raise TextFormatError("Invalid fractional part in JSON number")
        while pos < n and 0x30 <= data[pos] <= 0x39:
            pos += 1
    if pos < n and data[pos] in (0x65, 0x45):  # 'e' / 'E'
        pos += 1
        if pos < n and data[pos] in (0x2B, 0x2D):  # '+' / '-'
            pos += 1
        if pos >= n or not (0x30 <= data[pos] <= 0x39):
            raise TextFormatError("Invalid exponent in JSON number")
        while pos < n and 0x30 <= data[pos] <= 0x39:
            pos += 1
    return pos


def _json_parse_value(data: bytes, pos: int, depth: int) -> int:
    if depth > JSON_MAX_DEPTH:
        raise TextFormatError("JSON nesting exceeds maximum depth")
    n = len(data)
    if pos >= n:
        raise TextFormatError("Unexpected end of JSON")
    b = data[pos]
    if b == 0x7B:  # '{'
        _, end = _json_parse_object_inner(data, pos, depth + 1, collect=False)
        return end
    if b == 0x5B:  # '['
        pos = _json_skip_ws(data, pos + 1)
        if pos < n and data[pos] == 0x5D:
            return pos + 1
        while True:
            pos = _json_parse_value(data, pos, depth + 1)
            pos = _json_skip_ws(data, pos)
            if pos >= n:
                raise TextFormatError("Unterminated JSON array")
            if data[pos] == 0x5D:
                return pos + 1
            if data[pos] != 0x2C:
                raise TextFormatError("Expected ',' or ']' in JSON array")
            pos = _json_skip_ws(data, pos + 1)
    if b == 0x22:  # '"'
        _, end = _json_parse_string(data, pos)
        return end
    if b == 0x74 and data[pos:pos + 4] == b"true":
        return pos + 4
    if b == 0x66 and data[pos:pos + 5] == b"false":
        return pos + 5
    if b == 0x6E and data[pos:pos + 4] == b"null":
        return pos + 4
    if b == 0x2D or (0x30 <= b <= 0x39):
        return _json_parse_number(data, pos)
    raise TextFormatError("Invalid JSON value")


def _json_parse_object_inner(data: bytes, pos: int, depth: int, collect: bool) -> tuple[list[JsonMember], int]:
    if depth > JSON_MAX_DEPTH:
        raise TextFormatError("JSON nesting exceeds maximum depth")
    n = len(data)
    if pos >= n or data[pos] != 0x7B:
        raise TextFormatError("JSON root must be an object {...}")
    pos = _json_skip_ws(data, pos + 1)
    members: list[JsonMember] = []
    seen: set[str] = set()
    if pos < n and data[pos] == 0x7D:
        return members, pos + 1
    while True:
        key_start = pos
        key, pos = _json_parse_string(data, pos)
        if key in seen:
            raise TextDuplicateKeyError(f"Duplicate JSON object key: {key!r}", key)
        seen.add(key)
        pos = _json_skip_ws(data, pos)
        if pos >= n or data[pos] != 0x3A:
            raise TextFormatError("Expected ':' after JSON object key")
        val_start = _json_skip_ws(data, pos + 1)
        val_end = _json_parse_value(data, val_start, depth)
        if collect:
            members.append(JsonMember(key, key_start, val_start, val_end))
        pos = _json_skip_ws(data, val_end)
        if pos >= n:
            raise TextFormatError("Unterminated JSON object")
        if data[pos] == 0x7D:
            return members, pos + 1
        if data[pos] != 0x2C:
            raise TextFormatError("Expected ',' or '}' in JSON object")
        pos = _json_skip_ws(data, pos + 1)


def parse_json_object(data: bytes) -> JsonObjectLayout:
    """Strictly parse a UTF-8 RFC 8259 JSON object and return root member byte spans."""
    if data.startswith(b"\xef\xbb\xbf"):
        raise TextFormatError("JSON must not include a UTF-8 BOM")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TextFormatError("JSON must be valid UTF-8") from exc
    start = _json_skip_ws(data, 0)
    if start >= len(data) or data[start] != 0x7B:
        raise TextFormatError("JSON root must be an object {...}")
    members, end = _json_parse_object_inner(data, start, 1, collect=True)
    tail = _json_skip_ws(data, end)
    if tail != len(data):
        raise TextFormatError("Trailing characters after JSON object")
    return JsonObjectLayout(start, end - 1, tuple(members))


def parse_json_string_array(data: bytes, start: int, end: int) -> list[str]:
    """Parse a JSON array of strings from data[start:end]."""
    pos = start
    if pos >= end or data[pos] != 0x5B:
        raise TextFormatError('"$sdpp" value must be a JSON array of strings')
    pos = _json_skip_ws(data, pos + 1)
    items: list[str] = []
    if pos < end and data[pos] == 0x5D:
        if pos + 1 != end:
            raise TextFormatError('Malformed "$sdpp" array')
        return items
    while True:
        s, pos = _json_parse_string(data, pos)
        items.append(s)
        pos = _json_skip_ws(data, pos)
        if pos >= end:
            raise TextFormatError('Unterminated "$sdpp" array')
        if data[pos] == 0x5D:
            if pos + 1 != end:
                raise TextFormatError('Malformed "$sdpp" array')
            return items
        if data[pos] != 0x2C:
            raise TextFormatError('Expected "," or "]" in "$sdpp" array')
        pos = _json_skip_ws(data, pos + 1)
