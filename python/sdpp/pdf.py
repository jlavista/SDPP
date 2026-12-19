"""Strict PDF structure profile for the embedded SDPP PDF binding.

check_profile(content, anchor, start) establishes, without repair heuristics,
that the PDF's cross-reference chain is self-consistent:

* every cross-reference section (classic table or stream) reached from the
  final startxref through /Prev parses exactly;
* every in-use object offset in every revision points at a matching
  "N G obj" header, and each object (with any stream) parses to "endobj";
* objects and cross-reference sections do not overlap, and the bytes between
  them contain only whitespace, comments and earlier "startxref N" footers,
  so no unreferenced object exists for a repairing reader to find;
* the file is not encrypted, linearized, hybrid-reference or already signed.

It does not interpret page content or fonts.
"""
from __future__ import annotations

import re
import zlib

WS = b"\x00\t\n\x0c\r "
DELIM = b"()<>[]{}/%"
MAX_REVISIONS = 64
MAX_ENTRIES = 1_000_000
MAX_DEPTH = 64
MAX_INFLATE = 64 * 1024 * 1024
OBJ_HEADER = re.compile(rb"(\d{1,10})[\x00\t\n\x0c\r ]+(\d{1,5})[\x00\t\n\x0c\r ]+obj(?=[\x00\t\n\x0c\r ()<>\[\]{}/%])")
NUMBER = re.compile(rb"[+-]?(?:\d+(?:\.\d*)?|\.\d+)")
SUBSECTION = re.compile(rb"(\d{1,10}) +(\d{1,10})[ \t]*(?:\r\n|\n|\r)")
ENTRY = re.compile(rb"(\d{10}) (\d{5}) ([nf])(?: \r| \n|\r\n)")
EOL = re.compile(rb"\r\n|\n")


class ProfileError(ValueError):
    """The PDF is outside the supported structural profile."""


class Name(bytes):
    pass


class Ref(tuple):
    pass


class Parser:
    def __init__(self, data: bytes, end: int):
        self.d, self.end = data, end

    def skip(self, pos: int) -> int:
        d, end = self.d, self.end
        while pos < end:
            c = d[pos]
            if c in WS:
                pos += 1
            elif c == 0x25:  # %
                m = re.compile(rb"[\r\n]").search(d, pos, end)
                pos = m.start() if m else end
            else:
                break
        return pos

    def value(self, pos: int, depth: int = 0):
        if depth > MAX_DEPTH:
            raise ProfileError("PDF objects nested too deeply")
        d, end = self.d, self.end
        pos = self.skip(pos)
        if pos >= end:
            raise ProfileError("Unexpected end of PDF object")
        if d.startswith(b"<<", pos, end):
            out: dict = {}
            pos += 2
            while True:
                pos = self.skip(pos)
                if d.startswith(b">>", pos, end):
                    return out, pos + 2
                key, pos = self.value(pos, depth + 1)
                if not isinstance(key, Name):
                    raise ProfileError("PDF dictionary key is not a name")
                key_bytes = bytes(key)
                if key_bytes in out:
                    raise ProfileError("Duplicate key in PDF dictionary")
                out[key_bytes], pos = self.value(pos, depth + 1)
        c = d[pos]
        if c == 0x5B:  # [
            items, pos = [], pos + 1
            while True:
                pos = self.skip(pos)
                if pos < end and d[pos] == 0x5D:
                    return items, pos + 1
                item, pos = self.value(pos, depth + 1)
                items.append(item)
        if c == 0x3C:  # <hex>
            close = d.find(b">", pos + 1, end)
            if close < 0 or not re.fullmatch(rb"[0-9A-Fa-f\x00\t\n\x0c\r ]*", d[pos + 1:close]):
                raise ProfileError("Malformed PDF hex string")
            return b"", close + 1
        if c == 0x28:  # (literal)
            level, pos = 1, pos + 1
            while pos < end and level:
                ch = d[pos]
                pos += 2 if ch == 0x5C else 1
                level += 1 if ch == 0x28 else -1 if ch == 0x29 else 0
            if level:
                raise ProfileError("Unterminated PDF string")
            return b"", pos
        if c == 0x2F:  # /Name
            stop = pos + 1
            while stop < end and d[stop] not in WS and d[stop] not in DELIM:
                stop += 1
            raw = d[pos + 1:stop]
            try:
                name = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m[1], 16)]), raw)
            except ValueError as exc:
                raise ProfileError("Malformed PDF name") from exc
            return Name(name), stop
        m = NUMBER.match(d, pos, end)
        if m:
            text, after = m[0], m.end()
            if re.fullmatch(rb"\d+", text):
                ref = re.compile(rb"[\x00\t\n\x0c\r ]+(\d+)[\x00\t\n\x0c\r ]+R(?=[\x00\t\n\x0c\r ()<>\[\]{}/%]|$)").match(d, after, end)
                if ref:
                    return Ref((int(text), int(ref[1]))), ref.end()
                return int(text), after
            return float(text), after
        for word, val in ((b"true", True), (b"false", False), (b"null", None)):
            if d.startswith(word, pos, end):
                return val, pos + len(word)
        raise ProfileError("Unexpected token in PDF object")


def _inflate(data: bytes, parms) -> bytes:
    z = zlib.decompressobj()
    try:
        out = z.decompress(data, MAX_INFLATE)
    except zlib.error as exc:
        raise ProfileError("Corrupt FlateDecode stream") from exc
    if z.unconsumed_tail:
        raise ProfileError("PDF stream exceeds the supported size")
    if not z.eof:
        raise ProfileError("Truncated FlateDecode stream")
    if not isinstance(parms, dict):
        return out
    predictor = parms.get(b"Predictor", 1)
    if predictor == 1:
        return out
    if not isinstance(predictor, int) or not 10 <= predictor <= 15:
        raise ProfileError("Unsupported cross-reference stream predictor")
    if parms.get(b"Colors", 1) != 1 or parms.get(b"BitsPerComponent", 8) != 8:
        raise ProfileError("Unsupported cross-reference stream predictor parameters")
    columns = parms.get(b"Columns", 1)
    if not isinstance(columns, int) or not 1 <= columns <= MAX_INFLATE or len(out) // (columns + 1) > MAX_ENTRIES or len(out) % (columns + 1):
        raise ProfileError("Malformed predicted cross-reference stream")
    rows, prev = [], bytearray(columns)
    for i in range(0, len(out), columns + 1):
        kind, row = out[i], bytearray(out[i + 1:i + 1 + columns])
        for x in range(columns):
            left = row[x - 1] if x else 0
            up, up_left = prev[x], prev[x - 1] if x else 0
            if kind == 1:
                row[x] = (row[x] + left) & 255
            elif kind == 2:
                row[x] = (row[x] + up) & 255
            elif kind == 3:
                row[x] = (row[x] + ((left + up) >> 1)) & 255
            elif kind == 4:
                p = left + up - up_left
                pa, pb, pc = abs(p - left), abs(p - up), abs(p - up_left)
                row[x] = (row[x] + (left if pa <= pb and pa <= pc else up if pb <= pc else up_left)) & 255
            elif kind != 0:
                raise ProfileError("Malformed PNG predictor row")
        rows.append(bytes(row))
        prev = row
    return b"".join(rows)


def _decode_stream(data: bytes, val: dict, label: str) -> bytes:
    filt = val.get(b"Filter")
    if isinstance(filt, list) and len(filt) == 1:
        filt = filt[0]
    parms = val.get(b"DecodeParms")
    if isinstance(parms, list) and len(parms) == 1:
        parms = parms[0]
    if filt == b"FlateDecode":
        if parms is not None and not isinstance(parms, dict):
            raise ProfileError(f"Unsupported {label} decode parameters")
        return _inflate(data, parms)
    if filt is not None:
        raise ProfileError(f"Unsupported {label} filter")
    if len(data) > MAX_INFLATE:
        raise ProfileError(f"{label.capitalize()} exceeds the supported size")
    return data


class _Walker:
    def __init__(self, content: bytes, anchor: int):
        self.d, self.anchor = content, anchor
        self.p = Parser(content, anchor)
        self.objects: dict[int, tuple[int, int, int, object, tuple[int, int] | None]] = {}  # offset -> (num, gen, end, value, stream range)

    def object_at(self, off: int, num: int | None, gen: int | None, view: dict, resolve_length: bool = True):
        if off in self.objects:
            n, g, end, val, stream = self.objects[off]
            if (num is not None and n != num) or (gen is not None and g != gen):
                raise ProfileError("Cross-reference offset points to a different object")
            return val, end, stream
        d = self.d
        if not 0 < off < self.anchor:
            raise ProfileError("Cross-reference offset outside the PDF or not at an object boundary")
        pos = off
        while pos < self.anchor and d[pos] in WS:
            pos += 1
        if pos >= self.anchor or d[pos - 1] not in WS:
            raise ProfileError("Cross-reference offset outside the PDF or not at an object boundary")
        m = OBJ_HEADER.match(d, pos, self.anchor)
        if not m or (num is not None and int(m[1]) != num) or (gen is not None and int(m[2]) != gen):
            raise ProfileError("Cross-reference offset does not point to the expected object")
        val, pos = self.p.value(m.end())
        pos = self.p.skip(pos)
        stream = None
        if d.startswith(b"stream", pos):
            if not isinstance(val, dict):
                raise ProfileError("PDF stream without a dictionary")
            eol = EOL.match(d, pos + 6, self.anchor)
            if not eol:
                raise ProfileError("Malformed PDF stream keyword")
            length = val.get(b"Length")
            if isinstance(length, Ref) and resolve_length:
                entry = view.get(length[0])
                if not entry or entry[0] != 1:
                    raise ProfileError("PDF stream /Length refers to a missing object")
                length, _, _ = self.object_at(entry[1], length[0], entry[2], view, False)
            if not isinstance(length, int) or isinstance(length, bool) or length < 0:
                raise ProfileError("PDF stream /Length must be a non-negative integer")
            pos = eol.end() + length
            if pos > self.anchor:
                raise ProfileError("PDF stream extends past the end of the file")
            stream = (eol.end(), pos)
            while pos < self.anchor and d[pos] in WS:
                pos += 1
            if not d.startswith(b"endstream", pos):
                raise ProfileError("PDF stream /Length does not end at endstream")
            pos = self.p.skip(pos + 9)
        if not d.startswith(b"endobj", pos):
            raise ProfileError("PDF object does not end with endobj")
        end = pos + 6
        self.objects[off] = (int(m[1]), int(m[2]), end, val, stream)
        return val, end, stream

    def table(self, off: int):
        d, pos, entries = self.d, off + 4, {}
        if not d[pos:pos + 1] or d[pos] not in WS:
            raise ProfileError("Malformed xref keyword")
        while pos < self.anchor and d[pos] in WS:
            pos += 1
        while True:
            m = SUBSECTION.match(d, pos, self.anchor)
            if not m:
                break
            first, count = int(m[1]), int(m[2])
            pos = m.end()
            if len(entries) + count > MAX_ENTRIES or pos + 20 * count > self.anchor:
                raise ProfileError("Cross-reference table too large")
            for i in range(count):
                e = ENTRY.fullmatch(d, pos, pos + 20)
                if not e or first + i in entries:
                    raise ProfileError("Malformed cross-reference entry")
                entries[first + i] = (1, int(e[1]), int(e[2])) if e[3] == b"n" else (0, 0, 0)
                pos += 20
        while pos < self.anchor and d[pos] in WS:
            pos += 1
        if not d.startswith(b"trailer", pos):
            raise ProfileError("Cross-reference table must be followed by a trailer")
        trailer, pos = self.p.value(pos + 7)
        if not isinstance(trailer, dict):
            raise ProfileError("PDF trailer is not a dictionary")
        return entries, trailer, pos

    def stream(self, off: int):
        pos = off
        while pos < self.anchor and self.d[pos] in WS:
            pos += 1
        m = OBJ_HEADER.match(self.d, pos, self.anchor)
        if not m:
            raise ProfileError("startxref does not point to a cross-reference section")
        val, end, stream = self.object_at(off, None, None, {}, False)
        if not stream or not isinstance(val, dict) or val.get(b"Type") != b"XRef":
            raise ProfileError("startxref does not point to a cross-reference stream")
        data = _decode_stream(self.d[stream[0]:stream[1]], val, "cross-reference stream")
        widths, size = val.get(b"W"), val.get(b"Size")
        if (not isinstance(widths, list) or len(widths) != 3 or not all(isinstance(w, int) and 0 <= w <= 8 for w in widths)
                or not isinstance(size, int)):
            raise ProfileError("Malformed cross-reference stream /W or /Size")
        index = val.get(b"Index", [0, size])
        if not isinstance(index, list) or len(index) % 2 or not all(isinstance(i, int) and i >= 0 for i in index):
            raise ProfileError("Malformed cross-reference stream /Index")
        row = sum(widths)
        total = sum(index[1::2])
        if row == 0 or total > MAX_ENTRIES or len(data) != row * total:
            raise ProfileError("Cross-reference stream length does not match /W and /Index")
        entries, at = {}, 0

        def field(width: int, default: int) -> int:
            nonlocal at
            if not width:
                return default
            value = int.from_bytes(data[at:at + width], "big")
            at += width
            return value
        for first, count in zip(index[::2], index[1::2]):
            for num in range(first, first + count):
                kind, a, b = field(widths[0], 1), field(widths[1], 0), field(widths[2], 0)
                if num in entries or kind not in (0, 1, 2):
                    raise ProfileError("Malformed cross-reference stream entry")
                entries[num] = (kind, a, b)
        return entries, val, end

    def _inspect_objstm(self, val: dict, stream: tuple[int, int] | None) -> list[int]:
        if stream is None:
            raise ProfileError("Object stream is missing stream data")
        if b"Extends" in val:
            raise ProfileError("Extended object streams are not supported")
        count = val.get(b"N")
        if not isinstance(count, int) or isinstance(count, bool) or not 0 <= count <= MAX_ENTRIES:
            raise ProfileError("Malformed object stream /N")
        first = val.get(b"First")
        if not isinstance(first, int) or isinstance(first, bool) or first < 0:
            raise ProfileError("Malformed object stream /First")
        decoded = _decode_stream(self.d[stream[0]:stream[1]], val, "object stream")
        if first > len(decoded):
            raise ProfileError("Object stream /First exceeds decoded stream length")
        header = Parser(decoded, first)
        pos, prev_off = 0, 0
        body_len = len(decoded) - first
        pairs: list[tuple[int, int]] = []
        for i in range(count):
            obj_num, pos = header.value(pos)
            if not isinstance(obj_num, int) or isinstance(obj_num, bool) or obj_num <= 0:
                raise ProfileError("Malformed object number in object stream")
            rel_off, pos = header.value(pos)
            if not isinstance(rel_off, int) or isinstance(rel_off, bool) or not 0 <= rel_off <= body_len:
                raise ProfileError("Malformed object offset in object stream")
            if i > 0 and rel_off < prev_off:
                raise ProfileError("Object stream offsets are not monotonically non-decreasing")
            prev_off = rel_off
            pairs.append((obj_num, rel_off))
        if header.skip(pos) != first:
            raise ProfileError("Trailing data in object stream header")
        if pairs:
            first_start = first + pairs[0][1]
            if Parser(decoded, first_start).skip(first) != first_start:
                raise ProfileError("Unreferenced data before first compressed object")
            for i, (_, rel_off) in enumerate(pairs):
                start_pos = first + rel_off
                next_pos = first + pairs[i + 1][1] if i + 1 < count else len(decoded)
                item = Parser(decoded, next_pos)
                obj_val, after = item.value(start_pos)
                if item.skip(after) != next_pos:
                    raise ProfileError("Unreferenced data in object stream")
                if isinstance(obj_val, dict) and obj_val.get(b"Type") in (b"ObjStm", b"XRef"):
                    raise ProfileError("Nested object or cross-reference stream in object stream")
                _reject_features(obj_val)
        elif Parser(decoded, len(decoded)).skip(first) != len(decoded):
            raise ProfileError("Unreferenced data in empty object stream")
        return [obj_num for obj_num, _ in pairs]

    def run(self, start: int):
        sections, at, seen = [], start, set()
        while True:
            if at in seen or len(sections) >= MAX_REVISIONS or not 0 < at < self.anchor:
                raise ProfileError("Invalid or looping /Prev cross-reference chain")
            seen.add(at)
            entries, trailer, end = self.table(at) if self.d.startswith(b"xref", at) else self.stream(at)
            if b"XRefStm" in trailer:
                raise ProfileError("Hybrid-reference PDFs are not supported")
            if b"Encrypt" in trailer:
                raise ProfileError("Encrypted PDFs are not supported")
            size = trailer.get(b"Size")
            if not isinstance(size, int) or any(num >= size for num in entries):
                raise ProfileError("Cross-reference entries exceed the trailer /Size")
            sections.append((at, end, entries, trailer))
            prev = trailer.get(b"Prev")
            if prev is None:
                break
            if not isinstance(prev, int):
                raise ProfileError("Malformed /Prev")
            at = prev

        intervals = {s[0]: s[1] for s in sections}
        view: dict = {}
        for _, _, entries, _ in reversed(sections):
            view = {**view, **entries}
            for num, (kind, a, b) in entries.items():
                if kind == 1 and num:
                    _, end, _ = self.object_at(a, num, b, view)
                    if intervals.setdefault(a, end) != end:
                        raise ProfileError("Overlapping PDF structures")
        objstms: dict[int, list[int]] = {}
        for off, (_, _, _, val, stream) in self.objects.items():
            if isinstance(val, dict) and val.get(b"Type") == b"ObjStm":
                objstms[off] = self._inspect_objstm(val, stream)
        for num, (kind, a, b) in view.items():
            if kind == 2:
                holder = view.get(a)
                if not holder or holder[0] != 1 or holder[2] != 0 or holder[1] not in objstms:
                    raise ProfileError("Compressed object refers to a missing or non-object-stream")
                members = objstms[holder[1]]
                if not 0 <= b < len(members) or members[b] != num:
                    raise ProfileError("Compressed object index does not match object stream header")

        root = sections[0][3].get(b"Root")
        if not isinstance(root, Ref) or view.get(root[0], (0,))[0] == 0:
            raise ProfileError("PDF /Root is missing or not in use")
        for _, _, _, trailer in sections:
            _reject_features(trailer)
        for _, _, _, val, _ in self.objects.values():
            _reject_features(val)

        pos = 0
        for start_at, end in sorted(intervals.items()):
            if start_at < pos or not _gap_ok(self.d, pos, start_at):
                raise ProfileError("PDF contains overlapping or unreferenced data")
            pos = end
        if not _gap_ok(self.d, pos, self.anchor):
            raise ProfileError("PDF contains unreferenced data after the last revision")


def _reject_features(val, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        return
    if isinstance(val, dict):
        if b"Encrypt" in val:
            raise ProfileError("Encrypted PDFs are not supported")
        if b"Linearized" in val:
            raise ProfileError("Linearized PDFs are not supported")
        if b"ByteRange" in val or val.get(b"Type") in (b"Sig", b"DocTimeStamp"):
            raise ProfileError("PDFs with existing digital signatures are not supported")
        for item in val.values():
            _reject_features(item, depth + 1)
    elif isinstance(val, list):
        for item in val:
            _reject_features(item, depth + 1)


def _gap_ok(d: bytes, pos: int, end: int) -> bool:
    while pos < end:
        c = d[pos]
        if c in WS:
            pos += 1
        elif c == 0x25:
            m = re.compile(rb"[\r\n]").search(d, pos, end)
            pos = m.start() if m else end
        elif d.startswith(b"startxref", pos):
            m = re.compile(rb"startxref[\x00\t\n\x0c\r ]+\d{1,20}").match(d, pos, end)
            if not m:
                return False
            pos = m.end()
        else:
            return False
    return True


def check_profile(content: bytes, anchor: int, start: int) -> None:
    """Raise ProfileError unless content satisfies the strict structure profile."""
    _Walker(content, anchor).run(start)
