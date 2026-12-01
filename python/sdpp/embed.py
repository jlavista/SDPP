"""Experimental embedded SDPP bindings for PNG, JPEG, PDF, MP4 and MP3.

Each binding defines exactly one inert SDPP block. Its payload uses the
detached sidecar framing (1 to 32 records, each terminated by LF). The
protected bytes C are the file with that block removed, and records are signed
with the binding identifier as F. A signed file is accepted only if inserting
its payload into C at the binding's canonical position reproduces the file
byte for byte, which rules out duplicate, misplaced or padded blocks.
"""
from __future__ import annotations

import hashlib
import re
import zlib
from collections.abc import Callable
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .core import MAX_SIDECAR, FormatError, sign_line, split_sidecar
from .pdf import ProfileError, check_profile


class EmbedError(FormatError):
    """A file carries an SDPP block that is malformed or misplaced."""


class UnsupportedContainer(FormatError):
    """The file is outside the supported structural profile for its binding."""


class UnsupportedProfile(EmbedError):
    """A signed file's content is outside the binding's supported structure; report Unable to verify."""


@dataclass(frozen=True)
class Extracted:
    binding: str
    content: bytes
    payload: bytes | None


# --- PNG: private ancillary chunk "sdPP" immediately before IEND ------------

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_CHUNK = b"sdPP"


def _png_chunks(data: bytes) -> list[tuple[bytes, int, int]]:
    if not data.startswith(PNG_SIGNATURE):
        raise UnsupportedContainer("Not a PNG file")
    pos, chunks = len(PNG_SIGNATURE), []
    while True:
        if pos + 12 > len(data):
            raise UnsupportedContainer("Truncated PNG chunk")
        length = int.from_bytes(data[pos:pos + 4], "big")
        end = pos + 12 + length
        ctype = data[pos + 4:pos + 8]
        if length > 0x7FFFFFFF or end > len(data) or not re.fullmatch(rb"[A-Za-z]{4}", ctype):
            raise UnsupportedContainer("Malformed PNG chunk")
        if zlib.crc32(data[pos + 4:end - 4]) != int.from_bytes(data[end - 4:end], "big"):
            raise UnsupportedContainer("PNG chunk CRC mismatch")
        chunks.append((ctype, pos, end))
        pos = end
        if ctype == b"IEND":
            break
    if chunks[0][0] != b"IHDR" or pos != len(data):
        raise UnsupportedContainer("PNG must start with IHDR and end with IEND")
    return chunks


def _png_split(data: bytes) -> tuple[bytes, bytes | None]:
    found = [c for c in _png_chunks(data) if c[0] == PNG_CHUNK]
    if not found:
        return data, None
    if len(found) > 1:
        raise EmbedError("Multiple SDPP chunks in PNG")
    _, start, end = found[0]
    return data[:start] + data[end:], data[start + 8:end - 4]


def _png_insert(content: bytes, payload: bytes) -> bytes:
    chunks = _png_chunks(content)
    if any(c[0] == PNG_CHUNK for c in chunks):
        raise UnsupportedContainer("PNG already contains an SDPP chunk")
    chunk = (len(payload).to_bytes(4, "big") + PNG_CHUNK + payload
             + zlib.crc32(PNG_CHUNK + payload).to_bytes(4, "big"))
    at = chunks[-1][1]
    return content[:at] + chunk + content[at:]


# --- JPEG: APP15 segment "SDPP\0" ending the leading APPn run ----------------

JPEG_ID = b"SDPP\0"
JPEG_MAX_PAYLOAD = 0xFFFF - 2 - len(JPEG_ID)


def _jpeg_segments(data: bytes) -> list[tuple[int, int, int]]:
    if not data.startswith(b"\xff\xd8"):
        raise UnsupportedContainer("Not a JPEG file")
    pos, segments = 2, []
    while True:
        if pos + 4 > len(data) or data[pos] != 0xFF:
            raise UnsupportedContainer("Malformed JPEG header")
        marker = data[pos + 1]
        if marker in (0x00, 0x01, 0xFF) or 0xD0 <= marker <= 0xD9:
            raise UnsupportedContainer("Unexpected JPEG marker before the first scan")
        length = int.from_bytes(data[pos + 2:pos + 4], "big")
        end = pos + 2 + length
        if length < 2 or end > len(data):
            raise UnsupportedContainer("Truncated JPEG segment")
        segments.append((marker, pos, end))
        if marker == 0xDA:
            return segments
        pos = end


def _is_jpeg_block(data: bytes, segment: tuple[int, int, int]) -> bool:
    marker, start, _ = segment
    return marker == 0xEF and data[start + 4:start + 4 + len(JPEG_ID)] == JPEG_ID


def _jpeg_split(data: bytes) -> tuple[bytes, bytes | None]:
    found = [s for s in _jpeg_segments(data) if _is_jpeg_block(data, s)]
    if not found:
        return data, None
    if len(found) > 1:
        raise EmbedError("Multiple SDPP segments in JPEG")
    _, start, end = found[0]
    return data[:start] + data[end:], data[start + 4 + len(JPEG_ID):end]


def _jpeg_insert(content: bytes, payload: bytes) -> bytes:
    segments = _jpeg_segments(content)
    if any(_is_jpeg_block(content, s) for s in segments):
        raise UnsupportedContainer("JPEG already contains an SDPP segment")
    if len(payload) > JPEG_MAX_PAYLOAD:
        raise UnsupportedContainer(f"JPEG SDPP payload is limited to {JPEG_MAX_PAYLOAD} bytes")
    at = next(start for marker, start, _ in segments if not 0xE0 <= marker <= 0xEF)
    segment = b"\xff\xef" + (2 + len(JPEG_ID) + len(payload)).to_bytes(2, "big") + JPEG_ID + payload
    return content[:at] + segment + content[at:]


# --- PDF: comment block directly before the final startxref ------------------

PDF_BEGIN = b"%SDPP-BEGIN\n"
PDF_END = b"%SDPP-END\n"
PDF_LINE = b"%SDPP "
PDF_TAIL = re.compile(rb"(?:\r\n|\r|\n)(startxref(?:\r\n|\r|\n)(\d{1,20})(?:\r\n|\r|\n)%%EOF(?:\r\n|\n)?)\Z")


def _pdf_anchor(data: bytes) -> tuple[int, int]:
    if not re.match(rb"%PDF-[12]\.[0-9]", data):
        raise UnsupportedContainer("Not a PDF file")
    window = max(0, len(data) - 1024)
    match = PDF_TAIL.search(data, window)
    if not match:
        raise UnsupportedContainer("PDF must end with startxref, an offset and %%EOF on separate lines")
    return match.start(1), int(match.group(2))


def _pdf_profile(content: bytes) -> int:
    anchor, offset = _pdf_anchor(content)
    # Conservative raw checks also cover objects inside object streams, which the walker doesn't decode.
    if b"/Encrypt" in content:
        raise UnsupportedContainer("Encrypted PDFs are not supported")
    if b"/ByteRange" in content:
        raise UnsupportedContainer("PDFs with existing digital signatures are not supported")
    if re.search(rb"(?:^|[\r\n])%SDPP-BEGIN\n", content):
        raise UnsupportedContainer("PDF already contains an SDPP block")
    try:
        check_profile(content, anchor, offset)
    except ProfileError as exc:
        raise UnsupportedContainer(str(exc)) from exc
    return anchor


def _pdf_split(data: bytes) -> tuple[bytes, bytes | None]:
    anchor, _ = _pdf_anchor(data)
    if not data[:anchor].endswith(PDF_END):
        if re.search(rb"(?:^|[\r\n])%SDPP-BEGIN\n", data):
            raise EmbedError("SDPP block is not directly before the final startxref (was the PDF changed after signing?)")
        return data, None
    begin = data.rfind(PDF_BEGIN, 0, anchor)
    if begin < 0 or (begin > 0 and data[begin - 1:begin] not in (b"\n", b"\r")):
        raise EmbedError("Malformed SDPP block framing in PDF")
    body = data[begin + len(PDF_BEGIN):anchor - len(PDF_END)]
    lines = body.split(b"\n")
    if not body or lines.pop() != b"" or not all(line.startswith(PDF_LINE) for line in lines):
        raise EmbedError("Malformed SDPP block framing in PDF")
    payload = b"".join(line[len(PDF_LINE):] + b"\n" for line in lines)
    return data[:begin] + data[anchor:], payload


def _pdf_insert(content: bytes, payload: bytes) -> bytes:
    at = _pdf_profile(content)
    if not payload.endswith(b"\n"):
        raise UnsupportedContainer("Payload must end with LF")
    lines = payload[:-1].split(b"\n")
    block = PDF_BEGIN + b"".join(PDF_LINE + line + b"\n" for line in lines) + PDF_END
    return content[:at] + block + content[at:]


# --- MP4 (ISO BMFF): final top-level "uuid" box -------------------------------

# uuid5(NAMESPACE_URL, "https://sdpp.net/bindings/mp4")
MP4_UUID = bytes.fromhex("79ea1f0546b75b3dbf656fa42ebc3daf")


def _mp4_boxes(data: bytes) -> list[tuple[bytes, int, int, int]]:
    pos, boxes = 0, []
    while pos < len(data):
        if pos + 8 > len(data):
            raise UnsupportedContainer("Truncated MP4 box")
        size, kind, header = int.from_bytes(data[pos:pos + 4], "big"), data[pos + 4:pos + 8], 8
        if size == 1:
            if pos + 16 > len(data):
                raise UnsupportedContainer("Truncated MP4 box")
            size, header = int.from_bytes(data[pos + 8:pos + 16], "big"), 16
        elif size == 0:
            raise UnsupportedContainer("MP4 boxes that extend to the end of the file are not supported")
        if size < header or pos + size > len(data):
            raise UnsupportedContainer("Malformed MP4 box size")
        boxes.append((kind, pos, pos + size, header))
        pos += size
    if not boxes or boxes[0][0] != b"ftyp":
        raise UnsupportedContainer("MP4 must start with an ftyp box")
    return boxes


def _is_mp4_block(data: bytes, box: tuple[bytes, int, int, int]) -> bool:
    kind, start, end, header = box
    return kind == b"uuid" and end - start >= header + 16 and data[start + header:start + header + 16] == MP4_UUID


def _mp4_split(data: bytes) -> tuple[bytes, bytes | None]:
    found = [b for b in _mp4_boxes(data) if _is_mp4_block(data, b)]
    if not found:
        return data, None
    if len(found) > 1:
        raise EmbedError("Multiple SDPP boxes in MP4")
    _, start, end, header = found[0]
    return data[:start] + data[end:], data[start + header + 16:end]


def _mp4_insert(content: bytes, payload: bytes) -> bytes:
    if any(_is_mp4_block(content, b) for b in _mp4_boxes(content)):
        raise UnsupportedContainer("MP4 already contains an SDPP box")
    return content + (24 + len(payload)).to_bytes(4, "big") + b"uuid" + MP4_UUID + payload


# --- MP3: ID3v2.4 tag holding one PRIV frame, after any leading ID3v2 tags ----
# Decoders skip consecutive leading ID3v2 tags, and players keep reading the
# original first tag for metadata. The tag contains no 0xFF byte, so a decoder
# scanning for MPEG frame sync cannot mistake it for audio.

MP3_OWNER = b"https://sdpp.net\0"
MP3_HEADER = b"ID3\x04\x00\x00"
MP3_MAX_LEADING_TAGS = 16


def _synchsafe(value: int) -> bytes:
    if value >= 1 << 28:
        raise UnsupportedContainer("ID3 tag too large")
    return bytes((value >> shift) & 0x7F for shift in (21, 14, 7, 0))


def _unsynchsafe(raw: bytes) -> int:
    if any(b & 0x80 for b in raw):
        raise EmbedError("Malformed ID3 size")
    return raw[0] << 21 | raw[1] << 14 | raw[2] << 7 | raw[3]


def _mp3_detect(data: bytes) -> bool:
    return data.startswith(b"ID3") or (len(data) > 1 and data[0] == 0xFF and data[1] & 0xE0 == 0xE0)


def _mp3_tags(data: bytes) -> list[tuple[int, int, bytes | None]]:
    """Leading ID3v2 tags as (start, end, SDPP payload or None)."""
    if not _mp3_detect(data):
        raise UnsupportedContainer("Not an MP3 file")
    pos, tags = 0, []
    while data[pos:pos + 3] == b"ID3":
        if len(tags) >= MP3_MAX_LEADING_TAGS or pos + 10 > len(data):
            raise UnsupportedContainer("Malformed leading ID3v2 tags")
        try:
            size = _unsynchsafe(data[pos + 6:pos + 10])
        except EmbedError as exc:
            raise UnsupportedContainer("Malformed ID3v2 size") from exc
        end = pos + 10 + size + (10 if data[pos + 5] & 0x10 else 0)
        if end > len(data):
            raise UnsupportedContainer("Truncated ID3v2 tag")
        payload = None
        frame = data[pos + 10:end]
        if data[pos:pos + 6] == MP3_HEADER and frame[:4] == b"PRIV" and frame[10:10 + len(MP3_OWNER)] == MP3_OWNER:
            if frame[8:10] != b"\0\0" or 10 + _unsynchsafe(frame[4:8]) != len(frame):
                raise EmbedError("Malformed SDPP ID3 frame")
            payload = frame[10 + len(MP3_OWNER):]
        tags.append((pos, end, payload))
        pos = end
    return tags


def _mp3_split(data: bytes) -> tuple[bytes, bytes | None]:
    found = [t for t in _mp3_tags(data) if t[2] is not None]
    if not found:
        return data, None
    if len(found) > 1:
        raise EmbedError("Multiple SDPP tags in MP3")
    start, end, payload = found[0]
    return data[:start] + data[end:], payload


def _mp3_insert(content: bytes, payload: bytes) -> bytes:
    tags = _mp3_tags(content)
    if any(t[2] is not None for t in tags):
        raise UnsupportedContainer("MP3 already contains an SDPP tag")
    body = MP3_OWNER + payload
    frame = b"PRIV" + _synchsafe(len(body)) + b"\0\0" + body
    at = tags[-1][1] if tags else 0
    return content[:at] + MP3_HEADER + _synchsafe(len(frame)) + frame + content[at:]


# --- Dispatch ------------------------------------------------------------------

@dataclass(frozen=True)
class _Binding:
    name: str
    detect: Callable[[bytes], bool]
    split: Callable[[bytes], tuple[bytes, bytes | None]]
    insert: Callable[[bytes, bytes], bytes]
    hint: bytes


BINDINGS = (
    _Binding("png", lambda d: d.startswith(PNG_SIGNATURE), _png_split, _png_insert, PNG_CHUNK),
    _Binding("jpeg", lambda d: d.startswith(b"\xff\xd8\xff"), _jpeg_split, _jpeg_insert, JPEG_ID),
    _Binding("pdf", lambda d: d.startswith(b"%PDF-"), _pdf_split, _pdf_insert, PDF_BEGIN),
    _Binding("mp4", lambda d: d[4:8] == b"ftyp", _mp4_split, _mp4_insert, MP4_UUID),
    _Binding("mp3", _mp3_detect, _mp3_split, _mp3_insert, MP3_OWNER),
)


def detect(data: bytes) -> _Binding | None:
    return next((b for b in BINDINGS if b.detect(data)), None)


def extract(data: bytes) -> Extracted | None:
    """Return C and the embedded payload, or None if the file type is not supported."""
    binding = detect(data)
    if binding is None:
        return None
    try:
        content, payload = binding.split(data)
    except UnsupportedContainer as exc:
        if binding.hint in data:
            raise EmbedError(f"Malformed {binding.name.upper()} structure around an SDPP block: {exc}") from exc
        return Extracted(binding.name, data, None)
    if payload is None:
        return Extracted(binding.name, data, None)
    if not 0 < len(payload) <= MAX_SIDECAR:
        raise EmbedError("Embedded SDPP payload size out of range")
    try:
        canonical = binding.insert(content, payload)
    except UnsupportedContainer as exc:
        raise UnsupportedProfile(f"Signed {binding.name.upper()} content is outside the supported profile: {exc}") from exc
    if canonical != data:
        raise EmbedError("SDPP block is not in its canonical position")
    return Extracted(binding.name, content, payload)


def sign_embedded(data: bytes, key: Ed25519PrivateKey, domain: str, selector: str,
                  timestamp: int, source: str | None = None) -> bytes:
    """Embed a new record, appending to any existing block (co-signing the same C)."""
    found = extract(data)
    if found is None:
        raise UnsupportedContainer("Embedding supports PNG, JPEG, PDF, MP4 and MP3 files")
    binding = detect(data)
    assert binding is not None
    line = sign_line(hashlib.sha256(found.content).digest(), key, domain, selector, timestamp, source, found.binding)
    payload = (found.payload or b"") + line + b"\n"
    split_sidecar(payload)
    signed = binding.insert(found.content, payload)
    check = extract(signed)
    if check is None or check.content != found.content or check.payload != payload:
        raise EmbedError("Embedded signature did not round-trip")
    return signed
