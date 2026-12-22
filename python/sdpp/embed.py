"""Experimental embedded SDPP bindings for 16 common file formats.

Supported formats: PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3,
DOCX, XLSX, PPTX, HTML, JavaScript, CSS and JSON.

Each binding defines exactly one inert SDPP block. Its payload uses the
detached sidecar framing (1 to 16 records, each terminated by LF). The
protected bytes C are the file with that block removed, and records are signed
with the binding identifier as F. A signed file is accepted only if inserting
its payload into C at the binding's canonical position reproduces the file
byte for byte, which rules out duplicate, misplaced or padded blocks. All SDPP
data in a file (records, timestamps and framing) is at most 1048576 octets.
"""
from __future__ import annotations

import base64
import hashlib
from pathlib import Path
import re
import struct
import xml.etree.ElementTree as ET
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .core import MAX_RECORDS, MAX_SDPP, FormatError, sign_line, split_sidecar
from .pdf import ProfileError, check_profile
from .text_formats import (
    TextDuplicateKeyError,
    TextFormatError,
    check_css,
    check_js,
    parse_json_object,
    parse_json_string_array,
)

FORMAT_NAMES = (
    "PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3, "
    "DOCX, XLSX, PPTX, HTML, JavaScript, CSS and JSON"
)


class EmbedError(FormatError):
    """A file carries an SDPP block that is malformed or misplaced."""


class UnsupportedContainer(FormatError):
    """The file is outside the supported structural profile for its binding."""


class UnsupportedProfile(EmbedError):
    """A signed file's content is outside the binding's supported structure; report Unable to verify."""


@dataclass(frozen=True)
class Extracted:
    """`format` (the binding identifier), `content` (C, the exact signed bytes) and `payload` (the record lines, or
    None when the file carries no SDPP block)."""
    format: str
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


# --- JPEG: consecutive APP15 segments "SDPP\0" seq count ending the leading APPn run ---

JPEG_ID = b"SDPP\0"
JPEG_CHUNK = 0xFFFF - 2 - len(JPEG_ID) - 2  # 65526 payload octets in every segment but the last
JPEG_MAX_SEGMENTS = 16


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
    marker, start, end = segment
    return marker == 0xEF and data[start + 4:min(end, start + 4 + len(JPEG_ID))] == JPEG_ID


def _jpeg_split(data: bytes) -> tuple[bytes, bytes | None]:
    found = [s for s in _jpeg_segments(data) if _is_jpeg_block(data, s)]
    if not found:
        return data, None
    if len(found) > JPEG_MAX_SEGMENTS:
        raise EmbedError("Too many JPEG SDPP segments")
    chunks = []
    for i, (_, start, end) in enumerate(found, 1):
        body = data[start + 4:end]
        if len(body) < len(JPEG_ID) + 3:
            raise EmbedError("JPEG SDPP segment is shorter than 8 octets")
        if body[len(JPEG_ID)] != i:
            raise EmbedError("JPEG SDPP segment sequence number is missing, repeated or out of order")
        if body[len(JPEG_ID) + 1] != len(found):
            raise EmbedError("JPEG SDPP segment counts disagree with each other or with the number of segments")
        if i > 1 and start != found[i - 2][2]:
            raise EmbedError("JPEG SDPP segments are not adjacent")
        chunk = body[len(JPEG_ID) + 2:]
        if i < len(found) and len(chunk) != JPEG_CHUNK:
            raise EmbedError(f"A non-final JPEG SDPP chunk is shorter than {JPEG_CHUNK} octets")
        chunks.append(chunk)
    start, end = found[0][1], found[-1][2]
    return data[:start] + data[end:], b"".join(chunks)


def _jpeg_insert(content: bytes, payload: bytes) -> bytes:
    segments = _jpeg_segments(content)
    if any(_is_jpeg_block(content, s) for s in segments):
        raise UnsupportedContainer("JPEG already contains an SDPP segment")
    chunks = [payload[i:i + JPEG_CHUNK] for i in range(0, len(payload), JPEG_CHUNK)]
    if not chunks or len(chunks) > JPEG_MAX_SEGMENTS or len(payload) + 11 * len(chunks) > MAX_SDPP:
        raise UnsupportedContainer("JPEG SDPP payload exceeds 16 APP15 segments or the framed size limit")
    at = next(start for marker, start, _ in segments if not 0xE0 <= marker <= 0xEF)
    block = b"".join(b"\xff\xef" + (2 + len(JPEG_ID) + 2 + len(chunk)).to_bytes(2, "big") + JPEG_ID
                     + bytes((i, len(chunks))) + chunk for i, chunk in enumerate(chunks, 1))
    return content[:at] + block + content[at:]


# --- WebP (RIFF): final "SDPP" RIFF chunk -------------------------------------

WEBP_CHUNK = b"SDPP"


def _webp_chunks(data: bytes) -> list[tuple[bytes, int, int, int]]:
    if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        raise UnsupportedContainer("Not a WebP file")
    riff_size = int.from_bytes(data[4:8], "little")
    if riff_size < 4 or 8 + riff_size != len(data):
        raise UnsupportedContainer("Malformed WebP RIFF size")
    pos, chunks = 12, []
    while pos < len(data):
        if pos + 8 > len(data):
            raise UnsupportedContainer("Truncated WebP chunk")
        fourcc = data[pos:pos + 4]
        if any(b < 0x20 or b > 0x7E for b in fourcc):
            raise UnsupportedContainer("Malformed WebP chunk FourCC")
        length = int.from_bytes(data[pos + 4:pos + 8], "little")
        pad = length & 1
        end = pos + 8 + length + pad
        if end > len(data):
            raise UnsupportedContainer("Truncated WebP chunk payload")
        if pad and data[pos + 8 + length] != 0:
            raise UnsupportedContainer("Non-zero padding byte in WebP chunk")
        chunks.append((fourcc, pos, end, length))
        pos = end
    if not chunks or chunks[0][0] not in (b"VP8 ", b"VP8L", b"VP8X"):
        raise UnsupportedContainer("WebP must start with a VP8, VP8L or VP8X chunk")
    return chunks


def _webp_split(data: bytes) -> tuple[bytes, bytes | None]:
    found = [c for c in _webp_chunks(data) if c[0] == WEBP_CHUNK]
    if not found:
        return data, None
    if len(found) > 1:
        raise EmbedError("Multiple SDPP chunks in WebP")
    _, start, end, length = found[0]
    new_size = int.from_bytes(data[4:8], "little") - (end - start)
    content = b"RIFF" + new_size.to_bytes(4, "little") + data[8:start] + data[end:]
    return content, data[start + 8:start + 8 + length]


def _webp_insert(content: bytes, payload: bytes) -> bytes:
    if any(c[0] == WEBP_CHUNK for c in _webp_chunks(content)):
        raise UnsupportedContainer("WebP already contains an SDPP chunk")
    pad = b"\x00" if len(payload) & 1 else b""
    chunk = WEBP_CHUNK + len(payload).to_bytes(4, "little") + payload + pad
    new_size = int.from_bytes(content[4:8], "little") + len(chunk)
    if new_size > 0xFFFFFFFF:
        raise UnsupportedContainer("WebP file exceeds 4 GiB RIFF limit")
    return b"RIFF" + new_size.to_bytes(4, "little") + content[8:] + chunk


# --- GIF (87a/89a): Application Extension "SDPP    1.0" before 0x3B trailer ---

GIF_APP_ID = b"SDPP    1.0"


def _gif_skip_subblocks(data: bytes, pos: int) -> int:
    while True:
        if pos >= len(data):
            raise UnsupportedContainer("Truncated GIF sub-block")
        size = data[pos]
        pos += 1
        if size == 0:
            return pos
        if pos + size > len(data):
            raise UnsupportedContainer("Truncated GIF sub-block data")
        pos += size


def _gif_blocks(data: bytes) -> tuple[int, list[tuple[str, int, int, bytes | None]]]:
    if len(data) < 14 or data[:6] not in (b"GIF87a", b"GIF89a"):
        raise UnsupportedContainer("Not a GIF file")
    pos = 13
    packed = data[10]
    if packed & 0x80:
        pos += 3 * (1 << ((packed & 0x07) + 1))
        if pos > len(data):
            raise UnsupportedContainer("Truncated GIF global color table")
    blocks: list[tuple[str, int, int, bytes | None]] = []
    has_image = False
    while pos < len(data):
        intro = data[pos]
        if intro == 0x3B:
            if pos + 1 != len(data):
                raise UnsupportedContainer("Trailing bytes after GIF trailer")
            if not has_image:
                raise UnsupportedContainer("GIF contains no image descriptor")
            return pos, blocks
        if intro == 0x2C:
            if pos + 10 > len(data):
                raise UnsupportedContainer("Truncated GIF image descriptor")
            p = pos + 10
            lct_packed = data[pos + 9]
            if lct_packed & 0x80:
                p += 3 * (1 << ((lct_packed & 0x07) + 1))
            if p + 1 > len(data):
                raise UnsupportedContainer("Truncated GIF image data")
            p = _gif_skip_subblocks(data, p + 1)
            has_image = True
            blocks.append(("img", pos, p, None))
            pos = p
        elif intro == 0x21:
            if pos + 3 > len(data):
                raise UnsupportedContainer("Truncated GIF extension")
            label = data[pos + 1]
            p = pos + 2
            if label == 0xFF and data[p] == 11 and p + 12 <= len(data) and data[p + 1:p + 12] == GIF_APP_ID:
                q = p + 12
                parts: list[bytes] = []
                while True:
                    if q >= len(data):
                        raise EmbedError("Truncated SDPP application extension in GIF")
                    sz = data[q]
                    q += 1
                    if sz == 0:
                        break
                    if q + sz > len(data):
                        raise EmbedError("Truncated SDPP application extension in GIF")
                    parts.append(data[q:q + sz])
                    q += sz
                blocks.append(("sdpp", pos, q, b"".join(parts)))
                pos = q
            else:
                p = _gif_skip_subblocks(data, p)
                blocks.append(("ext", pos, p, None))
                pos = p
        else:
            raise UnsupportedContainer(f"Unexpected GIF block introducer 0x{intro:02x}")
    raise UnsupportedContainer("Missing GIF trailer")


def _gif_split(data: bytes) -> tuple[bytes, bytes | None]:
    _, blocks = _gif_blocks(data)
    found = [b for b in blocks if b[0] == "sdpp"]
    if not found:
        return data, None
    if len(found) > 1:
        raise EmbedError("Multiple SDPP extensions in GIF")
    _, start, end, payload = found[0]
    return data[:start] + data[end:], payload


def _gif_insert(content: bytes, payload: bytes) -> bytes:
    trailer, blocks = _gif_blocks(content)
    if any(b[0] == "sdpp" for b in blocks):
        raise UnsupportedContainer("GIF already contains an SDPP extension")
    sub = bytearray()
    for i in range(0, len(payload), 255):
        chunk = payload[i:i + 255]
        sub.append(len(chunk))
        sub += chunk
    sub.append(0)
    ext = b"\x21\xff\x0b" + GIF_APP_ID + bytes(sub)
    return content[:trailer] + ext + content[trailer:]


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
    # Conservative raw checks also catch raw markers in content streams before full profile inspection.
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
    content = data[:begin] + data[anchor:]
    if re.search(rb"(?:^|[\r\n])%SDPP-BEGIN\n", content):
        raise EmbedError("PDF contains multiple SDPP blocks")
    return content, payload


def _pdf_insert(content: bytes, payload: bytes) -> bytes:
    at = _pdf_profile(content)
    if not payload.endswith(b"\n"):
        raise UnsupportedContainer("Payload must end with LF")
    lines = payload[:-1].split(b"\n")
    block = PDF_BEGIN + b"".join(PDF_LINE + line + b"\n" for line in lines) + PDF_END
    return content[:at] + block + content[at:]


# --- MOV (QuickTime) and MP4 (ISO BMFF): final top-level "uuid" box ----------

# uuid5(NAMESPACE_URL, "https://sdpp.net/bindings/mov")
MOV_UUID = bytes.fromhex("7948f0df1b7654498c0efcd2c295a890")
# uuid5(NAMESPACE_URL, "https://sdpp.net/bindings/mp4")
MP4_UUID = bytes.fromhex("79ea1f0546b75b3dbf656fa42ebc3daf")
MOV_LEGACY_ATOMS = frozenset((b"wide", b"moov", b"mdat", b"free", b"skip", b"pnot"))


def _iso_boxes(data: bytes, label: str) -> list[tuple[bytes, int, int, int]]:
    pos, boxes = 0, []
    while pos < len(data):
        if pos + 8 > len(data):
            raise UnsupportedContainer(f"Truncated {label} box")
        size, kind, header = int.from_bytes(data[pos:pos + 4], "big"), data[pos + 4:pos + 8], 8
        if size == 1:
            if pos + 16 > len(data):
                raise UnsupportedContainer(f"Truncated {label} box")
            size, header = int.from_bytes(data[pos + 8:pos + 16], "big"), 16
        elif size == 0:
            raise UnsupportedContainer(f"{label} boxes that extend to the end of the file are not supported")
        if size < header or pos + size > len(data):
            raise UnsupportedContainer(f"Malformed {label} box size")
        boxes.append((kind, pos, pos + size, header))
        pos += size
    return boxes


def _mov_boxes(data: bytes) -> list[tuple[bytes, int, int, int]]:
    boxes = _iso_boxes(data, "MOV")
    if not boxes:
        raise UnsupportedContainer("Empty MOV file")
    first = boxes[0][0]
    if first == b"ftyp":
        if len(data) < 12 or data[8:12] != b"qt  ":
            raise UnsupportedContainer("MOV ftyp box must declare major brand 'qt  '")
    elif first in MOV_LEGACY_ATOMS:
        if not any(b[0] == b"moov" for b in boxes):
            raise UnsupportedContainer("MOV without ftyp must contain a moov atom")
    else:
        raise UnsupportedContainer("Not a QuickTime MOV file")
    return boxes


def _mov_detect(data: bytes) -> bool:
    if len(data) >= 12 and data[4:8] == b"ftyp" and data[8:12] == b"qt  ":
        return True
    if len(data) >= 8 and data[4:8] in MOV_LEGACY_ATOMS:
        try:
            _mov_boxes(data)
            return True
        except UnsupportedContainer:
            return MOV_UUID in data
    return False


def _is_uuid_block(data: bytes, box: tuple[bytes, int, int, int], target: bytes) -> bool:
    kind, start, end, header = box
    return kind == b"uuid" and end - start >= header + 16 and data[start + header:start + header + 16] == target


def _mov_split(data: bytes) -> tuple[bytes, bytes | None]:
    found = [b for b in _mov_boxes(data) if _is_uuid_block(data, b, MOV_UUID)]
    if not found:
        return data, None
    if len(found) > 1:
        raise EmbedError("Multiple SDPP boxes in MOV")
    _, start, end, header = found[0]
    return data[:start] + data[end:], data[start + header + 16:end]


def _mov_insert(content: bytes, payload: bytes) -> bytes:
    if any(_is_uuid_block(content, b, MOV_UUID) for b in _mov_boxes(content)):
        raise UnsupportedContainer("MOV already contains an SDPP box")
    return content + (24 + len(payload)).to_bytes(4, "big") + b"uuid" + MOV_UUID + payload


def _mp4_detect(data: bytes) -> bool:
    return data[4:8] == b"ftyp" and data[8:12] != b"qt  "


def _mp4_boxes(data: bytes) -> list[tuple[bytes, int, int, int]]:
    boxes = _iso_boxes(data, "MP4")
    if not boxes or boxes[0][0] != b"ftyp":
        raise UnsupportedContainer("MP4 must start with an ftyp box")
    if len(data) >= 12 and data[8:12] == b"qt  ":
        raise UnsupportedContainer("QuickTime MOV files use the mov binding, not mp4")
    return boxes


def _is_mp4_block(data: bytes, box: tuple[bytes, int, int, int]) -> bool:
    return _is_uuid_block(data, box, MP4_UUID)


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


# --- WebM (EBML/Matroska): final Void element (0xEC) with "SDPP\0" prefix ----

EBML_HEADER_ID = b"\x1a\x45\xdf\xa3"
EBML_DOCTYPE_ID = b"\x42\x82"
EBML_SEGMENT_ID = b"\x18\x53\x80\x67"
EBML_VOID_ID = b"\xec"
WEBM_PREFIX = b"SDPP\0"


def _ebml_read_id(data: bytes, pos: int) -> tuple[bytes, int]:
    if pos >= len(data) or data[pos] == 0:
        raise UnsupportedContainer("Malformed EBML element ID")
    b0 = data[pos]
    width, mask = 1, 0x80
    while width <= 4 and (b0 & mask) == 0:
        width += 1
        mask >>= 1
    if width > 4 or pos + width > len(data):
        raise UnsupportedContainer("Malformed EBML element ID")
    return data[pos:pos + width], pos + width


def _ebml_read_size(data: bytes, pos: int) -> tuple[int | None, int]:
    if pos >= len(data) or data[pos] == 0:
        raise UnsupportedContainer("Malformed EBML VINT size")
    b0 = data[pos]
    width, mask = 1, 0x80
    while width <= 8 and (b0 & mask) == 0:
        width += 1
        mask >>= 1
    if width > 8 or pos + width > len(data):
        raise UnsupportedContainer("Truncated EBML VINT size")
    val = b0 & (mask - 1)
    for i in range(1, width):
        val = (val << 8) | data[pos + i]
    if val == (1 << (7 * width)) - 1:
        return None, pos + width
    return val, pos + width


def _ebml_encode_size(val: int) -> bytes:
    for width in range(1, 9):
        if val <= (1 << (7 * width)) - 2:
            raw = bytearray(val.to_bytes(width, "big"))
            raw[0] |= 1 << (8 - width)
            return bytes(raw)
    raise UnsupportedContainer("EBML element size overflow")


def _ebml_header_doctype(data: bytes) -> tuple[bytes | None, int]:
    if not data.startswith(EBML_HEADER_ID):
        raise UnsupportedContainer("Not an EBML file")
    size, start = _ebml_read_size(data, 4)
    if size is None or size > 65536 or start + size > len(data):
        raise UnsupportedContainer("Malformed EBML header size")
    end = start + size
    pos = start
    doctype: bytes | None = None
    while pos < end:
        eid, after_id = _ebml_read_id(data, pos)
        esize, estart = _ebml_read_size(data, after_id)
        if esize is None or estart + esize > end:
            raise UnsupportedContainer("Malformed element in EBML header")
        if eid == EBML_DOCTYPE_ID:
            doctype = data[estart:estart + esize].rstrip(b"\x00")
        pos = estart + esize
    return doctype, end


def _webm_detect(data: bytes) -> bool:
    if not data.startswith(EBML_HEADER_ID):
        return False
    try:
        doctype, _ = _ebml_header_doctype(data)
        return doctype == b"webm"
    except UnsupportedContainer:
        return WEBM_PREFIX in data and b"webm" in data[:128]


def _webm_blocks(data: bytes) -> list[tuple[int, int, bytes]]:
    doctype, pos = _ebml_header_doctype(data)
    if doctype != b"webm":
        raise UnsupportedContainer("EBML DocType must be 'webm'")
    blocks: list[tuple[int, int, bytes]] = []
    has_segment = False
    while pos < len(data):
        elem_start = pos
        eid, after_id = _ebml_read_id(data, pos)
        size, body_start = _ebml_read_size(data, after_id)
        if eid == EBML_SEGMENT_ID:
            has_segment = True
            if size is None:
                cpos = body_start
                while cpos < len(data):
                    cid, cafter = _ebml_read_id(data, cpos)
                    csize, cbody = _ebml_read_size(data, cafter)
                    if csize is None:
                        raise UnsupportedContainer(
                            "WebM files with unknown-size elements inside an unknown-size Segment are not supported"
                        )
                    cend = cbody + csize
                    if cend > len(data):
                        raise UnsupportedContainer("Truncated WebM Segment child element")
                    if cid == EBML_VOID_ID and data[cbody:cbody + len(WEBM_PREFIX)] == WEBM_PREFIX:
                        blocks.append((cpos, cend, data[cbody + len(WEBM_PREFIX):cend]))
                    cpos = cend
                pos = cpos
            else:
                end = body_start + size
                if end > len(data):
                    raise UnsupportedContainer("Truncated WebM Segment")
                # Also scan finite direct children to catch any misplaced SDPP Void inside the Segment.
                cpos = body_start
                while cpos < end:
                    try:
                        cid, cafter = _ebml_read_id(data, cpos)
                        csize, cbody = _ebml_read_size(data, cafter)
                    except UnsupportedContainer:
                        break
                    if csize is None or cbody + csize > end:
                        break
                    if cid == EBML_VOID_ID and data[cbody:cbody + len(WEBM_PREFIX)] == WEBM_PREFIX:
                        raise EmbedError("SDPP element must be a top-level trailing Void after a finite WebM Segment")
                    cpos = cbody + csize
                pos = end
        elif eid == EBML_VOID_ID:
            if size is None or body_start + size > len(data):
                raise UnsupportedContainer("Malformed WebM Void element")
            end = body_start + size
            if data[body_start:body_start + len(WEBM_PREFIX)] == WEBM_PREFIX:
                blocks.append((elem_start, end, data[body_start + len(WEBM_PREFIX):end]))
            pos = end
        elif eid == EBML_HEADER_ID:
            if size is None or body_start + size > len(data):
                raise UnsupportedContainer("Malformed WebM EBML header")
            pos = body_start + size
        else:
            raise UnsupportedContainer("Unexpected top-level EBML element in WebM")
    if not has_segment:
        raise UnsupportedContainer("WebM file must contain a Segment element")
    return blocks


def _webm_split(data: bytes) -> tuple[bytes, bytes | None]:
    found = _webm_blocks(data)
    if not found:
        return data, None
    if len(found) > 1:
        raise EmbedError("Multiple SDPP elements in WebM")
    start, end, payload = found[0]
    return data[:start] + data[end:], payload


def _webm_insert(content: bytes, payload: bytes) -> bytes:
    if _webm_blocks(content):
        raise UnsupportedContainer("WebM already contains an SDPP element")
    body = WEBM_PREFIX + payload
    return content + EBML_VOID_ID + _ebml_encode_size(len(body)) + body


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


def _layer3(data: bytes, pos: int) -> bool:
    # Require two complete frames at calculated offsets. VBR and padding may vary.
    start = pos
    for _ in range(2):
        if len(data) - pos < 4 or data[pos] != 0xFF or data[pos + 1] & 0xE6 != 0xE2:
            return False
        version, rate, index = data[pos + 1] >> 3 & 3, data[pos + 2] >> 2 & 3, data[pos + 2] >> 4
        if (version == 1 or rate == 3 or not 0 < index < 15 or data[pos + 3] & 3 == 2
                or (data[start + 1] ^ data[pos + 1]) & 24 or (data[start + 2] ^ data[pos + 2]) & 12):
            return False
        kbps = ((0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320) if version == 3 else
                (0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160))[index]
        hz = (44100, 48000, 32000)[rate] >> (0 if version == 3 else 1 if version == 2 else 2)
        pos += (144000 if version == 3 else 72000) * kbps // hz + (data[pos + 2] >> 1 & 1)
    return pos <= len(data)


def _mp3_detect(data: bytes) -> bool:
    return (
        (len(data) >= 6 and data[:3] == b"ID3" and data[3] in (2, 3, 4) and data[4] == 0)
        or _layer3(data, 0)
    )


def _mp3_tags(data: bytes) -> list[tuple[int, int, bytes | None]]:
    """Leading ID3v2 tags as (start, end, SDPP payload or None)."""
    if not _mp3_detect(data):
        raise UnsupportedContainer("Not an MP3 file")
    pos, tags = 0, []
    while data[pos:pos + 3] == b"ID3":
        if (len(tags) >= MP3_MAX_LEADING_TAGS or pos + 10 > len(data) or data[pos + 3] not in (2, 3, 4)
                or data[pos + 4] or data[pos + 5] & (0xFF >> data[pos + 3])):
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
    if not _layer3(data, pos):
        raise UnsupportedContainer("Expected MPEG Layer III audio after ID3 tags")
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
    if len(tags) >= MP3_MAX_LEADING_TAGS:
        raise UnsupportedContainer("Too many leading ID3v2 tags to add a signature")
    if any(t[2] is not None for t in tags):
        raise UnsupportedContainer("MP3 already contains an SDPP tag")
    body = MP3_OWNER + payload
    frame = b"PRIV" + _synchsafe(len(body)) + b"\0\0" + body
    at = tags[-1][1] if tags else 0
    return content[:at] + MP3_HEADER + _synchsafe(len(frame)) + frame + content[at:]


# --- OOXML (DOCX, XLSX, PPTX): ZIP EOCD archive comment ----------------------

ZIP_LFH = b"PK\x03\x04"
ZIP_DD = b"PK\x07\x08"
ZIP_CDH = b"PK\x01\x02"
ZIP_EOCD = b"PK\x05\x06"
ZIP_ZIP64_LOC = b"PK\x06\x07"
ZIP_BEGIN = b"SDPP-BEGIN\n"
ZIP_END = b"SDPP-END\n"
OOXML_PARTS = (
    ("docx", "word/document.xml"),
    ("xlsx", "xl/workbook.xml"),
    ("pptx", "ppt/presentation.xml"),
)


_MAIN_TYPES = {
    "word/document.xml": "wordprocessingml.document",
    "xl/workbook.xml": "spreadsheetml.sheet",
    "ppt/presentation.xml": "presentationml.presentation",
}
_TYPES_NS = "{http://schemas.openxmlformats.org/package/2006/content-types}"


def _office_path(name: str) -> bool:
    return (name == "[Content_Types].xml" or
            (re.fullmatch(r"[A-Za-z0-9._~/-]+", name) is not None
             and all(part and not part.endswith(".") for part in name.split("/"))))


def _office_manifest(raw: bytes, method: int, size: int, crc: int) -> str:
    """Read only the bounded OPC manifest; no DTD, entity declarations or alternate encodings."""
    if size > MAX_SDPP or len(raw) > MAX_SDPP:
        raise UnsupportedContainer("Oversized OOXML content types")
    try:
        if method == 8:
            inflater = zlib.decompressobj(-15)
            raw = inflater.decompress(raw, size + 1)
            if not inflater.eof or inflater.unused_data:
                raise UnsupportedContainer("Malformed OOXML content types stream")
        if len(raw) != size or zlib.crc32(raw) != crc or b"<!DOCTYPE" in raw or b"\0" in raw:
            raise UnsupportedContainer("Malformed OOXML content types")
        root = ET.fromstring(raw.decode("utf-8-sig"))
    except (UnicodeError, ET.ParseError, zlib.error) as exc:
        raise UnsupportedContainer("Malformed OOXML content types") from exc
    if root.tag != _TYPES_NS + "Types" or (root.text or "").strip():
        raise UnsupportedContainer("Expected OPC Types element")
    seen: set[str] = set()
    main = ""
    for child in root:
        override = child.tag == _TYPES_NS + "Override"
        part = child.get("PartName" if override else "Extension", "")
        mime = child.get("ContentType", "").lower()
        if ((not override and child.tag != _TYPES_NS + "Default") or len(child)
                or (child.text or "").strip() or (child.tail or "").strip() or len(child.attrib) != 2
                or not part or part.lower() in seen or not mime
                or (override and (not part.startswith("/") or not _office_path(part[1:])))
                or (not override and "/" in part)
                or any(bad in mime for bad in ("macro", "vba", "digital-signature"))):
            raise UnsupportedContainer("Ambiguous or unsupported OOXML content type")
        seen.add(part.lower())
        if part[1:].lower() in _MAIN_TYPES or mime.endswith(".main+xml"):
            expected = _MAIN_TYPES.get(part[1:])
            if (main or not override or not expected
                    or mime != f"application/vnd.openxmlformats-officedocument.{expected}.main+xml"):
                raise UnsupportedContainer("Unsupported or ambiguous OOXML main document")
            main = part[1:]
    return main


def _unsupported_zip_extra(extra: bytes) -> bool:
    pos = 0
    while pos + 4 <= len(extra):
        hid, size = struct.unpack_from("<HH", extra, pos)
        if hid in (0x0001, 0x7075):  # ZIP64 and Unicode path aliases
            return True
        pos += 4 + size
    return pos != len(extra)


def _ooxml_parse(data: bytes, expected: str | None = None) -> tuple[str, int, bytes]:
    """Strictly walk an OOXML ZIP archive from byte 0 to EOCD with zero gaps or overlays."""
    n = len(data)
    if n < 22 or data[:4] != ZIP_LFH:
        raise UnsupportedContainer("Not an OOXML ZIP archive")
    min_eocd = max(0, n - 22 - 0xFFFF)
    eocd_pos = -1
    pos = n - 22
    while pos >= min_eocd:
        idx = data.rfind(ZIP_EOCD, min_eocd, pos + 4)
        if idx < 0:
            break
        disk, cd_disk, n_disk, n_tot, cd_size, cd_off, com_len = struct.unpack_from("<HHHHIIH", data, idx + 4)
        if idx + 22 + com_len == n and (cd_off + cd_size == idx or cd_off == 0xFFFFFFFF):
            eocd_pos = idx
            break
        pos = idx - 1
    if eocd_pos < 0:
        raise UnsupportedContainer("Malformed or trailing data around ZIP end-of-central-directory")
    if ZIP_EOCD in data[eocd_pos + 22:]:
        raise UnsupportedContainer("Ambiguous ZIP end-of-central-directory")
    disk, cd_disk, n_disk, n_tot, cd_size, cd_off, com_len = struct.unpack_from("<HHHHIIH", data, eocd_pos + 4)
    if (eocd_pos >= 20 and data[eocd_pos - 20:eocd_pos - 16] == ZIP_ZIP64_LOC) or (
        0xFFFF in (disk, cd_disk, n_disk, n_tot) or 0xFFFFFFFF in (cd_size, cd_off)
    ):
        raise UnsupportedContainer("ZIP64 OOXML archives are not supported")
    if disk != 0 or cd_disk != 0 or n_disk != n_tot or n_tot == 0:
        raise UnsupportedContainer("Multi-disk or empty OOXML archives are not supported")
    if cd_off + cd_size != eocd_pos:
        raise UnsupportedContainer("Malformed OOXML central directory bounds")

    entries: list[tuple[int, int, int, int, int, int, bytes, str]] = []
    names: set[str] = set()
    folded: set[str] = set()
    cpos = cd_off
    for _ in range(n_tot):
        if cpos + 46 > eocd_pos or data[cpos:cpos + 4] != ZIP_CDH:
            raise UnsupportedContainer("Malformed OOXML central directory header")
        flags, method, crc, comp, uncomp, nlen, elen, clen, lfh_off = struct.unpack_from(
            "<HH4xIIIHHH8xI", data, cpos + 8
        )
        end = cpos + 46 + nlen + elen + clen
        if end > eocd_pos:
            raise UnsupportedContainer("Truncated OOXML central directory entry")
        if (flags & ~0x080E or method not in (0, 8) or (method == 0 and comp != uncomp)
                or data[cpos + 34:cpos + 36] != b"\0\0"):
            raise UnsupportedContainer("Unsupported OOXML ZIP flags, method or disk")
        extra = data[cpos + 46 + nlen:cpos + 46 + nlen + elen]
        if 0xFFFFFFFF in (comp, uncomp, lfh_off) or _unsupported_zip_extra(extra):
            raise UnsupportedContainer("Unsupported OOXML ZIP entry metadata")
        name_bytes = data[cpos + 46:cpos + 46 + nlen]
        if not name_bytes or b"\x00" in name_bytes:
            raise UnsupportedContainer("Invalid OOXML entry name")
        try:
            name = name_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise UnsupportedContainer("Non-UTF-8 OOXML entry name") from exc
        low = name.lower()
        if (not _office_path(name) or low in folded or (low in _MAIN_TYPES and low != name)
                or low.endswith(("/vbaproject.bin", "/vbadata.xml")) or low in ("vbaproject.bin", "vbadata.xml")
                or "/macrosheets/" in low):
            raise UnsupportedContainer("Unsafe or duplicate OOXML entry name")
        folded.add(low)
        if name.lower() == "_xmlsignatures" or name.lower().startswith("_xmlsignatures/"):
            raise UnsupportedContainer("OOXML files with existing digital signatures are not supported")
        names.add(name)
        entries.append((lfh_off, flags, method, crc, comp, uncomp, name_bytes, name))
        cpos = end
    if cpos != eocd_pos:
        raise UnsupportedContainer("Unexpected gap between OOXML central directory and EOCD")

    entries.sort(key=lambda e: e[0])
    lpos = 0
    main = ""
    for lfh_off, flags, method, crc, comp, uncomp, name_bytes, name in entries:
        if lfh_off != lpos:
            raise UnsupportedContainer("Unreferenced gap or overlap between OOXML entries")
        if lpos + 30 > cd_off or data[lpos:lpos + 4] != ZIP_LFH:
            raise UnsupportedContainer("Malformed OOXML local file header")
        lflags, lmethod, lcrc, lcomp, luncomp, lnlen, lelen = struct.unpack_from("<HH4xIIIHH", data, lpos + 6)
        hdr_end = lpos + 30 + lnlen + lelen
        if hdr_end > cd_off:
            raise UnsupportedContainer("Truncated OOXML local file header")
        if lflags != flags or lmethod != method or data[lpos + 30:lpos + 30 + lnlen] != name_bytes:
            raise UnsupportedContainer("OOXML local header does not match central directory")
        lextra = data[lpos + 30 + lnlen:hdr_end]
        if 0xFFFFFFFF in (lcomp, luncomp) or _unsupported_zip_extra(lextra):
            raise UnsupportedContainer("Unsupported OOXML ZIP local metadata")
        lpos = hdr_end + comp
        if lpos > cd_off:
            raise UnsupportedContainer("OOXML entry data overflows central directory")
        if name == "[Content_Types].xml":
            if comp > MAX_SDPP:
                raise UnsupportedContainer("Oversized OOXML content types")
            main = _office_manifest(data[hdr_end:lpos], method, uncomp, crc)
        if flags & 0x0008:
            if (lcrc, lcomp, luncomp) not in ((0, 0, 0), (crc, comp, uncomp)):
                raise UnsupportedContainer("Conflicting OOXML descriptor metadata")
            if (lpos + 16 <= cd_off and data[lpos:lpos + 4] == ZIP_DD
                    and struct.unpack_from("<III", data, lpos + 4) == (crc, comp, uncomp)):
                lpos += 16
            elif lpos + 12 <= cd_off and struct.unpack_from("<III", data, lpos) == (crc, comp, uncomp):
                lpos += 12
            else:
                raise UnsupportedContainer("Malformed OOXML data descriptor")
        elif (lcrc, lcomp, luncomp) != (crc, comp, uncomp):
            raise UnsupportedContainer("OOXML local header size/CRC mismatch")
    if lpos != cd_off:
        raise UnsupportedContainer("Unreferenced bytes between OOXML entries and central directory")

    if "[Content_Types].xml" not in names:
        raise UnsupportedContainer("ZIP archive is not an OOXML document")
    matched = [kind for kind, part in OOXML_PARTS if part in names]
    if len(matched) != 1 or main not in names:
        raise UnsupportedContainer("ZIP archive does not uniquely identify DOCX, XLSX or PPTX")
    kind = matched[0]
    if expected is not None and kind != expected:
        raise UnsupportedContainer(f"Expected {expected.upper()} archive, found {kind.upper()}")
    return kind, eocd_pos, data[eocd_pos + 22:]


def _ooxml_detect_kind(data: bytes) -> str | None:
    if len(data) < 22 or data[:4] != ZIP_LFH:
        return None
    try:
        kind, _, _ = _ooxml_parse(data)
        return kind
    except UnsupportedContainer:
        if ZIP_BEGIN in data and b"[Content_Types].xml" in data:
            matched = [kind for kind, part in OOXML_PARTS if part.encode("ascii") in data]
            if len(matched) == 1:
                return matched[0]
        return None


def _make_ooxml_split(kind: str) -> Callable[[bytes], tuple[bytes, bytes | None]]:
    def _split(data: bytes) -> tuple[bytes, bytes | None]:
        _, eocd_pos, comment = _ooxml_parse(data, kind)
        if not comment.endswith(ZIP_END):
            if ZIP_BEGIN in comment:
                raise EmbedError(f"SDPP block is not at the end of the {kind.upper()} ZIP comment")
            return data, None
        begin = comment.rfind(ZIP_BEGIN)
        if begin < 0:
            raise EmbedError(f"Malformed SDPP block framing in {kind.upper()} ZIP comment")
        orig_comment = comment[:begin]
        if ZIP_BEGIN in orig_comment or ZIP_END in orig_comment:
            raise EmbedError(f"Multiple SDPP blocks in {kind.upper()} ZIP comment")
        payload = comment[begin + len(ZIP_BEGIN):-len(ZIP_END)]
        content = data[:eocd_pos + 20] + len(orig_comment).to_bytes(2, "little") + orig_comment
        return content, payload
    return _split


def _make_ooxml_insert(kind: str) -> Callable[[bytes, bytes], bytes]:
    def _insert(content: bytes, payload: bytes) -> bytes:
        _, eocd_pos, comment = _ooxml_parse(content, kind)
        if ZIP_BEGIN in comment or ZIP_END in comment:
            raise UnsupportedContainer(f"{kind.upper()} already contains an SDPP block")
        if not payload.endswith(b"\n") or ZIP_BEGIN in payload or ZIP_END in payload:
            raise UnsupportedContainer("Invalid SDPP payload for OOXML ZIP comment")
        new_comment = comment + ZIP_BEGIN + payload + ZIP_END
        if len(new_comment) > 0xFFFF:
            raise UnsupportedContainer(f"{kind.upper()} ZIP comment exceeds 65535 bytes")
        return content[:eocd_pos + 20] + len(new_comment).to_bytes(2, "little") + new_comment
    return _insert


# --- HTML: the parser always starts in the data state, before any page bytes. ---

HTML_BOM = b"\xef\xbb\xbf"
HTML_HINT = b"<!--SDPP-HTML1:"
HTML_BEGIN = HTML_BOM + HTML_HINT
HTML_END = b"-->"


def _html_split(data: bytes) -> tuple[bytes, bytes | None]:
    if not data.startswith(HTML_BEGIN):
        if HTML_HINT in data:
            raise EmbedError("Misplaced HTML signature")
        return data, None
    at = len(HTML_BEGIN)
    end = data.find(HTML_END, at + 2, MAX_SDPP + len(HTML_BOM))
    if end <= at + 2 or data[at:at + 2] not in (b"0:", b"1:"):
        raise EmbedError("Malformed HTML signature header")
    try:
        payload = base64.b64decode(data[at + 2:end], validate=True)
    except ValueError as exc:
        raise EmbedError("Invalid HTML signature Base64") from exc
    body = data[end + len(HTML_END):]
    if HTML_HINT in body or body.startswith(HTML_BOM):
        raise EmbedError("Duplicate HTML signature or BOM")
    return (HTML_BOM + body if data[at] == ord("1") else body), payload


def _html_insert(content: bytes, payload: bytes) -> bytes:
    body = content.removeprefix(HTML_BOM)
    if HTML_HINT in body or body.startswith(HTML_BOM) or not _html_sniff(content):
        raise UnsupportedContainer("Expected a complete UTF-8 HTML document")
    if not content.startswith(HTML_BOM):
        encodings = re.findall(rb"""charset[\t\n\f\r ]*=[\t\n\f\r ]*["']?([^\t\n\f\r "';/>]*)""", body[:1024], re.I)
        if (not encodings and not body.isascii()) or any(enc.lower() not in (b"utf-8", b"utf8") for enc in encodings):
            raise UnsupportedContainer("Uncertain or conflicting HTML encoding; use a sidecar")
    flag = b"1:" if content.startswith(HTML_BOM) else b"0:"
    return HTML_BEGIN + flag + base64.b64encode(payload) + HTML_END + body


# --- JavaScript: trailing line-comment block ----------------------------------

JS_BEGIN = b"\n//SDPP-BEGIN\n"
JS_HINT = b"//SDPP-BEGIN\n"
JS_LINE = b"//SDPP "
JS_END = b"//SDPP-END\n"
JS_BLOCK_RE = re.compile(rb"(?:^|[\r\n])//SDPP-BEGIN\n")


def _js_split(data: bytes) -> tuple[bytes, bytes | None]:
    if not data.endswith(JS_END):
        if JS_BLOCK_RE.search(data):
            raise EmbedError("SDPP block is not at the end of the JavaScript file")
        return data, None
    begin = data.rfind(JS_BEGIN)
    if begin < 0:
        raise EmbedError("Malformed SDPP block framing in JavaScript")
    content = data[:begin]
    if JS_BLOCK_RE.search(content):
        raise EmbedError("Multiple SDPP blocks in JavaScript")
    body = data[begin + len(JS_BEGIN):-len(JS_END)]
    lines = body.split(b"\n")
    if not body or lines.pop() != b"" or not all(line.startswith(JS_LINE) for line in lines):
        raise EmbedError("Malformed SDPP block framing in JavaScript")
    payload = b"".join(line[len(JS_LINE):] + b"\n" for line in lines)
    return content, payload


def _js_insert(content: bytes, payload: bytes) -> bytes:
    if JS_BLOCK_RE.search(content):
        raise UnsupportedContainer("JavaScript already contains an SDPP block")
    try:
        check_js(content)
    except TextFormatError as exc:
        raise UnsupportedContainer(str(exc)) from exc
    if not payload.endswith(b"\n"):
        raise UnsupportedContainer("Payload must end with LF")
    lines = payload[:-1].split(b"\n")
    block = JS_BEGIN + b"".join(JS_LINE + line + b"\n" for line in lines) + JS_END
    return content + block


# --- CSS: trailing block comment ----------------------------------------------

CSS_BEGIN = b"\n/*SDPP-BEGIN\n"
CSS_HINT = b"/*SDPP-BEGIN\n"
CSS_END = b"SDPP-END*/\n"


def _css_split(data: bytes) -> tuple[bytes, bytes | None]:
    if not data.endswith(CSS_END):
        if CSS_HINT in data:
            raise EmbedError("SDPP block is not at the end of the CSS file")
        return data, None
    begin = data.rfind(CSS_BEGIN)
    if begin < 0:
        raise EmbedError("Malformed SDPP block framing in CSS")
    content = data[:begin]
    if CSS_HINT in content:
        raise EmbedError("Multiple SDPP blocks in CSS")
    payload = data[begin + len(CSS_BEGIN):-len(CSS_END)]
    return content, payload


def _css_insert(content: bytes, payload: bytes) -> bytes:
    if CSS_HINT in content:
        raise UnsupportedContainer("CSS already contains an SDPP block")
    try:
        check_css(content)
    except TextFormatError as exc:
        raise UnsupportedContainer(str(exc)) from exc
    if not payload.endswith(b"\n") or b"*/" in payload or b"/*" in payload:
        raise UnsupportedContainer("Invalid SDPP payload for CSS comment")
    return content + CSS_BEGIN + payload + CSS_END


# --- JSON (RFC 8259): final top-level "$sdpp" array property ------------------

JSON_KEY = "$sdpp"
JSON_HINT = b'"$sdpp":['


def _json_split(data: bytes) -> tuple[bytes, bytes | None]:
    try:
        layout = parse_json_object(data)
    except TextDuplicateKeyError as exc:
        if exc.key == JSON_KEY:
            raise EmbedError('Multiple "$sdpp" keys in JSON') from exc
        raise UnsupportedContainer(str(exc)) from exc
    except TextFormatError as exc:
        raise UnsupportedContainer(str(exc)) from exc

    idx = next((i for i, m in enumerate(layout.members) if m.key == JSON_KEY), None)
    if idx is None:
        return data, None
    if idx != len(layout.members) - 1:
        raise EmbedError('"$sdpp" member must be the final top-level property')
    member = layout.members[idx]
    try:
        items = parse_json_string_array(data, member.val_start, member.val_end)
    except TextFormatError as exc:
        raise EmbedError(str(exc)) from exc
    if not items:
        raise EmbedError('"$sdpp" array must not be empty')
    parts: list[bytes] = []
    for item in items:
        try:
            raw = item.encode("ascii")
        except UnicodeEncodeError as exc:
            raise EmbedError('"$sdpp" records must be ASCII') from exc
        if any(b < 0x20 or b > 0x7E or b in (0x22, 0x5C) for b in raw):
            raise EmbedError('Malformed character in JSON "$sdpp" record')
        parts.append(raw + b"\n")
    slice_start = layout.members[-2].val_end if len(layout.members) > 1 else member.key_start
    content = data[:slice_start] + data[member.val_end:]
    return content, b"".join(parts)


def _json_insert(content: bytes, payload: bytes) -> bytes:
    try:
        layout = parse_json_object(content)
    except TextFormatError as exc:
        raise UnsupportedContainer(str(exc)) from exc
    if any(m.key == JSON_KEY for m in layout.members):
        raise UnsupportedContainer('JSON already contains a "$sdpp" property')
    if not payload.endswith(b"\n"):
        raise UnsupportedContainer("Payload must end with LF")
    lines = payload[:-1].split(b"\n")
    if not lines or any(not line or any(b < 0x20 or b > 0x7E or b in (0x22, 0x5C) for b in line) for line in lines):
        raise UnsupportedContainer("Invalid SDPP payload for JSON")
    arr = b"[" + b",".join(b'"' + line + b'"' for line in lines) + b"]"
    if layout.members:
        at = layout.members[-1].val_end
        block = b',"$sdpp":' + arr
    else:
        at = layout.close_brace
        block = b'"$sdpp":' + arr
    return content[:at] + block + content[at:]


# --- Dispatch ------------------------------------------------------------------

@dataclass(frozen=True)
class _Binding:
    name: str
    detect: Callable[[bytes], bool]
    split: Callable[[bytes], tuple[bytes, bytes | None]]
    insert: Callable[[bytes, bytes], bytes]
    hint: bytes


def _html_sniff(data: bytes) -> bool:
    if HTML_HINT in data:
        return True
    if b"\x00" in data or not data:
        return False
    try:
        text = data.decode("utf-8-sig").strip(" \t\r\n\f")
    except UnicodeDecodeError:
        return False
    low = text.lower()
    return (low.startswith("<!doctype html") or low.startswith("<html")) and low.endswith("</html>")


def _json_sniff(data: bytes) -> bool:
    stripped = data.lstrip(b" \t\r\n")
    if not stripped.startswith(b"{"):
        return False
    if JSON_HINT in data:
        return True
    if not stripped.rstrip(b" \t\r\n").endswith(b"}"):
        return False
    try:
        parse_json_object(data)
        return True
    except TextFormatError:
        return False


_BINARY_BINDINGS = (
    _Binding("png", lambda d: d.startswith(PNG_SIGNATURE), _png_split, _png_insert, PNG_CHUNK),
    _Binding("jpeg", lambda d: d.startswith(b"\xff\xd8\xff"), _jpeg_split, _jpeg_insert, JPEG_ID),
    _Binding("webp", lambda d: len(d) >= 12 and d[:4] == b"RIFF" and d[8:12] == b"WEBP", _webp_split, _webp_insert, WEBP_CHUNK),
    _Binding("gif", lambda d: d[:6] in (b"GIF87a", b"GIF89a"), _gif_split, _gif_insert, GIF_APP_ID),
    _Binding("pdf", lambda d: d.startswith(b"%PDF-"), _pdf_split, _pdf_insert, PDF_BEGIN),
    _Binding("mov", _mov_detect, _mov_split, _mov_insert, MOV_UUID),
    _Binding("mp4", _mp4_detect, _mp4_split, _mp4_insert, MP4_UUID),
    _Binding("webm", _webm_detect, _webm_split, _webm_insert, WEBM_PREFIX),
    _Binding("mp3", _mp3_detect, _mp3_split, _mp3_insert, MP3_OWNER),
    _Binding("docx", lambda d: _ooxml_detect_kind(d) == "docx", _make_ooxml_split("docx"), _make_ooxml_insert("docx"), ZIP_BEGIN),
    _Binding("xlsx", lambda d: _ooxml_detect_kind(d) == "xlsx", _make_ooxml_split("xlsx"), _make_ooxml_insert("xlsx"), ZIP_BEGIN),
    _Binding("pptx", lambda d: _ooxml_detect_kind(d) == "pptx", _make_ooxml_split("pptx"), _make_ooxml_insert("pptx"), ZIP_BEGIN),
)

_HTML_BINDING = _Binding("html", _html_sniff, _html_split, _html_insert, HTML_HINT)
_JS_BINDING = _Binding("js", lambda d: JS_BLOCK_RE.search(d) is not None, _js_split, _js_insert, JS_HINT)
_CSS_BINDING = _Binding("css", lambda d: CSS_HINT in d, _css_split, _css_insert, CSS_HINT)
_JSON_BINDING = _Binding("json", _json_sniff, _json_split, _json_insert, JSON_HINT)

BINDINGS = (*_BINARY_BINDINGS, _HTML_BINDING, _JS_BINDING, _CSS_BINDING, _JSON_BINDING)
_TEXT_BY_EXT = {
    ".html": _HTML_BINDING,
    ".htm": _HTML_BINDING,
    ".js": _JS_BINDING,
    ".mjs": _JS_BINDING,
    ".cjs": _JS_BINDING,
    ".css": _CSS_BINDING,
    ".json": _JSON_BINDING,
}


def detect(data: bytes, filename: str | None = None) -> _Binding | None:
    # 1. Only untagged MP3 additionally requires an advisory filename.
    if len(data) >= 22 and data[:4] == ZIP_LFH:
        kind = _ooxml_detect_kind(data)
        if kind is not None:
            return next(b for b in _BINARY_BINDINGS if b.name == kind)
        return None
    for b in _BINARY_BINDINGS:
        if b.name in ("docx", "xlsx", "pptx"):
            continue
        if b.name == "mp3" and not data.startswith(b"ID3") and Path(filename or "").suffix.lower() != ".mp3":
            continue
        if b.detect(data):
            return b
    # 2a. Cleanly terminated signed text formats detect from bytes alone (no filename needed).
    if data.startswith(HTML_BEGIN):
        return _HTML_BINDING
    if data.endswith(JS_END) and JS_BEGIN in data:
        return _JS_BINDING
    if data.endswith(CSS_END) and CSS_BEGIN in data:
        return _CSS_BINDING
    stripped = data.lstrip(b" \t\r\n")
    if JSON_HINT in data and stripped.startswith(b"{") and stripped.rstrip(b" \t\r\n").endswith(b"}"):
        return _JSON_BINDING
    # 2b. Known text filename extension routes both unsigned signing and tampered signed files.
    if filename:
        by_ext = _TEXT_BY_EXT.get(Path(filename).suffix.lower())
        if by_ext is not None:
            return by_ext
    # 2c. Tampered/misplaced signed text blocks still detect without a matching filename.
    if HTML_HINT in data:
        return _HTML_BINDING
    if JS_BLOCK_RE.search(data):
        return _JS_BINDING
    if CSS_HINT in data:
        return _CSS_BINDING
    if JSON_HINT in data and stripped.startswith(b"{"):
        return _JSON_BINDING
    # 3. Unsigned text without a filename: unambiguous HTML or JSON object sniffing only.
    if not filename:
        if _html_sniff(data):
            return _HTML_BINDING
        if _json_sniff(data):
            return _JSON_BINDING
    return None


def extract(data: bytes, filename: str | None = None) -> Extracted | None:
    """Return C and the embedded payload, or None if the file type is not supported."""
    binding = detect(data, filename)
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
    if not payload:
        raise EmbedError("Empty SDPP block")
    if len(payload) > MAX_SDPP or len(data) - len(content) > MAX_SDPP:
        raise EmbedError(f"Embedded SDPP data exceeds {MAX_SDPP} octets")
    try:
        canonical = binding.insert(content, payload)
    except UnsupportedContainer as exc:
        if binding.name == "html":
            raise EmbedError(f"Malformed signed HTML document: {exc}") from exc
        raise UnsupportedProfile(f"Signed {binding.name.upper()} content is outside the supported profile: {exc}") from exc
    if canonical != data:
        raise EmbedError("SDPP block is not in its canonical position")
    return Extracted(binding.name, content, payload)


def rewrite(data: bytes, filename: str | None, found: Extracted, payload: bytes) -> bytes:
    """The file with its SDPP block replaced by `payload` (record lines), checked to round-trip exactly."""
    split_sidecar(payload)
    binding = detect(data, filename)
    if binding is None or binding.name != found.format:
        raise UnsupportedContainer("Cannot rewrite the SDPP block of this file")
    signed = binding.insert(found.content, payload)
    if len(signed) - len(found.content) > MAX_SDPP:
        raise UnsupportedContainer(f"The SDPP data would exceed {MAX_SDPP} octets")
    check = extract(signed, filename)
    if check is None or check.content != found.content or check.payload != payload:
        raise EmbedError("Embedded signature did not round-trip")
    return signed


def sign_embedded(data: bytes, key: Any, domain: str, selector: str, timestamp: int, source: str | None = None,
                  filename: str | None = None, deterministic: bool = False,
                  history_pointer: str | None = None, witness_pointers: tuple[str, ...] = ()) -> bytes:
    """Embed a new record, appending to any existing block (co-signing the same C)."""
    found = extract(data, filename)
    if found is None:
        raise UnsupportedContainer(f"Embedding supports {FORMAT_NAMES} files")
    existing_lines: list[bytes] = []
    if found.payload is not None:
        try:
            existing_lines = split_sidecar(found.payload)
        except FormatError as exc:
            raise EmbedError(f"Malformed existing embedded SDPP payload: {exc}") from exc
    line = sign_line(hashlib.sha512(found.content).digest(), key, domain, selector, timestamp, source, found.format,
                     deterministic, history_pointer, witness_pointers)
    payload = (found.payload or b"") + line + b"\n"
    if len(existing_lines) >= MAX_RECORDS:
        raise UnsupportedContainer(f"Embedded SDPP block already holds {MAX_RECORDS} records")
    if len(payload) > MAX_SDPP:
        raise UnsupportedContainer(f"The SDPP data would exceed {MAX_SDPP} octets")
    return rewrite(data, filename, found, payload)
