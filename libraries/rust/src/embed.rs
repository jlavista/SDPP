//! Embedded SDPP bindings for 16 file formats (a port of `python/sdpp/embed.py`).

use crate::core::{MAX_FILE_DATA, SignParams, sign_line, split_sidecar};
use crate::error::{Error, Result};
use crate::keys::PrivateKey;
use crate::pdf::check_profile;
use crate::text_formats::{self, TextError};
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha512};

const SUPPORTED_FORMATS_TEXT: &str =
    "PNG, JPEG, WebP, GIF, PDF, MOV, MP4, WebM, MP3, DOCX, XLSX, PPTX, HTML, JavaScript, CSS and JSON";

fn uc<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::UnsupportedContainer(msg.into()))
}

fn ee<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Embed(msg.into()))
}

/// Python slice `d[a:b]` (clamped, never fails).
fn sl(d: &[u8], a: usize, b: usize) -> &[u8] {
    let a = a.min(d.len());
    let b = b.min(d.len());
    if a >= b {
        &d[0..0]
    } else {
        &d[a..b]
    }
}

fn find_in(h: &[u8], n: &[u8], start: usize, end: usize) -> Option<usize> {
    let end = end.min(h.len());
    if n.is_empty() {
        return (start <= end).then_some(start);
    }
    if end < n.len() || start > end - n.len() {
        return None;
    }
    (start..=end - n.len()).find(|&i| &h[i..i + n.len()] == n)
}

fn rfind_in(h: &[u8], n: &[u8], start: usize, end: usize) -> Option<usize> {
    let end = end.min(h.len());
    if end < n.len() || start > end - n.len() {
        return None;
    }
    (start..=end - n.len()).rev().find(|&i| &h[i..i + n.len()] == n)
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    find_in(h, n, 0, h.len()).is_some()
}

fn rfind(h: &[u8], n: &[u8]) -> Option<usize> {
    rfind_in(h, n, 0, h.len())
}

fn be(d: &[u8]) -> u64 {
    d.iter().fold(0u64, |a, &b| (a << 8) | b as u64)
}

fn le(d: &[u8]) -> u64 {
    d.iter().rev().fold(0u64, |a, &b| (a << 8) | b as u64)
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// `re.search(rb"(?:^|[\r\n])" + marker, data)`.
fn line_marker(data: &[u8], marker: &[u8]) -> bool {
    if data.starts_with(marker) {
        return true;
    }
    let mut from = 1;
    while let Some(i) = find_in(data, marker, from, data.len()) {
        if data[i - 1] == b'\r' || data[i - 1] == b'\n' {
            return true;
        }
        from = i + 1;
    }
    false
}

type Split = (Vec<u8>, Option<Vec<u8>>);

// --- PNG ---------------------------------------------------------------------

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
const PNG_CHUNK: &[u8] = b"sdPP";

fn png_chunks(data: &[u8]) -> Result<Vec<(Vec<u8>, usize, usize)>> {
    if !data.starts_with(PNG_SIGNATURE) {
        return uc("Not a PNG file");
    }
    let mut pos = PNG_SIGNATURE.len();
    let mut chunks = vec![];
    loop {
        if pos + 12 > data.len() {
            return uc("Truncated PNG chunk");
        }
        let length = be(&data[pos..pos + 4]) as usize;
        let end = pos + 12 + length;
        let ctype = data[pos + 4..pos + 8].to_vec();
        if length > 0x7FFF_FFFF || end > data.len() || !ctype.iter().all(u8::is_ascii_alphabetic) {
            return uc("Malformed PNG chunk");
        }
        if crc32fast::hash(&data[pos + 4..end - 4]) as u64 != be(&data[end - 4..end]) {
            return uc("PNG chunk CRC mismatch");
        }
        let is_end = ctype == b"IEND";
        chunks.push((ctype, pos, end));
        pos = end;
        if is_end {
            break;
        }
    }
    if chunks[0].0 != b"IHDR" || pos != data.len() {
        return uc("PNG must start with IHDR and end with IEND");
    }
    Ok(chunks)
}

fn png_split(data: &[u8]) -> Result<Split> {
    let found: Vec<_> = png_chunks(data)?.into_iter().filter(|c| c.0 == PNG_CHUNK).collect();
    match found.len() {
        0 => Ok((data.to_vec(), None)),
        1 => {
            let (_, start, end) = found[0];
            Ok((cat(&[&data[..start], &data[end..]]), Some(data[start + 8..end - 4].to_vec())))
        }
        _ => ee("Multiple SDPP chunks in PNG"),
    }
}

fn png_insert(content: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    let chunks = png_chunks(content)?;
    if chunks.iter().any(|c| c.0 == PNG_CHUNK) {
        return uc("PNG already contains an SDPP chunk");
    }
    let crc = crc32fast::hash(&cat(&[PNG_CHUNK, payload]));
    let chunk = cat(&[&(payload.len() as u32).to_be_bytes(), PNG_CHUNK, payload, &crc.to_be_bytes()]);
    let at = chunks.last().expect("IEND").1;
    Ok(cat(&[&content[..at], &chunk, &content[at..]]))
}

// --- JPEG --------------------------------------------------------------------

const JPEG_ID: &[u8] = b"SDPP\0";
/// Payload octets per APP15 segment: 65,535 minus the length field (2) and the `SDPP\0`, sequence and count octets (7).
pub(crate) const JPEG_CHUNK: usize = 0xFFFF - 2 - 7;

fn jpeg_segments(data: &[u8]) -> Result<Vec<(u8, usize, usize)>> {
    if !data.starts_with(b"\xff\xd8") {
        return uc("Not a JPEG file");
    }
    let mut pos = 2;
    let mut segments = vec![];
    loop {
        if pos + 4 > data.len() || data[pos] != 0xFF {
            return uc("Malformed JPEG header");
        }
        let marker = data[pos + 1];
        if matches!(marker, 0x00 | 0x01 | 0xFF) || (0xD0..=0xD9).contains(&marker) {
            return uc("Unexpected JPEG marker before the first scan");
        }
        let length = be(&data[pos + 2..pos + 4]) as usize;
        let end = pos + 2 + length;
        if length < 2 || end > data.len() {
            return uc("Truncated JPEG segment");
        }
        segments.push((marker, pos, end));
        if marker == 0xDA {
            return Ok(segments);
        }
        pos = end;
    }
}

fn is_jpeg_block(data: &[u8], seg: &(u8, usize, usize)) -> bool {
    seg.0 == 0xEF && sl(data, seg.1 + 4, seg.2).starts_with(JPEG_ID)
}

fn is_app(marker: u8) -> bool {
    (0xE0..=0xEF).contains(&marker)
}

/// Reassembles the SDPP APP15 segments: adjacent, at the end of the leading run of APPn segments, sequence numbers
/// from 1, one count equal to the number of segments, full non-final chunks.
fn jpeg_split(data: &[u8]) -> Result<Split> {
    let segments = jpeg_segments(data)?;
    let Some(first) = segments.iter().position(|s| is_jpeg_block(data, s)) else {
        return Ok((data.to_vec(), None));
    };
    let last = segments.iter().rposition(|s| is_jpeg_block(data, s)).expect("first");
    let block = &segments[first..=last];
    if block.len() > 16 {
        return ee("Too many JPEG SDPP segments");
    }
    let mut payload = vec![];
    for (i, seg) in block.iter().enumerate() {
        if !is_jpeg_block(data, seg) {
            return ee("JPEG SDPP segments are not adjacent");
        }
        let body = &data[seg.1 + 4..seg.2];
        if body.len() < JPEG_ID.len() + 3 {
            return ee("JPEG SDPP segment is too short");
        }
        let (seq, total) = (body[JPEG_ID.len()] as usize, body[JPEG_ID.len() + 1] as usize);
        if total != block.len() {
            return ee("JPEG SDPP segment count does not match the segments");
        }
        if seq != i + 1 {
            return ee("JPEG SDPP segment sequence number is missing, repeated or out of order");
        }
        let chunk = &body[JPEG_ID.len() + 2..];
        if i + 1 < block.len() && chunk.len() != JPEG_CHUNK {
            return ee("JPEG SDPP non-final segment is not full");
        }
        payload.extend_from_slice(chunk);
    }
    if segments[..first].iter().any(|s| !is_app(s.0)) || is_app(segments[last + 1].0) {
        return ee("JPEG SDPP segments are not at the end of the leading APPn segments");
    }
    Ok((cat(&[&data[..block[0].1], &data[block[block.len() - 1].2..]]), Some(payload)))
}

fn jpeg_insert(content: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    let segments = jpeg_segments(content)?;
    if segments.iter().any(|s| is_jpeg_block(content, s)) {
        return uc("JPEG already contains an SDPP segment");
    }
    let chunks: Vec<&[u8]> = payload.chunks(JPEG_CHUNK).collect();
    if chunks.is_empty() || chunks.len() > 16 || payload.len() + 11 * chunks.len() > MAX_FILE_DATA {
        return uc("JPEG SDPP payload exceeds 16 APP15 segments or the framed size limit");
    }
    let at = segments.iter().find(|s| !is_app(s.0)).expect("SOS").1;
    let mut out = Vec::with_capacity(content.len() + payload.len() + 11 * chunks.len());
    out.extend_from_slice(&content[..at]);
    for (i, chunk) in chunks.iter().enumerate() {
        out.extend_from_slice(b"\xff\xef");
        out.extend_from_slice(&((2 + JPEG_ID.len() + 2 + chunk.len()) as u16).to_be_bytes());
        out.extend_from_slice(JPEG_ID);
        out.extend_from_slice(&[(i + 1) as u8, chunks.len() as u8]);
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&content[at..]);
    Ok(out)
}

// --- WebP --------------------------------------------------------------------

const WEBP_CHUNK: &[u8] = b"SDPP";

fn webp_chunks(data: &[u8]) -> Result<Vec<(Vec<u8>, usize, usize, usize)>> {
    if data.len() < 12 || &data[..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return uc("Not a WebP file");
    }
    let riff_size = le(&data[4..8]) as usize;
    if riff_size < 4 || 8 + riff_size != data.len() {
        return uc("Malformed WebP RIFF size");
    }
    let mut pos = 12;
    let mut chunks = vec![];
    while pos < data.len() {
        if pos + 8 > data.len() {
            return uc("Truncated WebP chunk");
        }
        let fourcc = data[pos..pos + 4].to_vec();
        if fourcc.iter().any(|&b| !(0x20..=0x7E).contains(&b)) {
            return uc("Malformed WebP chunk FourCC");
        }
        let length = le(&data[pos + 4..pos + 8]) as usize;
        let pad = length & 1;
        let end = pos + 8 + length + pad;
        if end > data.len() {
            return uc("Truncated WebP chunk payload");
        }
        if pad == 1 && data[pos + 8 + length] != 0 {
            return uc("Non-zero padding byte in WebP chunk");
        }
        chunks.push((fourcc, pos, end, length));
        pos = end;
    }
    if chunks.is_empty() || !matches!(chunks[0].0.as_slice(), b"VP8 " | b"VP8L" | b"VP8X") {
        return uc("WebP must start with a VP8, VP8L or VP8X chunk");
    }
    Ok(chunks)
}

fn webp_split(data: &[u8]) -> Result<Split> {
    let found: Vec<_> = webp_chunks(data)?.into_iter().filter(|c| c.0 == WEBP_CHUNK).collect();
    match found.len() {
        0 => Ok((data.to_vec(), None)),
        1 => {
            let (_, start, end, length) = found[0];
            let new_size = (le(&data[4..8]) - (end - start) as u64) as u32;
            let content = cat(&[b"RIFF", &new_size.to_le_bytes(), &data[8..start], &data[end..]]);
            Ok((content, Some(data[start + 8..start + 8 + length].to_vec())))
        }
        _ => ee("Multiple SDPP chunks in WebP"),
    }
}

fn webp_insert(content: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    if webp_chunks(content)?.iter().any(|c| c.0 == WEBP_CHUNK) {
        return uc("WebP already contains an SDPP chunk");
    }
    let pad: &[u8] = if payload.len() & 1 == 1 { b"\x00" } else { b"" };
    let chunk = cat(&[WEBP_CHUNK, &(payload.len() as u32).to_le_bytes(), payload, pad]);
    let new_size = le(&content[4..8]) + chunk.len() as u64;
    if new_size > 0xFFFF_FFFF {
        return uc("WebP file exceeds 4 GiB RIFF limit");
    }
    Ok(cat(&[b"RIFF", &(new_size as u32).to_le_bytes(), &content[8..], &chunk]))
}

// --- GIF ---------------------------------------------------------------------

const GIF_APP_ID: &[u8] = b"SDPP    1.0";

fn gif_skip_subblocks(data: &[u8], mut pos: usize) -> Result<usize> {
    loop {
        if pos >= data.len() {
            return uc("Truncated GIF sub-block");
        }
        let size = data[pos] as usize;
        pos += 1;
        if size == 0 {
            return Ok(pos);
        }
        if pos + size > data.len() {
            return uc("Truncated GIF sub-block data");
        }
        pos += size;
    }
}

#[allow(clippy::type_complexity)]
fn gif_blocks(data: &[u8]) -> Result<(usize, Vec<(&'static str, usize, usize, Option<Vec<u8>>)>)> {
    if data.len() < 14 || !matches!(&data[..6], b"GIF87a" | b"GIF89a") {
        return uc("Not a GIF file");
    }
    let mut pos = 13;
    let packed = data[10];
    if packed & 0x80 != 0 {
        pos += 3 * (1 << ((packed & 0x07) + 1));
        if pos > data.len() {
            return uc("Truncated GIF global color table");
        }
    }
    let mut blocks = vec![];
    let mut has_image = false;
    while pos < data.len() {
        let intro = data[pos];
        if intro == 0x3B {
            if pos + 1 != data.len() {
                return uc("Trailing bytes after GIF trailer");
            }
            if !has_image {
                return uc("GIF contains no image descriptor");
            }
            return Ok((pos, blocks));
        }
        if intro == 0x2C {
            if pos + 10 > data.len() {
                return uc("Truncated GIF image descriptor");
            }
            let mut p = pos + 10;
            let lct = data[pos + 9];
            if lct & 0x80 != 0 {
                p += 3 * (1 << ((lct & 0x07) + 1));
            }
            if p + 1 > data.len() {
                return uc("Truncated GIF image data");
            }
            p = gif_skip_subblocks(data, p + 1)?;
            has_image = true;
            blocks.push(("img", pos, p, None));
            pos = p;
        } else if intro == 0x21 {
            if pos + 3 > data.len() {
                return uc("Truncated GIF extension");
            }
            let label = data[pos + 1];
            let p = pos + 2;
            if label == 0xFF && data[p] == 11 && p + 12 <= data.len() && &data[p + 1..p + 12] == GIF_APP_ID {
                let mut q = p + 12;
                let mut parts = vec![];
                loop {
                    if q >= data.len() {
                        return ee("Truncated SDPP application extension in GIF");
                    }
                    let sz = data[q] as usize;
                    q += 1;
                    if sz == 0 {
                        break;
                    }
                    if q + sz > data.len() {
                        return ee("Truncated SDPP application extension in GIF");
                    }
                    parts.extend_from_slice(&data[q..q + sz]);
                    q += sz;
                }
                blocks.push(("sdpp", pos, q, Some(parts)));
                pos = q;
            } else {
                let p = gif_skip_subblocks(data, p)?;
                blocks.push(("ext", pos, p, None));
                pos = p;
            }
        } else {
            return uc(format!("Unexpected GIF block introducer 0x{intro:02x}"));
        }
    }
    uc("Missing GIF trailer")
}

fn gif_split(data: &[u8]) -> Result<Split> {
    let (_, blocks) = gif_blocks(data)?;
    let found: Vec<_> = blocks.into_iter().filter(|b| b.0 == "sdpp").collect();
    match found.len() {
        0 => Ok((data.to_vec(), None)),
        1 => {
            let (_, start, end, payload) = found.into_iter().next().expect("one");
            Ok((cat(&[&data[..start], &data[end..]]), payload))
        }
        _ => ee("Multiple SDPP extensions in GIF"),
    }
}

fn gif_insert(content: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    let (trailer, blocks) = gif_blocks(content)?;
    if blocks.iter().any(|b| b.0 == "sdpp") {
        return uc("GIF already contains an SDPP extension");
    }
    let mut sub = vec![];
    for chunk in payload.chunks(255) {
        sub.push(chunk.len() as u8);
        sub.extend_from_slice(chunk);
    }
    sub.push(0);
    Ok(cat(&[&content[..trailer], b"\x21\xff\x0b", GIF_APP_ID, &sub, &content[trailer..]]))
}

// --- PDF ---------------------------------------------------------------------

const PDF_BEGIN: &[u8] = b"%SDPP-BEGIN\n";
const PDF_END: &[u8] = b"%SDPP-END\n";
const PDF_LINE: &[u8] = b"%SDPP ";

/// `(?:\r\n|\r|\n)` at `p`, greedy; returns the end.
fn eol_any(d: &[u8], p: usize) -> Option<usize> {
    if d.get(p) == Some(&b'\r') && d.get(p + 1) == Some(&b'\n') {
        Some(p + 2)
    } else if matches!(d.get(p), Some(b'\r') | Some(b'\n')) {
        Some(p + 1)
    } else {
        None
    }
}

fn pdf_tail_at(d: &[u8], s: usize) -> Option<i128> {
    let mut p = s + 9;
    // The digit run must directly follow an EOL; with "\r\n" the "\r"-only branch can't be followed by a digit.
    p = eol_any(d, p)?;
    let start = p;
    while p < d.len() && d[p].is_ascii_digit() {
        p += 1;
    }
    let n = p - start;
    if n == 0 || n > 20 {
        return None;
    }
    let offset = d[start..p].iter().fold(0i128, |a, &c| a * 10 + (c - b'0') as i128);
    p = eol_any(d, p)?;
    if !d[p..].starts_with(b"%%EOF") {
        return None;
    }
    let rest = &d[p + 5..];
    matches!(rest, b"" | b"\r\n" | b"\n").then_some(offset)
}

fn pdf_anchor(data: &[u8]) -> Result<(usize, i128)> {
    let header_ok = data.len() >= 8
        && data.starts_with(b"%PDF-")
        && (data[5] == b'1' || data[5] == b'2')
        && data[6] == b'.'
        && data[7].is_ascii_digit();
    if !header_ok {
        return uc("Not a PDF file");
    }
    let window = data.len().saturating_sub(1024);
    let mut from = window + 1;
    while let Some(s) = find_in(data, b"startxref", from, data.len()) {
        if matches!(data[s - 1], b'\r' | b'\n') {
            if let Some(off) = pdf_tail_at(data, s) {
                return Ok((s, off));
            }
        }
        from = s + 1;
    }
    uc("PDF must end with startxref, an offset and %%EOF on separate lines")
}

fn pdf_profile(content: &[u8]) -> Result<usize> {
    let (anchor, offset) = pdf_anchor(content)?;
    if contains(content, b"/Encrypt") {
        return uc("Encrypted PDFs are not supported");
    }
    if contains(content, b"/ByteRange") {
        return uc("PDFs with existing digital signatures are not supported");
    }
    if line_marker(content, PDF_BEGIN) {
        return uc("PDF already contains an SDPP block");
    }
    check_profile(content, anchor, offset).map_err(|e| Error::UnsupportedContainer(e.0))?;
    Ok(anchor)
}

fn split_lines_with_prefix(body: &[u8], prefix: &[u8]) -> Option<Vec<u8>> {
    let mut lines: Vec<&[u8]> = body.split(|&c| c == b'\n').collect();
    if body.is_empty() || lines.pop() != Some(&b""[..]) || !lines.iter().all(|l| l.starts_with(prefix)) {
        return None;
    }
    Some(lines.iter().flat_map(|l| [&l[prefix.len()..], b"\n"].concat()).collect())
}

fn pdf_split(data: &[u8]) -> Result<Split> {
    let (anchor, _) = pdf_anchor(data)?;
    if !data[..anchor].ends_with(PDF_END) {
        if line_marker(data, PDF_BEGIN) {
            return ee("SDPP block is not directly before the final startxref (was the PDF changed after signing?)");
        }
        return Ok((data.to_vec(), None));
    }
    let begin = rfind_in(data, PDF_BEGIN, 0, anchor);
    let Some(begin) = begin.filter(|&b| b == 0 || matches!(data[b - 1], b'\n' | b'\r')) else {
        return ee("Malformed SDPP block framing in PDF");
    };
    let body = sl(data, begin + PDF_BEGIN.len(), anchor - PDF_END.len());
    let Some(payload) = split_lines_with_prefix(body, PDF_LINE) else {
        return ee("Malformed SDPP block framing in PDF");
    };
    let content = cat(&[&data[..begin], &data[anchor..]]);
    if line_marker(&content, PDF_BEGIN) {
        return ee("Multiple SDPP blocks in PDF");
    }
    Ok((content, Some(payload)))
}

fn prefixed_block(begin: &[u8], prefix: &[u8], payload: &[u8], end: &[u8]) -> Vec<u8> {
    let mut block = begin.to_vec();
    for line in payload[..payload.len() - 1].split(|&c| c == b'\n') {
        block.extend_from_slice(prefix);
        block.extend_from_slice(line);
        block.push(b'\n');
    }
    block.extend_from_slice(end);
    block
}

fn pdf_insert(content: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    let at = pdf_profile(content)?;
    if !payload.ends_with(b"\n") {
        return uc("Payload must end with LF");
    }
    let block = prefixed_block(PDF_BEGIN, PDF_LINE, payload, PDF_END);
    Ok(cat(&[&content[..at], &block, &content[at..]]))
}

// --- MOV / MP4 ---------------------------------------------------------------

const MOV_UUID: &[u8] = b"\x79\x48\xf0\xdf\x1b\x76\x54\x49\x8c\x0e\xfc\xd2\xc2\x95\xa8\x90";
const MP4_UUID: &[u8] = b"\x79\xea\x1f\x05\x46\xb7\x5b\x3d\xbf\x65\x6f\xa4\x2e\xbc\x3d\xaf";
const MOV_LEGACY_ATOMS: [&[u8]; 6] = [b"wide", b"moov", b"mdat", b"free", b"skip", b"pnot"];

type IsoBox = (Vec<u8>, usize, usize, usize);

fn iso_boxes(data: &[u8], label: &str) -> Result<Vec<IsoBox>> {
    let mut pos = 0usize;
    let mut boxes = vec![];
    while pos < data.len() {
        if pos + 8 > data.len() {
            return uc(format!("Truncated {label} box"));
        }
        let mut size = be(&data[pos..pos + 4]) as u128;
        let kind = data[pos + 4..pos + 8].to_vec();
        let mut header = 8u128;
        if size == 1 {
            if pos + 16 > data.len() {
                return uc(format!("Truncated {label} box"));
            }
            size = be(&data[pos + 8..pos + 16]) as u128;
            header = 16;
        } else if size == 0 {
            return uc(format!("{label} boxes that extend to the end of the file are not supported"));
        }
        if size < header || pos as u128 + size > data.len() as u128 {
            return uc(format!("Malformed {label} box size"));
        }
        let size = size as usize;
        boxes.push((kind, pos, pos + size, header as usize));
        pos += size;
    }
    Ok(boxes)
}

fn mov_boxes(data: &[u8]) -> Result<Vec<IsoBox>> {
    let boxes = iso_boxes(data, "MOV")?;
    if boxes.is_empty() {
        return uc("Empty MOV file");
    }
    let first = boxes[0].0.as_slice();
    if first == b"ftyp" {
        if data.len() < 12 || &data[8..12] != b"qt  " {
            return uc("MOV ftyp box must declare major brand 'qt  '");
        }
    } else if MOV_LEGACY_ATOMS.contains(&first) {
        if !boxes.iter().any(|b| b.0 == b"moov") {
            return uc("MOV without ftyp must contain a moov atom");
        }
    } else {
        return uc("Not a QuickTime MOV file");
    }
    Ok(boxes)
}

fn mov_detect(data: &[u8]) -> bool {
    if data.len() >= 12 && &data[4..8] == b"ftyp" && &data[8..12] == b"qt  " {
        return true;
    }
    if data.len() >= 8 && MOV_LEGACY_ATOMS.contains(&&data[4..8]) {
        return match mov_boxes(data) {
            Ok(_) => true,
            Err(Error::UnsupportedContainer(_)) => contains(data, MOV_UUID),
            Err(_) => false,
        };
    }
    false
}

fn is_uuid_block(data: &[u8], b: &IsoBox, target: &[u8]) -> bool {
    let (kind, start, end, header) = b;
    kind == b"uuid" && end - start >= header + 16 && &data[start + header..start + header + 16] == target
}

fn uuid_split(data: &[u8], boxes: Vec<IsoBox>, target: &[u8], label: &str) -> Result<Split> {
    let found: Vec<_> = boxes.into_iter().filter(|b| is_uuid_block(data, b, target)).collect();
    match found.len() {
        0 => Ok((data.to_vec(), None)),
        1 => {
            let (_, start, end, header) = found[0];
            Ok((cat(&[&data[..start], &data[end..]]), Some(data[start + header + 16..end].to_vec())))
        }
        _ => ee(format!("Multiple SDPP boxes in {label}")),
    }
}

fn uuid_box(content: &[u8], target: &[u8], payload: &[u8]) -> Vec<u8> {
    cat(&[content, &((24 + payload.len()) as u32).to_be_bytes(), b"uuid", target, payload])
}

fn mov_split(data: &[u8]) -> Result<Split> {
    uuid_split(data, mov_boxes(data)?, MOV_UUID, "MOV")
}

fn mov_insert(content: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    if mov_boxes(content)?.iter().any(|b| is_uuid_block(content, b, MOV_UUID)) {
        return uc("MOV already contains an SDPP box");
    }
    Ok(uuid_box(content, MOV_UUID, payload))
}

fn mp4_detect(data: &[u8]) -> bool {
    sl(data, 4, 8) == b"ftyp" && sl(data, 8, 12) != b"qt  "
}

fn mp4_boxes(data: &[u8]) -> Result<Vec<IsoBox>> {
    let boxes = iso_boxes(data, "MP4")?;
    if boxes.is_empty() || boxes[0].0 != b"ftyp" {
        return uc("MP4 must start with an ftyp box");
    }
    if data.len() >= 12 && &data[8..12] == b"qt  " {
        return uc("QuickTime MOV files use the mov binding, not mp4");
    }
    Ok(boxes)
}

fn mp4_split(data: &[u8]) -> Result<Split> {
    uuid_split(data, mp4_boxes(data)?, MP4_UUID, "MP4")
}

fn mp4_insert(content: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    if mp4_boxes(content)?.iter().any(|b| is_uuid_block(content, b, MP4_UUID)) {
        return uc("MP4 already contains an SDPP box");
    }
    Ok(uuid_box(content, MP4_UUID, payload))
}

// --- WebM --------------------------------------------------------------------

const EBML_HEADER_ID: &[u8] = b"\x1a\x45\xdf\xa3";
const EBML_DOCTYPE_ID: &[u8] = b"\x42\x82";
const EBML_SEGMENT_ID: &[u8] = b"\x18\x53\x80\x67";
const EBML_VOID_ID: &[u8] = b"\xec";
const WEBM_PREFIX: &[u8] = b"SDPP\0";

fn ebml_read_id(data: &[u8], pos: usize) -> Result<(&[u8], usize)> {
    if pos >= data.len() || data[pos] == 0 {
        return uc("Malformed EBML element ID");
    }
    let b0 = data[pos];
    let (mut width, mut mask) = (1usize, 0x80u8);
    while width <= 4 && (b0 & mask) == 0 {
        width += 1;
        mask >>= 1;
    }
    if width > 4 || pos + width > data.len() {
        return uc("Malformed EBML element ID");
    }
    Ok((&data[pos..pos + width], pos + width))
}

fn ebml_read_size(data: &[u8], pos: usize) -> Result<(Option<u64>, usize)> {
    if pos >= data.len() || data[pos] == 0 {
        return uc("Malformed EBML VINT size");
    }
    let b0 = data[pos];
    let (mut width, mut mask) = (1usize, 0x80u16);
    while width <= 8 && (b0 as u16 & mask) == 0 {
        width += 1;
        mask >>= 1;
    }
    if width > 8 || pos + width > data.len() {
        return uc("Truncated EBML VINT size");
    }
    let mut val = (b0 as u64) & (mask as u64 - 1);
    for i in 1..width {
        val = (val << 8) | data[pos + i] as u64;
    }
    if val == (1u64 << (7 * width)) - 1 {
        return Ok((None, pos + width));
    }
    Ok((Some(val), pos + width))
}

fn ebml_encode_size(val: u64) -> Result<Vec<u8>> {
    for width in 1..=8usize {
        if val <= (1u64 << (7 * width)) - 2 {
            let mut raw = val.to_be_bytes()[8 - width..].to_vec();
            raw[0] |= 1 << (8 - width);
            return Ok(raw);
        }
    }
    uc("EBML element size overflow")
}

fn ebml_header_doctype(data: &[u8]) -> Result<(Option<Vec<u8>>, usize)> {
    if !data.starts_with(EBML_HEADER_ID) {
        return uc("Not an EBML file");
    }
    let (size, start) = ebml_read_size(data, 4)?;
    let size = match size {
        Some(s) if s <= 65536 && start as u64 + s <= data.len() as u64 => s as usize,
        _ => return uc("Malformed EBML header size"),
    };
    let end = start + size;
    let mut pos = start;
    let mut doctype = None;
    while pos < end {
        let (eid, after_id) = ebml_read_id(data, pos)?;
        let (esize, estart) = ebml_read_size(data, after_id)?;
        let esize = match esize {
            Some(s) if estart as u64 + s <= end as u64 => s as usize,
            _ => return uc("Malformed element in EBML header"),
        };
        if eid == EBML_DOCTYPE_ID {
            let mut v = data[estart..estart + esize].to_vec();
            while v.last() == Some(&0) {
                v.pop();
            }
            doctype = Some(v);
        }
        pos = estart + esize;
    }
    Ok((doctype, end))
}

fn webm_detect(data: &[u8]) -> bool {
    if !data.starts_with(EBML_HEADER_ID) {
        return false;
    }
    match ebml_header_doctype(data) {
        Ok((doctype, _)) => doctype.as_deref() == Some(b"webm"),
        Err(_) => contains(data, WEBM_PREFIX) && contains(sl(data, 0, 128), b"webm"),
    }
}

fn webm_blocks(data: &[u8]) -> Result<Vec<(usize, usize, Vec<u8>)>> {
    let (doctype, mut pos) = ebml_header_doctype(data)?;
    if doctype.as_deref() != Some(b"webm") {
        return uc("EBML DocType must be 'webm'");
    }
    let mut blocks = vec![];
    let mut has_segment = false;
    let n = data.len();
    let fits = |start: usize, size: u64, end: usize| start as u64 + size <= end as u64;
    while pos < n {
        let elem_start = pos;
        let (eid, after_id) = ebml_read_id(data, pos)?;
        let (size, body_start) = ebml_read_size(data, after_id)?;
        if eid == EBML_SEGMENT_ID {
            has_segment = true;
            match size {
                None => {
                    let mut cpos = body_start;
                    while cpos < n {
                        let (cid, cafter) = ebml_read_id(data, cpos)?;
                        let (csize, cbody) = ebml_read_size(data, cafter)?;
                        let Some(csize) = csize else {
                            return uc("WebM files with unknown-size elements inside an unknown-size Segment are not supported");
                        };
                        if !fits(cbody, csize, n) {
                            return uc("Truncated WebM Segment child element");
                        }
                        let cend = cbody + csize as usize;
                        if cid == EBML_VOID_ID && sl(data, cbody, cbody + WEBM_PREFIX.len()) == WEBM_PREFIX {
                            blocks.push((cpos, cend, sl(data, cbody + WEBM_PREFIX.len(), cend).to_vec()));
                        }
                        cpos = cend;
                    }
                    pos = cpos;
                }
                Some(size) => {
                    if !fits(body_start, size, n) {
                        return uc("Truncated WebM Segment");
                    }
                    let end = body_start + size as usize;
                    let mut cpos = body_start;
                    while cpos < end {
                        let Ok((cid, cafter)) = ebml_read_id(data, cpos) else { break };
                        let Ok((csize, cbody)) = ebml_read_size(data, cafter) else { break };
                        let Some(csize) = csize.filter(|&s| fits(cbody, s, end)) else { break };
                        if cid == EBML_VOID_ID && sl(data, cbody, cbody + WEBM_PREFIX.len()) == WEBM_PREFIX {
                            return ee("SDPP element must be a top-level trailing Void after a finite WebM Segment");
                        }
                        cpos = cbody + csize as usize;
                    }
                    pos = end;
                }
            }
        } else if eid == EBML_VOID_ID {
            let Some(size) = size.filter(|&s| fits(body_start, s, n)) else {
                return uc("Malformed WebM Void element");
            };
            let end = body_start + size as usize;
            if sl(data, body_start, body_start + WEBM_PREFIX.len()) == WEBM_PREFIX {
                blocks.push((elem_start, end, sl(data, body_start + WEBM_PREFIX.len(), end).to_vec()));
            }
            pos = end;
        } else if eid == EBML_HEADER_ID {
            let Some(size) = size.filter(|&s| fits(body_start, s, n)) else {
                return uc("Malformed WebM EBML header");
            };
            pos = body_start + size as usize;
        } else {
            return uc("Unexpected top-level EBML element in WebM");
        }
    }
    if !has_segment {
        return uc("WebM file must contain a Segment element");
    }
    Ok(blocks)
}

fn webm_split(data: &[u8]) -> Result<Split> {
    let found = webm_blocks(data)?;
    match found.len() {
        0 => Ok((data.to_vec(), None)),
        1 => {
            let (start, end, payload) = found.into_iter().next().expect("one");
            Ok((cat(&[&data[..start], &data[end..]]), Some(payload)))
        }
        _ => ee("Multiple SDPP elements in WebM"),
    }
}

fn webm_insert(content: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    if !webm_blocks(content)?.is_empty() {
        return uc("WebM already contains an SDPP element");
    }
    let body = cat(&[WEBM_PREFIX, payload]);
    Ok(cat(&[content, EBML_VOID_ID, &ebml_encode_size(body.len() as u64)?, &body]))
}

// --- MP3 ---------------------------------------------------------------------

const MP3_OWNER: &[u8] = b"https://sdpp.net\0";
const MP3_HEADER: &[u8] = b"ID3\x04\x00\x00";
const MP3_MAX_LEADING_TAGS: usize = 16;

fn synchsafe(value: usize) -> Result<[u8; 4]> {
    if value >= 1 << 28 {
        return uc("ID3 tag too large");
    }
    Ok([21, 14, 7, 0].map(|s| ((value >> s) & 0x7F) as u8))
}

fn unsynchsafe(raw: &[u8]) -> Result<usize> {
    if raw.iter().any(|b| b & 0x80 != 0) {
        return ee("Malformed ID3 size");
    }
    Ok((raw[0] as usize) << 21 | (raw[1] as usize) << 14 | (raw[2] as usize) << 7 | raw[3] as usize)
}

fn layer3(mut d: &[u8]) -> bool {
    // Two complete frames at calculated offsets. VBR and padding may vary.
    let first = d;
    for _ in 0..2 {
        if d.len() < 4 || d[0] != 0xFF || d[1] & 0xE6 != 0xE2 {
            return false;
        }
        let (version, rate, index) = ((d[1] >> 3 & 3) as usize, (d[2] >> 2 & 3) as usize, (d[2] >> 4) as usize);
        if version == 1 || rate == 3 || !(1..15).contains(&index) || d[3] & 3 == 2
            || (first[1] ^ d[1]) & 24 != 0 || (first[2] ^ d[2]) & 12 != 0
        {
            return false;
        }
        let hz = [44100usize, 48000, 32000][rate] >> [2, 0, 1, 0][version];
        let bits = if version == 3 {
            144000 * [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320][index]
        } else {
            72000 * [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160][index]
        };
        let size = bits / hz + (d[2] >> 1 & 1) as usize;
        let Some(next) = d.get(size..) else { return false };
        d = next;
    }
    true
}

fn mp3_detect(data: &[u8]) -> bool {
    (data.len() >= 6 && &data[..3] == b"ID3" && matches!(data[3], 2..=4) && data[4] == 0)
        || layer3(data)
}

fn mp3_tags(data: &[u8]) -> Result<Vec<(usize, usize, Option<Vec<u8>>)>> {
    if !mp3_detect(data) {
        return uc("Not an MP3 file");
    }
    let mut pos = 0;
    let mut tags = vec![];
    while sl(data, pos, pos + 3) == b"ID3" {
        if tags.len() >= MP3_MAX_LEADING_TAGS || pos + 10 > data.len() || !matches!(data[pos + 3], 2..=4)
            || data[pos + 4] != 0 || data[pos + 5] & (255 >> data[pos + 3]) != 0
        {
            return uc("Malformed leading ID3v2 tags");
        }
        let Ok(size) = unsynchsafe(&data[pos + 6..pos + 10]) else {
            return uc("Malformed ID3v2 size");
        };
        let end = pos + 10 + size + if data[pos + 5] & 0x10 != 0 { 10 } else { 0 };
        if end > data.len() {
            return uc("Truncated ID3v2 tag");
        }
        let mut payload = None;
        let frame = &data[pos + 10..end];
        if &data[pos..pos + 6] == MP3_HEADER && sl(frame, 0, 4) == b"PRIV" && sl(frame, 10, 10 + MP3_OWNER.len()) == MP3_OWNER
        {
            if &frame[8..10] != b"\0\0" || 10 + unsynchsafe(&frame[4..8])? != frame.len() {
                return ee("Malformed SDPP ID3 frame");
            }
            payload = Some(frame[10 + MP3_OWNER.len()..].to_vec());
        }
        tags.push((pos, end, payload));
        pos = end;
    }
    if !layer3(&data[pos..]) {
        return uc("Expected MPEG Layer III audio after ID3 tags");
    }
    Ok(tags)
}

fn mp3_split(data: &[u8]) -> Result<Split> {
    let found: Vec<_> = mp3_tags(data)?.into_iter().filter(|t| t.2.is_some()).collect();
    match found.len() {
        0 => Ok((data.to_vec(), None)),
        1 => {
            let (start, end, payload) = found.into_iter().next().expect("one");
            Ok((cat(&[&data[..start], &data[end..]]), payload))
        }
        _ => ee("Multiple SDPP tags in MP3"),
    }
}

fn mp3_insert(content: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    let tags = mp3_tags(content)?;
    if tags.len() >= MP3_MAX_LEADING_TAGS {
        return uc("Too many leading ID3v2 tags to add a signature");
    }
    if tags.iter().any(|t| t.2.is_some()) {
        return uc("MP3 already contains an SDPP tag");
    }
    let body = cat(&[MP3_OWNER, payload]);
    let frame = cat(&[b"PRIV", &synchsafe(body.len())?, b"\0\0", &body]);
    let at = tags.last().map_or(0, |t| t.1);
    Ok(cat(&[&content[..at], MP3_HEADER, &synchsafe(frame.len())?, &frame, &content[at..]]))
}

// --- OOXML (DOCX, XLSX, PPTX) ------------------------------------------------

const ZIP_LFH: &[u8] = b"PK\x03\x04";
const ZIP_DD: &[u8] = b"PK\x07\x08";
const ZIP_CDH: &[u8] = b"PK\x01\x02";
const ZIP_EOCD: &[u8] = b"PK\x05\x06";
const ZIP_ZIP64_LOC: &[u8] = b"PK\x06\x07";
const ZIP_BEGIN: &[u8] = b"SDPP-BEGIN\n";
const ZIP_END: &[u8] = b"SDPP-END\n";
const OOXML_PARTS: [(&str, &str); 3] =
    [("docx", "word/document.xml"), ("xlsx", "xl/workbook.xml"), ("pptx", "ppt/presentation.xml")];

fn u16le(d: &[u8], p: usize) -> u64 {
    le(&d[p..p + 2])
}

fn u32le(d: &[u8], p: usize) -> u64 {
    le(&d[p..p + 4])
}

fn office_main_type(part: &str) -> Option<&'static str> {
    match part {
        "word/document.xml" => Some("wordprocessingml.document"),
        "xl/workbook.xml" => Some("spreadsheetml.sheet"),
        "ppt/presentation.xml" => Some("presentationml.presentation"),
        _ => None,
    }
}

fn office_path(name: &str) -> bool {
    name == "[Content_Types].xml"
        || (name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~/-".contains(&b))
            && name.split('/').all(|p| !p.is_empty() && !p.ends_with('.')))
}

fn office_manifest(raw: &[u8], method: u64, size: u64, crc: u64) -> Result<String> {
    const NS: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
    const BAD: &str = "Malformed or unsupported OOXML content types";
    if size > MAX_FILE_DATA as u64 || raw.len() > MAX_FILE_DATA {
        return uc(BAD);
    }
    let mut decoded = Vec::new();
    let xml = if method == 8 {
        use flate2::{Decompress, FlushDecompress, Status};
        decoded.resize(size as usize + 1, 0);
        let mut inflater = Decompress::new(false);
        if !matches!(inflater.decompress(raw, &mut decoded, FlushDecompress::Finish), Ok(Status::StreamEnd))
            || inflater.total_in() != raw.len() as u64 || inflater.total_out() != size
        {
            return uc(BAD);
        }
        &decoded[..size as usize]
    } else {
        raw
    };
    if xml.len() as u64 != size || crc32fast::hash(xml) as u64 != crc || xml.contains(&0) {
        return uc(BAD);
    }
    let Ok(text) = std::str::from_utf8(xml) else { return uc(BAD) };
    let Ok(doc) = roxmltree::Document::parse(text) else { return uc(BAD) };
    let root = doc.root_element();
    if !root.has_tag_name((NS, "Types")) {
        return uc(BAD);
    }
    let mut main = String::new();
    let mut seen = std::collections::HashSet::new();
    for child in root.children() {
        if child.is_text() && !child.text().unwrap_or_default().trim().is_empty() {
            return uc(BAD);
        }
        if !child.is_element() {
            continue;
        }
        let is_override = child.has_tag_name((NS, "Override"));
        let part = child.attribute(if is_override { "PartName" } else { "Extension" }).unwrap_or_default();
        let mime = child.attribute("ContentType").unwrap_or_default().to_ascii_lowercase();
        if (!is_override && !child.has_tag_name((NS, "Default"))) || child.attributes().len() != 2
            || child.children().any(|n| n.is_element() || (n.is_text() && !n.text().unwrap_or_default().trim().is_empty()))
            || part.is_empty() || !seen.insert(part.to_ascii_lowercase()) || mime.is_empty()
            || (is_override && !part.strip_prefix('/').is_some_and(office_path)) || (!is_override && part.contains('/'))
            || ["macro", "vba", "digital-signature"].iter().any(|s| mime.contains(s))
        {
            return uc(BAD);
        }
        let name = part.strip_prefix('/').unwrap_or_default();
        if office_main_type(&name.to_ascii_lowercase()).is_some() || mime.ends_with(".main+xml") {
            let Some(expected) = office_main_type(name) else { return uc(BAD) };
            if !main.is_empty() || !is_override || mime != format!("application/vnd.openxmlformats-officedocument.{expected}.main+xml") {
                return uc(BAD);
            }
            main = name.into();
        }
    }
    Ok(main)
}

fn unsupported_zip_extra(extra: &[u8]) -> bool {
    let mut pos = 0;
    while pos + 4 <= extra.len() {
        if matches!(u16le(extra, pos), 1 | 0x7075) { // ZIP64 or Unicode path alias
            return true;
        }
        pos += 4 + u16le(extra, pos + 2) as usize;
    }
    pos != extra.len()
}

fn ooxml_parse<'a>(data: &'a [u8], expected: Option<&str>) -> Result<(&'static str, usize, &'a [u8])> {
    let n = data.len();
    if n < 22 || &data[..4] != ZIP_LFH {
        return uc("Not an OOXML ZIP archive");
    }
    let min_eocd = n.saturating_sub(22 + 0xFFFF);
    let mut eocd_pos = None;
    let mut pos = (n - 22) as i64;
    while pos >= min_eocd as i64 {
        let Some(idx) = rfind_in(data, ZIP_EOCD, min_eocd, pos as usize + 4) else { break };
        let (cd_size, cd_off, com_len) = (u32le(data, idx + 12), u32le(data, idx + 16), u16le(data, idx + 20));
        if idx as u64 + 22 + com_len == n as u64 && (cd_off + cd_size == idx as u64 || cd_off == 0xFFFF_FFFF) {
            eocd_pos = Some(idx);
            break;
        }
        pos = idx as i64 - 1;
    }
    let Some(eocd_pos) = eocd_pos else {
        return uc("Malformed or trailing data around ZIP end-of-central-directory");
    };
    if contains(&data[eocd_pos + 22..], ZIP_EOCD) {
        return uc("Ambiguous ZIP end-of-central-directory");
    }
    let e = eocd_pos + 4;
    let (disk, cd_disk, n_disk, n_tot) = (u16le(data, e), u16le(data, e + 2), u16le(data, e + 4), u16le(data, e + 6));
    let (cd_size, cd_off) = (u32le(data, e + 8), u32le(data, e + 12));
    if (eocd_pos >= 20 && &data[eocd_pos - 20..eocd_pos - 16] == ZIP_ZIP64_LOC)
        || [disk, cd_disk, n_disk, n_tot].contains(&0xFFFF)
        || [cd_size, cd_off].contains(&0xFFFF_FFFF)
    {
        return uc("ZIP64 OOXML archives are not supported");
    }
    if disk != 0 || cd_disk != 0 || n_disk != n_tot || n_tot == 0 {
        return uc("Multi-disk or empty OOXML archives are not supported");
    }
    if cd_off + cd_size != eocd_pos as u64 {
        return uc("Malformed OOXML central directory bounds");
    }
    let cd_off = cd_off as usize;

    struct Entry<'b> {
        lfh_off: u64,
        flags: u64,
        method: u64,
        crc: u64,
        comp: u64,
        uncomp: u64,
        name_bytes: &'b [u8],
    }
    let mut entries: Vec<Entry> = vec![];
    let mut names: std::collections::HashSet<String> = Default::default();
    let mut folded = std::collections::HashSet::new();
    let mut cpos = cd_off;
    for _ in 0..n_tot {
        if cpos + 46 > eocd_pos || &data[cpos..cpos + 4] != ZIP_CDH {
            return uc("Malformed OOXML central directory header");
        }
        let b = cpos + 8;
        let (flags, method) = (u16le(data, b), u16le(data, b + 2));
        let (crc, comp, uncomp) = (u32le(data, b + 8), u32le(data, b + 12), u32le(data, b + 16));
        let (nlen, elen, clen) = (u16le(data, b + 20) as usize, u16le(data, b + 22) as usize, u16le(data, b + 24) as usize);
        let lfh_off = u32le(data, b + 34);
        let end = cpos + 46 + nlen + elen + clen;
        if end > eocd_pos {
            return uc("Truncated OOXML central directory entry");
        }
        if flags & !0x080E != 0 || !matches!(method, 0 | 8) || (method == 0 && comp != uncomp) || u16le(data, cpos + 34) != 0 {
            return uc("Unsupported OOXML ZIP flags, method or disk");
        }
        let extra = &data[cpos + 46 + nlen..cpos + 46 + nlen + elen];
        if [comp, uncomp, lfh_off].contains(&0xFFFF_FFFF) || unsupported_zip_extra(extra) {
            return uc("Unsupported OOXML ZIP entry metadata");
        }
        let name_bytes = &data[cpos + 46..cpos + 46 + nlen];
        if name_bytes.is_empty() || name_bytes.contains(&0) {
            return uc("Invalid OOXML entry name");
        }
        let Ok(name) = std::str::from_utf8(name_bytes) else {
            return uc("Non-UTF-8 OOXML entry name");
        };
        let lower = name.to_ascii_lowercase();
        if !office_path(name) || !folded.insert(lower.clone()) || (office_main_type(&lower).is_some() && lower != name)
            || matches!(lower.rsplit('/').next(), Some("vbaproject.bin" | "vbadata.xml")) || lower.contains("/macrosheets/")
        {
            return uc("Unsafe or duplicate OOXML entry name");
        }
        if lower == "_xmlsignatures" || lower.starts_with("_xmlsignatures/") {
            return uc("OOXML files with existing digital signatures are not supported");
        }
        names.insert(name.to_string());
        entries.push(Entry { lfh_off, flags, method, crc, comp, uncomp, name_bytes });
        cpos = end;
    }
    if cpos != eocd_pos {
        return uc("Unexpected gap between OOXML central directory and EOCD");
    }

    entries.sort_by_key(|e| e.lfh_off);
    let mut lpos = 0usize;
    let mut main = String::new();
    for en in &entries {
        if en.lfh_off != lpos as u64 {
            return uc("Unreferenced gap or overlap between OOXML entries");
        }
        if lpos + 30 > cd_off || &data[lpos..lpos + 4] != ZIP_LFH {
            return uc("Malformed OOXML local file header");
        }
        let b = lpos + 6;
        let (lflags, lmethod) = (u16le(data, b), u16le(data, b + 2));
        let (lcrc, lcomp, luncomp) = (u32le(data, b + 8), u32le(data, b + 12), u32le(data, b + 16));
        let (lnlen, lelen) = (u16le(data, b + 20) as usize, u16le(data, b + 22) as usize);
        let hdr_end = lpos + 30 + lnlen + lelen;
        if hdr_end > cd_off {
            return uc("Truncated OOXML local file header");
        }
        if lflags != en.flags || lmethod != en.method || &data[lpos + 30..lpos + 30 + lnlen] != en.name_bytes {
            return uc("OOXML local header does not match central directory");
        }
        let lextra = &data[lpos + 30 + lnlen..hdr_end];
        if [lcomp, luncomp].contains(&0xFFFF_FFFF) || unsupported_zip_extra(lextra) {
            return uc("Unsupported OOXML ZIP local metadata");
        }
        lpos = hdr_end + en.comp as usize;
        if lpos > cd_off {
            return uc("OOXML entry data overflows central directory");
        }
        if en.name_bytes == b"[Content_Types].xml" {
            main = office_manifest(&data[hdr_end..lpos], en.method, en.uncomp, en.crc)?;
        }
        let expect = (en.crc, en.comp, en.uncomp);
        if en.flags & 8 != 0 {
            if (lcrc | lcomp | luncomp) != 0 && (lcrc, lcomp, luncomp) != expect {
                return uc("Conflicting OOXML descriptor metadata");
            }
            if lpos + 16 <= cd_off
                && &data[lpos..lpos + 4] == ZIP_DD
                && (u32le(data, lpos + 4), u32le(data, lpos + 8), u32le(data, lpos + 12)) == expect
            {
                lpos += 16;
            } else if lpos + 12 <= cd_off && (u32le(data, lpos), u32le(data, lpos + 4), u32le(data, lpos + 8)) == expect {
                lpos += 12;
            } else {
                return uc("Malformed OOXML data descriptor");
            }
        } else if (lcrc, lcomp, luncomp) != expect {
            return uc("OOXML local header size/CRC mismatch");
        }
    }
    if lpos != cd_off {
        return uc("Unreferenced bytes between OOXML entries and central directory");
    }

    if !names.contains("[Content_Types].xml") {
        return uc("ZIP archive is not an OOXML document");
    }
    let matched: Vec<&'static str> = OOXML_PARTS.iter().filter(|(_, part)| names.contains(*part)).map(|(k, _)| *k).collect();
    if matched.len() != 1 || !names.contains(&main) {
        return uc("ZIP archive does not uniquely identify DOCX, XLSX or PPTX");
    }
    let kind = matched[0];
    if let Some(exp) = expected {
        if kind != exp {
            return uc(format!("Expected {} archive, found {}", exp.to_uppercase(), kind.to_uppercase()));
        }
    }
    Ok((kind, eocd_pos, &data[eocd_pos + 22..]))
}

fn ooxml_detect_kind(data: &[u8]) -> Option<&'static str> {
    if data.len() < 22 || &data[..4] != ZIP_LFH {
        return None;
    }
    match ooxml_parse(data, None) {
        Ok((kind, _, _)) => Some(kind),
        Err(_) => {
            if contains(data, ZIP_BEGIN) && contains(data, b"[Content_Types].xml") {
                let matched: Vec<_> =
                    OOXML_PARTS.iter().filter(|(_, part)| contains(data, part.as_bytes())).map(|(k, _)| *k).collect();
                if matched.len() == 1 {
                    return Some(matched[0]);
                }
            }
            None
        }
    }
}

fn ooxml_split(data: &[u8], kind: &str) -> Result<Split> {
    let (_, eocd_pos, comment) = ooxml_parse(data, Some(kind))?;
    let k = kind.to_uppercase();
    if !comment.ends_with(ZIP_END) {
        if contains(comment, ZIP_BEGIN) {
            return ee(format!("SDPP block is not at the end of the {k} ZIP comment"));
        }
        return Ok((data.to_vec(), None));
    }
    let Some(begin) = rfind(comment, ZIP_BEGIN) else {
        return ee(format!("Malformed SDPP block framing in {k} ZIP comment"));
    };
    let orig = &comment[..begin];
    if contains(orig, ZIP_BEGIN) || contains(orig, ZIP_END) {
        return ee(format!("Multiple SDPP blocks in {k} ZIP comment"));
    }
    let payload = sl(comment, begin + ZIP_BEGIN.len(), comment.len() - ZIP_END.len()).to_vec();
    let content = cat(&[&data[..eocd_pos + 20], &(orig.len() as u16).to_le_bytes(), orig]);
    Ok((content, Some(payload)))
}

fn ooxml_insert(content: &[u8], payload: &[u8], kind: &str) -> Result<Vec<u8>> {
    let (_, eocd_pos, comment) = ooxml_parse(content, Some(kind))?;
    let k = kind.to_uppercase();
    if contains(comment, ZIP_BEGIN) || contains(comment, ZIP_END) {
        return uc(format!("{k} already contains an SDPP block"));
    }
    if !payload.ends_with(b"\n") || contains(payload, ZIP_BEGIN) || contains(payload, ZIP_END) {
        return uc("Invalid SDPP payload for OOXML ZIP comment");
    }
    let new_comment = cat(&[comment, ZIP_BEGIN, payload, ZIP_END]);
    if new_comment.len() > 0xFFFF {
        return uc(format!("{k} ZIP comment exceeds 65535 bytes"));
    }
    Ok(cat(&[&content[..eocd_pos + 20], &(new_comment.len() as u16).to_le_bytes(), &new_comment]))
}

// --- HTML / JavaScript / CSS -------------------------------------------------

const HTML_BOM: &[u8] = b"\xef\xbb\xbf";
const HTML_HINT: &[u8] = b"<!--SDPP-HTML1:";
const HTML_BEGIN: &[u8] = b"\xef\xbb\xbf<!--SDPP-HTML1:";
const HTML_END: &[u8] = b"-->";
const JS_BEGIN: &[u8] = b"\n//SDPP-BEGIN\n";
const JS_HINT: &[u8] = b"//SDPP-BEGIN\n";
const JS_LINE: &[u8] = b"//SDPP ";
const JS_END: &[u8] = b"//SDPP-END\n";
const CSS_BEGIN: &[u8] = b"\n/*SDPP-BEGIN\n";
const CSS_HINT: &[u8] = b"/*SDPP-BEGIN\n";
const CSS_END: &[u8] = b"SDPP-END*/\n";

fn text_uc(r: std::result::Result<(), TextError>) -> Result<()> {
    r.map_err(|e| Error::UnsupportedContainer(e.message()))
}

fn comment_split(data: &[u8], begin_m: &[u8], hint: &[u8], end_m: &[u8], label: &str) -> Result<Split> {
    if !data.ends_with(end_m) {
        if contains(data, hint) {
            return ee(format!("SDPP block is not at the end of the {label} file"));
        }
        return Ok((data.to_vec(), None));
    }
    let Some(begin) = rfind(data, begin_m) else {
        return ee(format!("Malformed SDPP block framing in {label}"));
    };
    let content = &data[..begin];
    if contains(content, hint) {
        return ee(format!("Multiple SDPP blocks in {label}"));
    }
    let payload = sl(data, begin + begin_m.len(), data.len() - end_m.len()).to_vec();
    Ok((content.to_vec(), Some(payload)))
}

fn html_split(data: &[u8]) -> Result<Split> {
    let Some(header) = data.strip_prefix(HTML_BEGIN) else {
        if contains(data, HTML_HINT) {
            return ee("Misplaced HTML signature");
        }
        return Ok((data.to_vec(), None));
    };
    let Some(end) = find_in(header, HTML_END, 2, MAX_FILE_DATA - HTML_HINT.len()) else {
        return ee("Missing HTML signature terminator");
    };
    if end <= 2 || !matches!(header[0], b'0' | b'1') || header[1] != b':' {
        return ee("Malformed HTML signature header");
    }
    let payload = STANDARD.decode(&header[2..end]).map_err(|_| Error::Embed("Invalid HTML signature Base64".into()))?;
    let body = &header[end + HTML_END.len()..];
    if contains(body, HTML_HINT) || body.starts_with(HTML_BOM) {
        return ee("Duplicate HTML signature or BOM");
    }
    let content = if header[0] == b'1' { cat(&[HTML_BOM, body]) } else { body.to_vec() };
    Ok((content, Some(payload)))
}

fn html_insert(content: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    let body = content.strip_prefix(HTML_BOM).unwrap_or(content);
    if contains(body, HTML_HINT) || body.starts_with(HTML_BOM) || !html_sniff(content) {
        return uc("Expected a complete UTF-8 HTML document");
    }
    if body.len() == content.len() {
        static CHARSET: std::sync::OnceLock<regex::bytes::Regex> = std::sync::OnceLock::new();
        let pattern = CHARSET.get_or_init(|| {
            regex::bytes::Regex::new(r#"(?i-u)charset[\t\n\f\r ]*=[\t\n\f\r ]*["']?([^\t\n\f\r "';/>]*)"#)
                .expect("HTML charset pattern")
        });
        let mut declared = false;
        for m in pattern.captures_iter(&body[..body.len().min(1024)]) {
            declared = true;
            if !m[1].eq_ignore_ascii_case(b"utf-8") && !m[1].eq_ignore_ascii_case(b"utf8") {
                return uc("Conflicting HTML encoding; use a sidecar");
            }
        }
        if !declared && !body.is_ascii() {
            return uc("No UTF-8 declaration; use a sidecar");
        }
    }
    let flag = if body.len() == content.len() { b"0:" } else { b"1:" };
    Ok(cat(&[HTML_BEGIN, flag, STANDARD.encode(payload).as_bytes(), HTML_END, body]))
}

fn js_split(data: &[u8]) -> Result<Split> {
    if !data.ends_with(JS_END) {
        if line_marker(data, JS_HINT) {
            return ee("SDPP block is not at the end of the JavaScript file");
        }
        return Ok((data.to_vec(), None));
    }
    let Some(begin) = rfind(data, JS_BEGIN) else {
        return ee("Malformed SDPP block framing in JavaScript");
    };
    let content = &data[..begin];
    if line_marker(content, JS_HINT) {
        return ee("Multiple SDPP blocks in JavaScript");
    }
    let body = sl(data, begin + JS_BEGIN.len(), data.len() - JS_END.len());
    let Some(payload) = split_lines_with_prefix(body, JS_LINE) else {
        return ee("Malformed SDPP block framing in JavaScript");
    };
    Ok((content.to_vec(), Some(payload)))
}

fn js_insert(content: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    if line_marker(content, JS_HINT) {
        return uc("JavaScript already contains an SDPP block");
    }
    text_uc(text_formats::check_js(content))?;
    if !payload.ends_with(b"\n") {
        return uc("Payload must end with LF");
    }
    Ok(cat(&[content, &prefixed_block(JS_BEGIN, JS_LINE, payload, JS_END)]))
}

fn css_insert(content: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    if contains(content, CSS_HINT) {
        return uc("CSS already contains an SDPP block");
    }
    text_uc(text_formats::check_css(content))?;
    if !payload.ends_with(b"\n") || contains(payload, b"*/") || contains(payload, b"/*") {
        return uc("Invalid SDPP payload for CSS comment");
    }
    Ok(cat(&[content, CSS_BEGIN, payload, CSS_END]))
}

// --- JSON --------------------------------------------------------------------

const JSON_KEY: &str = "$sdpp";
const JSON_HINT: &[u8] = b"\"$sdpp\":[";

fn json_record_byte_ok(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) && b != b'"' && b != b'\\'
}

fn json_split(data: &[u8]) -> Result<Split> {
    let layout = match text_formats::parse_json_object(data) {
        Ok(l) => l,
        Err(TextError::DuplicateKey(msg, key)) => {
            if key == JSON_KEY {
                return ee("Multiple \"$sdpp\" keys in JSON");
            }
            return uc(msg);
        }
        Err(e) => return uc(e.message()),
    };
    let Some(idx) = layout.members.iter().position(|m| m.key == JSON_KEY) else {
        return Ok((data.to_vec(), None));
    };
    if idx != layout.members.len() - 1 {
        return ee("\"$sdpp\" member must be the final top-level property");
    }
    let member = &layout.members[idx];
    let items = text_formats::parse_json_string_array(data, member.val_start, member.val_end)
        .map_err(|e| Error::Embed(e.message()))?;
    if items.is_empty() {
        return ee("\"$sdpp\" array must not be empty");
    }
    let mut parts = vec![];
    for item in &items {
        if !item.is_ascii() {
            return ee("\"$sdpp\" records must be ASCII");
        }
        if !item.bytes().all(json_record_byte_ok) {
            return ee("Malformed character in JSON \"$sdpp\" record");
        }
        parts.extend_from_slice(item.as_bytes());
        parts.push(b'\n');
    }
    let n = layout.members.len();
    let slice_start = if n > 1 { layout.members[n - 2].val_end } else { member.key_start };
    Ok((cat(&[&data[..slice_start], &data[member.val_end..]]), Some(parts)))
}

fn json_insert(content: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    let layout = text_formats::parse_json_object(content).map_err(|e| Error::UnsupportedContainer(e.message()))?;
    if layout.members.iter().any(|m| m.key == JSON_KEY) {
        return uc("JSON already contains a \"$sdpp\" property");
    }
    if !payload.ends_with(b"\n") {
        return uc("Payload must end with LF");
    }
    let lines: Vec<&[u8]> = payload[..payload.len() - 1].split(|&c| c == b'\n').collect();
    if lines.iter().any(|l| l.is_empty() || !l.iter().all(|&b| json_record_byte_ok(b))) {
        return uc("Invalid SDPP payload for JSON");
    }
    let mut arr = b"[".to_vec();
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            arr.push(b',');
        }
        arr.push(b'"');
        arr.extend_from_slice(line);
        arr.push(b'"');
    }
    arr.push(b']');
    let (at, block) = match layout.members.last() {
        Some(m) => (m.val_end, cat(&[b",\"$sdpp\":", &arr])),
        None => (layout.close_brace, cat(&[b"\"$sdpp\":", &arr])),
    };
    Ok(cat(&[&content[..at], &block, &content[at..]]))
}

// --- Dispatch ----------------------------------------------------------------

/// An embedded binding (one of [`crate::SUPPORTED_FORMATS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Binding {
    Png,
    Jpeg,
    Webp,
    Gif,
    Pdf,
    Mov,
    Mp4,
    Webm,
    Mp3,
    Docx,
    Xlsx,
    Pptx,
    Html,
    Js,
    Css,
    Json,
}

impl Binding {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Binding::Png => "png",
            Binding::Jpeg => "jpeg",
            Binding::Webp => "webp",
            Binding::Gif => "gif",
            Binding::Pdf => "pdf",
            Binding::Mov => "mov",
            Binding::Mp4 => "mp4",
            Binding::Webm => "webm",
            Binding::Mp3 => "mp3",
            Binding::Docx => "docx",
            Binding::Xlsx => "xlsx",
            Binding::Pptx => "pptx",
            Binding::Html => "html",
            Binding::Js => "js",
            Binding::Css => "css",
            Binding::Json => "json",
        }
    }

    fn hint(self) -> &'static [u8] {
        match self {
            Binding::Png => PNG_CHUNK,
            Binding::Jpeg => JPEG_ID,
            Binding::Webp => WEBP_CHUNK,
            Binding::Gif => GIF_APP_ID,
            Binding::Pdf => PDF_BEGIN,
            Binding::Mov => MOV_UUID,
            Binding::Mp4 => MP4_UUID,
            Binding::Webm => WEBM_PREFIX,
            Binding::Mp3 => MP3_OWNER,
            Binding::Docx | Binding::Xlsx | Binding::Pptx => ZIP_BEGIN,
            Binding::Html => HTML_HINT,
            Binding::Js => JS_HINT,
            Binding::Css => CSS_HINT,
            Binding::Json => JSON_HINT,
        }
    }

    fn split(self, data: &[u8]) -> Result<Split> {
        match self {
            Binding::Png => png_split(data),
            Binding::Jpeg => jpeg_split(data),
            Binding::Webp => webp_split(data),
            Binding::Gif => gif_split(data),
            Binding::Pdf => pdf_split(data),
            Binding::Mov => mov_split(data),
            Binding::Mp4 => mp4_split(data),
            Binding::Webm => webm_split(data),
            Binding::Mp3 => mp3_split(data),
            Binding::Docx | Binding::Xlsx | Binding::Pptx => ooxml_split(data, self.name()),
            Binding::Html => html_split(data),
            Binding::Js => js_split(data),
            Binding::Css => comment_split(data, CSS_BEGIN, CSS_HINT, CSS_END, "CSS"),
            Binding::Json => json_split(data),
        }
    }

    fn insert(self, content: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
        match self {
            Binding::Png => png_insert(content, payload),
            Binding::Jpeg => jpeg_insert(content, payload),
            Binding::Webp => webp_insert(content, payload),
            Binding::Gif => gif_insert(content, payload),
            Binding::Pdf => pdf_insert(content, payload),
            Binding::Mov => mov_insert(content, payload),
            Binding::Mp4 => mp4_insert(content, payload),
            Binding::Webm => webm_insert(content, payload),
            Binding::Mp3 => mp3_insert(content, payload),
            Binding::Docx | Binding::Xlsx | Binding::Pptx => ooxml_insert(content, payload, self.name()),
            Binding::Html => html_insert(content, payload),
            Binding::Js => js_insert(content, payload),
            Binding::Css => css_insert(content, payload),
            Binding::Json => json_insert(content, payload),
        }
    }
}

fn html_sniff(data: &[u8]) -> bool {
    if contains(data, HTML_HINT) {
        return true;
    }
    if data.is_empty() || data.contains(&0) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(data) else { return false };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text).trim_matches([' ', '\t', '\r', '\n', '\x0c']);
    let low = text.to_lowercase();
    (low.starts_with("<!doctype html") || low.starts_with("<html")) && low.ends_with("</html>")
}

fn lstrip_json_ws(d: &[u8]) -> &[u8] {
    let i = d.iter().position(|b| !b" \t\r\n".contains(b)).unwrap_or(d.len());
    &d[i..]
}

fn rstrip_json_ws(d: &[u8]) -> &[u8] {
    let i = d.iter().rposition(|b| !b" \t\r\n".contains(b)).map_or(0, |i| i + 1);
    &d[..i]
}

fn json_sniff(data: &[u8]) -> bool {
    let stripped = lstrip_json_ws(data);
    if !stripped.starts_with(b"{") {
        return false;
    }
    if contains(data, JSON_HINT) {
        return true;
    }
    if !rstrip_json_ws(stripped).ends_with(b"}") {
        return false;
    }
    text_formats::parse_json_object(data).is_ok()
}

/// `Path(filename).suffix.lower()`.
fn suffix(filename: &str) -> String {
    let name = filename.rsplit(['/', '\\']).next().unwrap_or("");
    match name.rfind('.') {
        Some(i) if i > 0 && i < name.len() - 1 => name[i..].to_lowercase(),
        _ => String::new(),
    }
}

const BINARY_ORDER: [Binding; 9] = [
    Binding::Png,
    Binding::Jpeg,
    Binding::Webp,
    Binding::Gif,
    Binding::Pdf,
    Binding::Mov,
    Binding::Mp4,
    Binding::Webm,
    Binding::Mp3,
];

fn binary_detect(b: Binding, d: &[u8]) -> bool {
    match b {
        Binding::Png => d.starts_with(PNG_SIGNATURE),
        Binding::Jpeg => d.starts_with(b"\xff\xd8\xff"),
        Binding::Webp => d.len() >= 12 && &d[..4] == b"RIFF" && &d[8..12] == b"WEBP",
        Binding::Gif => matches!(sl(d, 0, 6), b"GIF87a" | b"GIF89a"),
        Binding::Pdf => d.starts_with(b"%PDF-"),
        Binding::Mov => mov_detect(d),
        Binding::Mp4 => mp4_detect(d),
        Binding::Webm => webm_detect(d),
        Binding::Mp3 => mp3_detect(d),
        _ => false,
    }
}

pub(crate) fn detect(data: &[u8], filename: Option<&str>) -> Option<Binding> {
    if data.len() >= 22 && &data[..4] == ZIP_LFH {
        return match ooxml_detect_kind(data) {
            Some("docx") => Some(Binding::Docx),
            Some("xlsx") => Some(Binding::Xlsx),
            Some("pptx") => Some(Binding::Pptx),
            _ => None,
        };
    }
    for b in BINARY_ORDER {
        if b == Binding::Mp3 && !data.starts_with(b"ID3") && suffix(filename.unwrap_or_default()) != ".mp3" {
            continue;
        }
        if binary_detect(b, data) {
            return Some(b);
        }
    }
    if data.starts_with(HTML_BEGIN) {
        return Some(Binding::Html);
    }
    if data.ends_with(JS_END) && contains(data, JS_BEGIN) {
        return Some(Binding::Js);
    }
    if data.ends_with(CSS_END) && contains(data, CSS_BEGIN) {
        return Some(Binding::Css);
    }
    let stripped = lstrip_json_ws(data);
    if contains(data, JSON_HINT) && stripped.starts_with(b"{") && rstrip_json_ws(stripped).ends_with(b"}") {
        return Some(Binding::Json);
    }
    let filename = filename.filter(|f| !f.is_empty());
    if let Some(f) = filename {
        match suffix(f).as_str() {
            ".html" | ".htm" => return Some(Binding::Html),
            ".js" | ".mjs" | ".cjs" => return Some(Binding::Js),
            ".css" => return Some(Binding::Css),
            ".json" => return Some(Binding::Json),
            _ => {}
        }
    }
    if contains(data, HTML_HINT) {
        return Some(Binding::Html);
    }
    if line_marker(data, JS_HINT) {
        return Some(Binding::Js);
    }
    if contains(data, CSS_HINT) {
        return Some(Binding::Css);
    }
    if contains(data, JSON_HINT) && stripped.starts_with(b"{") {
        return Some(Binding::Json);
    }
    if filename.is_none() {
        if html_sniff(data) {
            return Some(Binding::Html);
        }
        if json_sniff(data) {
            return Some(Binding::Json);
        }
    }
    None
}

/// `C` and the embedded payload of a supported file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extracted {
    /// The binding identifier (`png`, `pdf`, `json`, ...).
    pub format: String,
    /// `C`: the exact signed bytes (the file with the SDPP block removed).
    pub content: Vec<u8>,
    /// The record lines (detached framing), or `None` if the file has no SDPP block.
    pub payload: Option<Vec<u8>>,
}

pub(crate) fn extract(data: &[u8], filename: Option<&str>) -> Result<Option<Extracted>> {
    let Some(binding) = detect(data, filename) else {
        return Ok(None);
    };
    let name = binding.name();
    let (content, payload) = match binding.split(data) {
        Ok(v) => v,
        Err(Error::UnsupportedContainer(msg)) => {
            if contains(data, binding.hint()) {
                return ee(format!("Malformed {} structure around an SDPP block: {msg}", name.to_uppercase()));
            }
            return Ok(Some(Extracted { format: name.into(), content: data.to_vec(), payload: None }));
        }
        Err(e) => return Err(e),
    };
    let Some(payload) = payload else {
        return Ok(Some(Extracted { format: name.into(), content: data.to_vec(), payload: None }));
    };
    if payload.is_empty() || payload.len() > MAX_FILE_DATA || data.len().saturating_sub(content.len()) > MAX_FILE_DATA {
        return ee("Embedded SDPP data size out of range");
    }
    let canonical = match binding.insert(&content, &payload) {
        Ok(c) => c,
        Err(Error::UnsupportedContainer(msg)) if binding == Binding::Html => {
            return ee(format!("Malformed signed HTML document: {msg}"));
        }
        Err(Error::UnsupportedContainer(msg)) => {
            return Err(Error::UnsupportedProfile(format!(
                "Signed {} content is outside the supported profile: {msg}",
                name.to_uppercase()
            )))
        }
        Err(e) => return Err(e),
    };
    if canonical != data {
        return ee("SDPP block is not in its canonical position");
    }
    Ok(Some(Extracted { format: name.into(), content, payload: Some(payload) }))
}

/// The file `found` was extracted from, with its SDPP block replaced by `payload` (record lines), checked to
/// round-trip exactly. A format error when the payload breaks a limit or does not fit the container.
pub(crate) fn rewrite(data: &[u8], filename: Option<&str>, found: &Extracted, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_FILE_DATA {
        return uc("Embedded SDPP data would exceed 1048576 octets");
    }
    split_sidecar(payload)?;
    let binding = match detect(data, filename) {
        Some(b) if b.name() == found.format => b,
        _ => return uc("Cannot rewrite the SDPP block of this file"),
    };
    let signed = binding.insert(&found.content, payload)?;
    if signed.len().saturating_sub(found.content.len()) > MAX_FILE_DATA {
        return uc("Embedded SDPP data would exceed 1048576 octets");
    }
    match extract(&signed, filename)? {
        Some(c) if c.content == found.content && c.payload.as_deref() == Some(payload) => Ok(signed),
        _ => ee("Embedded signature did not round-trip"),
    }
}

pub(crate) fn sign_embedded(
    data: &[u8],
    key: &PrivateKey,
    domain: &str,
    selector: &str,
    params: SignParams,
    filename: Option<&str>,
) -> Result<Vec<u8>> {
    let Some(found) = extract(data, filename)? else {
        return uc(format!("Embedding supports {SUPPORTED_FORMATS_TEXT} files"));
    };
    let line = sign_line(&Sha512::digest(&found.content), key, domain, selector, params, &found.format)?;
    let mut payload = found.payload.clone().unwrap_or_default();
    payload.extend_from_slice(line.as_bytes());
    payload.push(b'\n');
    rewrite(data, filename, &found, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SOI, APP0 (JFIF), DQT, SOS, three scan octets, EOI.
    fn jpeg() -> Vec<u8> {
        let mut d = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00".to_vec();
        d.extend_from_slice(b"\xff\xdb\x00\x43\x00");
        d.extend_from_slice(&[1u8; 64]);
        d.extend_from_slice(b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\x12\x34\x56\xff\xd9");
        d
    }

    /// End of the APP0 segment, where writers put the SDPP block.
    const AT: usize = 20;
    /// End of the DQT segment.
    const AFTER_DQT: usize = AT + 69;

    fn segment(seq: u8, count: u8, chunk: &[u8]) -> Vec<u8> {
        cat(&[b"\xff\xef", &((2 + JPEG_ID.len() + 2 + chunk.len()) as u16).to_be_bytes(), JPEG_ID, &[seq, count], chunk])
    }

    fn with(at: usize, segments: &[Vec<u8>]) -> Vec<u8> {
        let content = jpeg();
        cat(&[&content[..at], &segments.concat(), &content[at..]])
    }

    #[test]
    fn jpeg_payloads_span_consecutive_app15_segments() {
        let content = jpeg();
        for len in [1, 2, JPEG_CHUNK - 1, JPEG_CHUNK, JPEG_CHUNK + 1, 2 * JPEG_CHUNK, 2 * JPEG_CHUNK + 7] {
            let payload: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();
            let signed = jpeg_insert(&content, &payload).unwrap();
            let count = len.div_ceil(JPEG_CHUNK);
            let block: Vec<_> = jpeg_segments(&signed).unwrap().into_iter().filter(|s| is_jpeg_block(&signed, s)).collect();
            assert_eq!(block.len(), count, "{len}");
            assert_eq!(block[0].1, AT, "{len}");
            let mut expected = AT;
            for (i, &(_, start, end)) in block.iter().enumerate() {
                assert_eq!(start, expected, "{len}: adjacent");
                assert_eq!(&signed[start + 4..start + 11], &cat(&[JPEG_ID, &[i as u8 + 1, count as u8]])[..]);
                let chunk = end - start - 11;
                assert_eq!(chunk, if i + 1 < count { JPEG_CHUNK } else { len - JPEG_CHUNK * (count - 1) }, "{len}");
                expected = end;
            }
            assert_eq!(jpeg_split(&signed).unwrap(), (content.clone(), Some(payload)), "{len}");
        }
        assert!(matches!(jpeg_insert(&content, b""), Err(Error::UnsupportedContainer(_))));
        let once = jpeg_insert(&content, b"x\n").unwrap();
        assert!(matches!(jpeg_insert(&once, b"y\n"), Err(Error::UnsupportedContainer(_))));
        assert!(matches!(jpeg_insert(&content, &vec![b'a'; 255 * JPEG_CHUNK + 1]), Err(Error::UnsupportedContainer(_))));
        assert_eq!(jpeg_split(&content).unwrap(), (content.clone(), None));
    }

    #[test]
    fn malformed_jpeg_blocks_are_invalid() {
        let full = vec![b'a'; JPEG_CHUNK];
        let app1 = b"\xff\xe1\x00\x04\x00\x00".to_vec();
        let cases = [
            ("gap", with(AT, &[segment(1, 2, &full), segment(3, 2, b"b\n")])),
            ("duplicate", with(AT, &[segment(1, 2, &full), segment(1, 2, b"b\n")])),
            ("out of order", with(AT, &[segment(2, 2, b"b\n"), segment(1, 2, &full)])),
            ("count too large", with(AT, &[segment(1, 3, &full), segment(2, 3, b"b\n")])),
            ("counts disagree", with(AT, &[segment(1, 2, &full), segment(2, 3, b"b\n")])),
            ("short non-final", with(AT, &[segment(1, 2, b"a\n"), segment(2, 2, b"b\n")])),
            ("no chunk", with(AT, &[segment(1, 1, b"")])),
            ("too short", with(AT, &[b"\xff\xef\x00\x07SDPP\x00".to_vec()])),
            ("not adjacent", with(AT, &[segment(1, 2, &full), app1.clone(), segment(2, 2, b"b\n")])),
            ("followed by APPn", with(AT, &[segment(1, 1, b"a\n"), app1])),
            ("after DQT", with(AFTER_DQT, &[segment(1, 1, b"a\n")])),
        ];
        for (name, data) in cases {
            assert!(matches!(jpeg_split(&data), Err(Error::Embed(_))), "{name}");
            assert!(matches!(extract(&data, None), Err(Error::Embed(_))), "{name}");
        }
        let good = with(AT, &[segment(1, 2, &full), segment(2, 2, b"b\n")]);
        assert_eq!(extract(&good, None).unwrap().unwrap().payload.unwrap().len(), JPEG_CHUNK + 2);
    }
}