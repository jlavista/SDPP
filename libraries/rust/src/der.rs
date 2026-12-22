//! A minimal strict DER reader and writer (single-byte tags, definite minimal lengths).

use crate::error::{Error, Result};

pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const BOOLEAN: u8 = 0x01;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    /// The whole encoding, header included.
    pub raw: &'a [u8],
}

fn err() -> Error {
    Error::Evidence("Invalid or trailing ASN.1 data".into())
}

/// Reads one TLV from the start of `data`; returns it and the remaining bytes.
pub fn read(data: &[u8]) -> Result<(Tlv<'_>, &[u8])> {
    if data.len() < 2 {
        return Err(err());
    }
    let tag = data[0];
    if tag & 0x1f == 0x1f {
        return Err(err());
    }
    let first = data[1] as usize;
    let (len, header) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return Err(err());
        }
        let mut len = 0usize;
        for b in &data[2..2 + n] {
            len = (len << 8) | *b as usize;
        }
        if data[2] == 0 || len < 0x80 {
            return Err(err());
        }
        (len, 2 + n)
    };
    if data.len() - header < len {
        return Err(err());
    }
    let raw = &data[..header + len];
    Ok((Tlv { tag, value: &raw[header..], raw }, &data[header + len..]))
}

/// Parses exactly one TLV with no trailing bytes.
pub fn parse(data: &[u8]) -> Result<Tlv<'_>> {
    let (tlv, rest) = read(data)?;
    if !rest.is_empty() {
        return Err(err());
    }
    Ok(tlv)
}

/// Parses exactly one TLV with the given tag.
pub fn parse_tag(data: &[u8], tag: u8) -> Result<Tlv<'_>> {
    let tlv = parse(data)?;
    if tlv.tag != tag {
        return Err(err());
    }
    Ok(tlv)
}

/// The children of a constructed value.
pub fn children(value: &[u8]) -> Result<Vec<Tlv<'_>>> {
    let mut out = vec![];
    let mut rest = value;
    while !rest.is_empty() {
        let (tlv, r) = read(rest)?;
        out.push(tlv);
        rest = r;
    }
    Ok(out)
}

impl<'a> Tlv<'a> {
    pub fn children(&self) -> Result<Vec<Tlv<'a>>> {
        if self.tag & 0x20 == 0 {
            return Err(err());
        }
        children(self.value)
    }

    pub fn expect(self, tag: u8) -> Result<Tlv<'a>> {
        if self.tag != tag {
            return Err(err());
        }
        Ok(self)
    }

    /// Dotted OID text.
    pub fn oid(&self) -> Result<String> {
        if self.tag != OID {
            return Err(err());
        }
        oid_text(self.value)
    }

    /// A non-negative INTEGER that fits u64.
    pub fn uint(&self) -> Result<u64> {
        if self.tag != INTEGER {
            return Err(err());
        }
        let v = integer_bytes(self.value)?;
        if v.first().is_some_and(|b| b & 0x80 != 0) {
            return Err(err());
        }
        let v: Vec<u8> = v.iter().copied().skip_while(|b| *b == 0).collect();
        if v.len() > 8 {
            return Err(err());
        }
        Ok(v.iter().fold(0u64, |a, b| (a << 8) | *b as u64))
    }

    pub fn boolean(&self) -> Result<bool> {
        if self.tag != BOOLEAN || self.value.len() != 1 {
            return Err(err());
        }
        Ok(self.value[0] != 0)
    }
}

/// Validates a minimal INTEGER encoding and returns its content octets.
pub fn integer_bytes(value: &[u8]) -> Result<&[u8]> {
    if value.is_empty() || (value.len() > 1 && ((value[0] == 0 && value[1] & 0x80 == 0) || (value[0] == 0xff && value[1] & 0x80 != 0))) {
        return Err(err());
    }
    Ok(value)
}

pub fn oid_text(value: &[u8]) -> Result<String> {
    if value.is_empty() || value[value.len() - 1] & 0x80 != 0 {
        return Err(err());
    }
    let mut arcs: Vec<u128> = vec![];
    let mut cur: u128 = 0;
    let mut start = true;
    for b in value {
        if start && *b == 0x80 {
            return Err(err());
        }
        cur = cur.checked_mul(128).ok_or_else(err)? | (*b & 0x7f) as u128;
        start = false;
        if b & 0x80 == 0 {
            arcs.push(cur);
            cur = 0;
            start = true;
        }
    }
    let first = arcs[0];
    let (a, b) = if first < 40 { (0, first) } else if first < 80 { (1, first - 40) } else { (2, first - 80) };
    let mut out = format!("{a}.{b}");
    for arc in &arcs[1..] {
        out.push('.');
        out.push_str(&arc.to_string());
    }
    Ok(out)
}

pub fn encode_oid(text: &str) -> Vec<u8> {
    let arcs: Vec<u128> = text.split('.').map(|a| a.parse().expect("valid OID")).collect();
    let mut body = vec![];
    let mut push = |mut v: u128| {
        let mut tmp = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            tmp.push((v & 0x7f) as u8 | 0x80);
            v >>= 7;
        }
        tmp.reverse();
        body.extend(tmp);
    };
    push(arcs[0] * 40 + arcs[1]);
    for a in &arcs[2..] {
        push(*a);
    }
    tlv(OID, &body)
}

pub fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = value.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(value);
    out
}

pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(SEQUENCE, &parts.concat())
}

/// DER INTEGER from big-endian unsigned magnitude.
pub fn uint(magnitude: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = magnitude.iter().copied().skip_while(|b| *b == 0).collect();
    if v.is_empty() || v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    tlv(INTEGER, &v)
}

/// Parses a UTCTime or GeneralizedTime into (Unix seconds, fractional nanoseconds).
pub fn time(t: &Tlv) -> Result<(i64, u32)> {
    let s = std::str::from_utf8(t.value).map_err(|_| err())?;
    if !s.is_ascii() {
        return Err(err());
    }
    let (year, rest) = match t.tag {
        UTC_TIME => {
            if s.len() != 13 || !s.ends_with('Z') {
                return Err(err());
            }
            let y: i64 = digits(&s[0..2])?;
            (if y >= 50 { 1900 + y } else { 2000 + y }, &s[2..])
        }
        GENERALIZED_TIME => {
            if s.len() < 15 || !s.ends_with('Z') {
                return Err(err());
            }
            (digits(&s[0..4])?, &s[4..])
        }
        _ => return Err(err()),
    };
    let seconds = utc_seconds(year, &rest[..10])?;
    let mut nanos = 0u32;
    let tail = &rest[10..rest.len() - 1];
    if !tail.is_empty() {
        let frac = tail.strip_prefix('.').ok_or_else(err)?;
        if t.tag != GENERALIZED_TIME || frac.is_empty() || frac.ends_with('0') || !frac.bytes().all(|c| c.is_ascii_digit()) {
            return Err(err());
        }
        let mut padded = frac.to_string();
        padded.truncate(9);
        while padded.len() < 9 {
            padded.push('0');
        }
        nanos = padded.parse().map_err(|_| err())?;
    }
    Ok((seconds, nanos))
}

pub(crate) fn utc_seconds(year: i64, rest: &str) -> Result<i64> {
    if rest.len() != 10 || !rest.is_ascii() {
        return Err(err());
    }
    let month = digits(&rest[0..2])?;
    let day = digits(&rest[2..4])?;
    let hour = digits(&rest[4..6])?;
    let minute = digits(&rest[6..8])?;
    let second = digits(&rest[8..10])?;
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) || hour > 23 || minute > 59 || second > 59 {
        return Err(err());
    }
    Ok(days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second)
}

fn digits(s: &str) -> Result<i64> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(err());
    }
    s.parse().map_err(|_| err())
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// (year, month, day) of a day count since 1970-01-01, the inverse of [`days_from_civil`].
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}
