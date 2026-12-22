//! DNS-over-HTTPS TXT lookup with DNSSEC state, and the publisher HTTPS key fetch
//! (a port of `python/sdpp/doh.py`).

use crate::core::{Answer, DnsState, MAX_HTTPS_BODY, is_candidate, owner};
use crate::error::{Error, Result};
use sha2::Digest;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Built-in DoH resolvers (name, URL).
pub const RESOLVERS: [(&str, &str); 4] = [
    ("cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("google", "https://dns.google/dns-query"),
    ("quad9", "https://dns.quad9.net/dns-query"),
    ("dnssb", "https://doh.dns.sb/dns-query"),
];

const TXT: u16 = 16;
const CNAME: u16 = 5;
const SOA: u16 = 6;
const DS: u16 = 43;
const RRSIG: u16 = 46;
const DNSKEY: u16 = 48;
const NSEC3: u16 = 50;
const OPT: u16 = 41;
const IN: u16 = 1;
const FLAG_QR: u16 = 0x8000;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
const FLAG_AD: u16 = 0x0020;
const FLAG_CD: u16 = 0x0010;
/// RFC 8914 code 29 (Synthesized) only reports that a validated answer came from the resolver's cache.
const EDE_SYNTHESIZED: u16 = 29;

fn disc<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Discovery(msg.into()))
}

fn wire_err() -> Error {
    Error::Discovery("DoH lookup failed: malformed DNS message".into())
}

/// An absolute domain name (labels without the root).
#[derive(Debug, Clone)]
pub(crate) struct Name(Vec<Vec<u8>>);

impl PartialEq for Name {
    fn eq(&self, other: &Name) -> bool {
        self.0.len() == other.0.len() && self.0.iter().zip(&other.0).all(|(a, b)| a.eq_ignore_ascii_case(b))
    }
}

impl Name {
    fn from_text(text: &str) -> Name {
        Name(text.trim_end_matches('.').split('.').filter(|l| !l.is_empty()).map(|l| l.as_bytes().to_vec()).collect())
    }

    fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    fn parent(&self) -> Option<Name> {
        (!self.0.is_empty()).then(|| Name(self.0[1..].to_vec()))
    }

    fn is_subdomain(&self, other: &Name) -> bool {
        self.0.len() >= other.0.len() && Name(self.0[self.0.len() - other.0.len()..].to_vec()) == *other
    }

    /// Canonical (lowercase, uncompressed) wire form.
    fn canonical_wire(&self) -> Vec<u8> {
        let mut out = vec![];
        for l in &self.0 {
            out.push(l.len() as u8);
            out.extend(l.iter().map(u8::to_ascii_lowercase));
        }
        out.push(0);
        out
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RRset {
    name: Name,
    rclass: u16,
    rtype: u16,
    covers: u16,
    /// Each rdata as (raw bytes, decompressed names when relevant).
    rdatas: Vec<Rdata>,
}

#[derive(Debug, Clone)]
enum Rdata {
    Raw(Vec<u8>),
    Target(Name),
    Txt(Vec<u8>),
    Rrsig { header: Vec<u8>, labels: u8, signer: Name, signature: Vec<u8>, raw: Vec<u8> },
}

impl Rdata {
    fn key(&self) -> Vec<u8> {
        match self {
            Rdata::Raw(r) | Rdata::Txt(r) => r.clone(),
            Rdata::Target(n) => n.canonical_wire(),
            Rdata::Rrsig { raw, .. } => raw.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Message {
    id: u16,
    flags: u16,
    rcode: u16,
    question: Vec<(Name, u16, u16)>,
    answer: Vec<RRset>,
    authority: Vec<RRset>,
    ede: Vec<u16>,
}

fn read_name(msg: &[u8], mut pos: usize) -> Result<(Name, usize)> {
    let mut labels = vec![];
    let mut end = None;
    let mut jumps = 0;
    let mut total = 1;
    loop {
        let len = *msg.get(pos).ok_or_else(wire_err)? as usize;
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3F) << 8) | *msg.get(pos + 1).ok_or_else(wire_err)? as usize;
            if end.is_none() {
                end = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 64 || ptr >= pos {
                return Err(wire_err());
            }
            pos = ptr;
            continue;
        }
        if len & 0xC0 != 0 {
            return Err(wire_err());
        }
        if len == 0 {
            pos += 1;
            break;
        }
        let label = msg.get(pos + 1..pos + 1 + len).ok_or_else(wire_err)?;
        total += len + 1;
        if total > 255 {
            return Err(wire_err());
        }
        labels.push(label.to_vec());
        pos += 1 + len;
    }
    Ok((Name(labels), end.unwrap_or(pos)))
}

fn u16_at(msg: &[u8], pos: usize) -> Result<u16> {
    let b = msg.get(pos..pos + 2).ok_or_else(wire_err)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn parse_message(msg: &[u8]) -> Result<Message> {
    if msg.len() < 12 {
        return Err(wire_err());
    }
    let id = u16_at(msg, 0)?;
    let flags = u16_at(msg, 2)?;
    let counts = [u16_at(msg, 4)?, u16_at(msg, 6)?, u16_at(msg, 8)?, u16_at(msg, 10)?];
    let mut pos = 12;
    let mut question = vec![];
    for _ in 0..counts[0] {
        let (name, p) = read_name(msg, pos)?;
        question.push((name, u16_at(msg, p)?, u16_at(msg, p + 2)?));
        pos = p + 4;
    }
    let mut sections: [Vec<RRset>; 3] = [vec![], vec![], vec![]];
    let mut rcode = flags & 0xF;
    let mut ede = vec![];
    let mut opt_seen = false;
    for (s, count) in counts[1..].iter().enumerate() {
        for _ in 0..*count {
            let (name, p) = read_name(msg, pos)?;
            let rtype = u16_at(msg, p)?;
            let rclass = u16_at(msg, p + 2)?;
            let ttl = msg.get(p + 4..p + 8).ok_or_else(wire_err)?;
            let rdlen = u16_at(msg, p + 8)? as usize;
            let start = p + 10;
            let rdata = msg.get(start..start + rdlen).ok_or_else(wire_err)?;
            pos = start + rdlen;
            if rtype == OPT {
                if s != 2 || opt_seen || !name.is_root() {
                    return Err(wire_err());
                }
                opt_seen = true;
                rcode |= (ttl[0] as u16) << 4;
                let mut o = 0;
                while o < rdata.len() {
                    let code = u16_at(rdata, o)?;
                    let len = u16_at(rdata, o + 2)? as usize;
                    let data = rdata.get(o + 4..o + 4 + len).ok_or_else(wire_err)?;
                    if code == 15 {
                        ede.push(u16_at(data, 0)?);
                    }
                    o += 4 + len;
                }
                continue;
            }
            let (parsed, covers) = match rtype {
                CNAME => {
                    let (target, e) = read_name(msg, start)?;
                    if e != pos {
                        return Err(wire_err());
                    }
                    (Rdata::Target(target), 0)
                }
                TXT => {
                    let mut text = vec![];
                    let mut o = 0;
                    while o < rdata.len() {
                        let l = rdata[o] as usize;
                        text.extend_from_slice(rdata.get(o + 1..o + 1 + l).ok_or_else(wire_err)?);
                        o += 1 + l;
                    }
                    (Rdata::Txt(text), 0)
                }
                RRSIG => {
                    if rdata.len() < 19 {
                        return Err(wire_err());
                    }
                    let (signer, e) = read_name(msg, start + 18)?;
                    if e > pos {
                        return Err(wire_err());
                    }
                    let covers = u16_at(rdata, 0)?;
                    (
                        Rdata::Rrsig {
                            header: rdata[..18].to_vec(),
                            labels: rdata[3],
                            signer,
                            signature: msg[e..pos].to_vec(),
                            raw: rdata.to_vec(),
                        },
                        covers,
                    )
                }
                _ => (Rdata::Raw(rdata.to_vec()), 0),
            };
            let section = &mut sections[s];
            let existing =
                section.iter_mut().find(|r| r.name == name && r.rclass == rclass && r.rtype == rtype && r.covers == covers);
            match existing {
                Some(set) => {
                    if !set.rdatas.iter().any(|d| d.key() == parsed.key()) {
                        set.rdatas.push(parsed);
                    }
                }
                None => section.push(RRset { name, rclass, rtype, covers, rdatas: vec![parsed] }),
            }
        }
    }
    if pos != msg.len() {
        return Err(wire_err());
    }
    let [answer, authority, _] = sections;
    Ok(Message { id, flags, rcode, question, answer, authority, ede })
}

fn build_query(name: &Name, qtype: u16) -> Vec<u8> {
    let mut q = vec![0, 0];
    q.extend((FLAG_RD | FLAG_AD).to_be_bytes());
    q.extend([0, 1, 0, 0, 0, 0, 0, 1]);
    for l in &name.0 {
        q.push(l.len() as u8);
        q.extend(l);
    }
    q.push(0);
    q.extend(qtype.to_be_bytes());
    q.extend(IN.to_be_bytes());
    // OPT: root, payload 1232, DO bit.
    q.extend([0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 8, 0, 8, 0, 4, 0, 1, 0, 0]);
    q
}

fn rcode_text(rcode: u16) -> String {
    match rcode {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        6 => "YXDOMAIN".into(),
        7 => "YXRRSET".into(),
        8 => "NXRRSET".into(),
        9 => "NOTAUTH".into(),
        10 => "NOTZONE".into(),
        16 => "BADVERS".into(),
        n => n.to_string(),
    }
}

fn read_response(name: &Name, qtype: u16, wire: &[u8]) -> Result<Message> {
    let response = parse_message(wire)?;
    let matches = response.flags & FLAG_QR != 0
        && response.id == 0
        && (response.flags >> 11) & 0xF == 0
        && response.question.len() == 1
        && response.question[0] == (name.clone(), qtype, IN);
    if !matches
        || response.flags & FLAG_RA == 0
        || response.flags & (FLAG_TC | FLAG_CD) != 0
        || response.rcode != 0
    {
        return disc(format!("Unusable DNS response ({})", rcode_text(response.rcode)));
    }
    if response.ede.iter().any(|c| *c != EDE_SYNTHESIZED) {
        return disc("Resolver reported an extended DNS error");
    }
    Ok(response)
}

fn read_txt(mut name: Name, response: &Message) -> Result<Answer> {
    let mut seen: Vec<Name> = vec![];
    for _ in 0..9 {
        if seen.contains(&name) {
            return disc("DNS alias loop");
        }
        seen.push(name.clone());
        let items: Vec<&RRset> = response.answer.iter().filter(|r| r.name == name && r.rclass == IN).collect();
        let mut aliases = vec![];
        let mut txt = vec![];
        for rr in &items {
            for d in &rr.rdatas {
                match (rr.rtype, d) {
                    (CNAME, Rdata::Target(t)) => aliases.push(t.clone()),
                    (TXT, Rdata::Txt(t)) => txt.push(t.iter().map(|&b| b as char).collect::<String>()),
                    _ => {}
                }
            }
        }
        if aliases.is_empty() {
            let state = if response.flags & FLAG_AD != 0 { DnsState::Secure } else { DnsState::Indeterminate };
            return Ok(Answer { txt, state });
        }
        if response.flags & FLAG_AD == 0 {
            return disc("Cannot establish DNSSEC status of the alias chain");
        }
        if aliases.len() != 1 || !txt.is_empty() {
            return disc("Ambiguous DNS alias");
        }
        name = aliases.remove(0);
    }
    disc("DNS alias limit reached")
}

fn soa(section: &[RRset]) -> Option<Name> {
    let rows: Vec<&RRset> = section.iter().filter(|r| r.rtype == SOA && r.rclass == IN).collect();
    (rows.len() == 1).then(|| rows[0].name.clone())
}

fn key_tag(rdata: &[u8]) -> u16 {
    let mut ac: u32 = 0;
    for (i, b) in rdata.iter().enumerate() {
        ac += if i & 1 == 1 { *b as u32 } else { (*b as u32) << 8 };
    }
    ac += (ac >> 16) & 0xFFFF;
    (ac & 0xFFFF) as u16
}

fn verify_dnskey(algorithm: u8, key: &[u8], data: &[u8], sig: &[u8]) -> bool {
    use ecdsa::signature::hazmat::PrehashVerifier;
    match algorithm {
        5 | 7 | 8 | 10 => {
            let (elen, rest) = match key.first() {
                Some(0) if key.len() > 3 => (u16::from_be_bytes([key[1], key[2]]) as usize, &key[3..]),
                Some(&n) if n > 0 => (n as usize, &key[1..]),
                _ => return false,
            };
            if rest.len() <= elen {
                return false;
            }
            let (e, n) = rest.split_at(elen);
            let Ok(pk) = rsa::RsaPublicKey::new_with_max_size(
                rsa::BigUint::from_bytes_be(n),
                rsa::BigUint::from_bytes_be(e),
                16384,
            ) else {
                return false;
            };
            match algorithm {
                8 => pk.verify(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &sha2::Sha256::digest(data), sig).is_ok(),
                10 => pk.verify(rsa::Pkcs1v15Sign::new::<sha2::Sha512>(), &sha2::Sha512::digest(data), sig).is_ok(),
                _ => pk.verify(rsa::Pkcs1v15Sign::new::<sha1::Sha1>(), &sha1::Sha1::digest(data), sig).is_ok(),
            }
        }
        13 => {
            let mut point = vec![4];
            point.extend_from_slice(key);
            let (Ok(k), Ok(s)) =
                (p256::ecdsa::VerifyingKey::from_sec1_bytes(&point), p256::ecdsa::Signature::from_slice(sig))
            else {
                return false;
            };
            k.verify_prehash(&sha2::Sha256::digest(data), &s).is_ok()
        }
        14 => {
            let mut point = vec![4];
            point.extend_from_slice(key);
            let (Ok(k), Ok(s)) =
                (p384::ecdsa::VerifyingKey::from_sec1_bytes(&point), p384::ecdsa::Signature::from_slice(sig))
            else {
                return false;
            };
            k.verify_prehash(&sha2::Sha384::digest(data), &s).is_ok()
        }
        15 => {
            let (Ok(k), Ok(s)) = (<[u8; 32]>::try_from(key), <[u8; 64]>::try_from(sig)) else { return false };
            let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&k) else { return false };
            vk.verify_strict(data, &ed25519_dalek::Signature::from_bytes(&s)).is_ok()
        }
        _ => false,
    }
}

/// `dns.dnssec.validate_rrsig` for an RRset whose rdata contain no names (NSEC3).
fn validate_rrsig(rrset: &RRset, sig: &Rdata, keys: &RRset, now: u64) -> bool {
    let Rdata::Rrsig { header, signer, signature, .. } = sig else { return false };
    let algorithm = header[2];
    let expiration = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as u64;
    let inception = u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as u64;
    let tag = u16::from_be_bytes([header[16], header[17]]);
    if expiration < now || inception > now {
        return false;
    }
    let mut data = header.clone();
    data.extend(signer.canonical_wire());
    let mut rdatas: Vec<Vec<u8>> = rrset.rdatas.iter().map(Rdata::key).collect();
    rdatas.sort();
    rdatas.dedup();
    for rd in &rdatas {
        data.extend(rrset.name.canonical_wire());
        data.extend(rrset.rtype.to_be_bytes());
        data.extend(rrset.rclass.to_be_bytes());
        data.extend(&header[4..8]);
        data.extend((rd.len() as u16).to_be_bytes());
        data.extend(rd);
    }
    keys.rdatas.iter().any(|k| {
        let Rdata::Raw(k) = k else { return false };
        if k.len() <= 4 || k[3] != algorithm || k[2] != 3 {
            return false;
        }
        let flags = u16::from_be_bytes([k[0], k[1]]);
        flags & 0x0100 != 0
            && flags & 0x0080 == 0
            && key_tag(k) == tag
            && verify_dnskey(algorithm, &k[4..], &data, signature)
    })
}

fn nsec3_hash(zone: &Name, salt: &[u8], iterations: u16) -> Vec<u8> {
    let mut digest = sha1::Sha1::new().chain_update(zone.canonical_wire()).chain_update(salt).finalize().to_vec();
    for _ in 0..iterations {
        digest = sha1::Sha1::new().chain_update(&digest).chain_update(salt).finalize().to_vec();
    }
    base32hex(&digest)
}

fn base32hex(data: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let mut out = vec![];
    let mut buffer: u64 = 0;
    let mut bits = 0;
    for b in data {
        buffer = (buffer << 8) | *b as u64;
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((buffer >> (bits - 5)) & 31) as usize]);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize]);
    }
    while out.len() % 8 != 0 {
        out.push(b'=');
    }
    out
}

fn authenticated_opt_out(response: &Message, zone: &Name, parent: &Name, key_response: &Message) -> bool {
    if key_response.flags & FLAG_AD == 0 || zone.parent().as_ref() != Some(parent) {
        return false;
    }
    let keys: Vec<&RRset> =
        key_response.answer.iter().filter(|r| r.name == *parent && r.rclass == IN && r.rtype == DNSKEY).collect();
    if keys.len() != 1 {
        return false;
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    for rr in &response.authority {
        if rr.rtype != NSEC3 || rr.rclass != IN || rr.name.parent().as_ref() != Some(parent) || rr.rdatas.len() != 1 {
            continue;
        }
        let start = rr.name.0[0].to_ascii_uppercase();
        if start.len() != 32 || !start.iter().all(|c| b"0123456789ABCDEFGHIJKLMNOPQRSTUV".contains(c)) {
            continue;
        }
        let Rdata::Raw(r) = &rr.rdatas[0] else { continue };
        // hash alg, flags, iterations, salt length, salt, hash length, next hashed owner, type bitmaps
        let Some(&salt_len) = r.get(4) else { continue };
        let salt_len = salt_len as usize;
        let Some(&next_len) = r.get(5 + salt_len) else { continue };
        let Some(next) = r.get(6 + salt_len..6 + salt_len + next_len as usize) else { continue };
        let (algorithm, flags, iterations) = (r[0], r[1], u16::from_be_bytes([r[2], r[3]]));
        if flags != 1 || algorithm != 1 || iterations > 50 || next.len() != 20 {
            continue;
        }
        let target = nsec3_hash(zone, &r[5..5 + salt_len], iterations);
        let end = base32hex(next);
        let covered = if start < end { start < target && target < end } else { target > start || target < end };
        if !covered {
            continue;
        }
        for sigset in &response.authority {
            if sigset.name != rr.name || sigset.rclass != rr.rclass || sigset.rtype != RRSIG || sigset.covers != rr.rtype {
                continue;
            }
            for sig in &sigset.rdatas {
                let Rdata::Rrsig { signer, labels, .. } = sig else { continue };
                if signer != parent || *labels as usize != rr.name.0.len() {
                    continue;
                }
                if validate_rrsig(rr, sig, keys[0], now) {
                    return true;
                }
            }
        }
    }
    false
}

fn unsigned_delegation(name: &Name, query: &mut dyn FnMut(&Name, u16) -> Result<Message>) -> Result<bool> {
    let enclosing = query(name, SOA)?;
    if enclosing.flags & FLAG_AD != 0 || enclosing.answer.iter().any(|r| r.rtype != SOA && r.rtype != RRSIG) {
        return Ok(false);
    }
    let Some(mut zone) = soa(&enclosing.answer).or_else(|| soa(&enclosing.authority)) else { return Ok(false) };
    if !name.is_subdomain(&zone) {
        return Ok(false);
    }
    for _ in 0..8 {
        if zone.is_root() {
            break;
        }
        let denial = query(&zone, DS)?;
        let parent = soa(&denial.authority);
        let Some(parent) = parent.filter(|p| denial.answer.is_empty() && *p != zone && zone.is_subdomain(p)) else {
            break;
        };
        if denial.flags & FLAG_AD != 0 || denial.authority.iter().any(|r| r.rtype == NSEC3) {
            let cut = query(&zone, SOA)?;
            if cut.flags & FLAG_AD != 0 || soa(&cut.answer).as_ref() != Some(&zone) {
                return Ok(false);
            }
            if denial.flags & FLAG_AD != 0 {
                return Ok(true);
            }
            let keys = query(&parent, DNSKEY)?;
            return Ok(authenticated_opt_out(&denial, &zone, &parent, &keys));
        }
        zone = parent;
    }
    Ok(false)
}

fn agent(timeout: Duration) -> ureq::AgentBuilder {
    ureq::AgentBuilder::new().redirects(0).timeout(timeout).try_proxy_from_env(false)
}

/// Reads a 200 response body of the expected media type within the size and time limits.
fn read_body(response: ureq::Response, media_type: &str, limit: usize, deadline: Instant) -> Result<Vec<u8>> {
    let status = response.status();
    let ctype = response.header("content-type").unwrap_or("").split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let encoding = response.header("content-encoding").unwrap_or("identity");
    if status != 200 || ctype != media_type || encoding != "identity" {
        return disc(format!("Unexpected response (HTTP {status}; expected {media_type})"));
    }
    let mut body = vec![];
    let mut reader = response.into_reader().take(limit as u64 + 1);
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).map_err(|e| Error::Discovery(format!("DoH lookup failed: {e}")))?;
        if n == 0 {
            break;
        }
        if body.len() + n > limit || Instant::now() > deadline {
            return disc("Response exceeds size or time limit");
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(body)
}

/// The URL of a built-in resolver name.
pub fn resolver_url(resolver: &str) -> Option<&'static str> {
    RESOLVERS.iter().find(|(n, _)| *n == resolver).map(|(_, u)| *u)
}

/// DoH TXT lookup of `name` returning the TXT strings and DNSSEC state.
pub fn lookup(name: &str, resolver: &str) -> Result<Answer> {
    lookup_provider(name, resolver).map_err(|err| match err {
        Error::Network(e) => Error::Discovery(e),
        e => e,
    })
}

fn lookup_provider(name: &str, resolver: &str) -> Result<Answer> {
    let url = resolver_url(resolver).ok_or_else(|| Error::InvalidArgument(format!("Unknown resolver {resolver}")))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let client = agent(Duration::from_secs(5)).build();
    let mut query = |qname: &Name, qtype: u16| -> Result<Message> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Network("DNS lookup deadline exceeded".into()));
        }
        use base64::Engine;
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(build_query(qname, qtype));
        let result = client
            .get(url)
            .query("dns", &encoded)
            .timeout(remaining.min(Duration::from_secs(5)))
            .set("Accept", "application/dns-message")
            .set("Accept-Encoding", "identity")
            .call();
        let response = result.map_err(|e| Error::Network(format!("DoH lookup failed: {e}")))?;
        if response.status() != 200 {
            return Err(Error::Network(format!("DoH HTTP {}", response.status())));
        }
        let wire = read_body(response, "application/dns-message", 65535, deadline)?;
        read_response(qname, qtype, &wire)
    };
    let qname = Name::from_text(name);
    let answer = read_txt(qname.clone(), &query(&qname, TXT)?)?;
    if answer.state != DnsState::Secure
        && answer.txt.iter().any(|v| is_candidate(v))
        && unsigned_delegation(&qname, &mut query)?
    {
        return Ok(Answer { txt: answer.txt, state: DnsState::Insecure });
    }
    Ok(answer)
}

#[derive(Clone)]
pub(crate) struct Agreement {
    pub answer: Result<Answer>,
    pub resolvers: Vec<String>,
}

pub(crate) fn agreement(name: &str, options: &crate::VerifyOptions) -> Agreement {
    if let Some(single) = &options.lookup_txt {
        return Agreement { answer: single(name), resolvers: Vec::new() };
    }
    let mut pool = vec![options.resolver.as_str()];
    for (id, _) in RESOLVERS {
        if id != options.resolver {
            pool.push(id);
        }
    }
    let hook = options.lookup_provider.as_ref();
    let ask = |id: &str| match hook {
        Some(f) => f(name, id),
        None => lookup_provider(name, id),
    };
    let first = ask(pool[0]);
    if !matches!(first, Err(Error::Network(_)) | Ok(Answer { state: DnsState::Insecure, .. })) {
        return Agreement { answer: first, resolvers: vec![pool[0].into()] };
    }
    let mut answers = std::thread::scope(|scope| {
        let second = scope.spawn(|| ask(pool[1]));
        let third = ask(pool[2]);
        vec![first, second.join().expect("resolver thread panicked"), third]
    });
    if answers.iter().filter(|a| matches!(a, Err(Error::Network(_)))).count() == 1 {
        answers.push(ask(pool[3]));
    }
    let resolvers = pool.into_iter().zip(&answers).filter(|(_, a)| !matches!(a, Err(Error::Network(_))))
        .map(|(id, _)| id.to_string()).collect();
    let mut lines = Vec::new();
    let mut conflict = false;
    for answer in answers {
        let answer = match answer {
            Err(Error::Network(_)) => continue,
            Ok(a) if a.state != DnsState::Indeterminate => a,
            _ => { conflict = true; continue; }
        };
        match crate::core::key_record(&answer.txt) {
            Ok(key) if key.fingerprint.is_none() => return Agreement { answer: Ok(answer), resolvers },
            Ok(key) if answer.state == DnsState::Insecure => lines.push(key.line),
            _ => conflict = true,
        }
    }
    let answer = if conflict || lines.len() != 3 || lines.windows(2).any(|p| p[0] != p[1]) {
        Err(Error::Discovery("Fewer than three agreeing unsigned DNS answers".into()))
    } else {
        lines.truncate(1);
        Ok(Answer { txt: lines, state: DnsState::Insecure })
    };
    Agreement { answer, resolvers }
}

/// Python `ipaddress` `is_global and not is_multicast and not is_reserved`.
fn public_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let n = u32::from(*v4);
            let within = |base: [u8; 4], bits: u32| n >> (32 - bits) == u32::from_be_bytes(base) >> (32 - bits);
            let private = [
                ([0, 0, 0, 0], 8),
                ([10, 0, 0, 0], 8),
                ([127, 0, 0, 0], 8),
                ([169, 254, 0, 0], 16),
                ([172, 16, 0, 0], 12),
                ([192, 0, 0, 0], 24),
                ([192, 0, 2, 0], 24),
                ([192, 168, 0, 0], 16),
                ([198, 18, 0, 0], 15),
                ([198, 51, 100, 0], 24),
                ([203, 0, 113, 0], 24),
                ([100, 64, 0, 0], 10),
                ([224, 0, 0, 0], 4),
                ([240, 0, 0, 0], 4),
            ];
            !private.iter().any(|(b, bits)| within(*b, *bits))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let n = u128::from(*v6);
            let within = |base: u128, bits: u32| n >> (128 - bits) == base >> (128 - bits);
            // Global unicast 2000::/3 minus the special-purpose ranges.
            within(0x2000 << 112, 3)
                && !within(0x2001_0db8 << 96, 32)
                && !(within(0x2001 << 112, 23) && !within(0x2001_0003 << 96, 32) && !within(0x2001_0004_0112 << 80, 48)
                    && !within(0x2001_0020 << 96, 28))
                && !within(0x2002 << 112, 16) && s[0] != 0x3fff
        }
    }
}

/// A resource under the publisher HTTPS rules: its absolute path and body limit, the subject and the start of its
/// failure reasons, and whether each connect, read and write (rather than the whole request) gets 3 s.
struct Resource<'a> {
    path: &'a str,
    limit: usize,
    what: &'a str,
    unavailable: &'a str,
    per_operation: bool,
}

/// The well-known path of the key history.
pub const HISTORY_PATH: &str = "/.well-known/sdpp/history/entries.txt";
/// Maximum octets of a fetched key history.
pub const MAX_HISTORY_BODY: usize = 16_777_216;

const HISTORY: Resource<'static> = Resource {
    path: HISTORY_PATH,
    limit: MAX_HISTORY_BODY,
    what: "Key history",
    unavailable: "Key history unavailable",
    per_operation: true,
};

/// Resolves `host` for port 443 and returns its addresses, all of which must be public.
fn public_addresses(host: &str, resource: &Resource) -> Result<Vec<IpAddr>> {
    if [".localhost", ".local", ".internal", ".home.arpa"].iter().any(|s| host.ends_with(s)) || host == "home.arpa" {
        return disc(format!("{} requires a public DNS hostname", resource.what));
    }
    let resolved: Vec<SocketAddr> = (format!("{host}."), 443)
        .to_socket_addrs()
        .map_err(|e| Error::Discovery(format!("{}: {e}", resource.unavailable)))?
        .collect();
    let mut addresses: Vec<IpAddr> = vec![];
    for a in &resolved {
        if !addresses.contains(&a.ip()) {
            addresses.push(a.ip());
        }
    }
    if addresses.is_empty() || !addresses.iter().all(public_ip) {
        return disc("Publisher HTTPS destination is not public");
    }
    Ok(addresses)
}

enum Fetched {
    Body(Vec<u8>),
    Redirect(u16, String),
}

/// One credential-free GET of `https://<host><path>` pinned to the checked public addresses of `host`.
fn fetch_once(host: &str, resource: &Resource, deadline: Instant) -> Result<Fetched> {
    let addresses = public_addresses(host, resource)?;
    let url = format!("https://{host}{}", resource.path);
    for (i, ip) in addresses.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return disc("Publisher HTTPS deadline exceeded");
        }
        let step = remaining.min(Duration::from_secs(3));
        // A large body may take longer than 3 s in all, so then each operation gets 3 s and read_body enforces the
        // deadline; a ureq overall timeout would replace the per-read one.
        let builder = if resource.per_operation {
            ureq::AgentBuilder::new()
                .redirects(0)
                .try_proxy_from_env(false)
                .timeout_connect(step)
                .timeout_read(step)
                .timeout_write(step)
        } else {
            agent(step)
        };
        // Pin the TCP address to the checked resolution; TLS and Host use the requested host name.
        let pinned = SocketAddr::new(*ip, 443);
        let client = builder.resolver(move |_: &str| -> std::io::Result<Vec<SocketAddr>> { Ok(vec![pinned]) }).build();
        let result = client.get(&url).set("Accept", "text/plain").set("Accept-Encoding", "identity").call();
        let response = match result {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t))
                if t.kind() == ureq::ErrorKind::ConnectionFailed && i + 1 < addresses.len() =>
            {
                continue;
            }
            Err(ureq::Error::Transport(t)) => return Err(Error::Discovery(format!("{}: {t}", resource.unavailable))),
        };
        let status = response.status();
        if matches!(status, 301 | 302 | 307 | 308) {
            return Ok(Fetched::Redirect(status, response.header("location").unwrap_or("").to_string()));
        }
        return read_body(response, "text/plain", resource.limit, deadline).map(Fetched::Body);
    }
    disc("Publisher HTTPS could not connect")
}

/// The one alternate host of the redirect rule: `www.<domain>`, or `<domain>` without its leading `www.` label
/// when at least two labels remain.
fn alternate_host(domain: &str) -> Option<String> {
    match domain.strip_prefix("www.") {
        Some(rest) if rest.contains('.') => Some(rest.to_string()),
        Some(_) => None,
        None if domain.len() + 4 <= 253 => Some(format!("www.{domain}")),
        None => None,
    }
}

/// RFC 3986 section 5.2.4.
fn remove_dot_segments(path: &str) -> String {
    let mut input = path;
    let mut output: Vec<&str> = vec![];
    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix("../").or_else(|| input.strip_prefix("./")) {
            input = rest;
        } else if input.starts_with("/./") {
            input = &input[2..];
        } else if input == "/." {
            input = "/";
        } else if input.starts_with("/../") || input == "/.." {
            input = if input == "/.." { "/" } else { &input[3..] };
            output.pop();
        } else if input == "." || input == ".." {
            input = "";
        } else {
            let start = usize::from(input.starts_with('/'));
            let end = input[start..].find('/').map_or(input.len(), |i| i + start);
            output.push(&input[..end]);
            input = &input[end..];
        }
    }
    output.concat()
}

/// The host to follow a redirect of `https://<domain><path>` to: the same absolute `path` on the alternate host
/// (the rule of [`redirect_allowed`] for any path; `domain` must already be validated).
fn redirect_ok(domain: &str, path: &str, status: u16, location: &str) -> Option<String> {
    if !matches!(status, 301 | 302 | 307 | 308) {
        return None;
    }
    let alternate = alternate_host(domain)?;
    if !location.bytes().all(|c| (b'!'..=b'~').contains(&c)) || location.contains(['?', '#']) {
        return None;
    }
    // Only an absolute or network-path reference can name another host; any other relative reference resolves
    // against https://<domain>/... and so stays on the original host.
    let rest = match location.split_once(':') {
        Some((scheme, rest)) if !scheme.contains('/') => {
            if !scheme.eq_ignore_ascii_case("https") {
                return None;
            }
            rest
        }
        _ => location,
    };
    let rest = rest.strip_prefix("//")?;
    let (authority, target) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if authority.contains('@') {
        return None;
    }
    let host = match authority.split_once(':') {
        Some((host, "443")) => host,
        Some(_) => return None,
        None => authority,
    };
    (host.eq_ignore_ascii_case(&alternate) && remove_dot_segments(target) == path).then_some(alternate)
}

/// The host to follow a publisher HTTPS redirect to, if [`redirect_allowed`] permits it.
fn redirect_target(domain: &str, selector: &str, status: u16, location: &str) -> Option<String> {
    owner(domain, selector).ok()?;
    redirect_ok(domain, &format!("/.well-known/sdpp/{selector}.txt"), status, location)
}

/// True when a publisher HTTPS key response with `status` and `Location` may be followed: status 301, 302, 307
/// or 308 to `https://<alternate>/.well-known/sdpp/<selector>.txt` on the default port, without userinfo, query or
/// fragment, where the alternate is `www.<domain>` or `<domain>` without its leading `www.` label (at least two
/// labels remaining). A relative `Location` is resolved against the request URL first.
pub fn redirect_allowed(domain: &str, selector: &str, status: u16, location: &str) -> bool {
    redirect_target(domain, selector, status, location).is_some()
}

/// GETs `https://<domain><path>` under the publisher HTTPS rules, following at most one redirect to the same path
/// on the alternate host.
fn fetch(domain: &str, resource: &Resource, budget: Duration) -> Result<Vec<u8>> {
    let deadline = Instant::now() + budget;
    match fetch_once(domain, resource, deadline)? {
        Fetched::Body(body) => Ok(body),
        Fetched::Redirect(status, location) => {
            let Some(alternate) = redirect_ok(domain, resource.path, status, &location) else {
                return disc(format!("Publisher HTTPS redirect is not allowed (HTTP {status})"));
            };
            match fetch_once(&alternate, resource, deadline)? {
                Fetched::Body(body) => Ok(body),
                Fetched::Redirect(..) => disc("Publisher HTTPS redirected more than once"),
            }
        }
    }
}

/// GETs `https://<domain>/.well-known/sdpp/<selector>.txt` (HTTPS only, no credentials, query or referrer, at most
/// 256 octets, HTTP 200 and `text/plain`), following at most one redirect allowed by [`redirect_allowed`], and
/// returns the body. Connections are pinned to the checked public addresses of the host.
pub fn fetch_https_key(domain: &str, selector: &str) -> Result<Vec<u8>> {
    owner(domain, selector)?;
    let path = format!("/.well-known/sdpp/{selector}.txt");
    let key = Resource {
        path: &path,
        limit: MAX_HTTPS_BODY,
        what: "Publisher HTTPS key",
        unavailable: "Publisher HTTPS key unavailable or invalid",
        per_operation: false,
    };
    fetch(domain, &key, Duration::from_secs(6))
}

/// GETs the key history `https://<domain>/.well-known/sdpp/history/entries.txt` under the rules of
/// [`fetch_https_key`] (the one redirect goes to the same path on the alternate host), with at most 16,777,216
/// octets and 60 s in all, and returns the body. Any failure is a discovery error.
pub fn fetch_history(domain: &str) -> Result<Vec<u8>> {
    owner(domain, "a")?;
    fetch(domain, &HISTORY, Duration::from_secs(60))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_wire_cases() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let root = std::env::var_os("SDPP_REPO").map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."));
        let fixture = std::fs::read(root.join("fixtures/sdpp-dns-assurance-cases-00.json")).unwrap();
        let f: serde_json::Value = serde_json::from_slice(&fixture).unwrap();
        let name = Name::from_text(f["dns_owner"].as_str().unwrap());
        let cases = f["wire_cases"].as_array().unwrap();
        assert!(!cases.is_empty());
        for c in cases {
            let wire = STANDARD.decode(c["wire_base64"].as_str().unwrap()).unwrap();
            let response = read_response(&name, TXT, &wire);
            if c["expect"] == "error" {
                assert!(response.is_err(), "{}", c["id"]);
            } else {
                let answer = read_txt(name.clone(), &response.unwrap()).unwrap();
                assert_eq!(answer.state.as_str(), c["expect"].as_str().unwrap(), "{}", c["id"]);
                assert_eq!(answer.txt.len(), 1);
            }
        }
    }

    #[test]
    fn nsec3_hash_matches_rfc5155() {
        // RFC 5155 Appendix A: example, salt aabbccdd, 12 iterations.
        let h = nsec3_hash(&Name::from_text("example"), &[0xaa, 0xbb, 0xcc, 0xdd], 12);
        assert_eq!(h, b"0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM".to_vec());
    }

    /// RFC 8080 Section 6.1 (both Ed25519 examples) with the RRSIGs of verified Erratum 4935: the published RRSIGs
    /// omit the algorithm and were signed with a label count of 3, so they do not validate.
    #[test]
    fn rrsig_ed25519_rfc8080() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        const MX: u16 = 15;
        let owner = Name::from_text("example.com");
        // "MX 10 mail.example.com." is already in canonical form (lowercase, uncompressed).
        let mx = [&[0, 10][..], &Name::from_text("mail.example.com").canonical_wire()].concat();
        let rrset = RRset { name: owner.clone(), rclass: IN, rtype: MX, covers: 0, rdatas: vec![Rdata::Raw(mx)] };
        let examples = [
            (
                3613u16,
                "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=",
                "oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==",
            ),
            (
                35217,
                "zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs=",
                "zXQ0bkYgQTEFyfLyi9QoiY6D8ZdYo4wyUhVioYZXFdT410QPRITQSqJSnzQoSm5poJ7gD7AQR0O7KuI5k2pcBg==",
            ),
        ];
        for (tag, key, signature) in examples {
            // DNSKEY 257 3 15
            let dnskey = [&[1, 1, 3, 15][..], &STANDARD.decode(key).unwrap()].concat();
            let keys =
                RRset { name: owner.clone(), rclass: IN, rtype: DNSKEY, covers: 0, rdatas: vec![Rdata::Raw(dnskey)] };
            // RRSIG MX 15 2 3600 1440021600 1438207200 <tag> example.com.
            let header = [
                &MX.to_be_bytes()[..],
                &[15, 2],
                &3600u32.to_be_bytes(),
                &1440021600u32.to_be_bytes(),
                &1438207200u32.to_be_bytes(),
                &tag.to_be_bytes(),
            ]
            .concat();
            let rrsig = |signature: Vec<u8>| Rdata::Rrsig {
                raw: [&header[..], &owner.canonical_wire(), &signature].concat(),
                header: header.clone(),
                labels: 2,
                signer: owner.clone(),
                signature,
            };
            let now = 1439000000; // 2015-08-08, inside the validity window
            let mut signature = STANDARD.decode(signature).unwrap();
            assert!(validate_rrsig(&rrset, &rrsig(signature.clone()), &keys, now), "key tag {tag}");
            signature[17] ^= 0x01;
            assert!(!validate_rrsig(&rrset, &rrsig(signature), &keys, now), "key tag {tag}");
        }
    }

    #[test]
    fn query_wire_parses_back() {
        let q = build_query(&Name::from_text("s._sdpp.example.com"), TXT);
        assert!(q.ends_with(&[0, 8, 0, 4, 0, 1, 0, 0]), "zero-prefix ECS without address bytes");
        let m = parse_message(&q).unwrap();
        assert_eq!(m.question[0].1, TXT);
        assert_eq!(m.flags, FLAG_RD | FLAG_AD);
    }

    #[test]
    fn public_ip_rules() {
        assert!(!public_ip(&"10.1.2.3".parse().unwrap()));
        assert!(!public_ip(&"127.0.0.1".parse().unwrap()));
        assert!(!public_ip(&"::1".parse().unwrap()));
        assert!(public_ip(&"1.1.1.1".parse().unwrap()));
        assert!(public_ip(&"2606:4700::1111".parse().unwrap()));
    }

    #[test]
    fn redirect_rules() {
        let ok = |d: &str, status: u16, loc: &str| redirect_allowed(d, "key1", status, loc);
        assert!(ok("example.org", 301, "https://www.example.org/.well-known/sdpp/key1.txt"));
        assert!(ok("example.org", 308, "https://www.example.org:443/.well-known/sdpp/key1.txt"));
        assert!(ok("example.org", 302, "//www.example.org/.well-known/sdpp/key1.txt"));
        assert!(ok("www.example.org", 307, "https://example.org/.well-known/sdpp/key1.txt"));
        assert!(ok("example.org", 301, "https://www.example.org/.well-known/x/../sdpp/key1.txt"));
        assert!(!ok("example.org", 303, "https://www.example.org/.well-known/sdpp/key1.txt"));
        assert!(!ok("example.org", 200, "https://www.example.org/.well-known/sdpp/key1.txt"));
        assert!(!ok("example.org", 301, "http://www.example.org/.well-known/sdpp/key1.txt"));
        assert!(!ok("example.org", 301, "https://www.example.org:8443/.well-known/sdpp/key1.txt"));
        assert!(!ok("example.org", 301, "https://www.example.org:/.well-known/sdpp/key1.txt"));
        assert!(!ok("example.org", 301, "https://u@www.example.org/.well-known/sdpp/key1.txt"));
        assert!(!ok("example.org", 301, "https://www.example.org/.well-known/sdpp/key1.txt?x=1"));
        assert!(!ok("example.org", 301, "https://www.example.org/.well-known/sdpp/key1.txt#f"));
        assert!(!ok("example.org", 301, "https://www.example.org/.well-known/sdpp/key2.txt"));
        assert!(!ok("example.org", 301, "https://evil.example/.well-known/sdpp/key1.txt"));
        assert!(!ok("example.org", 301, "https://example.org/.well-known/sdpp/key1.txt"));
        assert!(!ok("example.org", 301, "/.well-known/sdpp/key1.txt"));
        assert!(!ok("example.org", 301, "key1.txt"));
        assert!(!ok("example.org", 301, ""));
        assert!(!ok("www.org", 301, "https://org/.well-known/sdpp/key1.txt"));
        assert_eq!(alternate_host("www.com"), None);
        assert!(!ok("www.com", 301, "https://www.www.com/.well-known/sdpp/key1.txt"));
        assert!(!ok("www.com", 301, "https://com/.well-known/sdpp/key1.txt"));
        assert!(!ok("www.example.org", 301, "https://www.www.example.org/.well-known/sdpp/key1.txt"));
        assert!(!ok("Example.org", 301, "https://www.example.org/.well-known/sdpp/key1.txt"));
    }

    #[test]
    fn history_redirect_rules() {
        let ok = |d: &str, status: u16, loc: &str| redirect_ok(d, HISTORY_PATH, status, loc);
        let www = Some("www.example.org".to_string());
        assert_eq!(ok("example.org", 301, "https://www.example.org/.well-known/sdpp/history/entries.txt"), www);
        assert_eq!(ok("example.org", 308, "https://www.example.org:443/.well-known/sdpp/history/entries.txt"), www);
        assert_eq!(ok("example.org", 302, "//WWW.example.org/.well-known/sdpp/x/../history/entries.txt"), www);
        assert_eq!(
            ok("www.example.org", 307, "HTTPS://example.org/.well-known/sdpp/history/entries.txt"),
            Some("example.org".to_string())
        );
        for (status, location) in [
            (303, "https://www.example.org/.well-known/sdpp/history/entries.txt"),
            (301, "http://www.example.org/.well-known/sdpp/history/entries.txt"),
            (301, "https://www.example.org:8443/.well-known/sdpp/history/entries.txt"),
            (301, "https://u@www.example.org/.well-known/sdpp/history/entries.txt"),
            (301, "https://www.example.org/.well-known/sdpp/history/entries.txt?x=1"),
            (301, "https://www.example.org/.well-known/sdpp/history/entries.txt#f"),
            (301, "https://www.example.org/.well-known/sdpp/history/entries.txt/"),
            (301, "https://www.example.org/.well-known/sdpp/key1.txt"),
            (301, "https://evil.example/.well-known/sdpp/history/entries.txt"),
            (301, "https://example.org/.well-known/sdpp/history/entries.txt"),
            (301, "/.well-known/sdpp/history/entries.txt"),
            (301, "entries.txt"),
            (301, ""),
        ] {
            assert_eq!(ok("example.org", status, location), None, "{status} {location}");
        }
        assert_eq!(ok("www.org", 301, "https://org/.well-known/sdpp/history/entries.txt"), None);
        // The key rule still accepts only the key's own path.
        assert!(!redirect_allowed("example.org", "key1", 301, "https://www.example.org/.well-known/sdpp/history/entries.txt"));
    }

    #[test]
    fn history_fetch_rejects_names_before_any_request() {
        for domain in ["", "org", "Example.org", "example.org.", "a..b", "example.123", "exa mple.org"] {
            assert!(matches!(fetch_history(domain), Err(Error::Format(_))), "{domain}");
        }
        for domain in ["printer.local", "box.internal", "home.arpa", "x.home.arpa", "app.localhost"] {
            let error = fetch_history(domain).unwrap_err();
            assert!(error.is_discovery(), "{domain}");
            assert_eq!(error.message(), "Key history requires a public DNS hostname");
        }
        assert_eq!(
            fetch_https_key("printer.local", "key1").unwrap_err().message(),
            "Publisher HTTPS key requires a public DNS hostname"
        );
    }

    #[test]
    fn history_body_rules() {
        let read = |status: &str, headers: &str, body: &str| {
            let response: ureq::Response = format!("HTTP/1.1 {status}\r\n{headers}\r\n{body}").parse().unwrap();
            read_body(response, "text/plain", HISTORY.limit, Instant::now() + Duration::from_secs(60))
        };
        let plain = "Content-Type: text/plain\r\n";
        let full = "x".repeat(16_777_216);
        assert_eq!(read("200 OK", plain, &full).unwrap().len(), 16_777_216);
        assert_eq!(read("200 OK", "Content-Type: Text/Plain; charset=utf-8\r\n", "a\n").unwrap(), b"a\n");
        let over = read("200 OK", plain, &format!("{full}x")).unwrap_err();
        assert!(over.is_discovery());
        assert_eq!(over.message(), "Response exceeds size or time limit");
        for (status, headers) in [
            ("404 Not Found", plain),
            ("301 Moved Permanently", plain),
            ("200 OK", "Content-Type: text/html\r\n"),
            ("200 OK", ""),
            ("200 OK", "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n"),
        ] {
            let error = read(status, headers, "a\n").unwrap_err();
            assert!(error.is_discovery(), "{status} {headers:?}");
            assert!(error.message().starts_with("Unexpected response (HTTP "), "{status} {headers:?}");
        }
    }

    #[test]
    fn rrsig_rejects_revoked_dnskey() {
        use ed25519_dalek::{Signer, SigningKey};
        const MX: u16 = 15;
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let owner = Name::from_text("example.com");
        let mx = [&[0, 10][..], &Name::from_text("mail.example.com").canonical_wire()].concat();
        let rrset = RRset { name: owner.clone(), rclass: IN, rtype: MX, covers: 0, rdatas: vec![Rdata::Raw(mx.clone())] };
        let now = 1700000000u64;

        let check = |flags: u16| -> bool {
            let mut dnskey = Vec::with_capacity(4 + pk.len());
            dnskey.extend_from_slice(&flags.to_be_bytes());
            dnskey.push(3);
            dnskey.push(15);
            dnskey.extend_from_slice(&pk);
            let tag = key_tag(&dnskey);
            let keys = RRset { name: owner.clone(), rclass: IN, rtype: DNSKEY, covers: 0, rdatas: vec![Rdata::Raw(dnskey)] };
            let header = [
                &MX.to_be_bytes()[..],
                &[15, 2],
                &3600u32.to_be_bytes(),
                &(now as u32 + 3600).to_be_bytes(),
                &(now as u32 - 3600).to_be_bytes(),
                &tag.to_be_bytes(),
            ]
            .concat();
            let mut signed = header.clone();
            signed.extend(owner.canonical_wire());
            signed.extend(owner.canonical_wire());
            signed.extend(MX.to_be_bytes());
            signed.extend(IN.to_be_bytes());
            signed.extend(&header[4..8]);
            signed.extend((mx.len() as u16).to_be_bytes());
            signed.extend(&mx);
            let sig = sk.sign(&signed).to_bytes().to_vec();
            let rrsig = Rdata::Rrsig {
                raw: [&header[..], &owner.canonical_wire(), &sig].concat(),
                header,
                labels: 2,
                signer: owner.clone(),
                signature: sig,
            };
            validate_rrsig(&rrset, &rrsig, &keys, now)
        };

        assert!(check(257), "active KSK (0x0101) validates");
        assert!(check(256), "active ZSK (0x0100) validates");
        assert!(!check(257 | 0x0080), "revoked KSK (RFC 5011 REVOKE bit 0x0080) must be rejected");
        assert!(!check(256 | 0x0080), "revoked ZSK (RFC 5011 REVOKE bit 0x0080) must be rejected");
    }

    #[test]
    fn dot_segments() {
        assert_eq!(remove_dot_segments("/a/b/c/./../../g"), "/a/g");
        assert_eq!(remove_dot_segments("mid/content=5/../6"), "mid/6");
        assert_eq!(remove_dot_segments("/.."), "/");
    }
}
