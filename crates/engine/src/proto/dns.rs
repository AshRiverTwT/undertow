use crate::event::{Dns, DnsRecord, clean};
use std::fmt::Write as _;
use std::net::IpAddr;
use undertow_packet::cursor::Cursor;

pub mod rtype {
    pub const A: u16 = 1;
    pub const CNAME: u16 = 5;
    pub const NULL: u16 = 10;
    pub const MX: u16 = 15;
    pub const TXT: u16 = 16;
    pub const AAAA: u16 = 28;
}

pub const NXDOMAIN: u8 = 3;
const MAX_ANSWERS: usize = 64;

/// Reads a possibly compressed name starting at `pos`. Returns it with the position after it.
///
/// Pointers may only go backwards, which rules out loops, and the output is limited to the 255
/// bytes that the protocol allows.
fn name(msg: &[u8], mut pos: usize) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut after = None;
    let mut limit = pos;
    loop {
        let n = *msg.get(pos)? as usize;
        match n {
            0 => return Some((out, after.unwrap_or(pos + 1))),
            1..=63 => {
                let label = msg.get(pos + 1..pos + 1 + n)?;
                if !out.is_empty() {
                    out.push(b'.');
                }
                out.extend(label);
                if out.len() > 255 {
                    return None;
                }
                pos += 1 + n;
            }
            0xc0.. => {
                let to = (n & 0x3f) << 8 | *msg.get(pos + 1)? as usize;
                if to >= limit {
                    return None;
                }
                after.get_or_insert(pos + 2);
                limit = to;
                pos = to;
            }
            _ => return None,
        }
    }
}

fn record(msg: &[u8], pos: usize) -> Option<(DnsRecord, usize)> {
    let (owner, p) = name(msg, pos)?;
    let mut c = Cursor::new(msg.get(p..)?);
    let (rtype, _class, ttl, len) = (c.u16()?, c.u16()?, c.u32()?, c.u16()? as usize);
    let start = p + 10;
    let rd = c.take(len)?;
    let mut r =
        DnsRecord { name: clean(&owner, 255), rtype, ttl, size: len, addr: None, data: String::new() };
    let named = |at: usize| name(msg, at).map(|(n, _)| clean(&n, 255)).unwrap_or_default();
    match rtype {
        rtype::A if len == 4 => r.addr = <[u8; 4]>::try_from(rd).ok().map(IpAddr::from),
        rtype::AAAA if len == 16 => r.addr = <[u8; 16]>::try_from(rd).ok().map(IpAddr::from),
        2 | rtype::CNAME | 6 | 12 => r.data = named(start),
        rtype::MX => r.data = named(start + 2),
        33 => r.data = named(start + 6),
        rtype::TXT => {
            let mut t = Cursor::new(rd);
            while let Some(s) = t.vec8() {
                r.data.push_str(&clean(s.rest(), 255));
                if t.is_empty() {
                    break;
                }
            }
        }
        _ => {
            rd.iter().take(32).for_each(|b| {
                let _ = write!(r.data, "{b:02x}");
            });
        }
    }
    if let Some(a) = r.addr {
        r.data = a.to_string();
    }
    Some((r, start + len))
}

pub fn parse(msg: &[u8]) -> Option<Dns> {
    let mut c = Cursor::new(msg);
    let (id, fl, qd, an) = (c.u16()?, c.u16()?, c.u16()?, c.u16()?);
    let (_ns, _ar) = (c.u16()?, c.u16()?);
    // Opcodes above 6 do not exist and nobody sends many questions, so this is not DNS.
    if fl >> 11 & 0xf > 6 || qd > 4 || (qd == 0 && an == 0) {
        return None;
    }
    let response = fl & 0x8000 != 0;
    let mut d = Dns { id, response, rcode: (fl & 0xf) as u8, size: msg.len(), ..Dns::default() };
    let mut pos = 12;
    for i in 0..qd {
        let (n, p) = name(msg, pos)?;
        let mut q = Cursor::new(msg.get(p..)?);
        let (ty, _class) = (q.u16()?, q.u16()?);
        if i == 0 {
            d.query = clean(&n, 255).to_ascii_lowercase();
            d.raw_name = n;
            d.qtype = ty;
        }
        pos = p + 4;
    }
    // A damaged answer section does not make the question less interesting.
    for _ in 0..(an as usize).min(MAX_ANSWERS) {
        let Some((r, p)) = record(msg, pos) else { break };
        pos = p;
        d.answers.push(r);
    }
    Some(d)
}

/// DNS over TCP: messages prefixed with their length.
#[derive(Default)]
pub struct Tcp {
    buf: [Vec<u8>; 2],
}

impl Tcp {
    pub fn data(&mut self, dir: usize, data: &[u8], out: &mut Vec<Dns>) -> Option<()> {
        let b = &mut self.buf[dir];
        b.extend(data);
        let mut at = 0;
        while let Some(len) = b.get(at..at + 2).map(|l| u16::from_be_bytes([l[0], l[1]]) as usize) {
            let Some(m) = b.get(at + 2..at + 2 + len) else { break };
            out.push(parse(m)?);
            at += 2 + len;
        }
        b.drain(..at);
        Some(())
    }
}

pub fn type_name(t: u16) -> String {
    let s = match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        10 => "NULL",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        41 => "OPT",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => return format!("TYPE{t}"),
    };
    s.to_owned()
}

/// Encodes a query, or a response if `answers` is given. Used by the tests and the traffic lab.
pub fn build(id: u16, qname: &str, qtype: u16, rcode: u8, answers: Option<&[(u16, Vec<u8>)]>) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend(id.to_be_bytes());
    let fl = if answers.is_some() { 0x8180 | u16::from(rcode) } else { 0x0100 };
    m.extend(fl.to_be_bytes());
    m.extend([0, 1]);
    m.extend((answers.map_or(0, <[_]>::len) as u16).to_be_bytes());
    m.extend([0; 4]);
    m.extend(encode_name(qname));
    m.extend(qtype.to_be_bytes());
    m.extend([0, 1]);
    for (ty, rd) in answers.unwrap_or(&[]) {
        m.extend([0xc0, 12]);
        m.extend(ty.to_be_bytes());
        m.extend([0, 1, 0, 0, 1, 44]);
        m.extend((rd.len() as u16).to_be_bytes());
        m.extend(rd);
    }
    m
}

pub fn encode_name(n: &str) -> Vec<u8> {
    let mut m = Vec::new();
    for l in n.split('.').filter(|l| !l.is_empty()) {
        m.push(l.len().min(63) as u8);
        m.extend(&l.as_bytes()[..l.len().min(63)]);
    }
    m.push(0);
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn answers_and_compression() {
        let m = build(7, "www.Example.com", 1, 0, Some(&[(1, vec![1, 2, 3, 4]), (5, vec![0xc0, 16])]));
        let d = parse(&m).unwrap();
        assert!(d.response);
        assert_eq!(d.query, "www.example.com");
        assert_eq!(d.answers[0].addr, Some([1, 2, 3, 4].into()));
        assert_eq!(d.answers[1].data, "Example.com");
    }

    #[test]
    fn pointer_loops_are_refused() {
        let mut m = build(7, "", 1, 0, None);
        m.truncate(12);
        m.extend([0xc0, 12, 0, 1, 0, 1]);
        assert!(parse(&m).is_none());
    }

    proptest! {
        #[test]
        fn never_panics(mut d in proptest::collection::vec(any::<u8>(), 0..120), n in 0u8..3) {
            if d.len() > 12 { d[2] = 0x81; d[4] = 0; d[5] = 1; d[6] = 0; d[7] = n; }
            let _ = parse(&d);
        }
    }
}
