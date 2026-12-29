//! The readable part of TLS: hello messages, certificates up to TLS 1.2, and the JA3, JA3S and
//! JA4 fingerprints derived from them.

use super::x509;
use crate::event::{Dir, Tls, clean, hex};
use md5::Md5;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use undertow_packet::cursor::Cursor;

const MAX_HANDSHAKE: usize = 256 * 1024;

mod ext {
    pub const SNI: u16 = 0;
    pub const GROUPS: u16 = 10;
    pub const POINT_FORMATS: u16 = 11;
    pub const SIGALGS: u16 = 13;
    pub const ALPN: u16 = 16;
    pub const VERSIONS: u16 = 43;
}

/// Reserved values that browsers mix in to keep servers tolerant (RFC 8701). They are random,
/// so every fingerprint leaves them out.
fn grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientHello {
    pub version: u16,
    pub ciphers: Vec<u16>,
    pub extensions: Vec<u16>,
    pub groups: Vec<u16>,
    pub point_formats: Vec<u8>,
    pub sigalgs: Vec<u16>,
    pub versions: Vec<u16>,
    pub alpn: Vec<Vec<u8>>,
    pub sni: Option<Vec<u8>>,
}

fn u16s(mut c: Cursor) -> Vec<u16> {
    std::iter::from_fn(|| c.u16()).collect()
}

fn join(v: impl Iterator<Item = u16>) -> String {
    let mut s = String::new();
    for x in v {
        let _ = write!(s, "{}{x}", if s.is_empty() { "" } else { "-" });
    }
    s
}

fn hash12(s: &str) -> String {
    if s.is_empty() { "000000000000".into() } else { hex(&Sha256::digest(s)[..6]) }
}

fn hex4(v: &[u16]) -> String {
    v.iter().map(|x| format!("{x:04x}")).collect::<Vec<_>>().join(",")
}

impl ClientHello {
    /// Parses the body of a ClientHello handshake message.
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut c = Cursor::new(body);
        let mut h = ClientHello { version: c.u16()?, ..Self::default() };
        c.skip(32)?;
        c.vec8()?;
        h.ciphers = u16s(c.vec16()?);
        c.vec8()?;
        let Some(mut exts) = c.vec16() else { return Some(h) };
        while let Some(ty) = exts.u16() {
            let mut e = exts.vec16()?;
            h.extensions.push(ty);
            match ty {
                ext::SNI => {
                    h.sni = (|| {
                        let mut l = e.vec16()?;
                        l.skip(1)?;
                        l.vec16().map(|n| n.rest().to_vec())
                    })();
                }
                ext::GROUPS => h.groups = e.vec16().map(u16s).unwrap_or_default(),
                ext::POINT_FORMATS => {
                    h.point_formats = e.vec8().map(|c| c.rest().to_vec()).unwrap_or_default();
                }
                ext::SIGALGS => h.sigalgs = e.vec16().map(u16s).unwrap_or_default(),
                ext::VERSIONS => h.versions = e.vec8().map(u16s).unwrap_or_default(),
                ext::ALPN => {
                    if let Some(mut l) = e.vec16() {
                        while let Some(p) = l.vec8() {
                            h.alpn.push(p.rest().to_vec());
                        }
                    }
                }
                _ => {}
            }
        }
        Some(h)
    }

    pub fn ja3_string(&self) -> String {
        let clean = |v: &[u16]| join(v.iter().copied().filter(|x| !grease(*x)));
        format!(
            "{},{},{},{},{}",
            self.version,
            clean(&self.ciphers),
            clean(&self.extensions),
            clean(&self.groups),
            join(self.point_formats.iter().map(|b| u16::from(*b)))
        )
    }
    pub fn ja3(&self) -> String {
        hex(&Md5::digest(self.ja3_string()))
    }

    /// JA4, following the public specification at github.com/FoxIO-LLC/ja4.
    pub fn ja4(&self, transport: char) -> String {
        let ver = self.versions.iter().copied().filter(|v| !grease(*v)).max().unwrap_or(self.version);
        let ver = match ver {
            0x0304 => "13",
            0x0303 => "12",
            0x0302 => "11",
            0x0301 => "10",
            0x0300 => "s3",
            0x0002 => "s2",
            0xfeff => "d1",
            0xfefd => "d2",
            0xfefc => "d3",
            _ => "00",
        };
        let mut ciphers: Vec<u16> = self.ciphers.iter().copied().filter(|x| !grease(*x)).collect();
        let mut exts: Vec<u16> = self.extensions.iter().copied().filter(|x| !grease(*x)).collect();
        let alpn = match self.alpn.first().map(|a| &a[..]) {
            None | Some([]) => "00".to_owned(),
            Some([first, .., last] | [first @ last]) => {
                if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
                    format!("{}{}", *first as char, *last as char)
                } else {
                    format!("{:x}{:x}", first >> 4, last & 0xf)
                }
            }
        };
        let a = format!(
            "{transport}{ver}{}{:02}{:02}{alpn}",
            if self.extensions.contains(&ext::SNI) { 'd' } else { 'i' },
            ciphers.len().min(99),
            exts.len().min(99),
        );
        ciphers.sort_unstable();
        exts.retain(|e| *e != ext::SNI && *e != ext::ALPN);
        exts.sort_unstable();
        let sig: Vec<u16> = self.sigalgs.iter().copied().filter(|x| !grease(*x)).collect();
        let mut c = hex4(&exts);
        if !c.is_empty() && !sig.is_empty() {
            c = format!("{c}_{}", hex4(&sig));
        }
        format!("{a}_{}_{}", hash12(&hex4(&ciphers)), hash12(&c))
    }

    pub fn describe(&self, t: &mut Tls, transport: char) {
        t.quic = transport == 'q';
        t.sni = self.sni.as_ref().map(|s| clean(s, 255).to_ascii_lowercase());
        t.alpn = self.alpn.iter().take(8).map(|a| clean(a, 32)).collect();
        t.ja3 = Some(self.ja3());
        t.ja4 = Some(self.ja4(transport));
        let v = self.versions.iter().copied().filter(|v| !grease(*v)).max().unwrap_or(self.version);
        t.version = version_name(v);
    }
}

pub fn version_name(v: u16) -> String {
    match v {
        0x0300 => "SSL 3.0".into(),
        0x0301 => "TLS 1.0".into(),
        0x0302 => "TLS 1.1".into(),
        0x0303 => "TLS 1.2".into(),
        0x0304 => "TLS 1.3".into(),
        _ => format!("0x{v:04x}"),
    }
}

/// The "random" value that marks a ServerHello as a HelloRetryRequest (RFC 8446, 4.1.3).
const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2,
    0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

struct ServerHello {
    retry: bool,
    version: u16,
    negotiated: u16,
    cipher: u16,
    extensions: Vec<u16>,
}

impl ServerHello {
    fn parse(body: &[u8]) -> Option<Self> {
        let mut c = Cursor::new(body);
        let version = c.u16()?;
        let retry = c.array::<32>()? == RETRY;
        c.vec8()?;
        let cipher = c.u16()?;
        c.skip(1)?;
        let mut h = Self { retry, version, negotiated: version, cipher, extensions: Vec::new() };
        if let Some(mut exts) = c.vec16() {
            while let Some(ty) = exts.u16() {
                let mut e = exts.vec16()?;
                h.extensions.push(ty);
                if ty == ext::VERSIONS {
                    h.negotiated = e.u16()?;
                }
            }
        }
        Some(h)
    }
    fn ja3s(&self) -> String {
        let s = format!("{},{},{}", self.version, self.cipher, join(self.extensions.iter().copied()));
        hex(&Md5::digest(s))
    }
}

pub fn looks_like_tls(d: &[u8]) -> Option<bool> {
    const P: [Option<u8>; 2] = [Some(0x16), Some(3)];
    if d.iter().zip(P).any(|(b, p)| Some(*b) != p) {
        return Some(false);
    }
    if d.len() < 6 {
        return None;
    }
    Some(d[2] <= 4 && matches!(d[5], 1 | 2))
}

#[derive(Default)]
struct Side {
    record: Vec<u8>,
    handshake: Vec<u8>,
    /// Everything from here on is encrypted.
    dark: bool,
}

#[derive(Default)]
pub struct Parser {
    side: [Side; 2],
    pub info: Tls,
    reported: bool,
    /// The server asked for another ClientHello, so its real answer is still to come.
    retry: bool,
}

impl Parser {
    /// Feeds stream data. Returns the session once nothing more can be learned about it.
    pub fn data(&mut self, dir: Dir, data: &[u8]) -> Option<Option<Tls>> {
        let mut data = data;
        if self.reported || self.side[dir.index()].dark {
            return Some(None);
        }
        loop {
            let s = &mut self.side[dir.index()];
            // A record: type, version, length, then the content.
            let need = match s.record.get(3..5) {
                Some(l) => 5 + usize::from(u16::from_be_bytes([l[0], l[1]])),
                None => 5,
            };
            let k = (need - s.record.len()).min(data.len());
            s.record.extend(&data[..k]);
            data = &data[k..];
            if s.record.len() < need {
                return Some(None);
            }
            if need == 5 && s.record.len() == 5 && s.record[3..5] != [0, 0] {
                continue;
            }
            let rec = std::mem::take(&mut s.record);
            if rec[1] != 3 {
                return None;
            }
            match rec[0] {
                22 => {
                    s.handshake.extend(&rec[5..]);
                    if s.handshake.len() > MAX_HANDSHAKE {
                        return None;
                    }
                    self.messages(dir);
                }
                20 if self.retry && dir == Dir::ToClient => {}
                // Change cipher spec, or application data.
                20 | 23 => self.side[dir.index()].dark = true,
                21 => {}
                _ => return None,
            }
            if self.side[Dir::ToClient.index()].dark {
                return Some(self.take());
            }
            if data.is_empty() || self.side[dir.index()].dark {
                return Some(None);
            }
        }
    }

    /// The session, unless it was reported before or no hello was ever seen.
    pub fn take(&mut self) -> Option<Tls> {
        if self.reported || (self.info.ja3.is_none() && self.info.ja3s.is_none()) {
            return None;
        }
        self.reported = true;
        Some(std::mem::take(&mut self.info))
    }

    fn messages(&mut self, dir: Dir) {
        let hs = std::mem::take(&mut self.side[dir.index()].handshake);
        let mut c = Cursor::new(&hs);
        let mut used = 0;
        while let Some((ty, body)) = c.u8().zip(c.vec24()) {
            used = c.pos();
            let b = body.rest();
            match (ty, dir) {
                // After a retry, the first hello is the one that shows the client's nature.
                (1, _) if self.info.ja3.is_none() => {
                    if let Some(h) = ClientHello::parse(b) {
                        h.describe(&mut self.info, 't');
                    }
                }
                (2, _) => {
                    if let Some(h) = ServerHello::parse(b) {
                        self.retry = h.retry;
                        self.info.version = version_name(h.negotiated);
                        self.info.cipher = Some(h.cipher);
                        self.info.ja3s = Some(h.ja3s());
                    }
                }
                (11, Dir::ToClient) => {
                    let mut l = body;
                    if let Some(leaf) = l.vec24().and_then(|mut c| c.vec24()) {
                        self.info.cert = x509::parse(leaf.rest());
                    }
                }
                _ => {}
            }
        }
        self.side[dir.index()].handshake = hs[used..].to_vec();
    }
}

/// Encodes a ClientHello handshake message. Used by the tests and the traffic lab.
pub fn build_client_hello(h: &ClientHello, random: [u8; 32]) -> Vec<u8> {
    fn v16(out: &mut Vec<u8>, b: &[u8]) {
        out.extend((b.len() as u16).to_be_bytes());
        out.extend(b);
    }
    let list = |v: &[u16]| v.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<u8>>();
    let mut b = h.version.to_be_bytes().to_vec();
    b.extend(random);
    b.push(32);
    b.extend(random);
    v16(&mut b, &list(&h.ciphers));
    b.extend([1, 0]);
    let mut exts = Vec::new();
    for e in &h.extensions {
        let mut body = Vec::new();
        match *e {
            ext::SNI => {
                let name = h.sni.clone().unwrap_or_default();
                let mut l = vec![0];
                v16(&mut l, &name);
                v16(&mut body, &l);
            }
            ext::GROUPS => v16(&mut body, &list(&h.groups)),
            ext::POINT_FORMATS => {
                body.push(h.point_formats.len() as u8);
                body.extend(&h.point_formats);
            }
            ext::SIGALGS => v16(&mut body, &list(&h.sigalgs)),
            ext::VERSIONS => {
                body.push(h.versions.len() as u8 * 2);
                body.extend(list(&h.versions));
            }
            ext::ALPN => {
                let mut l = Vec::new();
                for a in &h.alpn {
                    l.push(a.len() as u8);
                    l.extend(a);
                }
                v16(&mut body, &l);
            }
            // Typical contents of the other extensions that browsers send.
            5 => body.extend([1, 0, 0, 0, 0]),
            27 => body.extend([2, 0, 2]),
            28 => body.extend([0x40, 1]),
            34 => {
                let algs = list(&[0x0403, 0x0503, 0x0603, 0x0203]);
                v16(&mut body, &algs);
            }
            45 => body.extend([1, 1]),
            51 => {
                let mut share = 29u16.to_be_bytes().to_vec();
                v16(&mut share, &random);
                v16(&mut body, &share);
            }
            17513 => {
                let mut l = vec![2];
                l.extend(b"h2");
                v16(&mut body, &l);
            }
            65281 => body.push(0),
            _ => {}
        }
        exts.extend(e.to_be_bytes());
        v16(&mut exts, &body);
    }
    v16(&mut b, &exts);
    message(1, &b)
}

/// Wraps a handshake body in its type and length.
pub fn message(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![ty];
    m.extend(&(body.len() as u32).to_be_bytes()[1..]);
    m.extend(body);
    m
}

pub fn record(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![ty, 3, 3];
    m.extend((body.len() as u16).to_be_bytes());
    m.extend(body);
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn hello() -> ClientHello {
        ClientHello {
            version: 0x0303,
            ciphers: vec![0x1a1a, 0x1301, 0x1302, 0x1303],
            extensions: vec![0x2a2a, 0, 10, 11, 13, 16, 43],
            groups: vec![0x3a3a, 29, 23],
            point_formats: vec![0],
            sigalgs: vec![0x0403, 0x0804],
            versions: vec![0x4a4a, 0x0304, 0x0303],
            alpn: vec![b"h2".to_vec()],
            sni: Some(b"Example.com".to_vec()),
        }
    }

    #[test]
    fn hello_survives_any_segmentation() {
        let hs = build_client_hello(&hello(), [7; 32]);
        // Also split the message over two records.
        let mut wire = record(22, &hs[..50]);
        wire.extend(record(22, &hs[50..]));
        for step in [1, 3, 5, 1000] {
            let mut p = Parser::default();
            for c in wire.chunks(step) {
                assert!(p.data(Dir::ToServer, c).unwrap().is_none());
            }
            let t = p.take().unwrap();
            assert_eq!(t.sni.as_deref(), Some("example.com"));
            assert_eq!(t.version, "TLS 1.3");
            assert!(t.ja4.unwrap().starts_with("t13d0306h2_"));
            assert!(p.take().is_none());
        }
    }

    #[test]
    fn grease_does_not_change_fingerprints() {
        let mut other = hello();
        other.ciphers[0] = 0xfafa;
        other.extensions[0] = 0x0a0a;
        other.versions[0] = 0x9a9a;
        other.groups[0] = 0x5a5a;
        assert_eq!((hello().ja3(), hello().ja4('t')), (other.ja3(), other.ja4('t')));
    }

    /// The worked example in the JA4 specification.
    #[test]
    fn ja4_matches_the_published_example() {
        let h = ClientHello {
            version: 0x0303,
            ciphers: vec![
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
                0x009c, 0x009d, 0x002f, 0x0035,
            ],
            extensions: vec![
                0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012,
                0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
            ],
            sigalgs: vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601],
            versions: vec![0x0304],
            alpn: vec![b"h2".to_vec()],
            ..ClientHello::default()
        };
        assert_eq!(h.ja4('t'), "t13d1516h2_8daaf6152771_e5627efa2ab1");
    }

    proptest! {
        #[test]
        fn never_panics(cut in 0usize..400, hits in proptest::collection::vec((0usize..300, any::<u8>()), 0..8)) {
            let mut w = record(22, &build_client_hello(&hello(), [7; 32]));
            for (i, b) in hits { if let Some(x) = w.get_mut(i) { *x = b; } }
            w.truncate(cut);
            for dir in [Dir::ToServer, Dir::ToClient] {
                let _ = Parser::default().data(dir, &w);
            }
        }
    }
}
