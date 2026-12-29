//! QUIC Initial packets.
//!
//! The first flight of QUIC is encrypted, but with keys derived from a connection id that is sent
//! in the clear (RFC 9001, section 5.2), so an observer can open it and read the ClientHello.

use super::tls::ClientHello;
use crate::event::Tls;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::aead::AeadInOut;
use hkdf::Hkdf;
use sha2::Sha256;
use undertow_packet::cursor::Cursor;

const V1: u32 = 1;
const V2: u32 = 0x6b33_43cf;
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc,
    0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9,
    0xbd, 0x2e, 0xd9,
];
const SALT_DRAFT29: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43,
    0x90, 0xa8, 0x99,
];
const MAX_CRYPTO: usize = 32 * 1024;
/// A client that has not finished its hello by now is not going to.
const MAX_TRIES: u8 = 16;

struct Keys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

fn expand_label(prk: &Hkdf<Sha256>, label: &str, out: &mut [u8]) -> Option<()> {
    let mut info = (out.len() as u16).to_be_bytes().to_vec();
    info.push(6 + label.len() as u8);
    info.extend(b"tls13 ");
    info.extend(label.as_bytes());
    info.push(0);
    prk.expand(&info, out).ok()
}

fn client_keys(version: u32, dcid: &[u8]) -> Option<Keys> {
    let (salt, prefix) = match version {
        V1 => (&SALT_V1, "quic"),
        V2 => (&SALT_V2, "quicv2"),
        0xff00_001d..=0xff00_0020 => (&SALT_DRAFT29, "quic"),
        _ => return None,
    };
    let initial = Hkdf::<Sha256>::new(Some(salt), dcid);
    let mut secret = [0; 32];
    expand_label(&initial, "client in", &mut secret)?;
    let prk = Hkdf::<Sha256>::from_prk(&secret).ok()?;
    let mut k = Keys { key: [0; 16], iv: [0; 12], hp: [0; 16] };
    expand_label(&prk, &format!("{prefix} key"), &mut k.key)?;
    expand_label(&prk, &format!("{prefix} iv"), &mut k.iv)?;
    expand_label(&prk, &format!("{prefix} hp"), &mut k.hp)?;
    Some(k)
}

fn varint(c: &mut Cursor) -> Option<u64> {
    let b = c.u8()?;
    let extra = (1usize << (b >> 6)) - 1;
    Some(c.take(extra)?.iter().fold(u64::from(b & 0x3f), |a, x| a << 8 | u64::from(*x)))
}

struct Initial<'a> {
    version: u32,
    dcid: &'a [u8],
    /// The packet from its first byte, up to its own end.
    packet: &'a [u8],
    number_at: usize,
}

/// Splits one Initial packet off a datagram.
fn initial(d: &[u8]) -> Option<Initial<'_>> {
    let mut c = Cursor::new(d);
    let b0 = c.u8()?;
    let version = c.u32()?;
    let ty = b0 >> 4 & 3;
    if b0 & 0xc0 != 0xc0 || ty != u8::from(version == V2) {
        return None;
    }
    let dcid = c.vec8()?.rest();
    let scid = c.vec8()?.rest();
    if dcid.len() > 20 || scid.len() > 20 {
        return None;
    }
    let token = varint(&mut c)?;
    c.skip(usize::try_from(token).ok()?)?;
    let len = usize::try_from(varint(&mut c)?).ok()?;
    let number_at = c.pos();
    c.skip(len)?;
    Some(Initial { version, dcid, packet: &d[..c.pos()], number_at })
}

pub fn looks_like_quic(d: &[u8]) -> bool {
    initial(d).is_some_and(|i| i.dcid.len() >= 8)
}

fn decrypt(p: &Initial, k: &Keys) -> Option<Vec<u8>> {
    let n = p.number_at;
    let mut mask: aes::Block = <[u8; 16]>::try_from(p.packet.get(n + 4..n + 20)?).ok()?.into();
    aes::Aes128::new(&k.hp.into()).encrypt_block(&mut mask);
    let mut header = p.packet.get(..n + 4)?.to_vec();
    header[0] ^= mask[0] & 0x0f;
    let pn_len = usize::from(header[0] & 3) + 1;
    header.truncate(n + pn_len);
    let mut nonce = k.iv;
    for i in 0..pn_len {
        header[n + i] ^= mask[1 + i];
        nonce[12 - pn_len + i] ^= header[n + i];
    }
    let mut body = p.packet[n + pn_len..].to_vec();
    aes_gcm::Aes128Gcm::new(&k.key.into()).decrypt_in_place(&nonce.into(), &header, &mut body).ok()?;
    Some(body)
}

#[derive(Default)]
pub struct Parser {
    keys: Option<Keys>,
    /// Pieces of the CRYPTO stream. Chrome shuffles them on purpose.
    pieces: Vec<(usize, Vec<u8>)>,
    tries: u8,
}

pub enum Progress {
    More,
    Done(Box<Tls>),
    GiveUp,
}

impl Parser {
    pub fn client_datagram(&mut self, d: &[u8]) -> Progress {
        self.tries += 1;
        let mut rest = d;
        while let Some(p) = initial(rest) {
            rest = &rest[p.packet.len()..];
            if self.keys.is_none() {
                self.keys = client_keys(p.version, p.dcid);
            }
            let Some(k) = &self.keys else { return Progress::GiveUp };
            // After a Retry or the server's first answer, the client uses another connection id,
            // but only a Retry changes the keys.
            let plain = decrypt(&p, k).or_else(|| {
                let k = client_keys(p.version, p.dcid)?;
                let out = decrypt(&p, &k)?;
                self.pieces.clear();
                self.keys = Some(k);
                Some(out)
            });
            if let Some(b) = plain {
                self.frames(&b);
            }
        }
        if let Some(h) = self.hello() {
            let mut t = Tls::default();
            h.describe(&mut t, 'q');
            return Progress::Done(Box::new(t));
        }
        if self.tries >= MAX_TRIES { Progress::GiveUp } else { Progress::More }
    }

    fn frames(&mut self, b: &[u8]) -> Option<()> {
        let mut c = Cursor::new(b);
        loop {
            match varint(&mut c)? {
                0 | 1 => {}
                ty @ (2 | 3) => {
                    varint(&mut c)?;
                    varint(&mut c)?;
                    let ranges = varint(&mut c)?;
                    varint(&mut c)?;
                    for _ in 0..ranges.min(256) * 2 {
                        varint(&mut c)?;
                    }
                    for _ in 0..if ty == 3 { 3 } else { 0 } {
                        varint(&mut c)?;
                    }
                }
                6 => {
                    let off = usize::try_from(varint(&mut c)?).ok()?;
                    let len = usize::try_from(varint(&mut c)?).ok()?;
                    let data = c.take(len)?;
                    if off.checked_add(len)? > MAX_CRYPTO || self.pieces.len() > 256 {
                        return None;
                    }
                    self.pieces.push((off, data.to_vec()));
                }
                _ => return None,
            }
        }
    }

    fn hello(&mut self) -> Option<ClientHello> {
        self.pieces.sort_by_key(|p| p.0);
        let mut s: Vec<u8> = Vec::new();
        for (off, d) in &self.pieces {
            if *off > s.len() {
                break;
            }
            let have = s.len() - off;
            if have < d.len() {
                s.extend(&d[have..]);
            }
        }
        let mut c = Cursor::new(&s);
        (c.u8()? == 1).then_some(())?;
        ClientHello::parse(c.vec24()?.rest())
    }
}

/// Encrypts a client's first datagram, padded to the required 1200 bytes. The CRYPTO data is sent
/// in `parts` frames, last one first. Used by the tests and the traffic lab.
pub fn build_initial(version: u32, dcid: &[u8], hello: &[u8], parts: usize) -> Option<Vec<u8>> {
    fn put(out: &mut Vec<u8>, n: usize) {
        out.extend((0x4000 | n as u16).to_be_bytes());
    }
    let k = client_keys(version, dcid)?;
    let size = hello.len().div_ceil(parts.max(1));
    let mut body = Vec::new();
    for (i, p) in hello.chunks(size).enumerate().collect::<Vec<_>>().into_iter().rev() {
        body.push(6);
        put(&mut body, i * size);
        put(&mut body, p.len());
        body.extend(p);
    }
    let head = 1 + 4 + 1 + dcid.len() + 1 + 1 + 2 + 4;
    body.resize(body.len().max(1200usize.saturating_sub(head + 16)), 0);
    let mut h = vec![if version == V2 { 0xd3 } else { 0xc3 }];
    h.extend(version.to_be_bytes());
    h.push(dcid.len() as u8);
    h.extend(dcid);
    h.extend([0, 0]);
    put(&mut h, 4 + body.len() + 16);
    let n = h.len();
    h.extend([0; 4]);
    aes_gcm::Aes128Gcm::new(&k.key.into()).encrypt_in_place(&k.iv.into(), &h, &mut body).ok()?;
    let mut mask: aes::Block = <[u8; 16]>::try_from(&body[..16]).ok()?.into();
    aes::Aes128::new(&k.hp.into()).encrypt_block(&mut mask);
    h[0] ^= mask[0] & 0x0f;
    (0..4).for_each(|i| h[n + i] ^= mask[1 + i]);
    h.extend(body);
    Some(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::hex;
    use crate::proto::tls::build_client_hello;
    use proptest::prelude::*;

    /// RFC 9001 appendix A.1 and RFC 9369 appendix A.1.
    #[test]
    fn keys_match_the_rfc_examples() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let k = client_keys(V1, &dcid).unwrap();
        assert_eq!(hex(&k.key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex(&k.iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex(&k.hp), "9f50449e04a0e810283a1e9933adedd2");
        let k = client_keys(V2, &dcid).unwrap();
        assert_eq!(hex(&k.key), "8b1a0bc121284290a29e0971b5cd045d");
        assert_eq!(hex(&k.hp), "45b95e15235d6f45a6b19cbcb0294ba9");
    }

    fn hello() -> Vec<u8> {
        let h = ClientHello {
            version: 0x0303,
            ciphers: vec![0x1301],
            extensions: vec![0, 43],
            versions: vec![0x0304],
            sni: Some(b"quic.example".to_vec()),
            ..ClientHello::default()
        };
        build_client_hello(&h, [1; 32])
    }

    #[test]
    fn opens_shuffled_initials() {
        for v in [V1, V2, 0xff00_001d] {
            let d = build_initial(v, &[9; 8], &hello(), 5).unwrap();
            assert!(looks_like_quic(&d));
            match Parser::default().client_datagram(&d) {
                Progress::Done(t) => assert_eq!(t.sni.as_deref(), Some("quic.example")),
                _ => panic!("no hello found in version {v:x}"),
            }
        }
    }

    proptest! {
        #[test]
        fn never_panics(cut in 0usize..1300, hits in proptest::collection::vec((0usize..60, any::<u8>()), 0..5)) {
            let mut d = build_initial(V1, &[9; 8], &hello(), 2).unwrap();
            for (i, b) in hits { d[i] = b; }
            d.truncate(cut);
            let _ = Parser::default().client_datagram(&d);
        }

        #[test]
        fn frame_parser_never_panics(d in proptest::collection::vec(any::<u8>(), 0..100)) {
            let mut p = Parser::default();
            p.frames(&d);
            p.hello();
        }
    }
}
