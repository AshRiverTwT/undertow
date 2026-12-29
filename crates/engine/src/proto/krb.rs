//! Kerberos 5 messages (RFC 4120), as far as attacks on accounts show in them.

use super::asn1::{Der, INTEGER, SEQUENCE, Tlv, tlv};
use crate::event::{KrbType, clean};

pub use crate::event::Kerberos;

pub const RC4_HMAC: i64 = 23;
pub mod error {
    pub const PRINCIPAL_UNKNOWN: i64 = 6;
    pub const PREAUTH_FAILED: i64 = 24;
    pub const PREAUTH_REQUIRED: i64 = 25;
}

/// Contents of the context-tagged fields of a sequence, by number.
fn fields(seq: Tlv<'_>) -> Option<[Option<Tlv<'_>>; 16]> {
    (seq.tag == SEQUENCE).then_some(())?;
    let mut out = [None; 16];
    let mut d = seq.inner();
    while let Some(t) = d.next() {
        if t.tag & 0xe0 == 0xa0 && t.tag & 0x1f < 16 {
            out[usize::from(t.tag & 0x1f)] = t.inner().next();
        }
    }
    Some(out)
}

fn principal(t: Option<Tlv>) -> String {
    let get = || {
        let mut names = fields(t?)?[1]?.inner();
        let mut s = Vec::new();
        while let Some(n) = names.next() {
            s.push(clean(n.body, 128));
        }
        Some(s.join("/"))
    };
    get().unwrap_or_default()
}

fn text(t: Option<Tlv>) -> String {
    t.map(|t| clean(t.body, 128)).unwrap_or_default()
}

pub fn parse(b: &[u8]) -> Option<Kerberos> {
    let app = Der::new(b).next()?;
    let f = fields(app.inner().next()?)?;
    let msg = match app.tag {
        0x6a => KrbType::AsReq,
        0x6b => KrbType::AsRep,
        0x6c => KrbType::TgsReq,
        0x6d => KrbType::TgsRep,
        0x7e => KrbType::Error,
        _ => return None,
    };
    let mut k = Kerberos {
        msg,
        realm: String::new(),
        client: String::new(),
        service: String::new(),
        etypes: Vec::new(),
        ticket_etype: None,
        preauth: false,
        error: None,
    };
    match msg {
        KrbType::AsReq | KrbType::TgsReq => {
            let body = fields(f[4]?)?;
            k.client = principal(body[1]);
            k.realm = text(body[2]);
            k.service = principal(body[3]);
            if let Some(mut e) = body[8].map(|t| t.inner()) {
                while let Some(v) = e.next().filter(|_| k.etypes.len() < 32) {
                    k.etypes.extend(v.int());
                }
            }
            if let Some(mut pa) = f[3].map(|t| t.inner()) {
                while let Some(p) = pa.next() {
                    // An encrypted timestamp, its FAST form, or a certificate request.
                    let ty = fields(p).and_then(|x| x[1]?.int());
                    k.preauth |= matches!(ty, Some(2 | 138 | 16));
                }
            }
        }
        KrbType::AsRep | KrbType::TgsRep => {
            k.realm = text(f[3]);
            k.client = principal(f[4]);
            // The ticket is wrapped in its own application tag.
            let t = fields(f[5]?.inner().next()?)?;
            k.service = principal(t[2]);
            k.ticket_etype = t[3].and_then(fields).and_then(|e| e[0]?.int());
        }
        KrbType::Error => {
            k.error = f[6].and_then(|t| t.int());
            k.client = principal(f[8]);
            k.realm = text(f[9]);
            k.service = principal(f[10]);
        }
    }
    Some(k)
}

/// Kerberos over TCP: messages prefixed with a four-byte length.
#[derive(Default)]
pub struct Tcp {
    buf: [Vec<u8>; 2],
}

impl Tcp {
    pub fn data(&mut self, dir: usize, data: &[u8], out: &mut Vec<Kerberos>) -> Option<()> {
        let b = &mut self.buf[dir];
        b.extend(data);
        let mut at = 0;
        while let Some(l) = b.get(at..at + 4) {
            let len = u32::from_be_bytes([l[0], l[1], l[2], l[3]]) as usize;
            if len > 256 * 1024 {
                return None;
            }
            let Some(m) = b.get(at + 4..at + 4 + len) else { break };
            out.extend(parse(m));
            at += 4 + len;
        }
        b.drain(..at);
        Some(())
    }
}

fn int(v: i64) -> Vec<u8> {
    // The shortest two's complement form.
    let b = v.to_be_bytes();
    let mut at = 0;
    while at < 7 && ((b[at] == 0 && b[at + 1] & 0x80 == 0) || (b[at] == 0xff && b[at + 1] & 0x80 != 0)) {
        at += 1;
    }
    tlv(INTEGER, &b[at..])
}
fn time() -> Vec<u8> {
    tlv(0x18, b"20370913024805Z")
}
fn encrypted(etype: i64, len: usize) -> Vec<u8> {
    seq(&[(0, int(etype)), (2, tlv(4, &vec![9; len]))])
}
fn ticket(realm: &[u8], service: &str, etype: i64) -> Vec<u8> {
    tlv(
        0x61,
        &seq(&[(0, int(5)), (1, realm.to_vec()), (2, build_principal(service)), (3, encrypted(etype, 180))]),
    )
}
fn seq(items: &[(u8, Vec<u8>)]) -> Vec<u8> {
    tlv(SEQUENCE, &items.iter().flat_map(|(n, v)| tlv(0xa0 | n, v)).collect::<Vec<_>>())
}
fn build_principal(n: &str) -> Vec<u8> {
    let names: Vec<u8> = n.split('/').flat_map(|p| tlv(0x1b, p.as_bytes())).collect();
    seq(&[(0, int(1)), (1, tlv(SEQUENCE, &names))])
}

/// Encodes a message. Used by the tests and the traffic lab.
pub fn build(k: &Kerberos) -> Vec<u8> {
    let realm = tlv(0x1b, k.realm.as_bytes());
    let (tag, body) = match k.msg {
        KrbType::AsReq | KrbType::TgsReq => {
            let et: Vec<u8> = k.etypes.iter().flat_map(|e| int(*e)).collect();
            let mut b = vec![(0, tlv(3, &[0, 0x40, 0x81, 0, 0x10]))];
            if !k.client.is_empty() {
                b.push((1, build_principal(&k.client)));
            }
            b.extend([
                (2, realm.clone()),
                (3, build_principal(&k.service)),
                (5, time()),
                (7, int(0x1234_5678)),
            ]);
            b.push((8, tlv(SEQUENCE, &et)));
            let tgs = k.msg == KrbType::TgsReq;
            let mut f = vec![(1, int(5)), (2, int(if tgs { 12 } else { 10 }))];
            if tgs {
                // The ticket-granting ticket, presented with an authenticator.
                let ap = tlv(
                    0x6e,
                    &seq(&[
                        (0, int(5)),
                        (1, int(14)),
                        (2, tlv(3, &[0, 0, 0, 0, 0])),
                        (3, ticket(&realm, &format!("krbtgt/{}", k.realm), 18)),
                        (4, encrypted(18, 100)),
                    ]),
                );
                f.push((3, tlv(SEQUENCE, &seq(&[(1, int(1)), (2, tlv(4, &ap))]))));
            } else if k.preauth {
                let stamp = tlv(4, &encrypted(18, 44));
                f.push((3, tlv(SEQUENCE, &seq(&[(1, int(2)), (2, stamp)]))));
            }
            f.push((4, seq(&b)));
            (if tgs { 0x6c } else { 0x6a }, f)
        }
        KrbType::AsRep | KrbType::TgsRep => {
            let etype = k.ticket_etype.unwrap_or(18);
            let enc = encrypted(etype, 180);
            let ticket = ticket(&realm, &k.service, etype);
            let tgs = k.msg == KrbType::TgsRep;
            let n = if tgs { 13 } else { 11 };
            let f = vec![
                (0, int(5)),
                (1, int(n)),
                (3, realm),
                (4, build_principal(&k.client)),
                (5, ticket),
                (6, enc),
            ];
            (if tgs { 0x6d } else { 0x6b }, f)
        }
        KrbType::Error => {
            let mut f =
                vec![(0, int(5)), (1, int(30)), (4, time()), (5, int(0)), (6, int(k.error.unwrap_or(60)))];
            if !k.client.is_empty() {
                f.push((8, build_principal(&k.client)));
            }
            f.extend([(9, realm), (10, build_principal(&k.service))]);
            (0x7e, f)
        }
    };
    tlv(tag, &seq(&body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn sample(msg: KrbType) -> Kerberos {
        Kerberos {
            msg,
            realm: "CORP.LOCAL".into(),
            client: "ana".into(),
            service: "MSSQLSvc/db1".into(),
            etypes: vec![18, 23],
            ticket_etype: Some(23),
            preauth: true,
            error: Some(24),
        }
    }

    #[test]
    fn round_trips() {
        let q = parse(&build(&sample(KrbType::TgsReq))).unwrap();
        // A ticket request carries a ticket, not proof of the password.
        assert_eq!((q.service.as_str(), &q.etypes[..], q.preauth), ("MSSQLSvc/db1", &[18, 23][..], false));
        let a = parse(&build(&sample(KrbType::AsReq))).unwrap();
        assert_eq!((a.client.as_str(), a.realm.as_str(), a.preauth), ("ana", "CORP.LOCAL", true));
        let r = parse(&build(&sample(KrbType::TgsRep))).unwrap();
        assert_eq!((r.client.as_str(), r.ticket_etype), ("ana", Some(23)));
        let e = parse(&build(&sample(KrbType::Error))).unwrap();
        assert_eq!((e.error, e.client.as_str()), (Some(24), "ana"));
    }

    proptest! {
        #[test]
        fn never_panics(cut in 0usize..300, hits in proptest::collection::vec((0usize..300, any::<u8>()), 0..6), t in 0usize..3) {
            let k = sample([KrbType::AsReq, KrbType::AsRep, KrbType::Error][t]);
            let mut m = build(&k);
            for (i, b) in hits { if let Some(x) = m.get_mut(i) { *x = b; } }
            m.truncate(cut);
            let _ = parse(&m);
            let _ = crate::proto::x509::parse(&m);
        }
    }
}
