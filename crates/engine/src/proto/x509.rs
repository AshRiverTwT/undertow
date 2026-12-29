use super::asn1::{Der, SEQUENCE, Tlv};
use crate::event::{Cert, clean, hex};
use sha2::{Digest, Sha256};
use undertow_packet::Ts;
use undertow_packet::ts::SEC;

fn name(t: Tlv) -> String {
    let mut parts = Vec::new();
    let mut rdns = t.inner();
    while let Some(set) = rdns.next() {
        let Some(mut attr) = set.inner().next().map(|a| a.inner()) else { continue };
        let Some((oid, v)) = attr.next().zip(attr.next()) else { continue };
        let key = match oid.body {
            [0x55, 4, 3] => "CN",
            [0x55, 4, 6] => "C",
            [0x55, 4, 7] => "L",
            [0x55, 4, 8] => "ST",
            [0x55, 4, 10] => "O",
            [0x55, 4, 11] => "OU",
            [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 1] => "emailAddress",
            _ => continue,
        };
        parts.push(format!("{key}={}", clean(v.body, 128)));
    }
    parts.join(", ")
}

fn time(t: Tlv) -> Option<Ts> {
    let s = std::str::from_utf8(t.body).ok().filter(|s| s.is_ascii())?;
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, at) = match t.tag {
        // UTCTime has two year digits and pivots at 1950.
        0x17 => (num(0..2).map(|y| if y < 50 { 2000 + y } else { 1900 + y })?, 2),
        0x18 => (num(0..4)?, 4),
        _ => return None,
    };
    let f = |i: usize| num(at + i * 2..at + i * 2 + 2);
    let (mo, d, h, mi, se) = (f(0)?, f(1)?, f(2)?, f(3)?, f(4).unwrap_or(0));
    // Days from civil, after Howard Hinnant.
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2.rem_euclid(400);
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    let secs = days * 86_400 + h * 3600 + mi * 60 + se;
    // Certificates may be valid for longer than nanoseconds can count.
    Some(Ts(u64::try_from(secs).unwrap_or(0).saturating_mul(SEC)))
}

pub fn parse(der: &[u8]) -> Option<Cert> {
    let mut tbs = Der::new(der).expect(SEQUENCE)?.inner().expect(SEQUENCE)?.inner();
    tbs.optional(0xa0);
    let serial = tbs.next()?;
    tbs.next()?;
    let issuer = tbs.expect(SEQUENCE)?;
    let mut validity = tbs.expect(SEQUENCE)?.inner();
    let (nb, na) = (time(validity.next()?)?, time(validity.next()?)?);
    let subject = tbs.expect(SEQUENCE)?;
    tbs.next()?;
    let mut sans = Vec::new();
    while let Some(t) = tbs.next() {
        if t.tag != 0xa3 {
            continue;
        }
        let mut exts = t.inner().expect(SEQUENCE)?.inner();
        while let Some(e) = exts.next() {
            let mut e = e.inner();
            let Some(oid) = e.next() else { continue };
            e.optional(0x01);
            if oid.body != [0x55, 0x1d, 0x11] {
                continue;
            }
            let Some(mut names) = e.next().and_then(|v| v.inner().next()).map(|s| s.inner()) else {
                continue;
            };
            while let Some(n) = names.next() {
                if n.tag == 0x82 && sans.len() < 32 {
                    sans.push(clean(n.body, 255).to_ascii_lowercase());
                }
            }
        }
    }
    Some(Cert {
        subject: name(subject),
        issuer: name(issuer),
        serial: hex(&serial.body[..serial.body.len().min(24)]),
        not_before: nb,
        not_after: na,
        sans,
        self_signed: issuer.body == subject.body,
        sha256: hex(&Sha256::digest(der)),
    })
}
