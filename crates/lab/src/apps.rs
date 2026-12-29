//! What applications say: requests, handshakes and logons, encoded with the engine's own
//! builders where it has them.

use crate::rng::Rng;
use undertow_engine::event::{Kerberos, KrbType};
use undertow_engine::proto::asn1::{SEQUENCE, tlv};
use undertow_engine::proto::tls::{self, ClientHello};
use undertow_engine::proto::{dns, krb};
use undertow_packet::Ts;
use undertow_packet::ts::SEC;

pub fn http_request(method: &str, host: &str, path: &str, agent: &str, body: &[u8]) -> Vec<u8> {
    let mut m = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\nAccept: */*\r\nAccept-Encoding: identity\r\n"
    );
    if !body.is_empty() {
        m += &format!("Content-Type: application/octet-stream\r\nContent-Length: {}\r\n", body.len());
    }
    m += "Connection: keep-alive\r\n\r\n";
    let mut b = m.into_bytes();
    b.extend(body);
    b
}

pub fn http_response(status: u16, ctype: &str, body: &[u8]) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        301 => "Moved Permanently",
        304 => "Not Modified",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Unknown",
    };
    let mut b = format!(
        "HTTP/1.1 {status} {reason}\r\nServer: nginx\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    b.extend(body);
    b
}

/// A page of text that looks like HTML.
pub fn html(r: &mut Rng, size: usize) -> Vec<u8> {
    const WORDS: [&str; 12] = [
        "<div class=\"row\">",
        "<p>",
        "</p>",
        "news",
        "the",
        "report",
        "quarter",
        "<a href=\"/x\">",
        "</a>",
        "and",
        "</div>",
        "team",
    ];
    let mut b = b"<!doctype html><html><head><title>Page</title></head><body>".to_vec();
    while b.len() < size {
        b.extend(r.pick(&WORDS).as_bytes());
        b.push(b' ');
    }
    b.extend(b"</body></html>");
    b
}

/// The start of a Windows program.
pub fn windows_program(r: &mut Rng, size: usize) -> Vec<u8> {
    let mut b = vec![0u8; size.max(512)];
    r.fill(&mut b[64..]);
    b[..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    b[0x4e..0x4e + 39].copy_from_slice(b"This program cannot be run in DOS mode.");
    b
}

#[derive(Clone, Copy)]
pub enum Browser {
    Chrome,
    Firefox,
    /// A script or implant with a library's defaults.
    Library,
}

pub fn client_hello(r: &mut Rng, kind: Browser, sni: Option<&str>) -> Vec<u8> {
    let grease = 0x0a0a + 0x1010 * (r.below(16) as u16);
    let mut h = match kind {
        Browser::Chrome => ClientHello {
            version: 0x0303,
            ciphers: vec![
                grease, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: vec![grease, 0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 17513, 0x1a1a],
            groups: vec![grease, 0x11ec, 29, 23, 24],
            point_formats: vec![0],
            sigalgs: vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601],
            versions: vec![grease, 0x0304, 0x0303],
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            sni: None,
        },
        Browser::Firefox => ClientHello {
            version: 0x0303,
            ciphers: vec![
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
                0xc013, 0xc014, 0x9c, 0x9d, 0x2f, 0x35,
            ],
            extensions: vec![0, 23, 65281, 10, 11, 35, 16, 5, 34, 51, 43, 13, 45, 28],
            groups: vec![29, 23, 24, 25, 256, 257],
            point_formats: vec![0],
            sigalgs: vec![
                0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
            ],
            versions: vec![0x0304, 0x0303],
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            sni: None,
        },
        Browser::Library => ClientHello {
            version: 0x0303,
            ciphers: vec![
                0xc02f, 0xc030, 0xc02b, 0xc02c, 0xc013, 0xc009, 0xc014, 0xc00a, 0x9c, 0x9d, 0x2f, 0x35,
                0xc012, 0x0a,
            ],
            extensions: vec![0, 5, 10, 11, 13, 65281],
            groups: vec![29, 23, 24, 25],
            point_formats: vec![0],
            sigalgs: vec![0x0804, 0x0403, 0x0805, 0x0503, 0x0806, 0x0603, 0x0401, 0x0501, 0x0601],
            versions: vec![],
            alpn: vec![],
            sni: None,
        },
    };
    match sni {
        Some(n) => h.sni = Some(n.as_bytes().to_vec()),
        None => h.extensions.retain(|e| *e != 0),
    }
    let mut random = [0; 32];
    r.fill(&mut random);
    tls::record(22, &tls::build_client_hello(&h, random))
}

fn name(cn: &str, org: &str) -> Vec<u8> {
    let rdn =
        |oid: &[u8], v: &str| tlv(0x31, &tlv(SEQUENCE, &[tlv(6, oid), tlv(0x0c, v.as_bytes())].concat()));
    let mut n = Vec::new();
    if !org.is_empty() {
        n.extend(rdn(&[0x55, 4, 10], org));
    }
    n.extend(rdn(&[0x55, 4, 3], cn));
    tlv(SEQUENCE, &n)
}

fn utc(t: Ts) -> Vec<u8> {
    let secs = (t.0 / SEC) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil from days, after Howard Hinnant.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let s = format!("{:02}{m:02}{d:02}{:02}{:02}{:02}Z", y % 100, rem / 3600, rem / 60 % 60, rem % 60);
    tlv(0x17, s.as_bytes())
}

pub struct CertSpec<'a> {
    pub subject: &'a str,
    pub org: &'a str,
    /// Empty for a certificate that signs itself.
    pub issuer: &'a str,
    pub names: &'a [&'a str],
    pub not_before: Ts,
    pub not_after: Ts,
}

pub fn certificate(r: &mut Rng, c: &CertSpec) -> Vec<u8> {
    let alg = tlv(SEQUENCE, &[tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11]), vec![5, 0]].concat());
    let issuer =
        if c.issuer.is_empty() { name(c.subject, c.org) } else { name(c.issuer, "Example Trust Services") };
    let key = tlv(SEQUENCE, &[alg.clone(), tlv(3, &[[0].as_slice(), &r.bytes(140)].concat())].concat());
    let mut tbs = tlv(0xa0, &tlv(2, &[2]));
    tbs.extend(tlv(2, &[[0x01].as_slice(), &r.bytes(15)].concat()));
    tbs.extend(&alg);
    tbs.extend(issuer);
    tbs.extend(tlv(SEQUENCE, &[utc(c.not_before), utc(c.not_after)].concat()));
    tbs.extend(name(c.subject, c.org));
    tbs.extend(key);
    if !c.names.is_empty() {
        let sans: Vec<u8> = c.names.iter().flat_map(|n| tlv(0x82, n.as_bytes())).collect();
        let ext = tlv(SEQUENCE, &[tlv(6, &[0x55, 0x1d, 0x11]), tlv(4, &tlv(SEQUENCE, &sans))].concat());
        tbs.extend(tlv(0xa3, &tlv(SEQUENCE, &ext)));
    }
    let tbs = tlv(SEQUENCE, &tbs);
    tlv(SEQUENCE, &[tbs, alg, tlv(3, &[[0].as_slice(), &r.bytes(128)].concat())].concat())
}

/// ServerHello, Certificate and ServerHelloDone, as TLS 1.2 servers send them.
pub fn server_flight(r: &mut Rng, cert: &[u8], cipher: u16) -> Vec<u8> {
    let mut hello = vec![3, 3];
    hello.extend(r.bytes(32));
    hello.push(32);
    hello.extend(r.bytes(32));
    hello.extend(cipher.to_be_bytes());
    hello.push(0);
    let exts: Vec<u8> =
        [0xff01u16.to_be_bytes().as_slice(), &[0, 1, 0], &11u16.to_be_bytes(), &[0, 2, 1, 0]].concat();
    hello.extend((exts.len() as u16).to_be_bytes());
    hello.extend(exts);
    let u24 = |n: usize| (n as u32).to_be_bytes()[1..].to_vec();
    let chain = [u24(cert.len()), cert.to_vec()].concat();
    let certs = [u24(chain.len()), chain].concat();
    // ECDHE: a named curve, the server's public key, and its signature.
    let mut kx = vec![3, 0, 29, 32];
    kx.extend(r.bytes(32));
    kx.extend([8, 4, 1, 0]);
    kx.extend(r.bytes(256));
    let hs =
        [tls::message(2, &hello), tls::message(11, &certs), tls::message(12, &kx), tls::message(14, &[])]
            .concat();
    tls::record(22, &hs)
}

/// The client's key exchange and its switch to encryption.
pub fn tls_finish(r: &mut Rng) -> Vec<u8> {
    let mut b = tls::record(22, &tls::message(16, &[[32].as_slice(), &r.bytes(32)].concat()));
    b.extend(tls_switch(r));
    b
}

/// The switch to encryption, and the first encrypted handshake message.
pub fn tls_switch(r: &mut Rng) -> Vec<u8> {
    let mut b = tls::record(20, &[1]);
    b.extend(tls::record(22, &r.bytes(40)));
    b
}

/// Encrypted application data of about `n` bytes.
pub fn tls_data(r: &mut Rng, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 64);
    let mut left = n.max(1);
    while left > 0 {
        let k = left.min(16_384);
        out.extend(tls::record(23, &r.bytes(k + 24)));
        left -= k;
    }
    out
}

pub fn ssh_banner(software: &str) -> Vec<u8> {
    format!("SSH-2.0-{software}\r\n").into_bytes()
}

pub fn ssh_kexinit(r: &mut Rng, server: bool) -> Vec<u8> {
    let lists: [&str; 10] = [
        "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group14-sha256",
        if server {
            "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519"
        } else {
            "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512"
        },
        "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com",
        "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com",
        "umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-256",
        "umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-256",
        "none,zlib@openssh.com",
        "none,zlib@openssh.com",
        "",
        "",
    ];
    let mut p = vec![20];
    p.extend(r.bytes(16));
    for l in lists {
        p.extend((l.len() as u32).to_be_bytes());
        p.extend(l.as_bytes());
    }
    p.extend([0, 0, 0, 0, 0]);
    let pad = 8 - (p.len() + 5) % 8 + 4;
    let mut m = ((p.len() + pad + 1) as u32).to_be_bytes().to_vec();
    m.push(pad as u8);
    m.extend(p);
    m.extend(vec![0; pad]);
    m
}

pub fn dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    dns::build(id, name, qtype, 0, None)
}

pub fn dns_answer(id: u16, name: &str, qtype: u16, rcode: u8, answers: &[(u16, Vec<u8>)]) -> Vec<u8> {
    dns::build(id, name, qtype, rcode, Some(answers))
}

pub fn kerberos(msg: KrbType, realm: &str, client: &str, service: &str) -> Kerberos {
    Kerberos {
        msg,
        realm: realm.into(),
        client: client.into(),
        service: service.into(),
        etypes: vec![18, 17, 23, 24, -135],
        ticket_etype: None,
        preauth: false,
        error: None,
    }
}

/// A Kerberos message framed for TCP.
pub fn krb_tcp(k: &Kerberos) -> Vec<u8> {
    let m = krb::build(k);
    [(m.len() as u32).to_be_bytes().to_vec(), m].concat()
}
