//! Each stream parser on its own, fed both directions in pieces.
#![no_main]
use libfuzzer_sys::fuzz_target;
use undertow_engine::event::Dir;
use undertow_engine::proto::{dns, http, krb, quic, rpc, smb, ssh, tls, x509};

fuzz_target!(|data: &[u8]| {
    let Some((&which, rest)) = data.split_first() else { return };
    // The rest comes in pieces: a byte that says the direction and length, then the bytes.
    let mut pieces = Vec::new();
    let mut r = rest;
    while let Some((&h, tail)) = r.split_first() {
        let n = usize::from(h & 0x7f).min(tail.len());
        let dir = if h & 0x80 == 0 { Dir::ToServer } else { Dir::ToClient };
        pieces.push((dir, &tail[..n]));
        r = &tail[n..];
    }
    match which % 9 {
        0 => {
            let mut p = http::Parser::new([4096, 4096]);
            let mut out = Vec::new();
            for (d, b) in &pieces {
                if p.data(*d, b, &mut out).is_none() {
                    break;
                }
            }
        }
        1 => {
            let mut p = tls::Parser::default();
            for (d, b) in &pieces {
                if p.data(*d, b).is_none() {
                    break;
                }
            }
        }
        2 => {
            let mut p = smb::Parser::default();
            let mut out = smb::Found::default();
            for (d, b) in &pieces {
                if p.data(*d, b, &mut out).is_none() {
                    break;
                }
            }
            p.finish(&mut out);
        }
        3 => {
            let mut p = ssh::Parser::default();
            for (d, b) in &pieces {
                if p.data(*d, b).is_none() {
                    break;
                }
            }
        }
        4 => {
            let mut p = rpc::Parser::default();
            let mut out = rpc::Found::default();
            for (_, b) in &pieces {
                if p.stream(b, &mut out).is_none() {
                    break;
                }
            }
        }
        5 => {
            let _ = dns::parse(rest);
        }
        6 => {
            let _ = krb::parse(rest);
        }
        7 => {
            let _ = x509::parse(rest);
        }
        _ => {
            let mut p = quic::Parser::default();
            for (_, b) in &pieces {
                if !matches!(p.client_datagram(b), quic::Progress::More) {
                    break;
                }
            }
        }
    }
});
