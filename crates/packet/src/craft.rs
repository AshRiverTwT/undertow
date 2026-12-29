//! Builds valid frames. Used by the tests and by the traffic lab.

use crate::checksum;
use crate::decode::{TcpMeta, proto};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug)]
pub struct Endpoint {
    pub mac: [u8; 6],
    pub ip: IpAddr,
    pub port: u16,
    pub ttl: u8,
}

impl Endpoint {
    pub fn v4(mac: [u8; 6], ip: [u8; 4], port: u16) -> Self {
        Self { mac, ip: IpAddr::V4(ip.into()), port, ttl: 64 }
    }
    pub fn with_port(self, port: u16) -> Self {
        Self { port, ..self }
    }
}

fn ethernet(src: &Endpoint, dst: &Endpoint, ty: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(128);
    f.extend(dst.mac);
    f.extend(src.mac);
    f.extend(ty.to_be_bytes());
    f
}

/// Wraps a transport segment, whose checksum field is zero and lies at `sum_at`.
pub fn ip(src: &Endpoint, dst: &Endpoint, pr: u8, mut seg: Vec<u8>, sum_at: Option<usize>) -> Vec<u8> {
    if let Some(p) = sum_at {
        let c = match checksum::transport(src.ip, dst.ip, pr, &seg) {
            0 if pr == proto::UDP => 0xffff,
            c => c,
        };
        seg[p..p + 2].copy_from_slice(&c.to_be_bytes());
    }
    match (src.ip, dst.ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mut f = ethernet(src, dst, 0x0800);
            let len = u16::try_from(20 + seg.len()).expect("datagram too long");
            let mut h = [0u8; 20];
            h[0] = 0x45;
            h[2..4].copy_from_slice(&len.to_be_bytes());
            h[6] = 0x40;
            h[8] = src.ttl;
            h[9] = pr;
            h[12..16].copy_from_slice(&a.octets());
            h[16..20].copy_from_slice(&b.octets());
            let c = checksum::ip(&h);
            h[10..12].copy_from_slice(&c.to_be_bytes());
            f.extend(h);
            f.extend(seg);
            f
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mut f = ethernet(src, dst, 0x86dd);
            f.extend([0x60, 0, 0, 0]);
            f.extend(u16::try_from(seg.len()).expect("datagram too long").to_be_bytes());
            f.extend([pr, src.ttl]);
            f.extend(a.octets());
            f.extend(b.octets());
            f.extend(seg);
            f
        }
        _ => panic!("endpoints use different IP versions"),
    }
}

pub fn tcp(src: &Endpoint, dst: &Endpoint, t: TcpMeta, payload: &[u8]) -> Vec<u8> {
    let mut s = Vec::with_capacity(20 + payload.len());
    s.extend(src.port.to_be_bytes());
    s.extend(dst.port.to_be_bytes());
    s.extend(t.seq.to_be_bytes());
    s.extend(t.ack.to_be_bytes());
    s.extend([0x50, t.flags]);
    s.extend(t.window.to_be_bytes());
    s.extend([0; 4]);
    s.extend(payload);
    ip(src, dst, proto::TCP, s, Some(16))
}

pub fn udp(src: &Endpoint, dst: &Endpoint, payload: &[u8]) -> Vec<u8> {
    let mut s = Vec::with_capacity(8 + payload.len());
    s.extend(src.port.to_be_bytes());
    s.extend(dst.port.to_be_bytes());
    s.extend(u16::try_from(8 + payload.len()).expect("datagram too long").to_be_bytes());
    s.extend([0; 2]);
    s.extend(payload);
    ip(src, dst, proto::UDP, s, Some(6))
}

pub fn icmp_echo(src: &Endpoint, dst: &Endpoint, request: bool, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut s = vec![if request { 8 } else { 0 }, 0, 0, 0];
    s.extend(id.to_be_bytes());
    s.extend(seq.to_be_bytes());
    s.extend(data);
    let c = checksum::ip(&s);
    s[2..4].copy_from_slice(&c.to_be_bytes());
    ip(src, dst, proto::ICMP, s, None)
}

/// An ARP packet claiming that `sender` has its MAC address.
pub fn arp(op: u16, sender: &Endpoint, target: &Endpoint) -> Vec<u8> {
    let (IpAddr::V4(a), IpAddr::V4(b)) = (sender.ip, target.ip) else { panic!("ARP is IPv4 only") };
    let to = Endpoint { mac: if op == 1 { [0xff; 6] } else { target.mac }, ..*target };
    let mut f = ethernet(sender, &to, 0x0806);
    f.extend([0, 1, 8, 0, 6, 4]);
    f.extend(op.to_be_bytes());
    f.extend(sender.mac);
    f.extend(a.octets());
    f.extend(if op == 1 { [0; 6] } else { target.mac });
    f.extend(b.octets());
    f
}

/// Inserts an 802.1Q tag.
pub fn vlan(frame: &[u8], id: u16) -> Vec<u8> {
    let mut f = frame[..12].to_vec();
    f.extend([0x81, 0]);
    f.extend(id.to_be_bytes());
    f.extend(&frame[12..]);
    f
}

/// Splits an untagged IPv4 frame into fragments of `size` bytes (rounded down to a multiple of 8).
pub fn fragment_v4(frame: &[u8], id: u16, size: usize) -> Vec<Vec<u8>> {
    let size = (size & !7).max(8);
    let data = &frame[34..];
    let n = data.len().div_ceil(size);
    data.chunks(size)
        .enumerate()
        .map(|(i, d)| {
            let mut f = frame[..34].to_vec();
            f[16..18].copy_from_slice(&((20 + d.len()) as u16).to_be_bytes());
            f[18..20].copy_from_slice(&id.to_be_bytes());
            let off = (i * size / 8) as u16 | if i + 1 < n { 0x2000 } else { 0 };
            f[20..22].copy_from_slice(&off.to_be_bytes());
            f[24..26].copy_from_slice(&[0, 0]);
            let c = checksum::ip(&f[14..34]);
            f[24..26].copy_from_slice(&c.to_be_bytes());
            f.extend(d);
            f
        })
        .collect()
}
