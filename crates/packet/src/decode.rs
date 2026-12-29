//! Link, network and transport header decoding.
//!
//! The output is `Copy` and refers to the frame by offset rather than by reference, so a batch of
//! frames can be decoded on one thread and handed to another without copying payloads.

use crate::checksum;
use crate::cursor::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub mod proto {
    pub const ICMP: u8 = 1;
    pub const IPIP: u8 = 4;
    pub const TCP: u8 = 6;
    pub const UDP: u8 = 17;
    pub const IPV6: u8 = 41;
    pub const GRE: u8 = 47;
    pub const ICMP6: u8 = 58;
    pub const SCTP: u8 = 132;
}

pub mod flags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
}

/// Capture link types (the `LINKTYPE_` registry).
pub mod link {
    pub const NULL: u32 = 0;
    pub const ETHERNET: u32 = 1;
    pub const PPP: u32 = 9;
    pub const RAW: u32 = 101;
    pub const LOOP: u32 = 108;
    pub const LINUX_SLL: u32 = 113;
    pub const IPV4: u32 = 228;
    pub const IPV6: u32 = 229;
    pub const LINUX_SLL2: u32 = 276;
    pub const C_HDLC: u32 = 104;
}

/// How many headers of tunnelling to follow before giving up. Stops a crafted packet of nested
/// GRE headers from costing more than an ordinary one.
const MAX_ENCAP: u8 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpMeta {
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L4 {
    Tcp(TcpMeta),
    Udp,
    Icmp { ty: u8, code: u8 },
    Other,
}

/// A decoded IP packet. `payload` is the transport payload, as offsets into the frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    pub ttl: u8,
    pub ip_id: u16,
    pub ip_len: u32,
    pub vlan: u16,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub l4: L4,
    pub payload: (u32, u32),
    /// The IPv4 header checksum is wrong, or the transport checksum is and we hold all it covers.
    pub bad_checksum: bool,
    /// The capture's snap length cut this packet short.
    pub truncated: bool,
    /// How many tunnel headers were removed to get here.
    pub encap: u8,
    /// The transport header is broken. The packet is still good for rules on the IP layer.
    pub l4_malformed: bool,
}

impl Meta {
    pub fn payload<'a>(&self, frame: &'a [u8]) -> &'a [u8] {
        frame.get(self.payload.0 as usize..self.payload.1 as usize).unwrap_or(&[])
    }
    pub fn tcp(&self) -> Option<&TcpMeta> {
        match &self.l4 {
            L4::Tcp(t) => Some(t),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpMeta {
    pub op: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: Ipv4Addr,
    pub target_mac: [u8; 6],
    pub target_ip: Ipv4Addr,
    pub vlan: u16,
}

/// One fragment of an IP datagram; `data` is offsets into the frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragMeta {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub id: u32,
    pub offset: u32,
    pub more: bool,
    pub ttl: u8,
    pub vlan: u16,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub data: (u32, u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Malformed {
    Link,
    Ipv4Header,
    Ipv4Checksum,
    Ipv6Header,
    TcpHeader,
    UdpHeader,
    IcmpHeader,
    Arp,
    TooManyLayers,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decoded {
    Ip(Meta),
    Fragment(FragMeta),
    Arp(ArpMeta),
    /// Well-formed, but not something Undertow looks at (STP, LLDP, ...).
    Ignored,
    Malformed(Malformed),
}

#[derive(Clone, Copy, Default)]
struct Ctx {
    vlan: u16,
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    encap: u8,
    layers: u8,
}

type Res = Result<Decoded, Malformed>;

pub fn decode(linktype: u32, frame: &[u8]) -> Decoded {
    let c = Cursor::new(frame);
    let r = match linktype {
        link::ETHERNET => ethernet(frame, 0, Ctx::default()),
        link::RAW | link::IPV4 | link::IPV6 | 12 | 14 => ip_any(frame, 0, Ctx::default()),
        link::NULL | link::LOOP => ip_any(frame, 4, Ctx::default()),
        link::LINUX_SLL => sll(frame, c),
        link::LINUX_SLL2 => sll2(frame, c),
        link::C_HDLC => match Cursor::new(frame).u32() {
            Some(h) => ethertype(frame, 4, h as u16, Ctx::default()),
            None => Err(Malformed::Link),
        },
        link::PPP => ppp(frame, if frame.starts_with(&[0xff, 0x03]) { 2 } else { 0 }, Ctx::default()),
        _ => Ok(Decoded::Ignored),
    };
    r.unwrap_or_else(Decoded::Malformed)
}

/// Decodes a reassembled datagram, whose transport header starts at `at`.
pub(crate) fn decode_reassembled(frame: &[u8], f: &FragMeta) -> Decoded {
    let ctx = Ctx { vlan: f.vlan, src_mac: f.src_mac, dst_mac: f.dst_mac, encap: 0, layers: 0 };
    let ip = IpInfo {
        src: f.src,
        dst: f.dst,
        ttl: f.ttl,
        id: f.id as u16,
        len: frame.len() as u32,
        truncated: false,
    };
    transport(frame, 0, frame.len(), f.proto, ip, ctx).unwrap_or_else(Decoded::Malformed)
}

fn at(frame: &[u8], off: usize) -> Cursor<'_> {
    Cursor::new(frame.get(off..).unwrap_or(&[]))
}

fn sll(frame: &[u8], mut c: Cursor) -> Res {
    let mut parse = || {
        c.skip(4)?;
        let _alen = c.u16()?;
        let mac: [u8; 6] = c.array()?;
        c.skip(2)?;
        Some((mac, c.u16()?))
    };
    let (src_mac, ty) = parse().ok_or(Malformed::Link)?;
    ethertype(frame, 16, ty, Ctx { src_mac, ..Ctx::default() })
}

fn sll2(frame: &[u8], mut c: Cursor) -> Res {
    let mut parse = || {
        let ty = c.u16()?;
        c.skip(10)?;
        Some((ty, c.array::<6>()?))
    };
    let (ty, src_mac) = parse().ok_or(Malformed::Link)?;
    ethertype(frame, 20, ty, Ctx { src_mac, ..Ctx::default() })
}

fn ppp(frame: &[u8], off: usize, ctx: Ctx) -> Res {
    match at(frame, off).u16().ok_or(Malformed::Link)? {
        0x0021 => ipv4(frame, off + 2, ctx),
        0x0057 => ipv6(frame, off + 2, ctx),
        _ => Ok(Decoded::Ignored),
    }
}

fn ethernet(frame: &[u8], off: usize, mut ctx: Ctx) -> Res {
    let mut c = at(frame, off);
    let mut parse = || Some((c.array()?, c.array()?, c.u16()?));
    let (dst, src, ty) = parse().ok_or(Malformed::Link)?;
    ctx.dst_mac = dst;
    ctx.src_mac = src;
    ethertype(frame, off + 14, ty, ctx)
}

fn ethertype(frame: &[u8], off: usize, ty: u16, mut ctx: Ctx) -> Res {
    ctx.layers += 1;
    if ctx.layers > MAX_ENCAP {
        return Err(Malformed::TooManyLayers);
    }
    match ty {
        0x0800 => ipv4(frame, off, ctx),
        0x86dd => ipv6(frame, off, ctx),
        0x0806 => arp(at(frame, off), ctx.vlan),
        // 802.1Q, 802.1ad and the pre-standard QinQ type.
        0x8100 | 0x88a8 | 0x9100 => {
            let mut c = at(frame, off);
            let (tci, inner) = c.u16().zip(c.u16()).ok_or(Malformed::Link)?;
            if ctx.vlan == 0 {
                ctx.vlan = tci & 0x0fff;
            }
            ethertype(frame, off + 4, inner, ctx)
        }
        // PPPoE session: six bytes of header, then a PPP protocol number.
        0x8864 => ppp(frame, off + 6, ctx),
        // MPLS: skip labels until the bottom-of-stack bit.
        0x8847 | 0x8848 => {
            let mut c = at(frame, off);
            for _ in 0..MAX_ENCAP {
                let label = c.u32().ok_or(Malformed::Link)?;
                if label & 0x100 != 0 {
                    return ip_any(frame, off + c.pos(), ctx);
                }
            }
            Err(Malformed::TooManyLayers)
        }
        // Transparent Ethernet bridging, as used inside GRE and GENEVE.
        0x6558 => ethernet(frame, off, ctx),
        // Network Service Header (RFC 8300): the length counts four-byte words.
        0x894f => {
            let mut c = at(frame, off);
            let (b, _md, next) =
                c.u16().zip(c.u8()).zip(c.u8()).map(|((a, b), c)| (a, b, c)).ok_or(Malformed::Link)?;
            let len = usize::from(b & 0x3f) * 4;
            if b >> 14 != 0 || len < 8 {
                return Err(Malformed::Link);
            }
            match next {
                1 => ipv4(frame, off + len, ctx),
                2 => ipv6(frame, off + len, ctx),
                3 => ethernet(frame, off + len, ctx),
                5 => ethertype(frame, off + len, 0x8847, ctx),
                _ => Ok(Decoded::Ignored),
            }
        }
        _ => Ok(Decoded::Ignored),
    }
}

fn arp(mut c: Cursor, vlan: u16) -> Res {
    let mut parse = || {
        let (hw, pr, hl, pl) = (c.u16()?, c.u16()?, c.u8()?, c.u8()?);
        if (hw, pr, hl, pl) != (1, 0x0800, 6, 4) {
            return Some(None);
        }
        Some(Some(ArpMeta {
            op: c.u16()?,
            sender_mac: c.array()?,
            sender_ip: Ipv4Addr::from(c.array::<4>()?),
            target_mac: c.array()?,
            target_ip: Ipv4Addr::from(c.array::<4>()?),
            vlan,
        }))
    };
    match parse() {
        Some(Some(a)) => Ok(Decoded::Arp(a)),
        Some(None) => Ok(Decoded::Ignored),
        None => Err(Malformed::Arp),
    }
}

fn ip_any(frame: &[u8], off: usize, ctx: Ctx) -> Res {
    match frame.get(off).map(|b| b >> 4) {
        Some(4) => ipv4(frame, off, ctx),
        Some(6) => ipv6(frame, off, ctx),
        Some(_) => Ok(Decoded::Ignored),
        None => Err(Malformed::Link),
    }
}

#[derive(Clone, Copy)]
struct IpInfo {
    src: IpAddr,
    dst: IpAddr,
    ttl: u8,
    id: u16,
    len: u32,
    truncated: bool,
}

fn ipv4(frame: &[u8], off: usize, ctx: Ctx) -> Res {
    let mut c = at(frame, off);
    let mut parse = || {
        let vihl = c.u8()?;
        c.skip(1)?;
        let total = c.u16()?;
        let id = c.u16()?;
        let frag = c.u16()?;
        let ttl = c.u8()?;
        let proto = c.u8()?;
        c.skip(2)?;
        Some((vihl, total, id, frag, ttl, proto, c.array::<4>()?, c.array::<4>()?))
    };
    let (vihl, total, id, frag, ttl, proto, src, dst) = parse().ok_or(Malformed::Ipv4Header)?;
    let hlen = usize::from(vihl & 0x0f) * 4;
    // A zero total length means the sender left segmentation to the network card.
    let total = if total == 0 { frame.len() - off } else { total as usize };
    if vihl >> 4 != 4 || hlen < 20 || total < hlen || frame.len() < off + hlen {
        return Err(Malformed::Ipv4Header);
    }
    // Zero means that the network card was left to fill it in.
    let bad_header = checksum::ip(&frame[off..off + hlen]) != 0 && frame[off + 10..off + 12] != [0, 0];
    let start = off + hlen;
    // Ethernet pads short frames, so the IP length wins over the frame length.
    let end = (off + total).min(frame.len());
    let truncated = off + total > frame.len();
    let (src, dst) = (IpAddr::V4(src.into()), IpAddr::V4(dst.into()));
    let more = frag & 0x2000 != 0;
    let offset = u32::from(frag & 0x1fff) * 8;
    if more || offset != 0 {
        if bad_header {
            return Err(Malformed::Ipv4Checksum);
        }
        return Ok(Decoded::Fragment(FragMeta {
            src,
            dst,
            proto,
            id: u32::from(id),
            offset,
            more,
            ttl,
            vlan: ctx.vlan,
            src_mac: ctx.src_mac,
            dst_mac: ctx.dst_mac,
            data: (start as u32, end as u32),
        }));
    }
    let mut d =
        transport(frame, start, end, proto, IpInfo { src, dst, ttl, id, len: total as u32, truncated }, ctx);
    if let Ok(Decoded::Ip(m)) = &mut d {
        m.bad_checksum |= bad_header;
    }
    d
}

fn ipv6(frame: &[u8], off: usize, ctx: Ctx) -> Res {
    let mut c = at(frame, off);
    let mut parse = || {
        let ver = c.u32()? >> 28;
        let plen = c.u16()? as usize;
        let next = c.u8()?;
        let hop = c.u8()?;
        Some((ver, plen, next, hop, c.array::<16>()?, c.array::<16>()?))
    };
    let (ver, plen, mut next, ttl, src, dst) = parse().ok_or(Malformed::Ipv6Header)?;
    if ver != 6 {
        return Err(Malformed::Ipv6Header);
    }
    let plen = if plen == 0 { frame.len() - off - 40 } else { plen };
    let end = (off + 40 + plen).min(frame.len());
    let truncated = off + 40 + plen > frame.len();
    let (src, dst) = (IpAddr::V6(Ipv6Addr::from(src)), IpAddr::V6(Ipv6Addr::from(dst)));
    let mut p = off + 40;
    for _ in 0..MAX_ENCAP {
        match next {
            // Hop-by-hop, routing, destination options, mobility.
            0 | 43 | 60 | 135 => {
                let mut e = at(&frame[..end], p);
                let (n, l) = e.u8().zip(e.u8()).ok_or(Malformed::Ipv6Header)?;
                next = n;
                p += (l as usize + 1) * 8;
            }
            // Authentication header counts in 32-bit words.
            51 => {
                let mut e = at(&frame[..end], p);
                let (n, l) = e.u8().zip(e.u8()).ok_or(Malformed::Ipv6Header)?;
                next = n;
                p += (l as usize + 2) * 4;
            }
            44 => {
                let mut e = at(&frame[..end], p);
                let mut f = || {
                    let n = e.u8()?;
                    e.skip(1)?;
                    Some((n, e.u16()?, e.u32()?))
                };
                let (n, off_m, id) = f().ok_or(Malformed::Ipv6Header)?;
                p += 8;
                next = n;
                // An "atomic" fragment (offset 0, no more fragments) is a whole packet.
                if off_m & 0xfff9 != 0 {
                    return Ok(Decoded::Fragment(FragMeta {
                        src,
                        dst,
                        proto: next,
                        id,
                        offset: u32::from(off_m & 0xfff8),
                        more: off_m & 1 != 0,
                        ttl,
                        vlan: ctx.vlan,
                        src_mac: ctx.src_mac,
                        dst_mac: ctx.dst_mac,
                        data: (p as u32, end as u32),
                    }));
                }
            }
            _ => {
                if p > end {
                    return Err(Malformed::Ipv6Header);
                }
                let ip = IpInfo { src, dst, ttl, id: 0, len: (40 + plen) as u32, truncated };
                return transport(frame, p, end, next, ip, ctx);
            }
        }
    }
    Err(Malformed::TooManyLayers)
}

fn transport(frame: &[u8], start: usize, end: usize, pr: u8, ip: IpInfo, mut ctx: Ctx) -> Res {
    ctx.layers += 1;
    if ctx.layers > MAX_ENCAP {
        return Err(Malformed::TooManyLayers);
    }
    let seg = frame.get(start..end).unwrap_or(&[]);
    let mut c = Cursor::new(seg);
    let mut m = Meta {
        src: ip.src,
        dst: ip.dst,
        proto: pr,
        sport: 0,
        dport: 0,
        ttl: ip.ttl,
        ip_id: ip.id,
        ip_len: ip.len,
        vlan: ctx.vlan,
        src_mac: ctx.src_mac,
        dst_mac: ctx.dst_mac,
        l4: L4::Other,
        payload: (start as u32, end as u32),
        bad_checksum: false,
        truncated: ip.truncated,
        encap: ctx.encap,
        l4_malformed: false,
    };
    let mut inner = ctx;
    inner.encap += 1;
    match pr {
        proto::TCP => {
            let mut parse = || {
                let (sp, dp, seq, ack) = (c.u16()?, c.u16()?, c.u32()?, c.u32()?);
                let (off, fl, window) = (c.u8()?, c.u8()?, c.u16()?);
                c.skip(4)?;
                Some((sp, dp, off, TcpMeta { seq, ack, flags: fl, window }))
            };
            let parsed = parse().filter(|p| (20..=seg.len()).contains(&(usize::from(p.2 >> 4) * 4)));
            let Some((sp, dp, off, t)) = parsed else {
                m.l4_malformed = true;
                return Ok(Decoded::Ip(m));
            };
            let hlen = usize::from(off >> 4) * 4;
            m.sport = sp;
            m.dport = dp;
            m.l4 = L4::Tcp(t);
            m.payload.0 = (start + hlen) as u32;
            m.bad_checksum = !ip.truncated && checksum::transport(ip.src, ip.dst, pr, seg) != 0;
        }
        proto::UDP => {
            let mut parse = || Some((c.u16()?, c.u16()?, c.u16()? as usize, c.u16()?));
            let parsed = parse().filter(|p| p.2 == 0 || (p.2 >= 8 && (p.2 <= seg.len() || ip.truncated)));
            let Some((sp, dp, ulen, sum)) = parsed else {
                m.l4_malformed = true;
                return Ok(Decoded::Ip(m));
            };
            let ulen = if ulen == 0 { seg.len() } else { ulen.min(seg.len()) };
            m.sport = sp;
            m.dport = dp;
            m.l4 = L4::Udp;
            m.payload = ((start + 8) as u32, (start + ulen) as u32);
            m.bad_checksum =
                sum != 0 && !ip.truncated && checksum::transport(ip.src, ip.dst, pr, &seg[..ulen]) != 0;
            // Tunnels over UDP. If the inside does not decode, report the outer packet instead,
            // so that putting junk on port 4789 hides nothing.
            let tunnel = match dp {
                4789 | 8472 => vxlan(frame, start + 8, inner),
                4790 => vxlan_gpe(frame, start + 8, inner),
                6081 => geneve(frame, start + 8, inner),
                _ => None,
            };
            if let Some(d) = tunnel {
                return Ok(d);
            }
        }
        proto::ICMP | proto::ICMP6 => {
            let (ty, code) = c.u8().zip(c.u8()).ok_or(Malformed::IcmpHeader)?;
            m.l4 = L4::Icmp { ty, code };
            // ICMP has no ports. The type and code take their place in rules and flow records.
            m.payload.0 = (start + seg.len().min(8)) as u32;
            if !ip.truncated {
                m.bad_checksum = match pr {
                    proto::ICMP => checksum::ip(seg) != 0,
                    _ => checksum::transport(ip.src, ip.dst, pr, seg) != 0,
                };
            }
        }
        proto::IPIP | proto::IPV6 => {
            if let Ok(d @ (Decoded::Ip(_) | Decoded::Fragment(_))) = ip_any(&frame[..end], start, inner) {
                return Ok(d);
            }
        }
        proto::GRE => {
            if let Some(d) = gre(&frame[..end], start, inner) {
                return Ok(d);
            }
        }
        _ => {}
    }
    Ok(Decoded::Ip(m))
}

fn useful(r: Res) -> Option<Decoded> {
    match r {
        Ok(d @ (Decoded::Ip(_) | Decoded::Fragment(_) | Decoded::Arp(_))) => Some(d),
        _ => None,
    }
}

fn vxlan(frame: &[u8], off: usize, ctx: Ctx) -> Option<Decoded> {
    let fl = at(frame, off).u8()?;
    if fl & 0x08 == 0 {
        return None;
    }
    useful(ethernet(frame, off + 8, ctx))
}

/// The generic protocol extension, which says what is inside instead of assuming Ethernet.
fn vxlan_gpe(frame: &[u8], off: usize, ctx: Ctx) -> Option<Decoded> {
    let h = frame.get(off..off + 8)?;
    if h[0] & 0x0c != 0x0c {
        return vxlan(frame, off, ctx);
    }
    match h[3] {
        1 => useful(ipv4(frame, off + 8, ctx)),
        2 => useful(ipv6(frame, off + 8, ctx)),
        3 => useful(ethernet(frame, off + 8, ctx)),
        _ => None,
    }
}

fn geneve(frame: &[u8], off: usize, ctx: Ctx) -> Option<Decoded> {
    let mut c = at(frame, off);
    let vo = c.u8()?;
    c.skip(1)?;
    let ty = c.u16()?;
    if vo >> 6 != 0 {
        return None;
    }
    useful(ethertype(frame, off + 8 + usize::from(vo & 0x3f) * 4, ty, ctx))
}

fn gre(frame: &[u8], off: usize, ctx: Ctx) -> Option<Decoded> {
    let mut c = at(frame, off);
    let fl = c.u16()?;
    let ty = c.u16()?;
    let mut h = 4;
    if fl & 0x8000 != 0 || fl & 0x4000 != 0 {
        h += 4;
    }
    if fl & 0x2000 != 0 {
        h += 4;
    }
    let seq = fl & 0x1000 != 0;
    if seq {
        h += 4;
    }
    match (fl & 7, ty) {
        // PPTP: the key is always present, and an acknowledgement number may follow.
        (1, 0x880b) => {
            if fl & 0x0080 != 0 {
                h += 4;
            }
            let p = if frame.get(off + h..off + h + 2) == Some(&[0xff, 0x03]) { 2 } else { 0 };
            useful(ppp(frame, off + h + p, ctx))
        }
        // ERSPAN type I has no header of its own; type II (sequence bit set) has eight bytes.
        (0, 0x88be) => useful(ethernet(frame, off + h + if seq { 8 } else { 0 }, ctx)),
        (0, 0x22eb) => {
            let sub = *frame.get(off + h + 11)? & 1 != 0;
            useful(ethernet(frame, off + h + if sub { 20 } else { 12 }, ctx))
        }
        (0, _) => useful(ethertype(frame, off + h, ty, ctx)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::craft::{self, Endpoint};
    use proptest::prelude::*;

    fn ep(last: u8, port: u16) -> Endpoint {
        Endpoint::v4([2, 0, 0, 0, 0, last], [10, 0, 0, last], port)
    }

    fn ip(d: Decoded) -> Meta {
        match d {
            Decoded::Ip(m) => m,
            o => panic!("expected an IP packet, got {o:?}"),
        }
    }

    #[test]
    fn tcp_round_trip() {
        let t = TcpMeta { seq: 7, ack: 9, flags: flags::ACK | flags::PSH, window: 512 };
        let f = craft::tcp(&ep(1, 1234), &ep(2, 80), t, b"hello");
        let m = ip(decode(link::ETHERNET, &f));
        assert_eq!((m.sport, m.dport, m.l4), (1234, 80, L4::Tcp(t)));
        assert_eq!(m.payload(&f), b"hello");
        assert!(!m.bad_checksum && !m.truncated);
    }

    #[test]
    fn ethernet_padding_is_not_payload() {
        let mut f = craft::udp(&ep(1, 1), &ep(2, 2), b"ab");
        f.resize(60, 0);
        assert_eq!(ip(decode(link::ETHERNET, &f)).payload(&f), b"ab");
    }

    #[test]
    fn corrupt_payload_is_flagged() {
        let mut f = craft::udp(&ep(1, 1), &ep(2, 2), b"abcd");
        *f.last_mut().unwrap() ^= 0xff;
        assert!(ip(decode(link::ETHERNET, &f)).bad_checksum);
    }

    #[test]
    fn vlan_and_vxlan_are_removed() {
        let inner = craft::udp(&ep(1, 53), &ep(2, 99), b"x");
        let tagged = craft::vlan(&inner, 42);
        assert_eq!(ip(decode(link::ETHERNET, &tagged)).vlan, 42);
        let mut body = vec![8, 0, 0, 0, 0, 0, 1, 0];
        body.extend(&inner);
        let outer = craft::udp(&ep(8, 5000), &ep(9, 4789), &body);
        let m = ip(decode(link::ETHERNET, &outer));
        assert_eq!((m.src, m.encap), (IpAddr::V4([10, 0, 0, 1].into()), 1));
    }

    #[test]
    fn junk_on_the_vxlan_port_is_still_seen() {
        let f = craft::udp(&ep(8, 5000), &ep(9, 4789), b"\x08not a tunnel");
        assert_eq!(ip(decode(link::ETHERNET, &f)).dport, 4789);
    }

    proptest! {
        #[test]
        fn never_panics(link in 0u32..300, data in proptest::collection::vec(any::<u8>(), 0..200)) {
            let _ = decode(link, &data);
        }

        /// Random bytes rarely get past the first header, so also damage valid packets.
        #[test]
        fn never_panics_on_damaged_packets(
            data in proptest::collection::vec(any::<u8>(), 0..80),
            cut in 0usize..160,
            hits in proptest::collection::vec((0usize..160, any::<u8>()), 0..6),
        ) {
            let mut body = vec![8, 0, 0, 0, 0, 0, 1, 0];
            body.extend(craft::udp(&ep(1, 53), &ep(2, 99), &data));
            let mut f = craft::udp(&ep(8, 5000), &ep(9, 4789), &body);
            for (i, b) in hits {
                if let Some(x) = f.get_mut(i) { *x = b; }
            }
            f.truncate(cut);
            if let Decoded::Ip(m) = decode(link::ETHERNET, &f) {
                prop_assert!(m.payload.0 <= m.payload.1 && m.payload.1 as usize <= f.len());
            }
        }
    }
}
