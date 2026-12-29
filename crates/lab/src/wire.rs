//! Turns conversations into packets: handshakes, segments, acknowledgements and timing.

use crate::rng::Rng;
use std::net::{IpAddr, Ipv4Addr};
use undertow_packet::Ts;
use undertow_packet::craft::{self, Endpoint};
use undertow_packet::decode::TcpMeta;
use undertow_packet::ts::SEC;

const MSS: usize = 1448;
pub const MS: u64 = SEC / 1000;
pub const US: u64 = SEC / 1_000_000;

mod flags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
}

#[derive(Clone, Debug)]
pub struct Host {
    pub name: String,
    pub ip: IpAddr,
    pub mac: [u8; 6],
    /// TTL of its packets as they reach the sensor.
    pub ttl: u8,
    /// Round trip time between the sensor and this host.
    pub rtt: u64,
}

impl Host {
    pub fn new(name: &str, ip: [u8; 4], mac: [u8; 6], ttl: u8, rtt: u64) -> Self {
        Self { name: name.into(), ip: IpAddr::V4(Ipv4Addr::from(ip)), mac, ttl, rtt }
    }
    pub fn v4(&self) -> [u8; 4] {
        match self.ip {
            IpAddr::V4(v) => v.octets(),
            IpAddr::V6(_) => [0; 4],
        }
    }
    fn at(&self, port: u16, mac: [u8; 6]) -> Endpoint {
        Endpoint { mac, ip: self.ip, port, ttl: self.ttl }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side {
    Client,
    Server,
}
pub use Side::{Client as C, Server as S};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum End {
    /// Both sides close.
    Fin,
    /// The client aborts.
    Reset,
    /// Still open when the capture ends.
    Open,
}

/// One message of a conversation, sent after `pause` of silence.
pub struct Say {
    pub side: Side,
    pub data: Vec<u8>,
    pub pause: u64,
}

pub fn say(side: Side, data: impl Into<Vec<u8>>) -> Say {
    Say { side, data: data.into(), pause: 0 }
}

pub fn after(pause: u64, side: Side, data: impl Into<Vec<u8>>) -> Say {
    Say { side, data: data.into(), pause }
}

/// The packets of a capture, in any order until `sorted`.
pub struct Capture {
    pub packets: Vec<(Ts, Vec<u8>)>,
    /// The router's MAC address: traffic to and from outside passes through it.
    pub gateway_mac: [u8; 6],
    pub home: fn(IpAddr) -> bool,
    port: u16,
    isn: Rng,
}

impl Capture {
    pub fn new(seed: u64, gateway_mac: [u8; 6], home: fn(IpAddr) -> bool) -> Self {
        Self { packets: Vec::new(), gateway_mac, home, port: 49152, isn: Rng::new(seed ^ 0x5eed) }
    }

    pub fn sorted(mut self) -> Vec<(Ts, Vec<u8>)> {
        self.packets.sort_by_key(|p| p.0);
        self.packets
    }

    pub fn ephemeral(&mut self) -> u16 {
        self.port = if self.port >= 65000 { 49152 } else { self.port + 1 };
        self.port
    }

    /// Outside hosts appear behind the router's MAC address.
    fn mac(&self, h: &Host) -> [u8; 6] {
        if (self.home)(h.ip) { h.mac } else { self.gateway_mac }
    }

    fn ends(&self, c: &Host, cport: u16, s: &Host, sport: u16) -> (Endpoint, Endpoint) {
        (c.at(cport, self.mac(c)), s.at(sport, self.mac(s)))
    }

    /// Half the round trip of a packet between the two hosts, as the sensor sees it.
    fn half(c: &Host, s: &Host) -> u64 {
        (c.rtt + s.rtt) / 2
    }

    pub fn raw(&mut self, t: Ts, frame: Vec<u8>) {
        self.packets.push((t, frame));
    }

    /// A TCP connection from a fresh port. Returns the time of its last packet.
    pub fn tcp(&mut self, t: Ts, c: &Host, s: &Host, port: u16, talk: Vec<Say>, end: End) -> Ts {
        let sport = self.ephemeral();
        self.tcp_from(t, c, sport, s, port, talk, end)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tcp_from(
        &mut self,
        t: Ts,
        c: &Host,
        cport: u16,
        s: &Host,
        port: u16,
        talk: Vec<Say>,
        end: End,
    ) -> Ts {
        let (ce, se) = self.ends(c, cport, s, port);
        let half = Self::half(c, s);
        let mut seq = [self.isn.u64() as u32, self.isn.u64() as u32];
        let mut now = t.0;
        let put =
            |now: u64, from: usize, fl: u8, seq: &[u32; 2], data: &[u8], packets: &mut Vec<(Ts, Vec<u8>)>| {
                let (a, b) = if from == 0 { (&ce, &se) } else { (&se, &ce) };
                let m = TcpMeta { seq: seq[from], ack: seq[1 - from], flags: fl, window: 64240 };
                packets.push((Ts(now), craft::tcp(a, b, m, data)));
            };
        put(now, 0, flags::SYN, &seq, &[], &mut self.packets);
        seq[0] = seq[0].wrapping_add(1);
        now += half;
        put(now, 1, flags::SYN | flags::ACK, &seq, &[], &mut self.packets);
        seq[1] = seq[1].wrapping_add(1);
        now += half;
        put(now, 0, flags::ACK, &seq, &[], &mut self.packets);
        for m in talk {
            now += m.pause + 20 * US;
            let from = usize::from(m.side == Side::Server);
            for chunk in m.data.chunks(MSS) {
                put(now, from, flags::ACK | flags::PSH, &seq, chunk, &mut self.packets);
                seq[from] = seq[from].wrapping_add(chunk.len() as u32);
                now += 12 * US;
            }
            now += half;
            put(now, 1 - from, flags::ACK, &seq, &[], &mut self.packets);
        }
        match end {
            End::Fin => {
                now += 50 * US;
                put(now, 0, flags::FIN | flags::ACK, &seq, &[], &mut self.packets);
                seq[0] = seq[0].wrapping_add(1);
                now += half;
                put(now, 1, flags::FIN | flags::ACK, &seq, &[], &mut self.packets);
                seq[1] = seq[1].wrapping_add(1);
                now += half;
                put(now, 0, flags::ACK, &seq, &[], &mut self.packets);
            }
            End::Reset => {
                now += 50 * US;
                put(now, 0, flags::RST | flags::ACK, &seq, &[], &mut self.packets);
            }
            End::Open => {}
        }
        Ts(now)
    }

    /// A connection attempt to a closed port.
    pub fn refused(&mut self, t: Ts, c: &Host, s: &Host, port: u16) -> Ts {
        let sport = self.ephemeral();
        let (ce, se) = self.ends(c, sport, s, port);
        let seq = self.isn.u64() as u32;
        self.packets
            .push((t, craft::tcp(&ce, &se, TcpMeta { seq, ack: 0, flags: flags::SYN, window: 1024 }, &[])));
        let back = TcpMeta { seq: 0, ack: seq.wrapping_add(1), flags: flags::RST | flags::ACK, window: 0 };
        let t2 = Ts(t.0 + Self::half(c, s));
        self.packets.push((t2, craft::tcp(&se, &ce, back, &[])));
        t2
    }

    /// A connection attempt that nobody answers.
    pub fn unanswered(&mut self, t: Ts, c: &Host, s: &Host, port: u16, tries: u32) {
        let sport = self.ephemeral();
        let (ce, se) = self.ends(c, sport, s, port);
        let seq = self.isn.u64() as u32;
        for i in 0..tries {
            let m = TcpMeta { seq, ack: 0, flags: flags::SYN, window: 64240 };
            self.packets.push((Ts(t.0 + ((1u64 << i) - 1) * SEC), craft::tcp(&ce, &se, m, &[])));
        }
    }

    /// A request and its answers over UDP, from the given client port.
    pub fn udp(
        &mut self,
        t: Ts,
        c: &Host,
        cport: u16,
        s: &Host,
        port: u16,
        ask: &[u8],
        answer: Option<&[u8]>,
    ) -> Ts {
        let (ce, se) = self.ends(c, cport, s, port);
        self.packets.push((t, craft::udp(&ce, &se, ask)));
        let t2 = Ts(t.0 + Self::half(c, s) * 2 + 30 * US);
        if let Some(a) = answer {
            self.packets.push((t2, craft::udp(&se, &ce, a)));
        }
        t2
    }

    pub fn ping(&mut self, t: Ts, c: &Host, s: &Host, id: u16, seq: u16, data: &[u8], reply: bool) {
        let (ce, se) = self.ends(c, 0, s, 0);
        self.packets.push((t, craft::icmp_echo(&ce, &se, true, id, seq, data)));
        if reply {
            self.packets
                .push((Ts(t.0 + Self::half(c, s) * 2), craft::icmp_echo(&se, &ce, false, id, seq, data)));
        }
    }

    /// An ARP reply that says `ip` is at `mac`.
    pub fn arp_reply(&mut self, t: Ts, mac: [u8; 6], ip: IpAddr, to: &Host) {
        let me = Endpoint { mac, ip, port: 0, ttl: 64 };
        let them = to.at(0, to.mac);
        self.packets.push((t, craft::arp(2, &me, &them)));
    }

    pub fn arp_request(&mut self, t: Ts, from: &Host, ip: IpAddr) {
        let me = from.at(0, from.mac);
        let them = Endpoint { mac: [0xff; 6], ip, port: 0, ttl: 64 };
        self.packets.push((t, craft::arp(1, &me, &them)));
    }

    /// Two segments that overlap and disagree, as evasion tools send them.
    pub fn overlapping(&mut self, t: Ts, c: &Host, s: &Host, port: u16, first: &[u8], second: &[u8]) {
        let sport = self.ephemeral();
        let (ce, se) = self.ends(c, sport, s, port);
        let half = Self::half(c, s);
        let (a, b) = (self.isn.u64() as u32, self.isn.u64() as u32);
        let m = |seq, ack, fl| TcpMeta { seq, ack, flags: fl, window: 64240 };
        let mut now = t.0;
        let mut push = |now: u64, from_client: bool, meta: TcpMeta, d: &[u8]| {
            let (x, y) = if from_client { (&ce, &se) } else { (&se, &ce) };
            self.packets.push((Ts(now), craft::tcp(x, y, meta, d)));
        };
        push(now, true, m(a, 0, flags::SYN), &[]);
        now += half;
        push(now, false, m(b, a + 1, flags::SYN | flags::ACK), &[]);
        now += half;
        push(now, true, m(a + 1, b + 1, flags::ACK), &[]);
        now += 100 * US;
        push(now, true, m(a + 1, b + 1, flags::ACK | flags::PSH), first);
        now += 100 * US;
        push(now, true, m(a + 1, b + 1, flags::ACK | flags::PSH), second);
        now += half;
        let end = a + 1 + first.len().max(second.len()) as u32;
        push(now, false, m(b + 1, end, flags::ACK), &[]);
        now += 100 * US;
        push(now, true, m(end, b + 1, flags::RST | flags::ACK), &[]);
    }
}
