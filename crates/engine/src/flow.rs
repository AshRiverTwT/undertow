//! Connection tracking. Each worker thread owns one [`FlowTable`] and sees every packet of the
//! flows assigned to it, so nothing here needs a lock.

use crate::config::Config;
use crate::event::{
    Anomaly, AnomalyKind, Attempt, Body, Dir, Event, FlowKey, FlowRecord, Icmp, Outcome, RuleHit, Volume,
};
use crate::proto::{dns, http, krb, quic, rpc, smb, ssh, tls};
use crate::rules::{Ctx, RuleSet, View};
use crate::stream::{Chunk, Reassembler};
use crate::view::{DnsView, HttpView, SshView, WithPayload};
use ahash::AHashMap;
use std::net::IpAddr;
use std::sync::Arc;
use undertow_packet::decode::{flags, proto};
use undertow_packet::ts::SEC;
use undertow_packet::{L4, Meta, Ts};

const SYN_TIMEOUT: u64 = 30 * SEC;
const TCP_TIMEOUT: u64 = 1800 * SEC;
const OTHER_TIMEOUT: u64 = 120 * SEC;
/// How long a closed connection is remembered, so that late packets do not look like a new one.
const LINGER: u64 = 5 * SEC;
const REPORT_EVERY: u64 = 300 * SEC;
/// Silence that separates two bursts of client traffic.
const PULSE_GAP: u64 = SEC;
const MAX_PULSES: usize = 512;
const PROBE_MAX: usize = 1024;
const MAX_ICMP_EVENTS: u64 = 5000;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct TableKey {
    lo: (IpAddr, u16),
    hi: (IpAddr, u16),
    proto: u8,
}

fn table_key(m: &Meta) -> TableKey {
    // ICMP messages between two hosts form one flow.
    let (a, b) = ((m.src, m.sport), (m.dst, m.dport));
    TableKey { lo: a.min(b), hi: a.max(b), proto: m.proto }
}

/// Which worker gets a packet. Both directions of a flow give the same answer.
pub fn shard(m: &Meta, workers: usize) -> usize {
    // Fixed keys: the split must be the same on every run.
    let s = ahash::RandomState::with_seeds(1, 2, 3, 4);
    (s.hash_one(table_key(m)) % workers as u64) as usize
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    /// Not TCP.
    None,
    SynSent,
    SynAck,
    Established,
    Closed,
    Reset,
}

enum App {
    /// Still collecting first bytes, for each direction.
    Probing([Vec<u8>; 2]),
    Unknown,
    Http(Box<http::Parser>),
    Tls(Box<tls::Parser>),
    Ssh(Box<ssh::Parser>),
    Smb(Box<smb::Parser>),
    Rpc(Box<rpc::Parser>),
    DnsTcp(Box<dns::Tcp>),
    KrbTcp(Box<krb::Tcp>),
    Quic(Box<quic::Parser>),
}

struct Flow {
    key: FlowKey,
    start: Ts,
    last: Ts,
    state: State,
    closed_at: Option<Ts>,
    fin: [bool; 2],
    midstream: bool,
    /// Lowest TTL or hop limit the client sent with.
    client_ttl: u8,
    body_limits: [usize; 2],
    /// Reassembled and parsed. Otherwise only single packets are inspected.
    tracked: bool,
    attempt_reported: bool,
    streams: [Reassembler; 2],
    app: App,
    app_name: &'static str,
    total: Volume,
    reported: Volume,
    last_report: Ts,
    pulses: Vec<(Ts, u32)>,
    last_client: Ts,
    bits: Vec<u32>,
    fired: Vec<(u32, Dir)>,
    conflict_reported: bool,
    reset_reported: bool,
}

/// Collects events with their place in the capture.
struct Out<'a> {
    events: &'a mut Vec<Event>,
    ts: Ts,
    index: u64,
    sub: u32,
}

impl Out<'_> {
    fn push(&mut self, flow: FlowKey, body: Body) {
        self.events.push(Event { ts: self.ts, order: (self.index, self.sub), flow: Some(flow), body });
        self.sub += 1;
    }
}

pub struct FlowTable {
    cfg: Arc<Config>,
    rules: Arc<RuleSet>,
    flows: AHashMap<TableKey, Box<Flow>>,
    pub events: Vec<Event>,
    last_sweep: Ts,
    pub refused: u64,
}

fn probably_server_first(m: &Meta) -> bool {
    m.sport < m.dport && (m.sport < 1024 || m.dport >= 32_768)
}

impl FlowTable {
    pub fn new(cfg: Arc<Config>, rules: Arc<RuleSet>) -> Self {
        Self { cfg, rules, flows: AHashMap::new(), events: Vec::new(), last_sweep: Ts(0), refused: 0 }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn packet(&mut self, index: u64, ts: Ts, m: &Meta, frame: &[u8]) {
        let mut out = Out { events: &mut self.events, ts, index, sub: 0 };
        let key = table_key(m);
        let tcp = m.tcp().copied();
        let syn = tcp.is_some_and(|t| t.flags & (flags::SYN | flags::ACK | flags::RST) == flags::SYN);

        if let Some(f) = self.flows.get(&key) {
            // The same ports can be used again once the old connection is over or forgotten.
            let reused = syn
                && (matches!(f.state, State::Closed | State::Reset)
                    || (f.streams[0].started()
                        && f.key.src == m.src
                        && tcp.is_some_and(|t| t.seq.wrapping_add(1) != f.streams[0].next_seq())
                        && f.state == State::SynSent));
            if (reused || f.expired(ts))
                && let Some(mut f) = self.flows.remove(&key)
            {
                f.finish(&self.rules, &mut out);
            }
        }
        if !self.flows.contains_key(&key) {
            if self.flows.len() >= self.cfg.max_flows {
                // Under pressure, half-open connections go first: a SYN flood consists of them.
                let before = self.flows.len();
                self.flows.retain(|_, f| f.state != State::SynSent && ts.since(f.last) < 10 * SEC);
                if self.flows.len() == before {
                    self.refused += 1;
                    return;
                }
            }
            self.flows.insert(key, Box::new(Flow::new(index, ts, m, &self.cfg)));
        }
        let Some(f) = self.flows.get_mut(&key) else { return };
        f.packet(m, frame, &self.rules, &mut out);
        if ts.since(f.last_report) >= REPORT_EVERY {
            f.report(false, &mut out);
        }
    }

    /// Ends flows that timed out. `index` is the next packet's, so that the events sort after
    /// everything that has been seen.
    pub fn sweep(&mut self, now: Ts, index: u64) {
        if now.since(self.last_sweep) < SEC {
            return;
        }
        self.last_sweep = now;
        let dead: Vec<TableKey> =
            self.flows.iter().filter(|(_, f)| f.expired(now)).map(|(k, _)| *k).collect();
        for k in dead {
            if let Some(mut f) = self.flows.remove(&k) {
                let mut out = Out { events: &mut self.events, ts: now, index, sub: 0 };
                f.finish(&self.rules, &mut out);
            }
        }
    }

    pub fn finish(&mut self, now: Ts, index: u64) {
        for (_, mut f) in std::mem::take(&mut self.flows) {
            let mut out = Out { events: &mut self.events, ts: now, index, sub: 0 };
            f.finish(&self.rules, &mut out);
        }
    }
}

impl Flow {
    fn new(index: u64, ts: Ts, m: &Meta, cfg: &Config) -> Self {
        let mut state = State::None;
        let (mut swap, mut midstream) = (false, false);
        match m.l4 {
            L4::Tcp(t) => match t.flags & (flags::SYN | flags::ACK) {
                flags::SYN => state = State::SynSent,
                f if f == flags::SYN | flags::ACK => {
                    (state, swap) = (State::SynSent, true);
                }
                _ => {
                    midstream = true;
                    state = State::Established;
                    swap = probably_server_first(m);
                }
            },
            L4::Udp => swap = probably_server_first(m) && m.sport != 53,
            _ => {}
        }
        let (mut a, mut b) = ((m.src, m.sport), (m.dst, m.dport));
        if let L4::Icmp { ty, code } = m.l4 {
            // The type and code stand in for the ports, which is also the Community ID convention.
            (a.1, b.1) = (ty.into(), code.into());
        }
        if swap {
            std::mem::swap(&mut a, &mut b);
        }
        let key = FlowKey { id: index, src: a.0, dst: b.0, sport: a.1, dport: b.1, proto: m.proto };
        let stream = |to: IpAddr| Reassembler::new(cfg.overlap_policy(to));
        Self {
            key,
            start: ts,
            last: ts,
            state,
            closed_at: None,
            fin: [false; 2],
            midstream,
            client_ttl: u8::MAX,
            body_limits: [cfg.http_request_body_limit, cfg.http_response_body_limit],
            tracked: !midstream || cfg.midstream,
            attempt_reported: false,
            streams: [stream(b.0), stream(a.0)],
            app: App::Probing([Vec::new(), Vec::new()]),
            app_name: "",
            total: Volume::default(),
            reported: Volume::default(),
            last_report: ts,
            pulses: Vec::new(),
            last_client: Ts(0),
            bits: Vec::new(),
            fired: Vec::new(),
            conflict_reported: false,
            reset_reported: false,
        }
    }

    fn expired(&self, now: Ts) -> bool {
        if let Some(t) = self.closed_at {
            return now.since(t) >= LINGER;
        }
        now.since(self.last)
            >= match self.state {
                State::None => OTHER_TIMEOUT,
                State::SynSent => SYN_TIMEOUT,
                _ => TCP_TIMEOUT,
            }
    }

    fn established(&self) -> bool {
        if !self.tracked {
            return false;
        }
        match self.state {
            // Without a handshake, a flow counts as established once both sides have spoken.
            State::None => self.total.packets.iter().all(|p| *p > 0),
            State::SynSent | State::SynAck => false,
            _ => true,
        }
    }

    fn packet(&mut self, m: &Meta, frame: &[u8], rules: &RuleSet, out: &mut Out) {
        let from_client = if matches!(m.l4, L4::Tcp(_) | L4::Udp) {
            (m.src, m.sport) == (self.key.src, self.key.sport)
        } else {
            m.src == self.key.src
        };
        let dir = if from_client { Dir::ToServer } else { Dir::ToClient };
        let i = dir.index();
        let payload = m.payload(frame);
        self.last = self.last.max(out.ts);
        self.total.packets[i] += 1;
        if from_client {
            self.client_ttl = self.client_ttl.min(m.ttl);
        }
        self.total.payload[i] += payload.len() as u64;
        self.total.bytes[i] += u64::from(m.ip_len);
        if from_client && !payload.is_empty() {
            self.pulse(out.ts, payload.len() as u32);
        }
        match m.l4 {
            L4::Tcp(_) => self.tcp(dir, m, payload, rules, out),
            L4::Udp => {
                self.udp(dir, payload, rules, out);
                self.payload_rules(dir, Some(m), payload, None, rules, out);
            }
            L4::Icmp { ty, code } => {
                if self.total.packets[i] <= MAX_ICMP_EVENTS {
                    let body = Icmp {
                        ty,
                        code,
                        dir,
                        len: payload.len() as u32,
                        entropy: entropy(payload),
                        ordinary: ordinary_ping(payload),
                    };
                    out.push(self.key, Body::Icmp(body));
                }
                self.payload_rules(dir, Some(m), payload, None, rules, out);
            }
            L4::Other => self.payload_rules(dir, Some(m), payload, None, rules, out),
        }
    }

    fn pulse(&mut self, ts: Ts, len: u32) {
        let quiet = ts.since(self.last_client) >= PULSE_GAP;
        self.last_client = ts;
        if let Some(p) = self.pulses.last_mut().filter(|_| !quiet) {
            p.1 = p.1.saturating_add(len);
        } else if self.pulses.len() < MAX_PULSES {
            self.pulses.push((ts, len));
        }
    }

    fn attempt(&mut self, outcome: Outcome, out: &mut Out) {
        if !self.attempt_reported {
            self.attempt_reported = true;
            out.push(self.key, Body::Attempt(Attempt { outcome }));
        }
    }

    fn tcp(&mut self, dir: Dir, m: &Meta, payload: &[u8], rules: &RuleSet, out: &mut Out) {
        let L4::Tcp(t) = m.l4 else { return };
        let i = dir.index();
        let (syn, ack) = (t.flags & flags::SYN != 0, t.flags & flags::ACK != 0);
        if syn {
            self.streams[i].start(t.seq.wrapping_add(1));
        }
        if t.flags & flags::RST != 0 {
            self.reset(dir, t.seq, out);
        } else if syn && ack && dir == Dir::ToClient {
            if self.state == State::SynSent {
                self.state = State::SynAck;
            }
            self.attempt(Outcome::Accepted, out);
        } else if ack && dir == Dir::ToServer && self.state == State::SynAck {
            self.state = State::Established;
        } else if ack && !syn && self.state == State::SynSent && self.total.packets[1] > 0 {
            // The answer to the SYN is missing from the capture.
            self.state = State::Established;
            self.attempt(Outcome::Accepted, out);
        }

        let mut inspected = false;
        if !self.tracked {
            self.payload_rules(dir, Some(m), payload, None, rules, out);
            inspected = true;
        } else if !payload.is_empty() && t.flags & flags::RST == 0 {
            // Data in a reset is a diagnostic message at most. The receiver does not deliver it.
            // Data in a SYN comes after the SYN itself, which takes one sequence number.
            let seq = if syn { t.seq.wrapping_add(1) } else { t.seq };
            let mut s = std::mem::take(&mut self.streams[i]);
            s.push(seq, payload, &mut |c| {
                inspected = true;
                self.chunk(dir, c, Some(m), rules, out);
            });
            if s.conflict && !self.conflict_reported {
                self.conflict_reported = true;
                out.push(self.key, Body::Anomaly(Anomaly { kind: AnomalyKind::TcpOverlapConflict }));
            }
            self.streams[i] = s;
        }
        if !inspected {
            // Nothing was delivered, but rules about flags and header fields still apply.
            // A reset's data is not part of the stream, but packet rules still see it.
            let raw = if t.flags & flags::RST != 0 { payload } else { &[] };
            self.payload_rules(dir, Some(m), raw, None, rules, out);
        }
        let j = dir.flip().index();
        if ack && self.streams[j].has_held() {
            let mut s = std::mem::take(&mut self.streams[j]);
            s.acked(t.ack, &mut |c| self.chunk(dir.flip(), c, None, rules, out));
            self.streams[j] = s;
        }
        if t.flags & flags::FIN != 0 {
            self.fin[i] = true;
            if self.fin == [true, true] && self.closed_at.is_none() {
                self.state = State::Closed;
                self.closed_at = Some(out.ts);
            }
        }
    }

    fn reset(&mut self, dir: Dir, seq: u32, out: &mut Out) {
        let s = &self.streams[dir.index()];
        // The receiver ignores a reset far from the sequence number it expects. If the sensor
        // believed it, one forged packet would end inspection of a live connection.
        if s.started() && (seq.wrapping_sub(s.next_seq()) as i32).unsigned_abs() > 1 << 20 {
            if !self.reset_reported && self.state == State::Established {
                self.reset_reported = true;
                out.push(self.key, Body::Anomaly(Anomaly { kind: AnomalyKind::ImplausibleReset }));
            }
            return;
        }
        if self.state == State::SynSent && dir == Dir::ToClient {
            self.attempt(Outcome::Refused, out);
        }
        if self.closed_at.is_none() {
            self.state = State::Reset;
            self.closed_at = Some(out.ts);
        }
    }

    fn chunk(&mut self, dir: Dir, c: Chunk, m: Option<&Meta>, rules: &RuleSet, out: &mut Out) {
        match c {
            Chunk::Gap(n) => match &mut self.app {
                App::Http(p) => p.gap(dir, n),
                App::Probing(_) | App::Unknown => {}
                // The other protocols cannot find their place again.
                _ => self.app = App::Unknown,
            },
            Chunk::Data { data, window, base } => {
                self.app_data(dir, data, window, rules, out);
                self.payload_rules(dir, m, data, Some((window, base)), rules, out);
            }
        }
    }

    fn app_data(&mut self, dir: Dir, data: &[u8], window: &[u8], rules: &RuleSet, out: &mut Out) {
        match &mut self.app {
            App::Probing(b) => {
                b[dir.index()].extend(&data[..data.len().min(PROBE_MAX * 64)]);
                let Some(app) = self.identify() else { return };
                let App::Probing([c, s]) = std::mem::replace(&mut self.app, app) else { return };
                // The parsers take the two directions separately, so the order does not matter
                // as long as requests come before their responses.
                for (d, b) in [(Dir::ToServer, c), (Dir::ToClient, s)] {
                    if !b.is_empty() {
                        self.app_data(d, &b, window, rules, out);
                    }
                }
            }
            App::Unknown => {
                // TLS can start late: after STARTTLS, or behind a SOCKS or RDP greeting.
                if tls::looks_like_tls(data) == Some(true) {
                    self.app = App::Tls(Box::default());
                    self.app_name = "tls";
                    self.parse(dir, data, window, rules, out);
                }
            }
            _ => self.parse(dir, data, window, rules, out),
        }
    }

    /// Decides on a protocol from the first bytes. `None` means that it is too early to tell.
    fn identify(&mut self) -> Option<App> {
        let App::Probing([c, s]) = &self.app else { return None };
        let mut undecided = false;
        let mut test = |r: Option<bool>| {
            undecided |= r.is_none();
            r == Some(true)
        };
        let ssh = |d: &[u8]| match d.starts_with(b"SSH-") {
            true => Some(true),
            false if b"SSH-".starts_with(d) => None,
            false => Some(false),
        };
        let some =
            |d: &[u8], f: &dyn Fn(&[u8]) -> Option<bool>| if d.is_empty() { Some(false) } else { f(d) };
        let app: Option<(App, &'static str)> =
            if test(some(c, &tls::looks_like_tls)) || test(some(s, &tls::looks_like_tls)) {
                Some((App::Tls(Box::default()), "tls"))
            } else if test(some(c, &http::looks_like_request)) || s.starts_with(b"HTTP/1.") {
                let mut p = http::Parser::new(self.body_limits);
                if !c.is_empty() && http::looks_like_request(c) == Some(false) {
                    p.client_lost();
                }
                Some((App::Http(Box::new(p)), "http"))
            } else if test(some(c, &ssh)) || test(some(s, &ssh)) {
                Some((App::Ssh(Box::default()), "ssh"))
            } else if test(some(c, &smb::looks_like_smb)) {
                Some((App::Smb(Box::default()), "smb"))
            } else if test(some(c, &rpc::looks_like_rpc)) {
                Some((App::Rpc(Box::default()), "dcerpc"))
            } else if self.key.dport == 53 && c.len() > 14 {
                dns::parse(&c[2..]).map(|_| (App::DnsTcp(Box::default()), "dns"))
            } else if self.key.dport == 88 && c.len() > 5 && c[..2] == [0, 0] && c[4] >> 5 == 3 {
                Some((App::KrbTcp(Box::default()), "krb5"))
            } else {
                None
            };
        if let Some((a, n)) = app {
            self.app_name = n;
            return Some(a);
        }
        // Wait a little for the client if only the server has spoken: many servers go first.
        // Also wait for the server's first words if the client's do not settle it.
        let waiting = undecided || c.is_empty() || s.is_empty();
        if waiting && c.len().max(s.len()) < PROBE_MAX { None } else { Some(App::Unknown) }
    }

    fn parse(&mut self, dir: Dir, data: &[u8], window: &[u8], rules: &RuleSet, out: &mut Out) {
        let mut app = std::mem::replace(&mut self.app, App::Unknown);
        let ok = match &mut app {
            App::Http(p) => {
                let mut found = Vec::new();
                let ok = p.data(dir, data, &mut found);
                let switched = self.http(dir, found, window, rules, out);
                if let Some(rest) = switched {
                    self.app = App::Probing([Vec::new(), rest]);
                    return;
                }
                ok
            }
            App::Tls(p) => {
                let r = p.data(dir, data);
                if let Some(Some(t)) = &r {
                    self.message(&[Dir::ToServer, Dir::ToClient], t, window, rules, out);
                    out.push(self.key, Body::Tls(t.clone()));
                }
                r.map(|_| ())
            }
            App::Ssh(p) => {
                let r = p.data(dir, data);
                if let Some(s) = p.take(false) {
                    self.ssh(s, rules, out);
                }
                r
            }
            App::Smb(p) => {
                let mut f = smb::Found::default();
                let r = p.data(dir, data, &mut f);
                self.smb(f, out);
                r
            }
            App::Rpc(p) if dir == Dir::ToServer => {
                let mut f = rpc::Found::default();
                let r = p.stream(data, &mut f);
                f.calls.into_iter().for_each(|c| out.push(self.key, Body::Rpc(c)));
                r
            }
            App::DnsTcp(p) => {
                let mut v = Vec::new();
                let r = p.data(dir.index(), data, &mut v);
                v.into_iter().for_each(|d| self.dns(dir, d, window, rules, out));
                r
            }
            App::KrbTcp(p) => {
                let mut v = Vec::new();
                let r = p.data(dir.index(), data, &mut v);
                for k in v {
                    self.message(&[dir], &k, window, rules, out);
                    out.push(self.key, Body::Kerberos(k));
                }
                r
            }
            _ => Some(()),
        };
        self.app = if ok.is_some() { app } else { App::Unknown };
    }

    /// Reports HTTP messages. If the connection changed protocol, returns what follows.
    fn http(
        &mut self,
        dir: Dir,
        found: Vec<http::Out>,
        window: &[u8],
        rules: &RuleSet,
        out: &mut Out,
    ) -> Option<Vec<u8>> {
        for f in found {
            match f {
                http::Out::Request(m) => {
                    let v = HttpView(&m, Dir::ToServer);
                    self.message(
                        &[Dir::ToServer],
                        &v,
                        if dir == Dir::ToServer { window } else { &[] },
                        rules,
                        out,
                    );
                }
                http::Out::Response(m) => {
                    let v = HttpView(&m, Dir::ToClient);
                    self.message(
                        &[Dir::ToClient],
                        &v,
                        if dir == Dir::ToClient { window } else { &[] },
                        rules,
                        out,
                    );
                }
                http::Out::Done(h) => out.push(self.key, Body::Http(*h)),
                http::Out::Switched(rest) => return Some(rest),
            }
        }
        None
    }

    fn ssh(&mut self, s: crate::event::Ssh, rules: &RuleSet, out: &mut Out) {
        for d in [Dir::ToServer, Dir::ToClient] {
            self.message(&[d], &SshView(&s, d), &[], rules, out);
        }
        out.push(self.key, Body::Ssh(s));
    }

    fn smb(&mut self, f: smb::Found, out: &mut Out) {
        f.ntlm.into_iter().for_each(|n| out.push(self.key, Body::Ntlm(n)));
        f.smb.into_iter().for_each(|s| out.push(self.key, Body::Smb(s)));
        f.rpc.into_iter().for_each(|r| out.push(self.key, Body::Rpc(r)));
        f.anomalies.into_iter().for_each(|kind| out.push(self.key, Body::Anomaly(Anomaly { kind })));
    }

    fn dns(&mut self, dir: Dir, d: crate::event::Dns, window: &[u8], rules: &RuleSet, out: &mut Out) {
        self.app_name = "dns";
        self.message(&[dir], &DnsView(&d), window, rules, out);
        out.push(self.key, Body::Dns(d));
    }

    fn udp(&mut self, dir: Dir, d: &[u8], rules: &RuleSet, out: &mut Out) {
        let ports = [self.key.sport, self.key.dport];
        if self.app_name == "dns" || ports.iter().any(|p| matches!(p, 53 | 5353 | 5355)) {
            if let Some(m) = dns::parse(d) {
                self.dns(dir, m, d, rules, out);
            }
            return;
        }
        if ports.contains(&88) {
            if let Some(k) = krb::parse(d) {
                self.app_name = "krb5";
                self.message(&[dir], &k, d, rules, out);
                out.push(self.key, Body::Kerberos(k));
            }
            return;
        }
        if matches!(self.app, App::Probing(_)) {
            self.app = App::Unknown;
            if quic::looks_like_quic(d) {
                self.app = App::Quic(Box::default());
                self.app_name = "quic";
            } else if let Some(m) = dns::parse(d).filter(|m| {
                // DNS on another port is worth noticing, but only if it is beyond doubt.
                m.query.contains('.') && m.query.bytes().all(|b| b.is_ascii_graphic()) && m.qtype <= 65
            }) {
                self.dns(dir, m, d, rules, out);
                return;
            }
        }
        if let App::Quic(p) = &mut self.app
            && dir == Dir::ToServer
        {
            match p.client_datagram(d) {
                quic::Progress::More => {}
                quic::Progress::GiveUp => self.app = App::Unknown,
                quic::Progress::Done(t) => {
                    self.app = App::Unknown;
                    self.message(&[Dir::ToServer], &*t, d, rules, out);
                    out.push(self.key, Body::Tls(*t));
                }
            }
        }
    }

    fn with_rules(&mut self, dir: Dir, rules: &RuleSet, out: &mut Out, f: impl FnOnce(&mut Ctx)) {
        let mut hits = Vec::new();
        let mut cx = Ctx {
            client: (self.key.src, self.key.sport),
            server: (self.key.dst, self.key.dport),
            proto: self.key.proto,
            dir,
            established: self.established(),
            app: self.app_name,
            bits: &mut self.bits,
            hits: &mut hits,
        };
        f(&mut cx);
        for h in hits {
            // One alert per rule and direction is enough, except where a threshold wants a count.
            let r = &rules.rules[h as usize];
            if r.threshold.is_none() {
                if self.fired.contains(&(h, dir)) {
                    continue;
                }
                self.fired.push((h, dir));
            }
            out.push(self.key, Body::RuleHit(RuleHit { rule: h, sid: r.sid, dir }));
        }
    }

    fn message(&mut self, dirs: &[Dir], v: &dyn View, payload: &[u8], rules: &RuleSet, out: &mut Out) {
        if rules.is_empty() {
            return;
        }
        for d in dirs {
            self.with_rules(*d, rules, out, |cx| rules.inspect_message(cx, &WithPayload(v, payload)));
        }
    }

    fn payload_rules(
        &mut self,
        dir: Dir,
        m: Option<&Meta>,
        data: &[u8],
        window: Option<(&[u8], u64)>,
        rules: &RuleSet,
        out: &mut Out,
    ) {
        if !rules.is_empty() {
            self.with_rules(dir, rules, out, |cx| rules.inspect_payload(cx, m, data, window));
        }
    }

    fn finish(&mut self, rules: &RuleSet, out: &mut Out) {
        for d in [Dir::ToServer, Dir::ToClient] {
            let mut s = std::mem::take(&mut self.streams[d.index()]);
            s.finish(&mut |c| self.chunk(d, c, None, rules, out));
            self.streams[d.index()] = s;
        }
        match std::mem::replace(&mut self.app, App::Unknown) {
            App::Http(mut p) => {
                let mut found = Vec::new();
                p.finish(&mut found);
                self.http(Dir::ToClient, found, &[], rules, out);
            }
            App::Tls(mut p) => {
                if let Some(t) = p.take() {
                    self.message(&[Dir::ToServer, Dir::ToClient], &t, &[], rules, out);
                    out.push(self.key, Body::Tls(t));
                }
            }
            App::Ssh(mut p) => {
                if let Some(s) = p.take(true) {
                    self.ssh(s, rules, out);
                }
            }
            App::Smb(mut p) => {
                let mut f = smb::Found::default();
                p.finish(&mut f);
                self.smb(f, out);
            }
            _ => {}
        }
        if self.key.proto == proto::TCP && self.state == State::SynSent && self.total.packets[1] == 0 {
            self.attempt(Outcome::NoAnswer, out);
        }
        self.report(true, out);
    }

    fn report(&mut self, closed: bool, out: &mut Out) {
        self.last_report = out.ts;
        let sub = |a: [u64; 2], b: [u64; 2]| [a[0] - b[0], a[1] - b[1]];
        let delta = Volume {
            packets: sub(self.total.packets, self.reported.packets),
            payload: sub(self.total.payload, self.reported.payload),
            bytes: sub(self.total.bytes, self.reported.bytes),
        };
        self.reported = self.total;
        let state = match self.state {
            State::None => "datagram",
            State::SynSent => "syn_sent",
            State::SynAck => "syn_ack",
            State::Established => "established",
            State::Closed => "closed",
            State::Reset => "reset",
        };
        let rec = FlowRecord {
            start: self.start,
            end: self.last,
            closed,
            state,
            app: self.app_name,
            total: self.total,
            delta,
            midstream: self.midstream,
            client_ttl: self.client_ttl,
            gap_bytes: self.streams.iter().map(|s| s.gap_bytes).sum(),
            pulses: std::mem::take(&mut self.pulses),
        };
        out.push(self.key, Body::Flow(rec));
    }
}

/// Shannon entropy in bits per byte.
pub fn entropy(d: &[u8]) -> f32 {
    if d.is_empty() {
        return 0.0;
    }
    let mut n = [0u32; 256];
    d.iter().for_each(|b| n[usize::from(*b)] += 1);
    let len = d.len() as f32;
    n.iter().filter(|c| **c > 0).map(|c| *c as f32 / len).map(|p| -p * p.log2()).sum()
}

/// Whether an echo payload is a filling that ping tools use: constant, counting, or the alphabet.
/// The first bytes may be a timestamp.
fn ordinary_ping(d: &[u8]) -> bool {
    // Ping tools put a sequence number or a timestamp first, then a fixed fill: a counting
    // sequence (Linux, macOS), the alphabet (Windows) or a short repeated pattern (-p).
    (0..=16).step_by(4).any(|skip| {
        let d = d.get(skip..).unwrap_or(&[]);
        if d.len() < 2 {
            return true;
        }
        let counting = d
            .windows(2)
            .filter(|w| w[1] == w[0] || w[1] == w[0].wrapping_add(1) || (w[0], w[1]) == (b'w', b'a'))
            .count();
        if counting * 10 >= (d.len() - 1) * 9 {
            return true;
        }
        (1..=8).filter(|&p| p < d.len()).any(|p| {
            let same = (p..d.len()).filter(|&i| d[i] == d[i - p]).count();
            same * 10 >= (d.len() - p) * 9
        })
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn ordinary_ping_fills() {
        let mut linux = vec![7u8; 16];
        linux.extend(0x10u8..0x40);
        assert!(super::ordinary_ping(&linux));
        assert!(super::ordinary_ping(b"abcdefghijklmnopqrstuvwabcdefghi"));
        let mut pattern = vec![0, 0, 0, 0, 0x13, 0x8d, 0xd1, 0x24];
        pattern.extend(std::iter::repeat_n([0xab, 0xcd], 14).flatten());
        assert!(super::ordinary_ping(&pattern));
        let secret: Vec<u8> = (0..64u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        assert!(!super::ordinary_ping(&secret));
    }
}
