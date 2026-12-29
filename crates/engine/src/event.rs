//! What the packet workers tell the analysis stage.

use serde::Serialize;
use std::fmt::Write as _;
use std::net::IpAddr;
use undertow_packet::Ts;
use undertow_packet::decode::proto;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Dir {
    ToServer,
    ToClient,
}

impl Dir {
    pub fn index(self) -> usize {
        self as usize
    }
    pub fn flip(self) -> Self {
        match self {
            Dir::ToServer => Dir::ToClient,
            Dir::ToClient => Dir::ToServer,
        }
    }
}

/// A connection, oriented so that `src` is the side that opened it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    /// Index of the flow's first packet, which makes ids the same on every run.
    pub id: u64,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
}

impl FlowKey {
    pub fn proto_name(&self) -> &'static str {
        match self.proto {
            proto::TCP => "TCP",
            proto::UDP => "UDP",
            proto::ICMP => "ICMP",
            proto::ICMP6 => "IPv6-ICMP",
            proto::SCTP => "SCTP",
            _ => "IP",
        }
    }

    /// Community ID v1, a flow hash shared by Zeek, Suricata, Elastic and others.
    pub fn community_id(&self) -> String {
        use sha1::{Digest, Sha1};
        // ICMP has no ports, so the specification pairs request and reply types instead.
        let (mut sp, mut dp, mut one_way) = (self.sport, self.dport, false);
        if self.proto == proto::ICMP || self.proto == proto::ICMP6 {
            match icmp_counterpart(self.proto, self.sport as u8) {
                Some(c) => dp = u16::from(c),
                None => one_way = true,
            }
        }
        let (mut a, mut b) = (self.src, self.dst);
        if !one_way && (a, sp) > (b, dp) {
            std::mem::swap(&mut a, &mut b);
            std::mem::swap(&mut sp, &mut dp);
        }
        let mut h = Sha1::new();
        h.update([0, 0]);
        for ip in [a, b] {
            match ip {
                IpAddr::V4(v) => h.update(v.octets()),
                IpAddr::V6(v) => h.update(v.octets()),
            }
        }
        h.update([self.proto, 0]);
        if matches!(self.proto, proto::TCP | proto::UDP | proto::SCTP | proto::ICMP | proto::ICMP6) {
            h.update(sp.to_be_bytes());
            h.update(dp.to_be_bytes());
        }
        format!("1:{}", base64(&h.finalize()))
    }
}

pub fn icmp_counterpart(pr: u8, ty: u8) -> Option<u8> {
    let pairs: &[(u8, u8)] = if pr == proto::ICMP {
        &[(8, 0), (13, 14), (15, 16), (17, 18), (10, 9)]
    } else {
        &[(128, 129), (133, 134), (135, 136), (130, 131), (139, 140), (144, 145)]
    };
    pairs.iter().find_map(|&(a, b)| match ty {
        t if t == a => Some(b),
        t if t == b => Some(a),
        _ => None,
    })
}

pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let v = u32::from(c[0]) << 16
            | u32::from(*c.get(1).unwrap_or(&0)) << 8
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            s.push(if i <= c.len() { T[(v >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    s
}

pub fn hex(data: &[u8]) -> String {
    data.iter().fold(String::with_capacity(data.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Makes wire bytes safe to print and store: control characters are escaped, so a packet cannot
/// forge log lines or drive a terminal, and the length is limited.
pub fn clean(b: &[u8], max: usize) -> String {
    let cut = &b[..b.len().min(max)];
    let mut out = String::with_capacity(cut.len());
    for ch in String::from_utf8_lossy(cut).chars() {
        if ch.is_control() {
            let _ = write!(out, "\\x{:02x}", ch as u32);
        } else {
            out.push(ch);
        }
    }
    if b.len() > max {
        out.push('…');
    }
    out
}

#[derive(Clone, Debug)]
pub struct Event {
    pub ts: Ts,
    /// Position in the capture: packet index, then order within the packet.
    pub order: (u64, u32),
    pub flow: Option<FlowKey>,
    pub body: Body,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "event_type", rename_all = "snake_case")]
pub enum Body {
    /// How an attempt to open a TCP connection ended.
    Attempt(Attempt),
    Flow(FlowRecord),
    Dns(Dns),
    Http(Http),
    Tls(Tls),
    Ssh(Ssh),
    Smb(Smb),
    Rpc(Rpc),
    Ntlm(Ntlm),
    Kerberos(Kerberos),
    Arp(Arp),
    Icmp(Icmp),
    RuleHit(RuleHit),
    Anomaly(Anomaly),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Accepted,
    Refused,
    NoAnswer,
}

#[derive(Clone, Debug, Serialize)]
pub struct Attempt {
    pub outcome: Outcome,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Volume {
    pub packets: [u64; 2],
    /// Transport payload bytes, to server and to client.
    pub payload: [u64; 2],
    /// Bytes at the IP layer.
    pub bytes: [u64; 2],
}

/// Sent when a flow ends, and now and then during a long one.
#[derive(Clone, Debug, Serialize)]
pub struct FlowRecord {
    pub start: Ts,
    pub end: Ts,
    pub closed: bool,
    pub state: &'static str,
    pub app: &'static str,
    /// Totals since the flow began.
    pub total: Volume,
    /// What was added since the previous record of this flow.
    #[serde(skip)]
    pub delta: Volume,
    /// The capture began in the middle of this flow.
    pub midstream: bool,
    /// Lowest TTL the client sent with. Traceroute starts at 1.
    pub client_ttl: u8,
    pub gap_bytes: u64,
    /// When the client spoke after a silence, and how much it said. Input for beacon detection.
    #[serde(skip)]
    pub pulses: Vec<(Ts, u32)>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub data: String,
    #[serde(skip)]
    pub size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addr: Option<IpAddr>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Dns {
    pub id: u16,
    pub response: bool,
    pub rcode: u8,
    pub query: String,
    pub qtype: u16,
    pub answers: Vec<DnsRecord>,
    #[serde(skip)]
    pub raw_name: Vec<u8>,
    #[serde(skip)]
    pub size: usize,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Http {
    pub method: String,
    pub uri: String,
    pub host: String,
    pub user_agent: String,
    pub version: String,
    pub status: Option<u16>,
    pub request_type: String,
    pub response_type: String,
    pub request_len: u64,
    pub response_len: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_user: Option<String>,
    /// What the first bytes of the response say it is, whatever its declared type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_magic: Option<&'static str>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Cert {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: Ts,
    pub not_after: Ts,
    pub sans: Vec<String>,
    pub self_signed: bool,
    pub sha256: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Tls {
    pub quic: bool,
    pub version: String,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub ja3: Option<String>,
    pub ja3s: Option<String>,
    pub ja4: Option<String>,
    pub cipher: Option<u16>,
    pub cert: Option<Cert>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Ssh {
    pub client: Option<String>,
    pub server: Option<String>,
    pub hassh: Option<String>,
    pub hassh_server: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SmbOp {
    TreeConnect,
    Create,
    Rename,
    Delete,
}

#[derive(Clone, Debug, Serialize)]
pub struct Smb {
    pub version: u8,
    pub op: SmbOp,
    /// `\\host\share`, or a path inside the connected share.
    pub path: String,
    pub share: String,
    /// The client asked for permission to change the file.
    pub write: bool,
    pub status: Option<u32>,
}

/// A DCE/RPC call, over TCP or an SMB named pipe.
#[derive(Clone, Debug, Serialize)]
pub struct Rpc {
    pub interface: String,
    pub name: &'static str,
    pub opnum: u16,
    pub operation: &'static str,
    /// Bytes of the call that matter to a detector, for the few calls where they do.
    #[serde(skip)]
    pub zero_credential: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Ntlm {
    pub domain: String,
    pub user: String,
    pub workstation: String,
    pub success: Option<bool>,
    pub over: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum KrbType {
    AsReq,
    AsRep,
    TgsReq,
    TgsRep,
    Error,
}

#[derive(Clone, Debug, Serialize)]
pub struct Kerberos {
    pub msg: KrbType,
    pub realm: String,
    pub client: String,
    pub service: String,
    /// Encryption types the client offered.
    pub etypes: Vec<i64>,
    /// Encryption type of the ticket that was issued.
    pub ticket_etype: Option<i64>,
    pub preauth: bool,
    pub error: Option<i64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Arp {
    pub op: u16,
    pub mac: String,
    pub ip: IpAddr,
    pub target: IpAddr,
}

#[derive(Clone, Debug, Serialize)]
pub struct Icmp {
    pub ty: u8,
    pub code: u8,
    pub dir: Dir,
    pub len: u32,
    #[serde(skip)]
    pub entropy: f32,
    /// The payload is one of the fixed fillings that ping tools use.
    pub ordinary: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct RuleHit {
    /// Index into the loaded rule set.
    #[serde(skip)]
    pub rule: u32,
    pub sid: u32,
    pub dir: Dir,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Two segments carried different bytes for the same place in a stream.
    TcpOverlapConflict,
    IpFragmentConflict,
    /// A reset whose sequence number the receiver would ignore.
    ImplausibleReset,
    MalformedPacket,
    /// An SMB 3 compression header whose sizes overflow when added (CVE-2020-0796).
    SmbCompressionOverflow,
}

#[derive(Clone, Debug, Serialize)]
pub struct Anomaly {
    pub kind: AnomalyKind,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(p: u8, s: &str, d: &str, sport: u16, dport: u16) -> FlowKey {
        FlowKey { id: 0, src: s.parse().unwrap(), dst: d.parse().unwrap(), sport, dport, proto: p }
    }

    /// Values from the baseline files of github.com/corelight/community-id-spec.
    #[test]
    fn community_id_matches_the_specification() {
        let k = key(6, "128.232.110.120", "66.35.250.204", 34855, 80);
        assert_eq!(k.community_id(), "1:LQU9qZlK+B5F3KDmev6m5PMibrg=");
        let k = key(6, "66.35.250.204", "128.232.110.120", 80, 34855);
        assert_eq!(k.community_id(), "1:LQU9qZlK+B5F3KDmev6m5PMibrg=");
        let k = key(17, "192.168.1.52", "8.8.8.8", 54585, 53);
        assert_eq!(k.community_id(), "1:d/FP5EW3wiY1vCndhwleRRKHowQ=");
        let k = key(1, "192.168.0.89", "192.168.0.1", 8, 0);
        assert_eq!(k.community_id(), "1:X0snYXpgwiv9TZtqg64sgzUn6Dk=");
    }

    #[test]
    fn wire_text_cannot_forge_log_lines() {
        assert_eq!(clean(b"a\r\n\x1b[31mb", 99), "a\\x0d\\x0a\\x1b[31mb");
        assert_eq!(clean(b"abcdef", 3), "abc…");
    }

    #[test]
    fn base64_pads() {
        assert_eq!([&b"f"[..], b"fo", b"foo"].map(base64), ["Zg==", "Zm8=", "Zm9v"]);
    }
}
