//! Scan detection by sequential hypothesis testing (Jung, Paxson, Berger and Balakrishnan,
//! "Fast Portscan Detection Using Sequential Hypothesis Testing", 2004).
//!
//! Somebody who knows the network mostly connects to services that exist. A scanner mostly does
//! not. Each first contact with a new service is evidence for one or the other, and the ratio of
//! the two likelihoods is updated until it is conclusive. No time window is involved, so
//! scanning slowly does not help.

use super::{Finding, Severity, Tactic, Tracked, sample};
use crate::config::Config;
use crate::event::{Body, Event, Outcome};
use std::collections::BTreeSet;
use std::net::IpAddr;
use undertow_packet::decode::proto;

/// Probability that a first contact succeeds, for an ordinary host and for a scanner.
const P_BENIGN: f64 = 0.8;
const P_SCANNER: f64 = 0.2;
/// Wrong alarms allowed, and detection wanted.
const ALPHA: f64 = 0.01;
const BETA: f64 = 0.99;
/// Fewer failures than this are never called a scan, whatever the ratio says: a client whose
/// server is down fails too.
const MIN_FAILURES: usize = 8;
const MAX_CONTACTS: usize = 8192;

#[derive(Default)]
struct Source {
    log_ratio: f64,
    seen: BTreeSet<(IpAddr, u16, u8)>,
    failed: usize,
    open: BTreeSet<(IpAddr, u16)>,
}

pub struct Scans(Tracked<IpAddr, Source>);

impl Default for Scans {
    fn default() -> Self {
        Self(Tracked::new(50_000, 6 * 3600))
    }
}

fn unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !v.is_multicast() && !v.is_broadcast() && v.octets()[3] != 255,
        IpAddr::V6(v) => !v.is_multicast(),
    }
}

impl Scans {
    pub fn event(&mut self, cfg: &Config, e: &Event, out: &mut Vec<Finding>) {
        let Some(f) = &e.flow else { return };
        let ok = match &e.body {
            Body::Attempt(a) => a.outcome == Outcome::Accepted,
            // UDP has no handshake, so silence is the only sign. FIN, NULL and similar probes
            // show up as connections that carry nothing.
            // Traceroute sends to unused ports on purpose, with a TTL too small to arrive.
            Body::Flow(r) if r.client_ttl < 32 => return,
            Body::Flow(r) if r.closed && unicast(f.dst) => match f.proto {
                proto::UDP if r.total.packets[1] == 0 && r.total.packets[0] <= 3 => false,
                proto::UDP if r.total.packets[1] > 0 => true,
                proto::TCP
                    if r.midstream
                        && r.total.payload == [0, 0]
                        && r.total.packets[0] <= 2
                        && r.total.packets[1] <= 1 =>
                {
                    false
                }
                _ => return,
            },
            _ => return,
        };
        let s = self.0.get(f.src, e.ts);
        if s.seen.len() >= MAX_CONTACTS || !s.seen.insert((f.dst, f.dport, f.proto)) {
            return;
        }
        if ok {
            s.open.insert((f.dst, f.dport));
            s.log_ratio += (P_SCANNER / P_BENIGN).ln();
        } else {
            s.failed += 1;
            s.log_ratio += ((1.0 - P_SCANNER) / (1.0 - P_BENIGN)).ln();
        }
        // Good behaviour in the past is no credit for the future.
        s.log_ratio = s.log_ratio.max(0.0);
        if ok || s.log_ratio < (BETA / ALPHA).ln() || s.failed < MIN_FAILURES {
            return;
        }
        let hosts: BTreeSet<IpAddr> = s.seen.iter().map(|x| x.0).collect();
        let ports: BTreeSet<u16> = s.seen.iter().map(|x| x.1).collect();
        let inside = cfg.is_home(f.src);
        let outbound = inside && hosts.iter().filter(|h| !cfg.is_home(**h)).count() * 2 > hosts.len();
        // Peer-to-peer software also tries many outside addresses that no longer answer.
        if outbound && hosts.len().max(ports.len()) < 4 * cfg.detect.scan_targets {
            return;
        }
        let vertical = ports.len() > hosts.len();
        let wide = hosts.len().max(ports.len()) >= cfg.detect.scan_targets;
        let severity = match (inside, wide) {
            (true, true) => Severity::High,
            (true, false) => Severity::Medium,
            // The internet scans everyone all the time.
            (false, _) => Severity::Low,
        };
        let (kind, title) = if vertical {
            ("port_scan", format!("Port scan of {} from {}", sample(hosts.iter(), 2), f.src))
        } else {
            ("host_sweep", format!("Sweep for port {} from {}", sample(ports.iter(), 3), f.src))
        };
        let tactic = if inside { Tactic::Discovery } else { Tactic::Reconnaissance };
        let mut x = Finding::new(kind, severity, tactic, if inside { "T1046" } else { "T1595.001" }, f.src)
            .title(title)
            .detail(format!(
                "{} of {} services that this host contacted for the first time did not exist or refused. \
                 Ordinary clients mostly contact services that exist.",
                s.failed,
                s.seen.len()
            ))
            .with("hosts tried", sample(hosts.iter(), 5))
            .with("ports tried", sample(ports.iter(), 10));
        if !s.open.is_empty() {
            x = x.with("found open", sample(s.open.iter().map(|(h, p)| format!("{h}:{p}")), 10));
        }
        if hosts.len() == 1 {
            x = x.target(f.dst);
        }
        out.push(x);
    }
}
