//! Large uploads to outside systems.

use super::{Finding, Severity, Tactic, Tracked};
use crate::config::Config;
use crate::event::{Body, Event};
use ahash::AHashMap;
use std::net::IpAddr;

/// Uploads must outweigh downloads by this much. Browsing is the other way round.
const RATIO: f64 = 5.0;

#[derive(Default)]
struct Pair {
    out: u64,
    back: u64,
    next: u64,
}

#[derive(Default)]
struct Host {
    out: u64,
}

pub struct Volumes {
    pairs: Tracked<(IpAddr, IpAddr), Pair>,
    hosts: Tracked<IpAddr, Host>,
    names: AHashMap<IpAddr, String>,
}

impl Default for Volumes {
    fn default() -> Self {
        Self {
            pairs: Tracked::new(100_000, 3600),
            hosts: Tracked::new(50_000, 24 * 3600),
            names: AHashMap::new(),
        }
    }
}

impl Volumes {
    pub fn event(&mut self, cfg: &Config, e: &Event, out: &mut Vec<Finding>) {
        let Some(f) = &e.flow else { return };
        if let Body::Tls(t) = &e.body
            && let Some(n) = &t.sni
            && self.names.len() < 100_000
        {
            self.names.insert(f.dst, n.clone());
        }
        let Body::Flow(r) = &e.body else { return };
        // Whoever opened the connection, what counts is which way the data went.
        let (inside, outside, up, down) = match (cfg.is_home(f.src), cfg.is_home(f.dst)) {
            (true, false) => (f.src, f.dst, r.delta.payload[0], r.delta.payload[1]),
            (false, true) => return,
            _ => return,
        };
        if matches!(outside, IpAddr::V4(v) if v.is_multicast() || v.is_broadcast()) {
            return;
        }
        let total = self.hosts.get(inside, e.ts);
        total.out += up;
        let day = total.out;
        let p = self.pairs.get((inside, outside), e.ts);
        p.out += up;
        p.back += down;
        let limit = (cfg.detect.exfil_min_mb * 1e6) as u64;
        if p.out < p.next.max(limit) || (p.out as f64) < RATIO * p.back as f64 {
            return;
        }
        p.next = p.out * 2;
        let mb = p.out as f64 / 1e6;
        let severity = if p.out >= 10 * limit { Severity::High } else { Severity::Medium };
        let to = self.names.get(&outside).map_or(outside.to_string(), |n| format!("{n} ({outside})"));
        out.push(
            Finding::new("large_upload", severity, Tactic::Exfiltration, "T1048", inside)
                .title(format!("{mb:.0} MB sent to {to}"))
                .detail(format!(
                    "This host sent {:.0} times as much as it received. Backups and file sharing look the same, so \
                     find out whether this destination is one of yours.",
                    p.out as f64 / p.back.max(1) as f64
                ))
                .target(outside)
                .flow(f)
                .with("share of everything it sent today", format!("{:.0}%", 100.0 * p.out as f64 / day.max(1) as f64)),
        );
    }
}
