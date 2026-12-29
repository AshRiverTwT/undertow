//! Data hidden in DNS lookups, and malware that searches for its controller by trying
//! generated names.

use super::domain::{gibberish, is_infrastructure, registered};
use super::{Finding, Severity, Tactic, Tracked, sample};
use crate::config::Config;
use crate::event::{Body, Event};
use crate::flow::entropy;
use crate::proto::dns::{NXDOMAIN, rtype, type_name};
use ahash::AHashSet;
use std::collections::BTreeSet;
use std::net::IpAddr;

/// Distinct generated-looking names that did not exist, from one host.
const DGA_NAMES: usize = 10;
const DGA_SCORE: f64 = 0.0;
const MAX_NAMES: usize = 5000;

#[derive(Default)]
struct Tunnel {
    names: AHashSet<u64>,
    queries: usize,
    bytes: usize,
    answer_bytes: usize,
    text: Vec<u8>,
    types: BTreeSet<u16>,
    example: String,
    next_report: usize,
}

#[derive(Default)]
struct Failed {
    names: BTreeSet<String>,
    ordinary: usize,
}

pub struct DnsWatch {
    tunnels: Tracked<(IpAddr, String), Tunnel>,
    failed: Tracked<IpAddr, Failed>,
}

impl Default for DnsWatch {
    fn default() -> Self {
        Self { tunnels: Tracked::new(50_000, 3600), failed: Tracked::new(20_000, 600) }
    }
}

impl DnsWatch {
    pub fn event(&mut self, cfg: &Config, e: &Event, out: &mut Vec<Finding>) {
        let (Body::Dns(d), Some(f)) = (&e.body, &e.flow) else { return };
        if is_infrastructure(&d.query) || !cfg.is_home(f.src) {
            return;
        }
        let base = registered(&d.query);
        let sub = d.query[..d.query.len() - base.len()].trim_end_matches('.');
        if d.response && d.rcode == NXDOMAIN {
            self.failed(f.src, base, e, out);
        }
        if sub.is_empty() {
            return;
        }
        let t = self.tunnels.get((f.src, base.to_owned()), e.ts);
        if d.response {
            t.answer_bytes += d
                .answers
                .iter()
                .filter(|a| matches!(a.rtype, rtype::TXT | rtype::NULL | rtype::CNAME | rtype::MX))
                .map(|a| a.size)
                .sum::<usize>();
            return;
        }
        t.queries += 1;
        t.types.insert(d.qtype);
        let id = ahash::RandomState::with_seeds(5, 6, 7, 8).hash_one(sub);
        if t.names.len() < MAX_NAMES && t.names.insert(id) {
            t.bytes += sub.len();
            if t.text.len() < 4096 {
                t.text.extend(sub.bytes().filter(|b| *b != b'.'));
            }
            if sub.len() > t.example.len() {
                t.example = d.query.clone();
            }
        }
        let limit = cfg.detect.dns_tunnel_bytes.max(1);
        if t.bytes < t.next_report.max(limit) {
            return;
        }
        let mean = t.bytes as f64 / t.names.len() as f64;
        let bits = entropy(&t.text);
        let fresh = t.names.len() as f64 / t.queries as f64;
        // Long names, nearly all different, with the variety of encoded data. Content networks
        // have long names too, but the same ones again and again.
        if mean < 20.0 || bits < 3.5 || fresh < 0.5 {
            return;
        }
        t.next_report = t.bytes * 2;
        let severity = if t.bytes >= limit * 3 { Severity::High } else { Severity::Medium };
        out.push(
            Finding::new("dns_tunnel", severity, Tactic::CommandAndControl, "T1071.004", f.src)
                .title(format!("Data hidden in DNS lookups for {base}"))
                .detail(format!(
                    "{} different names under one domain carried about {} bytes out, {mean:.0} characters each. \
                     DNS usually passes firewalls, which makes it a way out for data and a way in for commands.",
                    t.names.len(),
                    t.bytes
                ))
                .key(base)
                .flow(f)
                .with("domain", base)
                .with("longest name", &t.example)
                .with("bits per character", format!("{bits:.2}"))
                .with("record types", sample(t.types.iter().map(|t| type_name(*t)), 5))
                .with("bytes in answers", t.answer_bytes),
        );
    }

    fn failed(&mut self, src: IpAddr, base: &str, e: &Event, out: &mut Vec<Finding>) {
        let s = self.failed.get(src, e.ts);
        let label = base.split('.').next().unwrap_or("");
        if label.len() < 7 || gibberish(base) < DGA_SCORE {
            s.ordinary += 1;
            return;
        }
        if s.names.len() >= MAX_NAMES || !s.names.insert(base.to_owned()) {
            return;
        }
        let n = s.names.len();
        if n < DGA_NAMES || !(n == DGA_NAMES || n % 50 == 0) || n < s.ordinary {
            return;
        }
        let severity = if n >= 5 * DGA_NAMES { Severity::High } else { Severity::Medium };
        out.push(
            Finding::new("dga", severity, Tactic::CommandAndControl, "T1568.002", src)
                .title(format!("{src} is looking for computer-generated domains"))
                .detail(format!(
                    "{n} names that do not exist and do not look like words. Malware generates such lists every \
                     day, and its operator registers only one of them."
                ))
                .with("examples", sample(s.names.iter(), 6)),
        );
    }
}
