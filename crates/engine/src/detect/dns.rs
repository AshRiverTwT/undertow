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

/// Record type SIG, and the answer size past which it can only be an attack.
const SIG: u16 = 24;
const SIGRED_SIZE: usize = 60_000;

/// Words that appear in scripts and almost never in the text of a TXT record.
const SCRIPT_WORDS: [&str; 14] = [
    "iex",
    "invoke-expression",
    "frombase64string",
    "new-object",
    "downloadstring",
    "nslookup",
    "powershell",
    "[system.",
    "[convert]",
    "while(",
    "foreach",
    "function ",
    "-join",
    "start-process",
];

/// Script code in a TXT record, as sent or base64 encoded. Two script words are needed, and
/// SPF, DKIM keys and verification tokens have none.
fn script_in(txt: &str) -> Option<String> {
    let count = |t: &str| {
        let t = t.to_ascii_lowercase();
        SCRIPT_WORDS.iter().filter(|w| t.contains(*w)).count() + usize::from(t.matches('$').count() >= 3)
    };
    if count(txt) >= 2 {
        return Some(txt.chars().take(80).collect());
    }
    let run = txt
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')))
        .max_by_key(|r| r.len())?;
    if run.len() < 40 {
        return None;
    }
    let decoded = String::from_utf8_lossy(&unbase64(run)).into_owned();
    (count(&decoded) >= 2).then(|| decoded.chars().take(80).collect())
}

fn unbase64(s: &str) -> Vec<u8> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for v in s.bytes().filter_map(val) {
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

pub struct DnsWatch {
    tunnels: Tracked<(IpAddr, String), Tunnel>,
    failed: Tracked<IpAddr, Failed>,
    /// Domains that already sent code to a client.
    code: Tracked<(IpAddr, String), bool>,
}

impl Default for DnsWatch {
    fn default() -> Self {
        Self {
            tunnels: Tracked::new(50_000, 3600),
            failed: Tracked::new(20_000, 600),
            code: Tracked::new(20_000, 3600),
        }
    }
}

impl DnsWatch {
    pub fn event(&mut self, cfg: &Config, e: &Event, out: &mut Vec<Finding>) {
        let (Body::Dns(d), Some(f)) = (&e.body, &e.flow) else { return };
        // SIGRed: a signature record so large that Windows DNS Server miscounts its length and
        // overruns the heap (CVE-2020-1350). Only TCP can carry a message this size.
        if d.response && d.size > SIGRED_SIZE && (d.qtype == SIG || d.answers.iter().any(|a| a.rtype == SIG))
        {
            out.push(
                Finding::new("sigred", Severity::Critical, Tactic::LateralMovement, "T1210", f.dst)
                    .title(format!("DNS answer built to crash or take over {}", f.src))
                    .detail(format!(
                        "A {} byte answer with a SIG record. Windows DNS Server overruns its heap on these \
                         (SIGRed, CVE-2020-1350). Legitimate signatures are a few hundred bytes.",
                        d.size
                    ))
                    .target(f.src)
                    .flow(f)
                    .with("query", d.query.clone()),
            );
        }
        if is_infrastructure(&d.query) || !cfg.is_home(f.src) {
            return;
        }
        let base = registered(&d.query);
        let sub = d.query[..d.query.len() - base.len()].trim_end_matches('.');
        if d.response && d.rcode == NXDOMAIN {
            self.failed(f.src, base, e, out);
        }
        if d.response
            && let Some(code) =
                d.answers.iter().filter(|a| a.rtype == rtype::TXT).find_map(|a| script_in(&a.data))
        {
            let seen = self.code.get((f.src, base.to_owned()), e.ts);
            if !*seen {
                *seen = true;
                out.push(
                    Finding::new("dns_payload", Severity::High, Tactic::CommandAndControl, "T1071.004", f.src)
                        .title(format!("{} received a script over DNS from {base}", f.src))
                        .detail(
                            "A TXT record held program code. Malware fetches its next stage and its commands this \
                             way, because DNS is allowed out where little else is.",
                        )
                        .key(base)
                        .target(f.dst)
                        .flow(f)
                        .with("domain", base.to_owned())
                        .with("code", code),
                );
            }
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
        if n < DGA_NAMES || !(n == DGA_NAMES || n.is_multiple_of(50)) || n < s.ordinary {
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

#[cfg(test)]
mod tests {
    use super::script_in;

    #[test]
    fn finds_scripts_in_txt_records() {
        assert!(script_in("$s='';$i=1;while(1){if(''+(nslookup -q=txt \"l.$i.ns.example\")").is_some());
        // "$_ns = ..." and a loop, base64 encoded.
        let b = crate::event::base64(b"$_ns = 'ns.example.'; function crc($a){ foreach ($c in $a) {} }");
        assert!(script_in(&format!("@{b}")).is_some());
        assert!(script_in("v=spf1 include:_spf.google.com ~all").is_none());
        assert!(
            script_in("v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu5Vx2dLz1z").is_none()
        );
        assert!(script_in("google-site-verification=1x2y3z4w5v6u7t8s9r0q1p2o3n4m5l6k7j8i9h0g").is_none());
    }
}
