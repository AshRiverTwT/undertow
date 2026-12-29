//! Suspicious use of HTTP, TLS and SSH that needs no history.

use super::{Finding, Severity, Tactic, Tracked};
use crate::config::Config;
use crate::event::{Body, Event, FlowKey, Http, Tls};
use std::net::IpAddr;

const HARMLESS_ENDINGS: [&str; 12] =
    [".jpg", ".jpeg", ".png", ".gif", ".ico", ".css", ".txt", ".html", ".php", ".svg", ".woff", ".mp3"];
/// Ports where each protocol is at home.
const TLS_PORTS: [u16; 14] = [443, 465, 563, 636, 853, 989, 990, 993, 995, 3389, 5061, 5223, 8443, 9443];

#[derive(Default)]
struct Destination {
    odd_tls: bool,
}

pub struct Web {
    seen: Tracked<(IpAddr, IpAddr, u16), Destination>,
}

impl Default for Web {
    fn default() -> Self {
        Self { seen: Tracked::new(50_000, 24 * 3600) }
    }
}

impl Web {
    pub fn event(&mut self, cfg: &Config, e: &Event, out: &mut Vec<Finding>) {
        let Some(f) = &e.flow else { return };
        let outbound = cfg.is_home(f.src) && !cfg.is_home(f.dst);
        match &e.body {
            Body::Http(h) if cfg.is_home(f.src) => program_download(f, h, outbound, out),
            Body::Tls(t) if outbound => self.tls(e, f, t, out),
            Body::Ssh(_) if outbound && f.dport == 443 => out.push(
                Finding::new(
                    "protocol_mismatch",
                    Severity::Medium,
                    Tactic::CommandAndControl,
                    "T1571",
                    f.src,
                )
                .title(format!("SSH to {} on the port for web traffic", f.dst))
                .detail("Firewalls usually let port 443 out. SSH on it is a common way to tunnel past them.")
                .target(f.dst)
                .flow(f),
            ),
            _ => {}
        }
    }

    fn tls(&mut self, e: &Event, f: &FlowKey, t: &Tls, out: &mut Vec<Finding>) {
        let d = self.seen.get((f.src, f.dst, f.dport), e.ts);
        let Some(c) = t.cert.as_ref().filter(|_| !d.odd_tls) else { return };
        // One of these alone is common: appliances, test systems. Together they describe a server
        // that somebody set up quickly and did not mean to be visited by name.
        let mut why = Vec::new();
        if c.self_signed {
            why.push("its certificate is signed by itself");
        }
        if t.sni.is_none() {
            why.push("the client named no server");
        }
        if !TLS_PORTS.contains(&f.dport) {
            why.push("the port is unusual for TLS");
        }
        if e.ts > c.not_after || e.ts < c.not_before {
            why.push("the certificate is not valid at this time");
        }
        if !c.self_signed || why.len() < 3 {
            return;
        }
        d.odd_tls = true;
        out.push(
            Finding::new(
                "improvised_tls_server",
                Severity::Medium,
                Tactic::CommandAndControl,
                "T1573",
                f.src,
            )
            .title(format!("Encrypted connection to an improvised server at {}:{}", f.dst, f.dport))
            .detail(format!("Taken together, these are typical of attack tools: {}.", why.join(", ")))
            .target(f.dst)
            .flow(f)
            .with("certificate subject", if c.subject.is_empty() { "(empty)" } else { &c.subject })
            .with("JA4", t.ja4.as_deref().unwrap_or("none"))
            .with("JA3S", t.ja3s.as_deref().unwrap_or("none")),
        );
    }
}

fn program_download(f: &FlowKey, h: &Http, outbound: bool, out: &mut Vec<Finding>) {
    let Some(magic @ ("windows-executable" | "linux-executable")) = h.file_magic else { return };
    if !outbound {
        return;
    }
    let path = h.uri.split(['?', '#']).next().unwrap_or("").to_ascii_lowercase();
    let ty = h.response_type.to_ascii_lowercase();
    let disguised = HARMLESS_ENDINGS.iter().any(|e| path.ends_with(e))
        || ty.starts_with("image/")
        || ty.starts_with("text/")
        || ty.starts_with("audio/");
    let by_address = h.host.parse::<IpAddr>().is_ok();
    let (severity, title, technique) = match (disguised, by_address) {
        (true, _) => (Severity::High, "Program downloaded under a false name", "T1036.008"),
        (false, true) => (Severity::Medium, "Program downloaded from a bare address", "T1105"),
        _ => return,
    };
    out.push(
        Finding::new("program_download", severity, Tactic::Execution, technique, f.src)
            .title(title)
            .detail(format!(
                "The response is a {} but {}.",
                magic.replace('-', " "),
                if disguised {
                    "the address or declared type says otherwise"
                } else {
                    "comes from an IP address instead of a named site, which ordinary software does not do"
                }
            ))
            .key(format!("{}{}", h.host, path))
            .target(f.dst)
            .flow(f)
            .with("address", format!("http://{}{}", h.host, h.uri))
            .with("declared type", &h.response_type)
            .with("program making the request", &h.user_agent),
    );
}
