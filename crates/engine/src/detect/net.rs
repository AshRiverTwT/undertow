//! Tricks below the application layer.

use super::{Finding, Severity, Tactic, Tracked, sample};
use crate::config::Config;
use crate::event::{AnomalyKind, Body, Event};
use ahash::AHashMap;
use std::collections::BTreeSet;
use std::net::IpAddr;
use undertow_packet::Ts;
use undertow_packet::ts::SEC;

const MAX_BINDINGS: usize = 100_000;

#[derive(Default)]
struct Echo {
    bytes: usize,
    packets: usize,
    next: usize,
}

pub struct NetWatch {
    /// The hardware address last seen for each IP address.
    bindings: AHashMap<IpAddr, (String, Ts)>,
    owned: AHashMap<String, BTreeSet<IpAddr>>,
    echo: Tracked<(IpAddr, IpAddr), Echo>,
}

impl Default for NetWatch {
    fn default() -> Self {
        Self { bindings: AHashMap::new(), owned: AHashMap::new(), echo: Tracked::new(20_000, 1800) }
    }
}

impl NetWatch {
    pub fn event(&mut self, cfg: &Config, e: &Event, out: &mut Vec<Finding>) {
        match (&e.body, &e.flow) {
            (Body::Arp(a), _) => self.arp(e.ts, &a.mac, a.ip, a.target, a.op, out),
            (Body::Icmp(i), Some(f)) => {
                // Error messages quote the packet that caused them.
                if i.ordinary || !matches!(i.ty, 0 | 8 | 128 | 129) {
                    return;
                }
                let s = self.echo.get((f.src, f.dst), e.ts);
                s.bytes += i.len as usize;
                s.packets += 1;
                let limit = cfg.detect.icmp_tunnel_bytes;
                if s.bytes < s.next.max(limit) || s.packets < 10 {
                    return;
                }
                s.next = s.bytes * 4;
                let severity = if s.bytes >= 4 * limit { Severity::High } else { Severity::Medium };
                let actor = if cfg.is_home(f.src) || !cfg.is_home(f.dst) { f.src } else { f.dst };
                let target = if actor == f.src { f.dst } else { f.src };
                out.push(
                    Finding::new("icmp_tunnel", severity, Tactic::CommandAndControl, "T1095", actor)
                        .title(format!("Data hidden in pings between {actor} and {target}"))
                        .detail(format!(
                            "{} echo packets carried {} bytes that no ping program sends. Ping tools fill packets \
                             with a fixed pattern.",
                            s.packets, s.bytes
                        ))
                        .target(target)
                        .flow(f)
                        .with("bits per byte", format!("{:.2}", i.entropy)),
                );
            }
            (Body::Anomaly(a), Some(f)) if a.kind == AnomalyKind::SmbCompressionOverflow => out.push(
                Finding::new("smbghost", Severity::Critical, Tactic::PrivilegeEscalation, "T1068", f.src)
                    .title(format!("SMBGhost exploit sent to {}", f.dst))
                    .detail(
                        "An SMB 3 compressed message whose declared sizes overflow when added. Unpatched Windows \
                         10 and Server 2019 then write past a buffer in the kernel (CVE-2020-0796).",
                    )
                    .target(f.dst)
                    .flow(f),
            ),
            (Body::Anomaly(a), Some(f)) => {
                let (title, detail) = match a.kind {
                    AnomalyKind::TcpOverlapConflict => (
                        "TCP segments contradict each other",
                        "Two segments carried different data for the same position. Systems disagree about which \
                         one counts, so this is used to show a sensor something else than the target sees.",
                    ),
                    AnomalyKind::IpFragmentConflict => (
                        "IP fragments contradict each other",
                        "Two fragments of one packet overlap with different data. No honest system sends that.",
                    ),
                    _ => return,
                };
                out.push(
                    Finding::new("evasion", Severity::Medium, Tactic::DefenseEvasion, "T1562", f.src)
                        .title(title)
                        .detail(detail)
                        .target(f.dst)
                        .flow(f),
                );
            }
            _ => {}
        }
    }

    fn arp(&mut self, ts: Ts, mac: &str, ip: IpAddr, target: IpAddr, op: u16, out: &mut Vec<Finding>) {
        // A probe for a free address, and the shared virtual addresses of redundant routers.
        let unspecified = ip.is_unspecified();
        let shared = mac.starts_with("00005e0001") || mac.starts_with("00000c07ac") || mac == "000000000000";
        if unspecified || shared {
            return;
        }
        if self.bindings.len() >= MAX_BINDINGS {
            self.bindings.clear();
            self.owned.clear();
        }
        let old = self.bindings.insert(ip, (mac.to_owned(), ts));
        if let Some((old, seen)) = old.filter(|o| o.0 != mac) {
            let theirs = self.owned.entry(old.clone()).or_default();
            theirs.remove(&ip);
            // A new lease also moves an address, but to a machine that has no other one, and long
            // after the previous owner was last heard.
            let mine = self.owned.get(mac).filter(|m| !m.is_empty());
            if let Some(m) = mine.filter(|_| ts.since(seen) < 300 * SEC) {
                let actor = *m.first().unwrap_or(&ip);
                let gratuitous = ip == target || op == 2;
                out.push(
                    Finding::new(
                        "arp_spoofing",
                        Severity::High,
                        Tactic::CredentialAccess,
                        "T1557.002",
                        actor,
                    )
                    .title(format!("{actor} is pretending to be {ip}"))
                    .detail(format!(
                        "Its network card ({mac}) announced itself as {ip}, which belonged to {old} moments \
                             ago. Traffic for {ip} now passes through it."
                    ))
                    .key(ip.to_string())
                    .target(ip)
                    .with("also owns", sample(m.iter(), 4))
                    .with("unrequested", gratuitous),
                );
                // Do not learn the forged address as the attacker's own.
                return;
            }
        }
        self.owned.entry(mac.to_owned()).or_default().insert(ip);
    }
}
