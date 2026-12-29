//! Joins alerts into incidents.
//!
//! An intrusion is a chain: an outside address attacks a host, that host scans others, one of
//! them gives in and starts talking to the controller. Every alert names who did something to
//! whom, so the chain can be followed by asking whether today's actor was touched before.

use crate::config::Config;
use crate::detect::{Alert, Report, Severity, Tactic};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use undertow_packet::Ts;
use undertow_packet::ts::SEC;

/// An incident takes no new alerts after a quiet day.
const OPEN_FOR: u64 = 24 * 3600 * SEC;
const MAX_ALERTS: usize = 2000;
const MAX_OPEN: usize = 5000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// An address outside the protected networks.
    Outside,
    /// A protected host that acts for the attacker.
    Suspect,
    /// A protected host that was attacked, with no sign that it worked.
    Target,
}

#[derive(Clone, Debug, Serialize)]
pub struct Incident {
    pub id: u64,
    pub first: Ts,
    pub last: Ts,
    pub title: String,
    pub severity: Severity,
    /// 0 to 100.
    pub score: u32,
    pub hosts: BTreeMap<IpAddr, Role>,
    pub tactics: BTreeSet<Tactic>,
    pub techniques: BTreeSet<String>,
    pub alerts: Vec<u64>,
    /// Set if this incident turned out to be part of another one.
    pub merged_into: Option<u64>,
    #[serde(skip)]
    weights: BTreeMap<(&'static str, Option<u32>), f64>,
    #[serde(skip)]
    dirty: bool,
}

#[derive(Default)]
pub struct Correlator {
    open: BTreeMap<u64, Incident>,
    next_id: u64,
    changed: Vec<Incident>,
}

fn weight(s: Severity) -> f64 {
    match s {
        Severity::Low => 0.05,
        Severity::Medium => 0.25,
        Severity::High => 0.5,
        Severity::Critical => 0.8,
    }
}

/// Whether the other end of this kind of alert identifies the attacker's own system.
fn controller(a: &Alert) -> bool {
    a.tactic == Tactic::CommandAndControl || a.tactic == Tactic::Exfiltration
}

impl Incident {
    fn touches(&self, a: &Alert, cfg: &Config) -> bool {
        // An outside target links two hosts only if it is the attacker's system. Two people who
        // both downloaded something from a large site have nothing to do with each other.
        self.hosts.contains_key(&a.actor)
            || a.target.is_some_and(|t| {
                if cfg.is_home(t) {
                    // Two attackers may hit the same server, so a shared target needs a suspect.
                    self.hosts.get(&t) == Some(&Role::Suspect)
                } else {
                    controller(a) && self.hosts.contains_key(&t)
                }
            })
    }

    fn include(&mut self, a: &Alert, cfg: &Config) {
        self.last = self.last.max(a.last);
        self.first = self.first.min(a.first);
        if cfg.is_home(a.actor) {
            self.hosts.insert(a.actor, Role::Suspect);
        } else {
            self.hosts.insert(a.actor, Role::Outside);
        }
        if let Some(t) = a.target {
            let role = if cfg.is_home(t) { Role::Target } else { Role::Outside };
            self.hosts.entry(t).or_insert(role);
        }
        self.tactics.insert(a.tactic);
        if !a.technique.is_empty() {
            self.techniques.insert(a.technique.clone());
        }
        self.weigh(a);
    }

    fn weigh(&mut self, a: &Alert) {
        // The same detector again is not new evidence, so each kind counts once at its worst.
        let w = self.weights.entry((a.kind, a.sid)).or_default();
        *w = w.max(weight(a.severity));
        self.severity = self.severity.max(a.severity);
        // Independent signs add up, and more so if they belong to different stages of an attack.
        let doubt: f64 = self.weights.values().map(|w| 1.0 - w).product();
        let stages = 1.0 + 0.1 * (self.tactics.len() as f64 - 1.0);
        self.score = (100.0 * (1.0 - doubt.powf(stages))).round() as u32;
        if self.score >= 90 && self.tactics.len() >= 3 {
            self.severity = Severity::Critical;
        }
        self.dirty = true;
    }

    fn name(&mut self, a: &Alert) {
        let suspects: Vec<&IpAddr> =
            self.hosts.iter().filter(|h| *h.1 == Role::Suspect).map(|h| h.0).collect();
        self.title = if self.tactics.len() >= 3 && !suspects.is_empty() {
            let last = self.tactics.last().map_or("", |t| stage(*t));
            match suspects[..] {
                [one] => format!("Intrusion on {one}, reaching {last}"),
                _ => format!("Intrusion across {} hosts, reaching {last}", suspects.len()),
            }
        } else if self.alerts.len() <= 1 || a.severity >= self.severity {
            a.title.clone()
        } else {
            std::mem::take(&mut self.title)
        };
    }
}

fn stage(t: Tactic) -> &'static str {
    match t {
        Tactic::Reconnaissance => "reconnaissance",
        Tactic::InitialAccess => "initial access",
        Tactic::Execution => "execution",
        Tactic::Persistence => "persistence",
        Tactic::PrivilegeEscalation => "privilege escalation",
        Tactic::DefenseEvasion => "evasion",
        Tactic::CredentialAccess => "credential theft",
        Tactic::Discovery => "discovery",
        Tactic::LateralMovement => "lateral movement",
        Tactic::Collection => "collection",
        Tactic::CommandAndControl => "command and control",
        Tactic::Exfiltration => "exfiltration",
        Tactic::Impact => "impact",
    }
}

impl Correlator {
    /// Puts a new alert in its place, and returns the incident's number. A weak alert that fits
    /// nowhere does not open an incident.
    pub fn add(&mut self, a: &Alert, cfg: &Config) -> Option<u64> {
        let old: Vec<u64> =
            self.open.iter().filter(|(_, i)| a.first.since(i.last) >= OPEN_FOR).map(|(k, _)| *k).collect();
        old.iter().for_each(|k| drop(self.open.remove(k)));

        let related: Vec<u64> =
            self.open.iter().filter(|(_, i)| i.touches(a, cfg)).map(|(k, _)| *k).collect();
        let id = match related.first() {
            Some(id) => *id,
            None if a.severity == Severity::Low || self.open.len() >= MAX_OPEN => return None,
            None => {
                self.next_id += 1;
                let i = Incident {
                    id: self.next_id,
                    first: a.first,
                    last: a.last,
                    title: String::new(),
                    severity: a.severity,
                    score: 0,
                    hosts: BTreeMap::new(),
                    tactics: BTreeSet::new(),
                    techniques: BTreeSet::new(),
                    alerts: Vec::new(),
                    merged_into: None,
                    weights: BTreeMap::new(),
                    dirty: true,
                };
                self.open.insert(self.next_id, i);
                self.next_id
            }
        };
        // This alert may be the missing link between incidents that looked separate.
        for other in related.iter().skip(1) {
            let Some(mut o) = self.open.remove(other) else { continue };
            let Some(i) = self.open.get_mut(&id) else { continue };
            i.first = i.first.min(o.first);
            for (h, r) in &o.hosts {
                let e = i.hosts.entry(*h).or_insert(*r);
                if *r == Role::Suspect {
                    *e = Role::Suspect;
                }
            }
            i.tactics.extend(&o.tactics);
            i.techniques.extend(o.techniques.iter().cloned());
            i.alerts.append(&mut o.alerts.clone());
            for (k, w) in &o.weights {
                let e = i.weights.entry(*k).or_default();
                *e = e.max(*w);
            }
            i.severity = i.severity.max(o.severity);
            o.merged_into = Some(id);
            self.changed.push(o);
        }
        let i = self.open.get_mut(&id)?;
        if i.alerts.len() < MAX_ALERTS {
            i.alerts.push(a.id);
        }
        i.include(a, cfg);
        i.name(a);
        Some(id)
    }

    /// An alert happened again, or got worse.
    pub fn update(&mut self, a: &Alert) {
        if let Some(i) = a.incident.and_then(|id| self.open.get_mut(&id)) {
            i.last = i.last.max(a.last);
            i.weigh(a);
        }
    }

    /// Reports every incident that changed since the last call.
    pub fn flush(&mut self, out: &mut Vec<Report>) {
        for i in self.open.values_mut().filter(|i| i.dirty) {
            i.dirty = false;
            out.push(Report::Incident(i.clone()));
        }
        out.extend(self.changed.drain(..).map(Report::Incident));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(id: u64, sev: Severity, tactic: Tactic, actor: &str, target: &str) -> Alert {
        Alert {
            id,
            first: Ts(id * SEC),
            last: Ts(id * SEC),
            count: 1,
            kind: Box::leak(format!("k{id}").into_boxed_str()),
            sid: None,
            title: format!("alert {id}"),
            detail: String::new(),
            severity: sev,
            tactic,
            technique: "T1".into(),
            actor: actor.parse().unwrap(),
            target: Some(target.parse().unwrap()),
            port: None,
            flow_id: None,
            community_id: None,
            evidence: Vec::new(),
            incident: None,
        }
    }

    #[test]
    fn follows_an_intrusion_from_host_to_host() {
        use {Severity::*, Tactic::*};
        let (mut c, cfg) = (Correlator::default(), Config::default());
        assert_eq!(c.add(&alert(1, High, InitialAccess, "8.8.4.4", "10.0.0.5"), &cfg), Some(1));
        assert_eq!(c.add(&alert(2, High, LateralMovement, "10.0.0.5", "10.0.0.9"), &cfg), Some(1));
        assert_eq!(c.add(&alert(3, High, CommandAndControl, "10.0.0.9", "8.8.4.4"), &cfg), Some(1));
        let mut out = Vec::new();
        c.flush(&mut out);
        let Report::Incident(i) = &out[0] else { panic!() };
        assert_eq!(i.hosts[&"10.0.0.9".parse::<IpAddr>().unwrap()], Role::Suspect);
        assert_eq!(
            (i.severity, i.title.as_str()),
            (Critical, "Intrusion across 2 hosts, reaching command and control")
        );
    }

    #[test]
    fn unrelated_hosts_stay_apart_until_something_links_them() {
        use {Severity::*, Tactic::*};
        let (mut c, cfg) = (Correlator::default(), Config::default());
        c.add(&alert(1, High, Execution, "10.0.0.1", "9.9.9.9"), &cfg);
        assert_eq!(c.add(&alert(2, High, Execution, "10.0.0.2", "9.9.9.9"), &cfg), Some(2));
        // The first host attacks the second, which was already acting up.
        assert_eq!(c.add(&alert(3, High, LateralMovement, "10.0.0.1", "10.0.0.2"), &cfg), Some(1));
        let mut out = Vec::new();
        c.flush(&mut out);
        assert!(
            out.iter().any(|r| matches!(r, Report::Incident(i) if i.id == 2 && i.merged_into == Some(1)))
        );
    }

    #[test]
    fn background_noise_opens_nothing() {
        let (mut c, cfg) = (Correlator::default(), Config::default());
        let a = alert(1, Severity::Low, Tactic::Reconnaissance, "8.8.8.8", "10.0.0.1");
        assert_eq!(c.add(&a, &cfg), None);
    }
}
