//! Behavioural detection: conclusions from how hosts act over time, not from single packets.

mod ad;
mod auth;
mod beacon;
mod dns;
mod domain;
mod intel;
mod net;
mod scan;
mod volume;
mod web;

use crate::config::Config;
use crate::event::{Body, Event, FlowKey};
use crate::incident::{Correlator, Incident};
use crate::rules::{Rule, RuleSet, Thresholds};
use ahash::AHashMap;
use serde::Serialize;
use std::net::IpAddr;
use std::sync::Arc;
use undertow_packet::Ts;
use undertow_packet::ts::SEC;

pub use beacon::{BeaconScore, score as beacon_score};
pub use domain::{gibberish, registered};
pub use intel::Intel;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// MITRE ATT&CK tactics, in the order an intrusion usually passes through them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tactic {
    Reconnaissance,
    InitialAccess,
    Execution,
    Persistence,
    PrivilegeEscalation,
    DefenseEvasion,
    CredentialAccess,
    Discovery,
    LateralMovement,
    Collection,
    CommandAndControl,
    Exfiltration,
    Impact,
}

/// What a detector concluded.
#[derive(Clone, Debug)]
pub struct Finding {
    pub kind: &'static str,
    pub title: String,
    /// One or two sentences for the analyst: what was seen and why it matters.
    pub detail: String,
    pub severity: Severity,
    pub tactic: Tactic,
    pub technique: String,
    /// The host that did it.
    pub actor: IpAddr,
    pub target: Option<IpAddr>,
    pub port: Option<u16>,
    pub flow: Option<FlowKey>,
    pub evidence: Vec<(&'static str, String)>,
    /// Separates findings of one kind between the same hosts, such as a domain name.
    pub key: String,
    pub sid: Option<u32>,
}

impl Finding {
    pub fn new(
        kind: &'static str,
        severity: Severity,
        tactic: Tactic,
        technique: &str,
        actor: IpAddr,
    ) -> Self {
        Self {
            kind,
            title: String::new(),
            detail: String::new(),
            severity,
            tactic,
            technique: technique.to_owned(),
            actor,
            target: None,
            port: None,
            flow: None,
            evidence: Vec::new(),
            key: String::new(),
            sid: None,
        }
    }
    pub fn title(mut self, t: impl Into<String>) -> Self {
        self.title = t.into();
        self
    }
    pub fn detail(mut self, t: impl Into<String>) -> Self {
        self.detail = t.into();
        self
    }
    pub fn target(mut self, ip: IpAddr) -> Self {
        self.target = Some(ip);
        self
    }
    pub fn flow(mut self, f: &FlowKey) -> Self {
        self.flow = Some(*f);
        self.port = Some(f.dport);
        self
    }
    pub fn port(mut self, p: u16) -> Self {
        self.port = Some(p);
        self
    }
    pub fn key(mut self, k: impl Into<String>) -> Self {
        self.key = k.into();
        self
    }
    pub fn with(mut self, k: &'static str, v: impl ToString) -> Self {
        self.evidence.push((k, v.to_string()));
        self
    }
}

/// A finding with its history. The same finding again only raises the count.
#[derive(Clone, Debug, Serialize)]
pub struct Alert {
    pub id: u64,
    pub first: Ts,
    pub last: Ts,
    pub count: u64,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<u32>,
    pub title: String,
    pub detail: String,
    pub severity: Severity,
    pub tactic: Tactic,
    pub technique: String,
    pub actor: IpAddr,
    pub target: Option<IpAddr>,
    pub port: Option<u16>,
    pub flow_id: Option<u64>,
    pub community_id: Option<String>,
    pub evidence: Vec<(&'static str, String)>,
    pub incident: Option<u64>,
}

#[derive(Clone, Debug)]
pub enum Report {
    Alert { alert: Alert, new: bool },
    Incident(Incident),
}

/// Findings with the same subject within this time become one alert.
const MERGE_WINDOW: u64 = 3600 * SEC;
const MAX_ALERT_KEYS: usize = 50_000;

type AlertKey = (&'static str, Option<u32>, IpAddr, Option<IpAddr>, String);

/// Runs every detector over the ordered events, and turns findings into alerts and incidents.
pub struct Analyst {
    cfg: Arc<Config>,
    rules: Arc<RuleSet>,
    thresholds: Thresholds,
    scan: scan::Scans,
    beacon: beacon::Beacons,
    dns: dns::DnsWatch,
    auth: auth::Auth,
    ad: ad::ActiveDirectory,
    net: net::NetWatch,
    volume: volume::Volumes,
    web: web::Web,
    intel: Intel,
    alerts: AHashMap<AlertKey, Alert>,
    next_id: u64,
    /// When the alert table was last cleared of old alerts.
    pruned: Ts,
    correlator: Correlator,
}

impl Analyst {
    pub fn new(cfg: Arc<Config>, rules: Arc<RuleSet>) -> Self {
        let intel = Intel::from_config(&cfg);
        Self {
            cfg,
            rules,
            thresholds: Thresholds::default(),
            scan: scan::Scans::default(),
            beacon: beacon::Beacons::default(),
            dns: dns::DnsWatch::default(),
            auth: auth::Auth::default(),
            ad: ad::ActiveDirectory::default(),
            net: net::NetWatch::default(),
            volume: volume::Volumes::default(),
            web: web::Web::default(),
            intel,
            alerts: AHashMap::new(),
            next_id: 1,
            pruned: Ts(0),
            correlator: Correlator::default(),
        }
    }

    pub fn event(&mut self, e: &Event, out: &mut Vec<Report>) {
        let mut found = Vec::new();
        if let (Body::RuleHit(h), Some(f)) = (&e.body, &e.flow) {
            let r = &self.rules.rules[h.rule as usize];
            let (src, dst) = match h.dir {
                crate::event::Dir::ToServer => (f.src, f.dst),
                crate::event::Dir::ToClient => (f.dst, f.src),
            };
            if r.threshold.is_none_or(|t| self.thresholds.allow(h.rule, t, src, dst, e.ts)) {
                found.push(rule_finding(r, src, dst, f, &self.cfg));
            }
        } else {
            let cfg = &self.cfg;
            let trusted = e.flow.is_some_and(|f| cfg.trusted_scanners.iter().any(|n| n.contains(f.src)));
            if !trusted {
                self.scan.event(cfg, e, &mut found);
                self.beacon.event(cfg, e, &mut found);
                self.dns.event(cfg, e, &mut found);
                self.auth.event(cfg, e, &mut found);
                self.ad.event(cfg, e, &mut found);
                self.net.event(cfg, e, &mut found);
                self.volume.event(cfg, e, &mut found);
                self.web.event(cfg, e, &mut found);
            }
            self.intel.event(cfg, e, &mut found);
        }
        for f in found {
            self.raise(f, e.ts, out);
        }
    }

    /// Runs what depends on time passing. `last` means that nothing more will come.
    pub fn tick(&mut self, now: Ts, last: bool, out: &mut Vec<Report>) {
        let mut found = Vec::new();
        self.beacon.tick(&self.cfg, now, last, &mut found);
        for f in found {
            self.raise(f, now, out);
        }
        self.correlator.flush(out);
    }

    fn raise(&mut self, f: Finding, ts: Ts, out: &mut Vec<Report>) {
        let key = (f.kind, f.sid, f.actor, f.target, f.key.clone());
        if let Some(a) = self.alerts.get_mut(&key)
            && ts.since(a.last) < MERGE_WINDOW
        {
            a.count += 1;
            a.last = ts;
            // A detector may learn more, or become more worried, as an attack goes on.
            if f.severity >= a.severity {
                (a.severity, a.title, a.detail, a.evidence) = (f.severity, f.title, f.detail, f.evidence);
            }
            let a = a.clone();
            self.correlator.update(&a);
            out.push(Report::Alert { alert: a, new: false });
            return;
        }
        // A full table is cleared at most once a minute. When every alert in it is recent, a
        // flood of new ones would otherwise make each of them walk the whole table.
        if self.alerts.len() >= MAX_ALERT_KEYS && ts.since(self.pruned) >= 60 * SEC {
            self.pruned = ts;
            self.alerts.retain(|_, a| ts.since(a.last) < MERGE_WINDOW);
        }
        let mut a = Alert {
            id: self.next_id,
            first: ts,
            last: ts,
            count: 1,
            kind: f.kind,
            sid: f.sid,
            title: f.title,
            detail: f.detail,
            severity: f.severity,
            tactic: f.tactic,
            technique: f.technique,
            actor: f.actor,
            target: f.target,
            port: f.port,
            flow_id: f.flow.map(|x| x.id),
            community_id: f.flow.map(|x| x.community_id()),
            evidence: f.evidence,
            incident: None,
        };
        self.next_id += 1;
        a.incident = self.correlator.add(&a, &self.cfg);
        if self.alerts.len() < MAX_ALERT_KEYS {
            self.alerts.insert(key, a.clone());
        }
        out.push(Report::Alert { alert: a, new: true });
    }
}

fn rule_finding(r: &Rule, src: IpAddr, dst: IpAddr, f: &FlowKey, cfg: &Config) -> Finding {
    // Rules may name their technique. Otherwise the class says roughly what kind of thing it is.
    let (tactic, fallback) = match r.classtype.as_str() {
        "attempted-recon" | "network-scan" | "successful-recon-limited" | "successful-recon-largescale" => {
            (Tactic::Discovery, "T1046")
        }
        "trojan-activity" | "command-and-control" | "domain-c2" | "coin-mining" => {
            (Tactic::CommandAndControl, "T1071")
        }
        "credential-theft" | "default-login-attempt" | "suspicious-login" => {
            (Tactic::CredentialAccess, "T1110")
        }
        "attempted-dos" | "successful-dos" | "denial-of-service" => (Tactic::Impact, "T1498"),
        "protocol-command-decode" | "policy-violation" => (Tactic::DefenseEvasion, "T1036"),
        _ => (Tactic::InitialAccess, "T1190"),
    };
    let technique = r.meta("mitre_technique_id").next().unwrap_or(fallback).to_owned();
    let tactic = r.meta("mitre_tactic_name").next().and_then(tactic_by_name).unwrap_or(tactic);
    let severity = match r.priority {
        1 => Severity::High,
        2 => Severity::Medium,
        _ => Severity::Low,
    };
    let where_from = if cfg.is_home(src) { "a protected host" } else { "outside" };
    Finding { technique, sid: Some(r.sid), ..Finding::new("rule", severity, tactic, "", src) }
        .title(r.msg.clone())
        .detail(format!("Traffic from {where_from} matched signature {} (revision {}).", r.sid, r.rev))
        .target(dst)
        .flow(f)
        .with("class", if r.classtype.is_empty() { "none" } else { &r.classtype })
        .with("reference", r.references.first().map_or("none", |s| s.as_str()))
}

fn tactic_by_name(n: &str) -> Option<Tactic> {
    Some(match n {
        "Reconnaissance" => Tactic::Reconnaissance,
        "Initial_Access" => Tactic::InitialAccess,
        "Execution" => Tactic::Execution,
        "Persistence" => Tactic::Persistence,
        "Privilege_Escalation" => Tactic::PrivilegeEscalation,
        "Defense_Evasion" => Tactic::DefenseEvasion,
        "Credential_Access" => Tactic::CredentialAccess,
        "Discovery" => Tactic::Discovery,
        "Lateral_Movement" => Tactic::LateralMovement,
        "Collection" => Tactic::Collection,
        "Command_And_Control" => Tactic::CommandAndControl,
        "Exfiltration" => Tactic::Exfiltration,
        "Impact" => Tactic::Impact,
        _ => return None,
    })
}

/// A map for per-host state that cannot grow without limit. When it is full, entries that have
/// not been used for `idle` seconds go, and if that is not enough, everything does.
pub(crate) struct Tracked<K, V> {
    map: AHashMap<K, (Ts, V)>,
    max: usize,
    idle: u64,
}

impl<K: std::hash::Hash + Eq, V: Default> Tracked<K, V> {
    pub fn new(max: usize, idle_secs: u64) -> Self {
        Self { map: AHashMap::new(), max, idle: idle_secs * SEC }
    }
    /// The entry for `k`, which starts afresh after a long silence.
    pub fn get(&mut self, k: K, now: Ts) -> &mut V {
        if self.map.len() >= self.max && !self.map.contains_key(&k) {
            let idle = self.idle;
            self.map.retain(|_, (t, _)| now.since(*t) < idle);
            if self.map.len() >= self.max {
                self.map.clear();
            }
        }
        let e = self.map.entry(k).or_insert_with(|| (now, V::default()));
        if now.since(e.0) >= self.idle {
            e.1 = V::default();
        }
        e.0 = now;
        &mut e.1
    }
    pub fn peek(&self, k: &K) -> Option<&V> {
        self.map.get(k).map(|e| &e.1)
    }
}

/// The start of a list for display, with a note on how many more there are.
pub(crate) fn sample<T: ToString>(items: impl Iterator<Item = T>, max: usize) -> String {
    let all: Vec<String> = items.map(|i| i.to_string()).collect();
    let more = all.len().saturating_sub(max);
    let s = all[..all.len().min(max)].join(", ");
    if more > 0 { format!("{s} and {more} more") } else { s }
}
