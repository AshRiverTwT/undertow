//! A traffic lab: a simulated office network with attacks planted in its ordinary traffic,
//! and a scorer that says which of them the engine found and what it reported in error.
//!
//! Everything is generated from a seed, so a run can be repeated exactly.

#![forbid(unsafe_code)]

pub mod apps;
pub mod attacks;
pub mod ndr;
pub mod office;
pub mod rng;
pub mod score;
pub mod wire;

use attacks::{Knobs, Planted};
use office::{Lab, START, at};
use std::sync::{Arc, Mutex};
use undertow_engine::detect::{Alert, Intel, Report};
use undertow_engine::incident::Incident;
use undertow_engine::rules::RuleSet;
use undertow_engine::{Config, Engine, Sink};
use undertow_packet::Ts;

#[derive(Clone, Debug)]
pub struct Options {
    pub seed: u64,
    pub staff: usize,
    pub hours: f64,
    pub knobs: Knobs,
    /// Attacks to plant, by name. Empty means all of them.
    pub only: Vec<String>,
    /// Also plant one intruder's whole campaign.
    pub campaign: bool,
    /// Plant nothing: a quiet day, for counting false alerts.
    pub quiet: bool,
    /// Plant the harder versions instead.
    pub evasive: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            seed: 1,
            staff: 60,
            hours: 4.0,
            knobs: Knobs::default(),
            only: Vec::new(),
            campaign: true,
            quiet: false,
            evasive: false,
        }
    }
}

pub struct Scenario {
    pub packets: Vec<(Ts, Vec<u8>)>,
    pub planted: Vec<Planted>,
}

/// Generates the day's traffic with the attacks in it.
pub fn build(o: &Options) -> Scenario {
    let mut lab = Lab::new(o.seed, o.staff.max(40));
    let end = at(START, o.hours * 3600.0);
    for i in 0..lab.net.workstations.len() {
        office::workday(&mut lab, i, START, end);
    }
    office::infrastructure(&mut lab, START, end);
    let mut planted = attacks::lookalikes(&lab, START, end);
    if !o.quiet {
        let list: Vec<_> = if !o.only.is_empty() {
            attacks::ALL.iter().chain(attacks::EVASIVE).collect()
        } else if o.evasive {
            attacks::EVASIVE.iter().collect()
        } else {
            attacks::ALL.iter().collect()
        };
        let chosen: Vec<_> =
            list.into_iter().filter(|(n, _)| o.only.is_empty() || o.only.iter().any(|x| x == n)).collect();
        // Attackers sit on ordinary workstations, one each, and take turns through the day.
        let mut r = lab.r.fork("placement");
        let first = 6;
        let room = lab.net.workstations.len() - first;
        let span = (o.hours - 2.5).max(0.5) * 3600.0;
        for (k, (_, attack)) in chosen.iter().enumerate() {
            let a = lab.net.workstations[first + k % room].clone();
            let t = at(START, 1800.0 + span * k as f64 / chosen.len().max(1) as f64 + r.unit() * 60.0);
            planted.push(attack(&mut lab, t, &a, &o.knobs));
        }
        if o.campaign && o.only.is_empty() && !o.evasive {
            let a = lab.net.workstations[first - 1].clone();
            planted.extend(attacks::campaign(&mut lab, at(START, 2400.0), &a, &o.knobs));
        }
    }
    Scenario { packets: lab.cap.sorted(), planted }
}

pub fn config() -> Config {
    let mut cfg = Config::from_toml(office::CONFIG).expect("the lab's settings are valid");
    cfg.indicators = Intel::parse(attacks::INTEL).expect("the lab's indicators are valid");
    cfg
}

pub fn rules(cfg: &Config) -> RuleSet {
    let (rules, refused) = RuleSet::load(&[("lab.rules".into(), attacks::RULES.into())], &cfg.rule_vars());
    assert!(refused.is_empty(), "the lab's rules are all supported");
    rules
}

#[derive(Default)]
struct Collected {
    alerts: Vec<Alert>,
    incidents: Vec<Incident>,
}

struct Collect(Arc<Mutex<Collected>>);

impl Sink for Collect {
    fn report(&mut self, r: Report) {
        let mut c = self.0.lock().expect("not poisoned");
        match r {
            Report::Alert { alert, .. } => match c.alerts.iter_mut().find(|a| a.id == alert.id) {
                Some(a) => *a = alert,
                None => c.alerts.push(alert),
            },
            Report::Incident(i) => match c.incidents.iter_mut().find(|x| x.id == i.id) {
                Some(x) => *x = i,
                None => c.incidents.push(i),
            },
        }
    }
}

pub struct Run {
    pub alerts: Vec<Alert>,
    pub incidents: Vec<Incident>,
    pub packets: u64,
    pub bytes: u64,
    pub seconds: f64,
}

/// Feeds the packets to the engine and keeps what it reports.
pub fn analyze(packets: &[(Ts, Vec<u8>)], workers: usize) -> Run {
    let cfg = config();
    let rules = rules(&cfg);
    let out = Arc::new(Mutex::new(Collected::default()));
    let started = std::time::Instant::now();
    let mut e = Engine::new(cfg, rules, workers, Box::new(Collect(out.clone())));
    let mut bytes = 0;
    for (t, f) in packets {
        e.push(*t, 1, f);
        bytes += f.len() as u64;
    }
    e.finish();
    let seconds = started.elapsed().as_secs_f64();
    let c = std::mem::take(&mut *out.lock().expect("not poisoned"));
    Run { alerts: c.alerts, incidents: c.incidents, packets: packets.len() as u64, bytes, seconds }
}

/// Writes the scenario as a capture file.
pub fn write_pcap(packets: &[(Ts, Vec<u8>)], w: impl std::io::Write) -> std::io::Result<()> {
    let mut p = undertow_packet::capfile::PcapWriter::new(w, 1)?;
    for (t, f) in packets {
        p.write(*t, f)?;
    }
    p.finish()?.flush()
}
