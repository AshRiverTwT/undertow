//! Finds malware that checks in with its controller at regular intervals.
//!
//! People produce traffic in bursts. An implant sleeps, asks for orders, and sleeps again, with
//! some random jitter to look less regular. Averages are easily spoilt by a few outliers, such
//! as a laptop that was closed for lunch, so the score uses medians throughout.

use super::{Finding, Severity, Tactic};
use crate::config::Config;
use crate::event::{Body, Event};
use ahash::{AHashMap, AHashSet};
use std::net::IpAddr;
use undertow_packet::Ts;
use undertow_packet::decode::proto;

const MAX_PAIRS: usize = 100_000;
const MAX_CONTACTS: usize = 4096;
/// Faster than this is a transfer or a game, not an implant asking for orders.
const MIN_INTERVAL: f64 = 2.0;
/// Slices of the observation time used to measure how steadily contacts are spread.
const SLICES: usize = 24;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BeaconScore {
    pub total: f64,
    pub interval: f64,
    pub size: f64,
    pub coverage: f64,
    /// Median seconds between contacts.
    pub period: f64,
    /// Typical deviation from the period, as a fraction of it.
    pub jitter: f64,
}

fn median(v: &mut [f64]) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_unstable_by(f64::total_cmp);
    let m = v.len() / 2;
    if v.len() % 2 == 1 { v[m] } else { (v[m - 1] + v[m]) / 2.0 }
}

/// Median absolute deviation from the median, as a fraction of the median.
fn dispersion(v: &[f64]) -> (f64, f64) {
    let m = median(&mut v.to_vec());
    let d = median(&mut v.iter().map(|x| (x - m).abs()).collect::<Vec<_>>());
    (m, if m > 0.0 { d / m } else { 1.0 })
}

/// Scores contacts given as (seconds, bytes sent), in order of time.
pub fn score(contacts: &[(f64, u32)]) -> Option<BeaconScore> {
    // Requests sent together are one contact.
    let mut merged: Vec<(f64, f64)> = Vec::with_capacity(contacts.len());
    for (t, b) in contacts {
        match merged.last_mut() {
            Some(l) if t - l.0 < 1.0 => l.1 += f64::from(*b),
            _ => merged.push((*t, f64::from(*b))),
        }
    }
    let (first, last) = (merged.first()?.0, merged.last()?.0);
    let gaps: Vec<f64> = merged.windows(2).map(|w| w[1].0 - w[0].0).collect();
    if gaps.len() < 3 {
        return None;
    }
    let (period, d) = dispersion(&gaps);
    // Independent arrivals (a Poisson process) have a dispersion of about 0.69. A uniform jitter
    // of ±j gives j/2.
    let interval = (1.0 - d / 0.69).clamp(0.0, 1.0);
    let (_, ds) = dispersion(&merged.iter().map(|m| m.1).collect::<Vec<_>>());
    let size = (1.0 - ds).clamp(0.0, 1.0);
    let slices = SLICES.min(merged.len() / 2).max(1);
    let mut used = vec![false; slices];
    for (t, _) in &merged {
        let i = ((t - first) / (last - first).max(1e-9) * slices as f64) as usize;
        used[i.min(slices - 1)] = true;
    }
    let coverage = used.iter().filter(|u| **u).count() as f64 / slices as f64;
    let total = 0.55 * interval + 0.2 * size + 0.25 * coverage;
    Some(BeaconScore { total, interval, size, coverage, period, jitter: d })
}

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Pair {
    src: IpAddr,
    dst: IpAddr,
    dport: u16,
}

#[derive(Default)]
struct Contacts {
    times: Vec<(Ts, u32)>,
    /// Number of contacts at which the pair is scored again.
    next: usize,
    dirty: bool,
    app: &'static str,
    reported: bool,
}

#[derive(Default)]
pub struct Beacons {
    pairs: AHashMap<Pair, Contacts>,
    /// Who talks to each outside address. Something that many hosts use is a common service.
    clients: AHashMap<(IpAddr, u16), AHashSet<IpAddr>>,
    hosts: AHashSet<IpAddr>,
    names: AHashMap<IpAddr, String>,
}

/// Protocols that keep time or keep alive by design.
fn periodic_by_design(port: u16, pr: u8) -> bool {
    match pr {
        proto::UDP => {
            matches!(port, 53 | 67 | 68 | 123 | 137 | 138 | 161 | 500 | 1900 | 3478 | 4500 | 5353 | 5355)
        }
        _ => matches!(port, 53 | 853 | 5223 | 5228),
    }
}

impl Beacons {
    pub fn event(&mut self, cfg: &Config, e: &Event, out: &mut Vec<Finding>) {
        let Some(f) = &e.flow else { return };
        let name = match &e.body {
            Body::Tls(t) => t.sni.as_ref(),
            Body::Http(h) => Some(&h.host),
            _ => None,
        };
        if let Some(n) = name.filter(|n| !n.is_empty() && self.names.len() < MAX_PAIRS) {
            self.names.insert(f.dst, n.clone());
        }
        let Body::Flow(r) = &e.body else { return };
        if !cfg.is_home(f.src) || cfg.is_home(f.dst) || periodic_by_design(f.dport, f.proto) {
            return;
        }
        if self.hosts.len() < MAX_PAIRS {
            self.hosts.insert(f.src);
        }
        if r.pulses.is_empty() {
            return;
        }
        let key = Pair { src: f.src, dst: f.dst, dport: f.dport };
        if self.pairs.len() >= MAX_PAIRS && !self.pairs.contains_key(&key) {
            // Pairs with a single contact are the bulk, and the least likely to matter.
            self.pairs.retain(|_, c| c.times.len() > 2);
            if self.pairs.len() >= MAX_PAIRS {
                return;
            }
        }
        if self.clients.len() < MAX_PAIRS {
            self.clients.entry((f.dst, f.dport)).or_default().insert(f.src);
        }
        let c = self.pairs.entry(key.clone()).or_default();
        c.app = r.app;
        c.dirty = true;
        c.times.extend(&r.pulses);
        if c.times.len() > MAX_CONTACTS {
            c.times.sort_unstable();
            c.times.drain(..MAX_CONTACTS / 2);
        }
        if c.times.len() >= c.next.max(cfg.detect.beacon_min_contacts) {
            self.judge(cfg, &key, out);
        }
    }

    pub fn tick(&mut self, cfg: &Config, _now: Ts, last: bool, out: &mut Vec<Finding>) {
        if !last {
            return;
        }
        let mut rest: Vec<Pair> =
            self.pairs.iter().filter(|(_, c)| c.dirty && !c.reported).map(|(k, _)| k.clone()).collect();
        rest.sort_unstable();
        for k in rest {
            self.judge(cfg, &k, out);
        }
    }

    fn judge(&mut self, cfg: &Config, k: &Pair, out: &mut Vec<Finding>) {
        let Some(c) = self.pairs.get_mut(k) else { return };
        // Scoring sorts, so do it again only after a good number of new contacts.
        c.next = c.times.len() + (c.times.len() / 4).max(4);
        c.dirty = false;
        // Records arrive when flows end, not when they began.
        c.times.sort_unstable();
        let t: Vec<(f64, u32)> = c.times.iter().map(|(t, b)| (t.as_secs_f64(), *b)).collect();
        let Some(s) = score(&t) else { return };
        let span = t[t.len() - 1].0 - t[0].0;
        let contacts = (span / s.period.max(0.1)).round() as usize + 1;
        if span < cfg.detect.beacon_min_minutes * 60.0 {
            return;
        }
        if t.len() < cfg.detect.beacon_min_contacts || contacts < cfg.detect.beacon_min_contacts / 2 {
            return;
        }
        if s.period < MIN_INTERVAL || s.total < cfg.detect.beacon_min_score || s.interval < 0.4 {
            return;
        }
        let users = self.clients.get(&(k.dst, k.dport)).map_or(1, |c| c.len());
        if users >= 5 && users * 5 > self.hosts.len() {
            return;
        }
        c.reported = true;
        let severity = if s.total >= 0.9 && users == 1 { Severity::High } else { Severity::Medium };
        let name = self.names.get(&k.dst);
        let to = name.map_or(k.dst.to_string(), |n| format!("{n} ({})", k.dst));
        let mut x = Finding::new("beacon", severity, Tactic::CommandAndControl, "T1071", k.src)
            .title(format!("Regular check-ins to {to}"))
            .detail(format!(
                "{} contacts about every {:.0} seconds, give or take {:.0}%, over {:.1} hours. People do not \
                 browse this evenly. Look for the program that opens these connections.",
                t.len(),
                s.period,
                s.jitter * 100.0,
                span / 3600.0
            ))
            .target(k.dst)
            .port(k.dport)
            .with("score", format!("{:.2}", s.total))
            .with("regularity", format!("{:.2}", s.interval))
            .with("same size", format!("{:.2}", s.size))
            .with("steadiness", format!("{:.2}", s.coverage))
            .with("protected hosts using this service", users);
        if !c.app.is_empty() {
            x = x.with("protocol", c.app);
        }
        out.push(x);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic noise in 0..1.
    fn noise(i: u32) -> f64 {
        let x = i.wrapping_mul(2_654_435_761).rotate_left(13).wrapping_mul(3_266_489_917);
        f64::from(x ^ (x >> 15)) / f64::from(u32::MAX)
    }

    fn beacon(n: u32, period: f64, jitter: f64) -> Vec<(f64, u32)> {
        let mut t = 0.0;
        (0..n)
            .map(|i| {
                t += period * (1.0 + jitter * (2.0 * noise(i) - 1.0));
                (t, 200)
            })
            .collect()
    }

    #[test]
    fn regular_contacts_score_high_even_with_jitter() {
        assert!(score(&beacon(50, 60.0, 0.0)).unwrap().total > 0.99);
        assert!(score(&beacon(50, 60.0, 0.3)).unwrap().total > 0.8);
    }

    #[test]
    fn a_long_pause_does_not_hide_a_beacon() {
        let mut c = beacon(60, 60.0, 0.1);
        c.iter_mut().skip(30).for_each(|x| x.0 += 3600.0);
        assert!(score(&c).unwrap().total > 0.75);
    }

    #[test]
    fn browsing_scores_low() {
        // Bursts of requests with pauses of very different length.
        let mut t = 0.0;
        let c: Vec<(f64, u32)> = (0..200)
            .map(|i| {
                t += if i % 8 == 0 { 30.0 + 900.0 * noise(i) } else { 1.0 + 6.0 * noise(i) };
                (t, (200.0 + 3000.0 * noise(i + 999)) as u32)
            })
            .collect();
        assert!(score(&c).unwrap().total < 0.6);
    }
}
