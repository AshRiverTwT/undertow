//! Matches what the engine reported against what was planted.

use crate::Run;
use crate::attacks::Planted;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use undertow_packet::ts::SEC;

/// An alert counts for an attack if it names the attacker, is of an expected kind, and
/// starts while the attack runs or soon after.
const LATE: u64 = 1800 * SEC;
const EARLY: u64 = 60 * SEC;

#[derive(Clone, Debug, Serialize)]
pub struct Found {
    pub name: String,
    pub technique: &'static str,
    pub description: String,
    pub detected: bool,
    /// Seconds from the start of the attack to its first alert.
    pub delay: Option<f64>,
    pub kinds: Vec<&'static str>,
    pub severity: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct FalseAlert {
    pub kind: &'static str,
    pub title: String,
    pub severity: String,
    /// The lookalike traffic it was about, if any.
    pub about: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Kind {
    pub planted: usize,
    pub detected: usize,
    pub true_alerts: usize,
    pub false_alerts: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct Score {
    pub attacks: Vec<Found>,
    pub false_alerts: Vec<FalseAlert>,
    /// Alerts about an attacker during its attack, of a kind not expected for that attack.
    pub other_alerts: Vec<String>,
    pub by_kind: BTreeMap<&'static str, Kind>,
    pub alerts: usize,
    pub recall: f64,
    pub precision: f64,
    /// Stages of the campaign that ended up in its largest incident, out of all its stages.
    pub campaign: Option<(usize, usize)>,
    pub packets: u64,
    pub megabytes: f64,
    pub seconds: f64,
}

pub fn score(planted: &[Planted], run: &Run) -> Score {
    let attacks: Vec<&Planted> = planted.iter().filter(|p| !p.expect.is_empty()).collect();
    let mut hits: Vec<Vec<usize>> = vec![Vec::new(); attacks.len()];
    let mut false_alerts = Vec::new();
    let mut other = Vec::new();
    let mut by_kind: BTreeMap<&'static str, Kind> = BTreeMap::new();
    let blank = || Kind { planted: 0, detected: 0, true_alerts: 0, false_alerts: 0 };
    for (i, a) in run.alerts.iter().enumerate() {
        let matched: Vec<usize> = attacks
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                p.actor == a.actor
                    && p.expect.contains(&a.kind)
                    && a.first.0 + EARLY >= p.start.0
                    && a.first.0 <= p.end.0 + LATE
            })
            .map(|x| x.0)
            .collect();
        let k = by_kind.entry(a.kind).or_insert_with(blank);
        // Another detector may well notice the same attack in its own way.
        let related = attacks
            .iter()
            .any(|p| p.actor == a.actor && a.first.0 + EARLY >= p.start.0 && a.first.0 <= p.end.0 + LATE);
        if matched.is_empty() && related {
            k.true_alerts += 1;
            other.push(format!("{} ({})", a.title, a.kind));
        } else if matched.is_empty() {
            k.false_alerts += 1;
            let about = planted
                .iter()
                .find(|p| p.expect.is_empty() && (p.actor == a.actor || a.target == Some(p.actor)))
                .map(|p| p.name.clone());
            false_alerts.push(FalseAlert {
                kind: a.kind,
                title: a.title.clone(),
                severity: format!("{:?}", a.severity).to_lowercase(),
                about,
            });
        } else {
            k.true_alerts += 1;
            for m in matched {
                hits[m].push(i);
            }
        }
    }
    let mut found = Vec::new();
    for (p, h) in attacks.iter().zip(&hits) {
        let first = h.iter().map(|&i| &run.alerts[i]).min_by_key(|a| a.first);
        let kinds: BTreeSet<&'static str> = h.iter().map(|&i| run.alerts[i].kind).collect();
        for k in &p.expect[..1] {
            let e = by_kind.entry(k).or_insert_with(blank);
            e.planted += 1;
            e.detected += usize::from(!h.is_empty());
        }
        found.push(Found {
            name: p.name.clone(),
            technique: p.technique,
            description: p.description.clone(),
            detected: !h.is_empty(),
            delay: first.map(|a| a.first.0.saturating_sub(p.start.0) as f64 / SEC as f64),
            kinds: kinds.into_iter().collect(),
            severity: h
                .iter()
                .map(|&i| run.alerts[i].severity)
                .max()
                .map(|s| format!("{s:?}").to_lowercase()),
        });
    }
    // The campaign's stages should be one incident, not seven unrelated alerts.
    let stages: Vec<(usize, &Planted)> = attacks
        .iter()
        .enumerate()
        .filter(|(_, p)| p.name.starts_with("campaign/"))
        .map(|(i, p)| (i, *p))
        .collect();
    let campaign = (!stages.is_empty()).then(|| {
        let ids: Vec<BTreeSet<u64>> =
            stages.iter().map(|(i, _)| hits[*i].iter().map(|&k| run.alerts[k].id).collect()).collect();
        let best = run
            .incidents
            .iter()
            .filter(|x| x.merged_into.is_none())
            .map(|x| ids.iter().filter(|s| s.iter().any(|id| x.alerts.contains(id))).count())
            .max()
            .unwrap_or(0);
        (best, stages.len())
    });
    let true_alerts = run.alerts.len() - false_alerts.len();
    Score {
        recall: found.iter().filter(|f| f.detected).count() as f64 / found.len().max(1) as f64,
        precision: if run.alerts.is_empty() { 1.0 } else { true_alerts as f64 / run.alerts.len() as f64 },
        alerts: run.alerts.len(),
        attacks: found,
        false_alerts,
        other_alerts: other,
        by_kind,
        campaign,
        packets: run.packets,
        megabytes: run.bytes as f64 / 1e6,
        seconds: run.seconds,
    }
}
