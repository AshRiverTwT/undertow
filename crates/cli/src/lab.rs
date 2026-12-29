//! `undertow lab`: plant attacks in a simulated office's traffic and measure what is found.

use clap::Args as ClapArgs;
use std::path::PathBuf;
use undertow_lab::score::{Score, score};
use undertow_lab::{Options, analyze, attacks, build, office, write_pcap};

#[derive(ClapArgs)]
pub struct Args {
    /// Seed of the simulation. The same seed gives the same traffic
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Run this many seeds, starting at --seed, and report the totals
    #[arg(long, default_value_t = 1)]
    seeds: u64,
    /// Workstations in the office
    #[arg(long, default_value_t = 60)]
    staff: usize,
    /// Length of the simulated working day
    #[arg(long, default_value_t = 4.0)]
    hours: f64,
    /// Plant only these attacks (see --list)
    #[arg(long, value_delimiter = ',')]
    only: Vec<String>,
    /// Plant no attacks at all, to count false alerts on an ordinary day
    #[arg(long)]
    quiet: bool,
    /// Plant the harder, slower and smaller versions of the attacks instead
    #[arg(long)]
    evasive: bool,
    /// Leave out the multi-stage intrusion
    #[arg(long)]
    no_campaign: bool,
    /// Spread of the beacon's check-in interval, as a fraction of it
    #[arg(long, default_value_t = 0.2)]
    jitter: f64,
    /// Seconds between the beacon's check-ins
    #[arg(long, default_value_t = 60.0)]
    interval: f64,
    /// Write the capture, the truth and the settings to this folder
    #[arg(long, value_name = "DIR")]
    write: Option<PathBuf>,
    /// Write the scores as JSON to this file
    #[arg(long, value_name = "FILE")]
    json: Option<PathBuf>,
    /// Fail if an attack is missed, an alert is false or the intrusion is split up
    #[arg(long)]
    check: bool,
    /// List the attacks and exit
    #[arg(long)]
    list: bool,
    #[arg(long, value_name = "N")]
    threads: Option<usize>,
}

pub fn run(a: &Args) -> Result<(), String> {
    if a.list {
        for (n, _) in attacks::ALL {
            println!("{n}");
        }
        for (n, _) in attacks::EVASIVE {
            println!("{n} (evasive)");
        }
        return Ok(());
    }
    if let Some(bad) =
        a.only.iter().find(|n| !attacks::ALL.iter().chain(attacks::EVASIVE).any(|(x, _)| x == n))
    {
        return Err(format!("no attack is called {bad}; see --list"));
    }
    let workers = a.threads.unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
    let mut scores = Vec::new();
    for seed in a.seed..a.seed + a.seeds.max(1) {
        let mut o = Options {
            seed,
            staff: a.staff,
            hours: a.hours,
            only: a.only.clone(),
            campaign: !a.no_campaign,
            quiet: a.quiet,
            evasive: a.evasive,
            ..Options::default()
        };
        o.knobs.jitter = a.jitter;
        o.knobs.beacon_interval = a.interval;
        let s = build(&o);
        if let Some(dir) = &a.write {
            write_out(dir, seed, &s)?;
        }
        let run = analyze(&s.packets, workers);
        let sc = score(&s.planted, &run);
        if a.seeds <= 1 {
            print_one(&sc);
        }
        scores.push(sc);
    }
    if a.seeds > 1 {
        print_many(&scores);
    }
    if let Some(p) = &a.json {
        let text = serde_json::to_string_pretty(&scores).map_err(|e| e.to_string())?;
        std::fs::write(p, text).map_err(|e| format!("cannot write {}: {e}", p.display()))?;
    }
    if a.check {
        let missed: usize = scores.iter().map(|s| s.attacks.iter().filter(|f| !f.detected).count()).sum();
        let false_alerts: usize = scores.iter().map(|s| s.false_alerts.len()).sum();
        let split = scores.iter().filter(|s| s.campaign.is_some_and(|(a, b)| a < b)).count();
        if missed + false_alerts + split > 0 {
            return Err(format!(
                "check failed: {missed} attacks missed, {false_alerts} false alerts, intrusion split in {split} runs"
            ));
        }
    }
    Ok(())
}

fn write_out(dir: &PathBuf, seed: u64, s: &undertow_lab::Scenario) -> Result<(), String> {
    let err = |e: std::io::Error| format!("cannot write to {}: {e}", dir.display());
    std::fs::create_dir_all(dir).map_err(err)?;
    let f = std::fs::File::create(dir.join(format!("lab-{seed}.pcap"))).map_err(err)?;
    write_pcap(&s.packets, std::io::BufWriter::new(f)).map_err(err)?;
    let truth = serde_json::to_string_pretty(&s.planted).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(format!("lab-{seed}.truth.json")), truth).map_err(err)?;
    std::fs::write(dir.join("lab.toml"), office::CONFIG).map_err(err)?;
    std::fs::write(dir.join("lab.rules"), attacks::RULES).map_err(err)?;
    std::fs::write(dir.join("lab-intel.csv"), attacks::INTEL).map_err(err)?;
    Ok(())
}

fn print_one(s: &Score) {
    println!("{:<34} {:<10} {:>8}  detected as", "attack", "technique", "delay");
    for f in &s.attacks {
        let delay = f.delay.map_or("-".into(), |d| format!("{d:.0} s"));
        let what = if f.detected { f.kinds.join(", ") } else { "MISSED".into() };
        println!("{:<34} {:<10} {:>8}  {}", f.name, f.technique, delay, what);
    }
    if !s.other_alerts.is_empty() {
        println!("\nalso reported about the attackers:");
        for a in &s.other_alerts {
            println!("  {a}");
        }
    }
    if !s.false_alerts.is_empty() {
        println!("\nfalse alerts:");
        for f in &s.false_alerts {
            let about = f.about.as_deref().map(|a| format!(" [{a}]")).unwrap_or_default();
            println!("  {:<8} {:<22} {}{about}", f.severity, f.kind, f.title);
        }
    }
    let found = s.attacks.iter().filter(|f| f.detected).count();
    if s.attacks.is_empty() {
        println!("\nno attacks planted, {} false alerts", s.false_alerts.len());
    } else {
        println!(
            "\n{found} of {} attacks detected (recall {:.1}%), {} of {} alerts true (precision {:.1}%)",
            s.attacks.len(),
            s.recall * 100.0,
            s.alerts - s.false_alerts.len(),
            s.alerts,
            s.precision * 100.0
        );
    }
    if let Some((n, of)) = s.campaign {
        println!("campaign: {n} of {of} stages in one incident");
    }
    println!(
        "{} packets, {:.0} MB analyzed in {:.2} s ({:.2} Gbit/s)",
        s.packets,
        s.megabytes,
        s.seconds,
        s.megabytes * 8.0 / 1000.0 / s.seconds.max(1e-9)
    );
}

fn print_many(all: &[Score]) {
    use std::collections::BTreeMap;
    let mut by: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for s in all {
        for f in &s.attacks {
            let e = by.entry(f.name.clone()).or_default();
            e.0 += usize::from(f.detected);
            e.1 += 1;
        }
    }
    println!("{:<34} {:>9}", "attack", "detected");
    for (n, (d, of)) in &by {
        println!("{n:<34} {d:>4} / {of}");
    }
    let (d, of): (usize, usize) = by.values().fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
    let alerts: usize = all.iter().map(|s| s.alerts).sum();
    let false_alerts: usize = all.iter().map(|s| s.false_alerts.len()).sum();
    println!(
        "\n{} runs: recall {:.1}% ({d} of {of}), precision {:.1}% ({} false of {alerts} alerts)",
        all.len(),
        100.0 * d as f64 / of.max(1) as f64,
        100.0 * (alerts - false_alerts) as f64 / alerts.max(1) as f64,
        false_alerts
    );
    let camp: Vec<_> = all.iter().filter_map(|s| s.campaign).collect();
    if !camp.is_empty() {
        let joined = camp.iter().filter(|(n, of)| n == of).count();
        println!("campaign in one incident in {joined} of {} runs", camp.len());
    }
}
