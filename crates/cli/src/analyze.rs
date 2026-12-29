use crate::setup::EngineArgs;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use undertow_engine::detect::{Alert, Report, Severity};
use undertow_engine::event::Event;
use undertow_engine::incident::{Incident, Role};
use undertow_engine::{Engine, Sink, Stats};
use undertow_packet::CaptureReader;
use undertow_sensor::eve::EveWriter;

#[derive(clap::Args)]
pub struct Args {
    /// Capture file (pcap or pcapng)
    file: PathBuf,
    #[command(flatten)]
    engine: EngineArgs,
    /// Write all events, alerts and incidents to this file, one JSON object per line
    #[arg(short, long, value_name = "FILE")]
    out: Option<PathBuf>,
    /// Print only the summary line
    #[arg(short, long)]
    quiet: bool,
    /// Print alerts that belong to no incident as well
    #[arg(long)]
    all: bool,
}

#[derive(Default)]
pub struct Findings {
    pub alerts: BTreeMap<u64, Alert>,
    pub incidents: BTreeMap<u64, Incident>,
}

/// Keeps alerts and incidents in memory, and passes everything on to a log if there is one.
struct Collect {
    log: Option<EveWriter<BufWriter<File>>>,
    found: Arc<Mutex<Findings>>,
}

impl Sink for Collect {
    fn event(&mut self, e: &Event) {
        if let Some(l) = &mut self.log
            && let Err(err) = l.event(e)
        {
            eprintln!("undertow: the log stops here: {err}");
            self.log = None;
        }
    }
    fn report(&mut self, r: Report) {
        if let Some(l) = &mut self.log {
            let _ = l.report(&r);
        }
        let mut f = self.found.lock().expect("the lock is never held during a panic");
        match r {
            Report::Alert { alert, .. } => drop(f.alerts.insert(alert.id, alert)),
            Report::Incident(i) if i.merged_into.is_some() => drop(f.incidents.remove(&i.id)),
            Report::Incident(i) => drop(f.incidents.insert(i.id, i)),
        }
    }
    fn batch_done(&mut self, _: &Stats) {
        if let Some(l) = &mut self.log {
            let _ = l.flush();
        }
    }
}

/// Feeds a whole file to the engine. A file that is damaged part of the way through is used up
/// to the damage, as Wireshark does.
pub fn feed(engine: &mut Engine, file: &Path) -> Result<(), String> {
    let at = |e: std::io::Error| format!("{}: {e}", file.display());
    let f = File::open(file).map_err(at)?;
    let mut r = CaptureReader::new(BufReader::with_capacity(1 << 20, f)).map_err(at)?;
    let mut n = 0u64;
    loop {
        match engine.push_with(|buf| r.next_into(buf).map(|r| r.map(|r| (r.ts, r.link)))) {
            Ok(true) => n += 1,
            Ok(false) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                eprintln!("undertow: {}: {e}. Only the {n} packets before it were read", file.display());
                return Ok(());
            }
            Err(e) => return Err(at(e)),
        }
    }
}

pub fn run(a: &Args) -> Result<(), String> {
    let (cfg, rules, bad) = a.engine.load()?;
    if !bad.is_empty() {
        eprintln!("undertow: {} rules cannot be used. 'undertow rules' explains why", bad.len());
    }
    let log = match &a.out {
        Some(p) => {
            let f = File::create(p).map_err(|e| format!("cannot write {}: {e}", p.display()))?;
            Some(EveWriter::new(BufWriter::with_capacity(1 << 18, f)))
        }
        None => None,
    };
    let found = Arc::new(Mutex::new(Findings::default()));
    let start = std::time::Instant::now();
    let mut engine =
        Engine::new(cfg, rules, a.engine.workers(), Box::new(Collect { log, found: found.clone() }));
    feed(&mut engine, &a.file)?;
    let stats = engine.finish();
    let took = start.elapsed().as_secs_f64();
    let found = found.lock().map_err(|_| "the analysis was interrupted")?;
    let mut o = std::io::stdout().lock();
    // A closed pipe, as in `undertow ... | head`, is not worth an error.
    let _ = print(&mut o, a, &found, &stats, took);
    Ok(())
}

pub fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn print(o: &mut impl Write, a: &Args, f: &Findings, s: &Stats, took: f64) -> std::io::Result<()> {
    let mut list: Vec<&Incident> = f.incidents.values().collect();
    list.sort_by_key(|i| std::cmp::Reverse((i.severity, i.score)));
    for i in list.iter().filter(|_| !a.quiet) {
        writeln!(o, "Incident {}  {}  score {}  {}", i.id, severity(i.severity), i.score, i.title)?;
        let hosts: Vec<String> =
            i.hosts.iter().filter(|h| *h.1 == Role::Suspect).map(|h| h.0.to_string()).collect();
        writeln!(o, "  suspect: {}", hosts.join(", "))?;
        for id in &i.alerts {
            if let Some(x) = f.alerts.get(id) {
                alert(o, x)?;
            }
        }
        writeln!(o)?;
    }
    let loose: Vec<&Alert> = f.alerts.values().filter(|a| a.incident.is_none()).collect();
    if a.all && !loose.is_empty() {
        writeln!(o, "Alerts outside any incident")?;
        for x in &loose {
            alert(o, x)?;
        }
        writeln!(o)?;
    }
    writeln!(
        o,
        "{} incidents, {} alerts ({} minor ones outside incidents)\n\
         {} packets, {} flows, {:.1} MB in {took:.2} s ({:.2} Gbit/s, {:.0} thousand packets/s)",
        f.incidents.len(),
        f.alerts.len(),
        loose.len(),
        s.packets,
        s.flows,
        s.bytes as f64 / 1e6,
        s.bytes as f64 * 8.0 / 1e9 / took,
        s.packets as f64 / 1e3 / took,
    )
}

fn alert(o: &mut impl Write, a: &Alert) -> std::io::Result<()> {
    let when = a.first.to_string();
    let times = if a.count > 1 { format!(" (x{})", a.count) } else { String::new() };
    writeln!(o, "  {}  {:8} {:11} {}{times}", &when[..19], severity(a.severity), a.technique, a.title)
}
