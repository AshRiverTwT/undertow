//! `undertow serve`: capture live or replay a file, store what is found, and serve the console.

use crate::setup::EngineArgs;
use clap::Args as ClapArgs;
use std::net::SocketAddr;
use std::path::PathBuf;
use undertow_sensor::capture::RingOptions;
use undertow_sensor::{Options, Source};

#[derive(ClapArgs)]
pub struct Args {
    /// Capture from this network interface (needs root or CAP_NET_RAW)
    #[arg(short, long, conflicts_with = "replay")]
    interface: Option<String>,
    /// Play this capture file instead
    #[arg(long, value_name = "FILE")]
    replay: Option<PathBuf>,
    /// Replay at this many times the capture's own pace. Without it, as fast as possible
    #[arg(long, value_name = "X")]
    speed: Option<f64>,
    /// Quit once the replay is done
    #[arg(long)]
    exit: bool,
    /// Database for alerts, incidents and events
    #[arg(long, default_value = "undertow.db")]
    db: PathBuf,
    /// Where the console listens
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: SocketAddr,
    /// Hours of events to keep. Alerts and incidents are kept
    #[arg(long, default_value_t = 24.0)]
    keep_hours: f64,
    /// Share the interface with other sensors in this fanout group
    #[arg(long, value_name = "ID")]
    fanout: Option<u16>,
    #[command(flatten)]
    engine: EngineArgs,
}

pub fn run(a: &Args) -> Result<(), String> {
    let (cfg, rules, bad) = a.engine.load()?;
    if !bad.is_empty() {
        eprintln!("undertow: {} rules cannot be used. 'undertow rules' explains why", bad.len());
    }
    let source = match (&a.interface, &a.replay) {
        (Some(i), _) => Source::Interface {
            name: i.clone(),
            ring: RingOptions { fanout: a.fanout, ..RingOptions::default() },
        },
        (None, Some(p)) => Source::Replay { path: p.clone(), speed: a.speed },
        (None, None) => return Err("give --interface or --replay".into()),
    };
    let o = Options {
        source,
        db: a.db.clone(),
        listen: a.listen,
        keep_hours: a.keep_hours,
        workers: a.engine.workers(),
        exit_when_done: a.exit,
    };
    undertow_sensor::run(o, cfg, rules)
}
