//! The sensor: live capture or replay, stored results, and the web console over them.

pub mod capture;
pub mod eve;
pub mod store;
pub mod web;

use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use undertow_engine::rules::RuleSet;
use undertow_engine::{Config, Engine};
use undertow_packet::Ts;
use undertow_packet::capfile::CaptureReader;

pub enum Source {
    Interface {
        name: String,
        ring: capture::RingOptions,
    },
    /// A capture file, played at `speed` times its own pace, or as fast as possible.
    Replay {
        path: PathBuf,
        speed: Option<f64>,
    },
}

pub struct Options {
    pub source: Source,
    pub db: PathBuf,
    pub listen: SocketAddr,
    pub keep_hours: f64,
    pub workers: usize,
    /// Stop once a replay is done, instead of serving until interrupted.
    pub exit_when_done: bool,
}

static STOP: AtomicBool = AtomicBool::new(false);

pub fn stop() {
    STOP.store(true, Ordering::Relaxed);
}

fn stopped() -> bool {
    STOP.load(Ordering::Relaxed)
}

/// Runs the sensor until interrupted, or until the replay ends when `exit_when_done` is set.
pub fn run(o: Options, cfg: Config, rules: RuleSet) -> Result<(), String> {
    let live: store::Shared = Arc::new(Mutex::new(store::Live::default()));
    let (updates, _) = broadcast::channel::<String>(1024);
    let tx = updates.clone();
    let (sink, writer) = store::writer(
        o.db.clone(),
        o.keep_hours,
        live.clone(),
        Box::new(move |v| {
            let _ = tx.send(v.to_string());
        }),
    )
    .map_err(|e| format!("cannot open {}: {e}", o.db.display()))?;
    let reader = Arc::new(store::Reader::open(&o.db).map_err(|e| e.to_string())?);
    let app = web::App { reader, live: live.clone(), updates: updates.clone() };
    let listener =
        std::net::TcpListener::bind(o.listen).map_err(|e| format!("cannot listen on {}: {e}", o.listen))?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    eprintln!("undertow: console at http://{}", listener.local_addr().map_err(|e| e.to_string())?);
    let server = std::thread::Builder::new()
        .name("web".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
            rt.block_on(async move {
                let l = tokio::net::TcpListener::from_std(listener)?;
                tokio::spawn(async {
                    if tokio::signal::ctrl_c().await.is_ok() {
                        stop();
                    }
                });
                let done = async {
                    while !stopped() {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                };
                axum::serve(l, web::router(app)).with_graceful_shutdown(done).await
            })
        })
        .map_err(|e| e.to_string())?;

    {
        let mut l = live.lock().expect("not poisoned");
        l.started = Some(Instant::now());
        l.source = match &o.source {
            Source::Interface { name, .. } => format!("interface {name}"),
            Source::Replay { path, .. } => format!(
                "replay of {}",
                path.file_name().map_or(path.display().to_string(), |n| n.to_string_lossy().into_owned())
            ),
        };
    }
    let mut engine = Engine::new(cfg, rules, o.workers, Box::new(sink));
    let result = match &o.source {
        Source::Interface { name, ring } => capture_loop(&mut engine, name, ring, &live, &updates),
        Source::Replay { path, speed } => replay(&mut engine, path, *speed, &updates),
    };
    engine.finish();
    let _ = updates.send(r#"{"type":"stats"}"#.into());
    let replayed = matches!(o.source, Source::Replay { .. });
    if result.is_ok() && replayed && !o.exit_when_done && !stopped() {
        eprintln!("undertow: the capture is done; the console stays up until interrupted");
        while !stopped() {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    stop();
    let served = server.join().map_err(|_| "the web server failed".to_string())?;
    writer.finish()?;
    result?;
    served.map_err(|e| e.to_string())
}

fn wall() -> Ts {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    Ts(d.as_nanos() as u64)
}

fn capture_loop(
    engine: &mut Engine,
    name: &str,
    o: &capture::RingOptions,
    live: &store::Shared,
    updates: &broadcast::Sender<String>,
) -> Result<(), String> {
    let mut ring = capture::Ring::open(name, o).map_err(|e| format!("cannot capture on {name}: {e}"))?;
    let mut last = Instant::now();
    while !stopped() {
        let n = ring.next_block(100, |ts, frame| engine.push(ts, 1, frame)).map_err(|e| e.to_string())?;
        if n == 0 || last.elapsed() > Duration::from_secs(1) {
            // Quiet periods still have to move time on, so that idle flows end.
            engine.tick(wall());
        }
        if last.elapsed() > Duration::from_secs(1) {
            last = Instant::now();
            if let Ok((_, drops)) = ring.stats() {
                live.lock().expect("not poisoned").drops += drops;
            }
            let _ = updates.send(r#"{"type":"stats"}"#.into());
        }
    }
    Ok(())
}

fn replay(
    engine: &mut Engine,
    path: &PathBuf,
    speed: Option<f64>,
    updates: &broadcast::Sender<String>,
) -> Result<(), String> {
    let at = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut r =
        CaptureReader::new(BufReader::with_capacity(1 << 20, File::open(path).map_err(at)?)).map_err(at)?;
    let started = Instant::now();
    let mut first: Option<Ts> = None;
    let mut last_note = Instant::now();
    let mut buf = Vec::new();
    let mut n = 0u64;
    while !n.is_multiple_of(4096) || !stopped() {
        n += 1;
        buf.clear();
        let Some(rec) = r.next_into(&mut buf).map_err(at)? else { break };
        if let Some(x) = speed {
            let f = *first.get_or_insert(rec.ts);
            let due = Duration::from_nanos((rec.ts.0.saturating_sub(f.0) as f64 / x) as u64);
            let now = started.elapsed();
            if due > now {
                if due - now > Duration::from_millis(20) {
                    engine.tick(rec.ts);
                }
                std::thread::sleep(due - now);
            }
        }
        engine.push(rec.ts, rec.link, &buf);
        if n.is_multiple_of(4096) && last_note.elapsed() > Duration::from_secs(1) {
            last_note = Instant::now();
            let _ = updates.send(r#"{"type":"stats"}"#.into());
        }
    }
    Ok(())
}
