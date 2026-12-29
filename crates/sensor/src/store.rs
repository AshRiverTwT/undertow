//! Alerts, incidents and events in SQLite, written by one thread in batches and read by the
//! web console.

use crate::eve::event_json;
use crossbeam_channel::{Receiver, Sender, bounded};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use undertow_engine::detect::{Alert, Report};
use undertow_engine::event::{Body, Event};
use undertow_engine::{Sink, Stats};
use undertow_packet::Ts;

const SCHEMA: &str = r"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, first INTEGER, last INTEGER, count INTEGER, kind TEXT, sid INTEGER,
    title TEXT, severity INTEGER, tactic TEXT, technique TEXT, actor TEXT, target TEXT,
    incident INTEGER, community_id TEXT, json TEXT);
CREATE INDEX IF NOT EXISTS alerts_last ON alerts(last);
CREATE INDEX IF NOT EXISTS alerts_actor ON alerts(actor);
CREATE INDEX IF NOT EXISTS alerts_target ON alerts(target);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY, first INTEGER, last INTEGER, title TEXT, severity INTEGER, score INTEGER,
    merged_into INTEGER, json TEXT);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, ts INTEGER, type TEXT, src TEXT, dst TEXT, sport INTEGER, dport INTEGER,
    proto TEXT, flow_id INTEGER, community_id TEXT, json TEXT);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_src ON events(src, ts);
CREATE INDEX IF NOT EXISTS events_dst ON events(dst, ts);
CREATE INDEX IF NOT EXISTS events_cid ON events(community_id);
CREATE INDEX IF NOT EXISTS events_type ON events(type, ts);
CREATE TABLE IF NOT EXISTS stats (ts INTEGER PRIMARY KEY, json TEXT);
";

pub fn open(path: &Path) -> rusqlite::Result<Connection> {
    let c = Connection::open(path)?;
    c.busy_timeout(Duration::from_secs(5))?;
    c.execute_batch(SCHEMA)?;
    Ok(c)
}

fn ns(t: Ts) -> i64 {
    i64::try_from(t.0).unwrap_or(i64::MAX)
}

fn severity(a: &Alert) -> i64 {
    a.severity as i64
}

enum Msg {
    Events(Vec<Event>),
    Reports(Vec<Report>),
    Stats(Stats),
}

/// What the console shows live, besides the database.
#[derive(Default)]
pub struct Live {
    pub stats: Stats,
    /// Samples of the totals, for the throughput chart.
    pub series: Vec<(u64, u64, u64)>,
    pub source: String,
    pub drops: u64,
    pub started: Option<Instant>,
}

pub type Shared = Arc<Mutex<Live>>;

/// Something that wants to hear about new alerts and incidents as they come.
pub type Notify = Box<dyn Fn(&Value) + Send>;

/// Collects a batch's results and passes them to the writer at once.
pub struct StoreSink {
    tx: Sender<Msg>,
    events: Vec<Event>,
    reports: Vec<Report>,
}

impl Sink for StoreSink {
    fn event(&mut self, e: &Event) {
        // Flow updates come every few minutes per flow; keep the final ones and every
        // application event.
        let keep = match &e.body {
            Body::RuleHit(_) => false,
            Body::Flow(r) => r.closed,
            _ => true,
        };
        if keep {
            self.events.push(e.clone());
        }
    }
    fn report(&mut self, r: Report) {
        self.reports.push(r);
    }
    fn batch_done(&mut self, s: &Stats) {
        if !self.events.is_empty() {
            let _ = self.tx.send(Msg::Events(std::mem::take(&mut self.events)));
        }
        if !self.reports.is_empty() {
            let _ = self.tx.send(Msg::Reports(std::mem::take(&mut self.reports)));
        }
        let _ = self.tx.send(Msg::Stats(*s));
    }
}

pub struct Writer {
    thread: JoinHandle<rusqlite::Result<()>>,
}

impl Writer {
    pub fn finish(self) -> Result<(), String> {
        match self.thread.join() {
            Ok(r) => r.map_err(|e| e.to_string()),
            Err(_) => Err("the database writer failed".into()),
        }
    }
}

/// Starts the writer. Events older than `keep_hours` behind the newest one are deleted.
pub fn writer(
    path: PathBuf,
    keep_hours: f64,
    live: Shared,
    notify: Notify,
) -> rusqlite::Result<(StoreSink, Writer)> {
    let c = open(&path)?;
    let (tx, rx) = bounded(64);
    let thread = std::thread::Builder::new()
        .name("store".into())
        .spawn(move || write_loop(c, &rx, keep_hours, &live, &notify))
        .expect("can start a thread");
    Ok((StoreSink { tx, events: Vec::new(), reports: Vec::new() }, Writer { thread }))
}

fn write_loop(
    mut c: Connection,
    rx: &Receiver<Msg>,
    keep_hours: f64,
    live: &Shared,
    notify: &Notify,
) -> rusqlite::Result<()> {
    let mut last_sample = 0u64;
    let mut newest = 0i64;
    let mut pruned = Instant::now();
    loop {
        let Ok(first) = rx.recv() else { break };
        let tx = c.transaction()?;
        let mut pending = Some(first);
        let started = Instant::now();
        let mut n = 0;
        while let Some(m) = pending.take() {
            match m {
                Msg::Events(es) => {
                    for e in &es {
                        newest = newest.max(ns(e.ts));
                        insert_event(&tx, e)?;
                    }
                    n += es.len();
                }
                Msg::Reports(rs) => {
                    for r in &rs {
                        let v = insert_report(&tx, r)?;
                        notify(&v);
                    }
                }
                Msg::Stats(s) => {
                    let mut l = live.lock().expect("not poisoned");
                    l.stats = s;
                    let at = s.last.0 / 1_000_000_000;
                    if at >= last_sample + 10 {
                        last_sample = at;
                        l.series.push((at, s.packets, s.bytes));
                        if l.series.len() > 2000 {
                            l.series.drain(..500);
                        }
                        tx.execute(
                            "INSERT OR REPLACE INTO stats (ts, json) VALUES (?1, ?2)",
                            params![at as i64, serde_json::to_string(&s).unwrap_or_default()],
                        )?;
                    }
                }
            }
            n += 1;
            if n < 20_000 && started.elapsed() < Duration::from_millis(250) {
                pending = rx.recv_timeout(Duration::from_millis(50)).ok();
            }
        }
        tx.commit()?;
        if pruned.elapsed() > Duration::from_secs(30) && newest > 0 {
            pruned = Instant::now();
            let cut = newest - (keep_hours * 3600e9) as i64;
            c.execute("DELETE FROM events WHERE ts < ?1", params![cut])?;
        }
    }
    c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    Ok(())
}

fn insert_event(c: &Connection, e: &Event) -> rusqlite::Result<()> {
    let v = event_json(e);
    let ty = v["event_type"].as_str().unwrap_or("").to_owned();
    let f = e.flow.as_ref();
    c.prepare_cached(
        "INSERT INTO events (ts, type, src, dst, sport, dport, proto, flow_id, community_id, json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )?
    .execute(params![
        ns(e.ts),
        ty,
        f.map(|f| f.src.to_string()),
        f.map(|f| f.dst.to_string()),
        f.map(|f| f.sport),
        f.map(|f| f.dport),
        f.map(|f| f.proto_name()),
        f.map(|f| f.id as i64),
        f.map(|f| f.community_id()),
        v.to_string(),
    ])?;
    Ok(())
}

fn insert_report(c: &Connection, r: &Report) -> rusqlite::Result<Value> {
    match r {
        Report::Alert { alert: a, .. } => {
            let j = serde_json::to_value(a).unwrap_or_default();
            c.prepare_cached(
                "INSERT OR REPLACE INTO alerts (id, first, last, count, kind, sid, title, severity, tactic,
                 technique, actor, target, incident, community_id, json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            )?
            .execute(params![
                a.id as i64,
                ns(a.first),
                ns(a.last),
                a.count as i64,
                a.kind,
                a.sid,
                a.title,
                severity(a),
                format!("{:?}", a.tactic),
                a.technique,
                a.actor.to_string(),
                a.target.map(|t| t.to_string()),
                a.incident.map(|i| i as i64),
                a.community_id,
                j.to_string(),
            ])?;
            Ok(json!({ "type": "alert", "alert": j }))
        }
        Report::Incident(i) => {
            let j = serde_json::to_value(i).unwrap_or_default();
            c.prepare_cached(
                "INSERT OR REPLACE INTO incidents (id, first, last, title, severity, score, merged_into, json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?
            .execute(params![
                i.id as i64,
                ns(i.first),
                ns(i.last),
                i.title,
                i.severity as i64,
                i.score,
                i.merged_into.map(|m| m as i64),
                j.to_string(),
            ])?;
            Ok(json!({ "type": "incident", "incident": j }))
        }
    }
}

/// Read access for the console.
pub struct Reader {
    c: Mutex<Connection>,
}

fn rows(c: &Connection, sql: &str, p: impl rusqlite::Params) -> rusqlite::Result<Vec<Value>> {
    let mut s = c.prepare_cached(sql)?;
    let out = s.query_map(p, |r| r.get::<_, String>(0))?;
    out.map(|j| j.map(|j| serde_json::from_str(&j).unwrap_or(Value::Null))).collect()
}

#[derive(Default, Debug, serde::Deserialize)]
pub struct EventQuery {
    pub ip: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub community_id: Option<String>,
    pub flow_id: Option<i64>,
    /// Only events before this time, in nanoseconds since 1970. For paging.
    pub before: Option<i64>,
    pub limit: Option<i64>,
}

impl Reader {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        Ok(Self { c: Mutex::new(open(path)?) })
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        f(&self.c.lock().expect("not poisoned"))
    }

    pub fn incidents(&self, limit: i64) -> rusqlite::Result<Vec<Value>> {
        self.with(|c| {
            rows(c, "SELECT json FROM incidents WHERE merged_into IS NULL ORDER BY score DESC, last DESC LIMIT ?1", [limit])
        })
    }

    pub fn incident(&self, id: i64) -> rusqlite::Result<Option<Value>> {
        self.with(|c| {
            let Some(j) = c
                .query_row("SELECT json FROM incidents WHERE id = ?1", [id], |r| r.get::<_, String>(0))
                .optional()?
            else {
                return Ok(None);
            };
            let mut inc: Value = serde_json::from_str(&j).unwrap_or(Value::Null);
            let alerts = rows(c, "SELECT json FROM alerts WHERE incident = ?1 ORDER BY first", [id])?;
            inc["alert_list"] = Value::Array(alerts);
            Ok(Some(inc))
        })
    }

    pub fn alerts(&self, ip: Option<&str>, min_severity: i64, limit: i64) -> rusqlite::Result<Vec<Value>> {
        self.with(|c| match ip {
            Some(ip) => rows(
                c,
                "SELECT json FROM alerts WHERE (actor = ?1 OR target = ?1) AND severity >= ?2 ORDER BY last DESC LIMIT ?3",
                params![ip, min_severity, limit],
            ),
            None => rows(
                c,
                "SELECT json FROM alerts WHERE severity >= ?1 ORDER BY last DESC LIMIT ?2",
                params![min_severity, limit],
            ),
        })
    }

    pub fn alert(&self, id: i64) -> rusqlite::Result<Option<Value>> {
        self.with(|c| {
            let j = c
                .query_row("SELECT json FROM alerts WHERE id = ?1", [id], |r| r.get::<_, String>(0))
                .optional()?;
            Ok(j.map(|j| serde_json::from_str(&j).unwrap_or(Value::Null)))
        })
    }

    pub fn events(&self, q: &EventQuery) -> rusqlite::Result<Vec<Value>> {
        let mut sql = String::from("SELECT json FROM events WHERE ts < ?1");
        let mut args: Vec<rusqlite::types::Value> = vec![q.before.unwrap_or(i64::MAX).into()];
        if let Some(ip) = &q.ip {
            args.push(ip.clone().into());
            let n = args.len();
            sql += &format!(" AND (src = ?{n} OR dst = ?{n})");
        }
        if let Some(t) = &q.kind {
            args.push(t.clone().into());
            sql += &format!(" AND type = ?{}", args.len());
        }
        if let Some(cid) = &q.community_id {
            args.push(cid.clone().into());
            sql += &format!(" AND community_id = ?{}", args.len());
        }
        if let Some(f) = q.flow_id {
            args.push(f.into());
            sql += &format!(" AND flow_id = ?{}", args.len());
        }
        args.push(q.limit.unwrap_or(100).clamp(1, 1000).into());
        sql += &format!(" ORDER BY ts DESC LIMIT ?{}", args.len());
        self.with(|c| rows(c, &sql, rusqlite::params_from_iter(args)))
    }

    /// What is known about one address.
    pub fn host(&self, ip: &str) -> rusqlite::Result<Value> {
        self.with(|c| {
            let (first, last, events): (Option<i64>, Option<i64>, i64) = c.query_row(
                "SELECT min(ts), max(ts), count(*) FROM events WHERE src = ?1 OR dst = ?1",
                [ip],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let mut s = c.prepare_cached(
                "SELECT CASE WHEN src = ?1 THEN dst ELSE src END AS peer, count(*) AS n,
                        sum(CASE WHEN src = ?1 THEN json_extract(json, '$.flow.total.payload[0]') ELSE json_extract(json, '$.flow.total.payload[1]') END),
                        sum(CASE WHEN src = ?1 THEN json_extract(json, '$.flow.total.payload[1]') ELSE json_extract(json, '$.flow.total.payload[0]') END)
                 FROM events WHERE type = 'flow' AND (src = ?1 OR dst = ?1)
                 GROUP BY peer ORDER BY n DESC LIMIT 15",
            )?;
            let peers: Vec<Value> = s
                .query_map([ip], |r| {
                    Ok(json!({"ip": r.get::<_, String>(0)?, "flows": r.get::<_, i64>(1)?,
                              "sent": r.get::<_, Option<i64>>(2)?, "received": r.get::<_, Option<i64>>(3)?}))
                })?
                .collect::<Result<_, _>>()?;
            let mut s = c.prepare_cached(
                "SELECT json_extract(json, '$.dns.query') AS q, count(*) FROM events
                 WHERE type = 'dns' AND src = ?1 AND json_extract(json, '$.dns.response') = 0
                 GROUP BY q ORDER BY count(*) DESC LIMIT 15",
            )?;
            let names: Vec<Value> = s
                .query_map([ip], |r| Ok(json!({"name": r.get::<_, Option<String>>(0)?, "count": r.get::<_, i64>(1)?})))?
                .collect::<Result<_, _>>()?;
            let alerts = rows(
                c,
                "SELECT json FROM alerts WHERE actor = ?1 OR target = ?1 ORDER BY last DESC LIMIT 50",
                [ip],
            )?;
            Ok(json!({"ip": ip, "first": first, "last": last, "events": events, "peers": peers,
                      "lookups": names, "alerts": alerts}))
        })
    }

    /// Counts for the overview.
    pub fn summary(&self) -> rusqlite::Result<Value> {
        self.with(|c| {
            let count = |sql: &str| c.query_row(sql, [], |r| r.get::<_, i64>(0));
            let mut by_sev = [0i64; 4];
            let mut s = c.prepare_cached("SELECT severity, count(*) FROM alerts GROUP BY severity")?;
            for r in s.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
                let (k, n) = r?;
                if let Some(x) = by_sev.get_mut(k as usize) {
                    *x = n;
                }
            }
            let mut s = c.prepare_cached("SELECT tactic, count(*) FROM alerts GROUP BY tactic ORDER BY count(*) DESC")?;
            let tactics: Vec<Value> = s
                .query_map([], |r| Ok(json!([r.get::<_, String>(0)?, r.get::<_, i64>(1)?])))?
                .collect::<Result<_, _>>()?;
            let mut s = c.prepare_cached("SELECT kind, count(*) FROM alerts GROUP BY kind ORDER BY count(*) DESC LIMIT 12")?;
            let kinds: Vec<Value> = s
                .query_map([], |r| Ok(json!([r.get::<_, String>(0)?, r.get::<_, i64>(1)?])))?
                .collect::<Result<_, _>>()?;
            let mut s = c.prepare_cached(
                "SELECT type, count(*) FROM events GROUP BY type ORDER BY count(*) DESC",
            )?;
            let events: Vec<Value> = s
                .query_map([], |r| Ok(json!([r.get::<_, String>(0)?, r.get::<_, i64>(1)?])))?
                .collect::<Result<_, _>>()?;
            Ok(json!({
                "alerts_by_severity": {"low": by_sev[0], "medium": by_sev[1], "high": by_sev[2], "critical": by_sev[3]},
                "incidents": count("SELECT count(*) FROM incidents WHERE merged_into IS NULL")?,
                "tactics": tactics,
                "kinds": kinds,
                "events": events,
            }))
        })
    }
}
