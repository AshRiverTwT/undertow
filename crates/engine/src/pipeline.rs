//! Moves packets through the engine on several threads, with a result that does not depend on
//! how many there are.
//!
//! ```text
//! caller ─ decode, defragment, assign ─┬─ worker 0 (flows, streams, rules) ─┬─ analyst ─ sink
//!                                      ├─ worker 1                          ┤
//!                                      └─ worker n                          ┘
//! ```
//!
//! Packets travel in batches. Each worker answers every batch, and the analyst waits for all of
//! the answers and sorts the events by their place in the capture before looking at them. So the
//! behavioural detectors, which compare flows with each other, always see the same sequence.

use crate::config::{Checksums, Config};
use crate::detect::{Analyst, Report};
use crate::event::{Anomaly, AnomalyKind, Arp, Body, Event, FlowKey, hex};
use crate::flow::{FlowTable, shard};
use crate::rules::RuleSet;
use crossbeam_channel::{Receiver, Sender, bounded};
use std::net::IpAddr;
use std::sync::Arc;
use std::thread::JoinHandle;
use undertow_packet::defrag::Defragmenter;
use undertow_packet::{Decoded, Meta, Ts, decode};

const BATCH_PACKETS: usize = 2048;
const BATCH_BYTES: usize = 2 << 20;
/// Batches a worker may fall behind before the reader has to wait.
const QUEUE: usize = 8;
/// Packets examined before `Checksums::Auto` makes up its mind.
const CHECKSUM_SAMPLE: u32 = 1000;

struct Packet {
    index: u64,
    ts: Ts,
    meta: Meta,
    /// Where the frame lies in the batch's memory.
    at: (usize, usize),
}

#[derive(Default)]
struct Batch {
    bytes: Vec<u8>,
    shards: Vec<Vec<Packet>>,
    /// Events that do not belong to a flow, made while decoding.
    events: Vec<Event>,
    packets: usize,
    now: Ts,
    next_index: u64,
    last: bool,
    /// The packet counts so far, for the sink's progress reports.
    counted: Stats,
}

/// Counters for the whole run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Stats {
    pub packets: u64,
    pub bytes: u64,
    pub malformed: u64,
    pub ignored: u64,
    pub bad_checksums: u64,
    pub fragments: u64,
    pub flows: u64,
    pub events: u64,
    pub alerts: u64,
    pub first: Ts,
    pub last: Ts,
}

/// Receives results, in order, on the analyst thread.
pub trait Sink: Send {
    fn event(&mut self, _e: &Event) {}
    fn report(&mut self, r: Report);
    /// Called after each batch, which is a good moment to commit or flush.
    fn batch_done(&mut self, _s: &Stats) {}
}

pub struct Engine {
    batch: Batch,
    workers: Vec<Sender<Arc<Batch>>>,
    analyst_in: Sender<Arc<Batch>>,
    threads: Vec<JoinHandle<()>>,
    analyst: Option<JoinHandle<Stats>>,
    index: u64,
    defrag: Defragmenter,
    checksums: Checksums,
    sampled: (u32, u32),
    stats: Stats,
}

impl Engine {
    pub fn new(cfg: Config, rules: RuleSet, workers: usize, sink: Box<dyn Sink>) -> Self {
        let workers = workers.max(1);
        let checksums = cfg.checksums;
        let (cfg, rules) = (Arc::new(cfg), Arc::new(rules));
        let (mut inputs, mut outputs, mut threads) = (Vec::new(), Vec::new(), Vec::new());
        for w in 0..workers {
            let (tx, rx) = bounded::<Arc<Batch>>(QUEUE);
            let (etx, erx) = bounded::<Vec<Event>>(QUEUE);
            let table = FlowTable::new(cfg.clone(), rules.clone());
            threads.push(spawn(&format!("worker-{w}"), move || work(w, &rx, &etx, table)));
            inputs.push(tx);
            outputs.push(erx);
        }
        let (atx, arx) = bounded(QUEUE);
        let analyst = Analyst::new(cfg, rules);
        let analyst = spawn("analyst", move || analyse(&arx, &outputs, analyst, sink));
        Self {
            batch: empty(workers),
            workers: inputs,
            analyst_in: atx,
            threads,
            analyst: Some(analyst),
            index: 0,
            defrag: Defragmenter::default(),
            checksums,
            sampled: (0, 0),
            stats: Stats::default(),
        }
    }

    /// Lets the caller write one frame straight into the current batch.
    pub fn push_with<E>(
        &mut self,
        fill: impl FnOnce(&mut Vec<u8>) -> Result<Option<(Ts, u32)>, E>,
    ) -> Result<bool, E> {
        let start = self.batch.bytes.len();
        let Some((ts, link)) = fill(&mut self.batch.bytes)? else { return Ok(false) };
        self.accept(ts, link, start);
        Ok(true)
    }

    pub fn push(&mut self, ts: Ts, link: u32, frame: &[u8]) {
        let start = self.batch.bytes.len();
        self.batch.bytes.extend(frame);
        self.accept(ts, link, start);
    }

    fn accept(&mut self, ts: Ts, link: u32, start: usize) {
        let index = self.index;
        self.index += 1;
        let end = self.batch.bytes.len();
        let s = &mut self.stats;
        s.packets += 1;
        s.bytes += (end - start) as u64;
        if s.packets == 1 {
            s.first = ts;
        }
        s.last = s.last.max(ts);
        self.batch.now = self.batch.now.max(ts);
        self.batch.packets += 1;
        match decode(link, &self.batch.bytes[start..end]) {
            Decoded::Ip(m) => self.assign(index, ts, m, (start, end)),
            Decoded::Fragment(f) => {
                self.stats.fragments += 1;
                if let Some(d) = self.defrag.push(ts, &f, &self.batch.bytes[start..end]) {
                    if d.conflict {
                        let (src, dst) = (f.src, f.dst);
                        let key = FlowKey { id: index, src, dst, sport: 0, dport: 0, proto: f.proto };
                        self.note(index, ts, Some(key), AnomalyKind::IpFragmentConflict);
                    }
                    if let Decoded::Ip(m) = d.decoded {
                        let at = self.batch.bytes.len();
                        self.batch.bytes.extend(&d.data);
                        self.assign(index, ts, m, (at, at + d.data.len()));
                    }
                }
            }
            Decoded::Arp(a) => {
                let body = Arp {
                    op: a.op,
                    mac: hex(&a.sender_mac),
                    ip: IpAddr::V4(a.sender_ip),
                    target: IpAddr::V4(a.target_ip),
                };
                self.batch.events.push(Event { ts, order: (index, 0), flow: None, body: Body::Arp(body) });
            }
            Decoded::Ignored => self.stats.ignored += 1,
            Decoded::Malformed(_) => {
                self.stats.malformed += 1;
                self.note(index, ts, None, AnomalyKind::MalformedPacket);
            }
        }
        if self.batch.packets >= BATCH_PACKETS || self.batch.bytes.len() >= BATCH_BYTES {
            self.flush();
        }
    }

    fn note(&mut self, index: u64, ts: Ts, flow: Option<FlowKey>, kind: AnomalyKind) {
        let body = Body::Anomaly(Anomaly { kind });
        self.batch.events.push(Event { ts, order: (index, 0), flow, body });
    }

    fn assign(&mut self, index: u64, ts: Ts, meta: Meta, at: (usize, usize)) {
        if meta.l4_malformed {
            self.stats.malformed += 1;
            self.note(index, ts, None, AnomalyKind::MalformedPacket);
        }
        if meta.bad_checksum {
            self.stats.bad_checksums += 1;
        }
        if self.checksums == Checksums::Auto {
            self.sampled.0 += 1;
            self.sampled.1 += u32::from(meta.bad_checksum);
            if self.sampled.0 >= CHECKSUM_SAMPLE {
                let many = self.sampled.1 * 10 > self.sampled.0;
                self.checksums = if many { Checksums::Ignore } else { Checksums::Verify };
            }
        }
        // The receiver drops these, so data in them must not reach the stream: that would be a
        // way to insert bytes that only the sensor sees.
        if meta.bad_checksum && self.checksums == Checksums::Verify {
            return;
        }
        let s = shard(&meta, self.batch.shards.len());
        self.batch.shards[s].push(Packet { index, ts, meta, at });
    }

    /// Hands over what has been collected, without waiting for a full batch. A live capture calls
    /// this regularly with the current time, so that timeouts fire on a quiet network.
    pub fn tick(&mut self, now: Ts) {
        self.batch.now = self.batch.now.max(now);
        self.flush();
    }

    fn flush(&mut self) {
        self.batch.next_index = self.index;
        self.batch.counted = self.stats;
        let b = Arc::new(std::mem::replace(&mut self.batch, empty(self.workers.len())));
        self.batch.now = b.now;
        // A send fails only if the thread panicked. `finish` reports that.
        for w in &self.workers {
            let _ = w.send(b.clone());
        }
        let _ = self.analyst_in.send(b);
    }

    /// Ends all flows and waits for the last results.
    pub fn finish(mut self) -> Stats {
        self.batch.last = true;
        self.flush();
        // The threads run until their input closes.
        self.workers.clear();
        drop(self.analyst_in);
        for t in self.threads.drain(..) {
            t.join().expect("a worker thread panicked");
        }
        let a = self.analyst.take().expect("finish is called once");
        let done = a.join().expect("the analyst thread panicked");
        Stats { flows: done.flows, events: done.events, alerts: done.alerts, ..self.stats }
    }
}

fn spawn<T: Send + 'static>(name: &str, f: impl FnOnce() -> T + Send + 'static) -> JoinHandle<T> {
    std::thread::Builder::new().name(name.into()).spawn(f).expect("cannot start a thread")
}

fn empty(workers: usize) -> Batch {
    Batch { shards: (0..workers).map(|_| Vec::new()).collect(), ..Batch::default() }
}

fn work(id: usize, rx: &Receiver<Arc<Batch>>, tx: &Sender<Vec<Event>>, mut table: FlowTable) {
    for b in rx {
        for p in &b.shards[id] {
            table.packet(p.index, p.ts, &p.meta, &b.bytes[p.at.0..p.at.1]);
        }
        if b.last {
            table.finish(b.now, b.next_index);
        } else {
            table.sweep(b.now, b.next_index);
        }
        if tx.send(std::mem::take(&mut table.events)).is_err() {
            return;
        }
    }
}

fn analyse(
    rx: &Receiver<Arc<Batch>>,
    workers: &[Receiver<Vec<Event>>],
    mut analyst: Analyst,
    mut sink: Box<dyn Sink>,
) -> Stats {
    let mut stats = Stats::default();
    for b in rx {
        let mut events = b.events.clone();
        for w in workers {
            match w.recv() {
                Ok(e) => events.extend(e),
                Err(_) => return stats,
            }
        }
        // Each packet belongs to one flow, so this order is total whatever the number of workers.
        events.sort_by_key(|e| (e.order.0, e.flow.map(|f| f.id), e.order.1));
        let mut reports = Vec::new();
        for e in &events {
            stats.events += 1;
            stats.flows += u64::from(matches!(&e.body, Body::Flow(f) if f.closed));
            sink.event(e);
            analyst.event(e, &mut reports);
        }
        analyst.tick(b.now, b.last, &mut reports);
        for r in reports {
            stats.alerts += u64::from(matches!(r, Report::Alert { new: true, .. }));
            sink.report(r);
        }
        stats.last = b.now;
        let c = &b.counted;
        let progress =
            Stats { flows: stats.flows, events: stats.events, alerts: stats.alerts, last: b.now, ..*c };
        sink.batch_done(&progress);
    }
    stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use undertow_packet::craft::{self, Endpoint};
    use undertow_packet::ts::SEC;
    use undertow_packet::{TcpMeta, decode::flags, decode::link};

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<String>>>);
    impl Sink for Log {
        fn event(&mut self, e: &Event) {
            self.0.lock().unwrap().push(format!("{e:?}"));
        }
        fn report(&mut self, r: Report) {
            self.0.lock().unwrap().push(format!("{r:?}"));
        }
    }

    fn ep(net: u8, last: u8, port: u16) -> Endpoint {
        Endpoint::v4([2, 0, 0, 0, net, last], [10, 0, net, last], port)
    }

    /// Many interleaved connections, some of them a scan, spread over several batches.
    fn traffic(workers: usize) -> (Vec<String>, Stats) {
        let log = Log::default();
        let mut e = Engine::new(Config::default(), RuleSet::default(), workers, Box::new(log.clone()));
        let mut t = 1000 * SEC;
        let mut send = |a: &Endpoint, b: &Endpoint, fl: u8, seq: u32, data: &[u8]| {
            t += SEC / 200;
            let m = TcpMeta { seq, ack: 1, flags: fl, window: 1000 };
            e.push(Ts(t), link::ETHERNET, &craft::tcp(a, b, m, data));
        };
        for i in 0..1500u16 {
            let (c, s) = (ep(1, (i % 50) as u8, 2000 + i), ep(2, 9, 80));
            send(&c, &s, flags::SYN, 0, b"");
            send(&s, &c, flags::SYN | flags::ACK, 0, b"");
            send(&c, &s, flags::ACK, 1, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
            let probe = ep(3, 3, 999);
            send(&probe, &ep(2, (i % 200) as u8, 22), flags::SYN, 0, b"");
        }
        let s = e.finish();
        let v = log.0.lock().unwrap().clone();
        (v, s)
    }

    #[test]
    fn the_number_of_threads_does_not_change_the_result() {
        let (one, stats) = traffic(1);
        assert_eq!(stats.packets, 6000);
        assert!(one.iter().any(|l| l.contains("host_sweep")));
        for n in [2, 5] {
            let (many, s) = traffic(n);
            assert_eq!(s, stats);
            assert!(one == many, "results differ with {n} workers");
        }
    }
}
