//! The console end to end: lab traffic through the engine into the store, then over HTTP.

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use undertow_engine::Engine;
use undertow_lab::{Options, build, config, rules};
use undertow_sensor::store::{self, Live, Reader};
use undertow_sensor::web::{App, router};

fn get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let status = out[9..12].parse().unwrap();
    let body = out.split_once("\r\n\r\n").map(|x| x.1.to_owned()).unwrap_or_default();
    (status, body)
}

#[test]
fn stores_the_lab_and_serves_it() {
    let dir = std::env::temp_dir().join(format!("undertow-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("t.db");
    let o = Options {
        staff: 40,
        hours: 3.0,
        only: vec!["psexec".into(), "dcsync".into(), "dns_tunnel".into()],
        ..Options::default()
    };
    let s = build(&o);
    let live = Arc::new(Mutex::new(Live::default()));
    let (sink, writer) = store::writer(db.clone(), 24.0, live.clone(), Box::new(|_| {})).unwrap();
    let cfg = config();
    let r = rules(&cfg);
    let mut e = Engine::new(cfg, r, 2, Box::new(sink));
    for (t, f) in &s.packets {
        e.push(*t, 1, f);
    }
    e.finish();
    writer.finish().unwrap();
    assert_eq!(live.lock().unwrap().stats.packets, s.packets.len() as u64);

    let reader = Arc::new(Reader::open(&db).unwrap());
    let kinds: Vec<String> =
        reader.alerts(None, 0, 100).unwrap().iter().map(|a| a["kind"].as_str().unwrap().to_owned()).collect();
    for k in ["dcsync", "remote_execution", "dns_tunnel"] {
        assert!(kinds.iter().any(|x| x == k), "{k} missing from {kinds:?}");
    }

    let (tx, _) = tokio::sync::broadcast::channel(8);
    let app = App { reader, live, updates: tx };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = listener.local_addr().unwrap();
    rt.spawn(async move { axum::serve(listener, router(app)).await });

    let (st, page) = get(addr, "/");
    assert_eq!(st, 200);
    assert!(page.contains("UNDERTOW"));
    let (st, body) = get(addr, "/api/summary");
    assert_eq!(st, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(v["capture"]["packets"].as_u64().unwrap() > 0);
    let (_, body) = get(addr, "/api/incidents");
    let inc: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    assert!(!inc.is_empty());
    let (st, body) = get(addr, &format!("/api/incidents/{}", inc[0]["id"]));
    assert_eq!(st, 200);
    assert!(body.contains("alert_list"));
    let (st, _) = get(addr, "/api/hosts/not-an-ip");
    assert_eq!(st, 400);
    let (st, body) = get(addr, "/api/events?type=dns&limit=5");
    assert_eq!(st, 200);
    assert_eq!(serde_json::from_str::<Vec<serde_json::Value>>(&body).unwrap().len(), 5);
    let _ = std::fs::remove_dir_all(&dir);
}
