//! Events as JSON lines, in the shape of Suricata's EVE log, so that existing tools can read them.

use serde_json::{Map, Value, json};
use std::io::Write;
use undertow_engine::detect::{Alert, Report};
use undertow_engine::event::{Body, Event};

pub struct EveWriter<W> {
    w: W,
}

fn base(ts: impl ToString, ty: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("timestamp".into(), ts.to_string().into());
    m.insert("event_type".into(), ty.into());
    m
}

pub fn event_json(e: &Event) -> Value {
    let mut body = match serde_json::to_value(&e.body) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    };
    let ty = body.remove("event_type").and_then(|t| t.as_str().map(str::to_owned)).unwrap_or_default();
    let mut m = base(e.ts, &ty);
    if let Some(f) = &e.flow {
        m.insert("flow_id".into(), f.id.into());
        m.insert("src_ip".into(), f.src.to_string().into());
        m.insert("src_port".into(), f.sport.into());
        m.insert("dest_ip".into(), f.dst.to_string().into());
        m.insert("dest_port".into(), f.dport.into());
        m.insert("proto".into(), f.proto_name().into());
        m.insert("community_id".into(), f.community_id().into());
    }
    m.insert(ty, Value::Object(body));
    Value::Object(m)
}

pub fn alert_json(a: &Alert) -> Value {
    let mut m = base(a.last, "alert");
    m.insert("src_ip".into(), a.actor.to_string().into());
    m.insert("dest_ip".into(), json!(a.target));
    m.insert("dest_port".into(), json!(a.port));
    m.insert("community_id".into(), json!(a.community_id));
    m.insert("alert".into(), serde_json::to_value(a).unwrap_or_default());
    Value::Object(m)
}

impl<W: Write> EveWriter<W> {
    pub fn new(w: W) -> Self {
        Self { w }
    }
    pub fn event(&mut self, e: &Event) -> std::io::Result<()> {
        // Rule hits before thresholding are an internal matter. The alert is what counts.
        if matches!(e.body, Body::RuleHit(_)) {
            return Ok(());
        }
        self.line(&event_json(e))
    }
    pub fn report(&mut self, r: &Report) -> std::io::Result<()> {
        match r {
            Report::Alert { alert, .. } => self.line(&alert_json(alert)),
            Report::Incident(i) => {
                let mut m = base(i.last, "incident");
                m.insert("incident".into(), serde_json::to_value(i).unwrap_or_default());
                self.line(&Value::Object(m))
            }
        }
    }
    fn line(&mut self, v: &Value) -> std::io::Result<()> {
        serde_json::to_writer(&mut self.w, v)?;
        self.w.write_all(b"\n")
    }
    pub fn flush(&mut self) -> std::io::Result<()> {
        self.w.flush()
    }
}
