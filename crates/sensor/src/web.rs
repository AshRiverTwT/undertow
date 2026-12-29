//! The console's HTTP side: a JSON API over the store, live updates as server-sent events,
//! and the page itself.

use crate::store::{EventQuery, Reader, Shared};
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::get;
use futures_util::stream::Stream;
use serde::Deserialize;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

const PAGE: &str = include_str!("ui/index.html");

#[derive(Clone)]
pub struct App {
    pub reader: Arc<Reader>,
    pub live: Shared,
    pub updates: broadcast::Sender<String>,
}

type Res = Result<Json<Value>, (StatusCode, String)>;

fn fail(e: rusqlite::Error) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> rusqlite::Result<T> + Send + 'static,
) -> Result<T, (StatusCode, String)> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(fail)
}

pub fn router(app: App) -> Router {
    Router::new()
        .route("/", get(|| async { Html(PAGE) }))
        .route("/api/summary", get(summary))
        .route("/api/incidents", get(incidents))
        .route("/api/incidents/{id}", get(incident))
        .route("/api/alerts", get(alerts))
        .route("/api/alerts/{id}", get(alert))
        .route("/api/events", get(events))
        .route("/api/hosts/{ip}", get(host))
        .route("/api/stream", get(stream))
        .with_state(app)
}

async fn summary(State(a): State<App>) -> Res {
    let r = a.reader.clone();
    let mut v = blocking(move || r.summary()).await?;
    let l = a.live.lock().expect("not poisoned");
    let s = l.stats;
    // Rates over the last minute of capture time.
    let rate = match (
        l.series.last(),
        l.series.iter().rev().find(|x| l.series.last().is_some_and(|y| y.0 >= x.0 + 60)),
    ) {
        (Some(b), Some(a)) => {
            let dt = (b.0 - a.0).max(1) as f64;
            json!({"pps": (b.1 - a.1) as f64 / dt, "bps": (b.2 - a.2) as f64 * 8.0 / dt})
        }
        _ => json!({"pps": 0, "bps": 0}),
    };
    let series: Vec<Value> = l
        .series
        .windows(2)
        .map(|w| {
            let dt = (w[1].0 - w[0].0).max(1) as f64;
            json!([w[1].0, (w[1].2 - w[0].2) as f64 * 8.0 / dt])
        })
        .collect();
    v["capture"] = json!({
        "source": l.source, "packets": s.packets, "bytes": s.bytes, "flows": s.flows, "events": s.events,
        "alerts": s.alerts, "malformed": s.malformed, "first": s.first.0, "last": s.last.0, "drops": l.drops,
        "uptime": l.started.map(|t| t.elapsed().as_secs()), "rate": rate, "series": series,
    });
    Ok(Json(v))
}

#[derive(Deserialize)]
struct Limit {
    limit: Option<i64>,
    ip: Option<String>,
    min_severity: Option<i64>,
}

async fn incidents(State(a): State<App>, Query(q): Query<Limit>) -> Res {
    let n = q.limit.unwrap_or(100).clamp(1, 1000);
    blocking(move || a.reader.incidents(n)).await.map(|v| Json(Value::Array(v)))
}

async fn incident(State(a): State<App>, Path(id): Path<i64>) -> Response {
    match blocking(move || a.reader.incident(id)).await {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "no such incident").into_response(),
        Err(e) => e.into_response(),
    }
}

async fn alerts(State(a): State<App>, Query(q): Query<Limit>) -> Res {
    let n = q.limit.unwrap_or(200).clamp(1, 2000);
    let sev = q.min_severity.unwrap_or(0);
    blocking(move || a.reader.alerts(q.ip.as_deref(), sev, n)).await.map(|v| Json(Value::Array(v)))
}

async fn alert(State(a): State<App>, Path(id): Path<i64>) -> Response {
    match blocking(move || a.reader.alert(id)).await {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "no such alert").into_response(),
        Err(e) => e.into_response(),
    }
}

async fn events(State(a): State<App>, Query(q): Query<EventQuery>) -> Res {
    blocking(move || a.reader.events(&q)).await.map(|v| Json(Value::Array(v)))
}

async fn host(State(a): State<App>, Path(ip): Path<String>) -> Response {
    if ip.parse::<std::net::IpAddr>().is_err() {
        return (StatusCode::BAD_REQUEST, "not an address").into_response();
    }
    match blocking(move || a.reader.host(&ip)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn stream(State(a): State<App>) -> Sse<impl Stream<Item = Result<SseEvent, Infallible>>> {
    let s = BroadcastStream::new(a.updates.subscribe())
        .filter_map(|m| m.ok())
        .map(|m| Ok(SseEvent::default().data(m)));
    Sse::new(s).keep_alive(KeepAlive::default())
}
