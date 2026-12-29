//! Undertow's detection engine.
#![forbid(unsafe_code)]

pub mod config;
pub mod detect;
pub mod event;
pub mod flow;
pub mod incident;
mod pipeline;
pub mod proto;
pub mod rules;
pub mod stream;
mod view;

pub use config::Config;
pub use pipeline::{Engine, Sink, Stats};
