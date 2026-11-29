//! Library surface for the eBPF agent (config, telemetry, health checks).

#![forbid(unsafe_code)]

pub mod config;
pub mod error;
pub mod healthchecks;
pub mod telemetry;
