//! Observability: process logs and access logs (phase 1), Prometheus metrics
//! and the admin API's status data (phase 8).
//!
//! Logging never blocks a request: see [`log`] for the bounded queue design.
//! [`trace`] keeps the evidence of failures: per-connection flight recorders,
//! counted failure signatures, and panics. [`tasks`] tracks the long-lived
//! background tasks: their state, restarts and heartbeats. [`alert`] queues
//! what the operator must be told for the process's alert task.

pub mod alert;
pub mod log;
pub mod tasks;
pub mod trace;
