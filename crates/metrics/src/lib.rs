// SPDX-License-Identifier: GPL-2.0-only

//! In-process metrics registry for octorsvpn.
//!
//! Series names, types, and labels come from the pinned
//! `registry/metrics.json`. M0 registers the process gauges named by the
//! milestone exit criteria.

#![forbid(unsafe_code)]

mod catalog;
mod config;
mod pin;
mod registry;
mod timefmt;

pub use catalog::{Catalog, MetricDef, MetricType};
pub use config::{
    NAME_LAST_RELOAD, NAME_LOADS, NAME_RELOAD_RESTART, NAME_RELOADS, NAME_VALIDATION_ERRORS,
    record_load, record_reload, record_reload_restart_required, record_reload_success,
    record_validation_error, register_reload_timestamp,
};
pub use pin::{PROTOCOL_PIN_COMMIT, PROTOCOL_PIN_TAG, check_protocol_pin, protocol_root};
pub use registry::{
    Counter, Gauge, Labels, NAME_BUILD_INFO, NAME_SERIES, NAME_START_TIME, Registry, Sample,
    Snapshot, register_process,
};
