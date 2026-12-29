// SPDX-License-Identifier: GPL-2.0-only

//! Config load and reload series from `registry/metrics.json`.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::registry::{Labels, Registry};

/// Counter: config load attempts. Label `result` is `ok` or `error`.
pub const NAME_LOADS: &str = "config_loads_total";
/// Counter: config validation errors. Label `code` is the catalog code.
pub const NAME_VALIDATION_ERRORS: &str = "config_validation_errors_total";
/// Counter: `SIGHUP` reload attempts. Label `result` is `ok` or `error`.
pub const NAME_RELOADS: &str = "config_reloads_total";
/// Counter: reloads that found path, site, or endpoint changes.
pub const NAME_RELOAD_RESTART: &str = "config_reload_restart_required_total";
/// Gauge: Unix seconds of the last successful `SIGHUP` reload.
pub const NAME_LAST_RELOAD: &str = "config_last_reload_success_timestamp_seconds";

fn result_labels(ok: bool) -> Labels {
    let mut labels = Labels::new();
    labels.insert(
        "result".to_string(),
        if ok { "ok" } else { "error" }.to_string(),
    );
    labels
}

/// Record one config load attempt.
pub fn record_load(registry: &Registry, ok: bool) -> Result<(), String> {
    registry.counter(NAME_LOADS, result_labels(ok))?.inc();
    Ok(())
}

/// Record one validation error by catalog code.
pub fn record_validation_error(registry: &Registry, code: &str) -> Result<(), String> {
    let mut labels = Labels::new();
    labels.insert("code".to_string(), code.to_string());
    registry.counter(NAME_VALIDATION_ERRORS, labels)?.inc();
    Ok(())
}

/// Record one `SIGHUP` reload attempt.
pub fn record_reload(registry: &Registry, ok: bool) -> Result<(), String> {
    registry.counter(NAME_RELOADS, result_labels(ok))?.inc();
    Ok(())
}

/// Record a reload that needs a restart for paths, sites, or endpoints.
pub fn record_reload_restart_required(registry: &Registry) -> Result<(), String> {
    registry.counter(NAME_RELOAD_RESTART, Labels::new())?.inc();
    Ok(())
}

/// Set the last successful reload timestamp. Zero until the first success.
pub fn record_reload_success(registry: &Registry, when: SystemTime) -> Result<(), String> {
    let secs = when
        .duration_since(UNIX_EPOCH)
        .map_err(|err| format!("metrics: reload time is before Unix epoch: {err}"))?
        .as_secs() as f64;
    registry.gauge(NAME_LAST_RELOAD, Labels::new())?.set(secs);
    Ok(())
}

/// Register the reload timestamp gauge at zero.
pub fn register_reload_timestamp(registry: &Registry) -> Result<(), String> {
    registry.gauge(NAME_LAST_RELOAD, Labels::new())?;
    Ok(())
}
