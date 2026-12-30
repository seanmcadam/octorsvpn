// SPDX-License-Identifier: GPL-2.0-only

//! Walk the document and reject keys the schema does not name (`OVPN-E2002`).

use serde_json::Value;

use crate::error::ConfigError;

const ROOT: &[&str] = &[
    "site_id",
    "state_dir",
    "sites",
    "endpoints",
    "scheduler",
    "mtu",
    "frag",
    "log",
    "api",
    "protect",
    "compat",
];
const COMPAT: &[&str] = &["deny"];
const COMPAT_DENY: &[&str] = &["implementation", "software_version"];
const SITE: &[&str] = &["name", "id", "prefixes", "paths", "endpoints", "scheduler"];
const PATH: &[&str] = &["name", "role", "underlay", "fallback", "listen", "remote"];
const ENDPOINT: &[&str] = &[
    "name",
    "type",
    "addresses",
    "device",
    "precreated",
    "listen",
    "route_table",
    "packet_size",
    "rate_pps",
    "family",
    "count",
];
const FAUX_DEVICE: &[&str] = &["type", "inject", "capture", "expect", "match", "mtu", "mac"];
const SCHEDULER: &[&str] = &["redundancy", "m", "adaptive"];
const RESERVED_SCHEDULER: &[&str] = &[
    "demote_loss_ratio",
    "recover_loss_ratio",
    "adapt_hold",
    "rank_hysteresis",
    "target_loss_ratio",
];
const MTU: &[&str] = &[
    "max",
    "probe_interval",
    "change_min_interval",
    "increase_hold",
    "floor_ipv6",
    "floor_ipv4",
];
const FRAG: &[&str] = &["reassembly_timeout", "reassembly_max_bytes"];
const LOG: &[&str] = &["level", "format", "ring_size", "subsystems"];
const API: &[&str] = &["listeners", "allow", "tls", "history"];
const LISTENER: &[&str] = &["address", "tls"];
const TLS: &[&str] = &["cert_file", "key_file", "state_dir", "self_signed_hosts"];
const HISTORY: &[&str] = &[
    "interval",
    "window",
    "max_bytes",
    "persist",
    "disk_dir",
    "disk_max_bytes",
];
const PROTECT: &[&str] = &["auth", "crypto"];
const PLUGIN: &[&str] = &["enabled", "scheme"];

/// Reject reserved adaptive keys (`OVPN-E2007`) before unknown-field checks.
pub fn reject_reserved_keys(instance: &Value) -> Result<(), ConfigError> {
    let Some(root) = instance.as_object() else {
        return Ok(());
    };
    if let Some(scheduler) = root.get("scheduler") {
        reject_reserved_scheduler("scheduler", scheduler)?;
    }
    if let Some(sites) = root.get("sites").and_then(Value::as_array) {
        for (index, site) in sites.iter().enumerate() {
            if let Some(scheduler) = site.get("scheduler") {
                reject_reserved_scheduler(&format!("sites[{index}].scheduler"), scheduler)?;
            }
        }
    }
    Ok(())
}

fn reject_reserved_scheduler(key: &str, value: &Value) -> Result<(), ConfigError> {
    let Some(obj) = value.as_object() else {
        return Ok(());
    };
    for reserved in RESERVED_SCHEDULER {
        if obj.contains_key(*reserved) {
            return Err(ConfigError::reserved_key(format!("{key}.{reserved}")));
        }
    }
    Ok(())
}

/// Reject the first unknown field. `log.subsystems` keys are open.
pub fn reject_unknown_fields(instance: &Value) -> Result<(), ConfigError> {
    let Some(root) = instance.as_object() else {
        return Ok(());
    };
    check_keys("", root, ROOT)?;
    if let Some(sites) = root.get("sites") {
        walk_array("sites", sites, walk_site)?;
    }
    if let Some(endpoints) = root.get("endpoints") {
        walk_array("endpoints", endpoints, walk_endpoint)?;
    }
    if let Some(scheduler) = root.get("scheduler") {
        walk_object("scheduler", scheduler, SCHEDULER)?;
    }
    if let Some(mtu) = root.get("mtu") {
        walk_object("mtu", mtu, MTU)?;
    }
    if let Some(frag) = root.get("frag") {
        walk_object("frag", frag, FRAG)?;
    }
    if let Some(log) = root.get("log") {
        walk_log(log)?;
    }
    if let Some(api) = root.get("api") {
        walk_api(api)?;
    }
    if let Some(protect) = root.get("protect") {
        walk_protect(protect)?;
    }
    if let Some(compat) = root.get("compat") {
        walk_compat(compat)?;
    }
    Ok(())
}

fn walk_compat(value: &Value) -> Result<(), ConfigError> {
    let Some(obj) = value.as_object() else {
        return Ok(());
    };
    check_keys("compat", obj, COMPAT)?;
    if let Some(deny) = obj.get("deny") {
        walk_array("compat.deny", deny, |key, row| {
            walk_object(key, row, COMPAT_DENY)
        })?;
    }
    Ok(())
}

fn walk_site(key: &str, value: &Value) -> Result<(), ConfigError> {
    let Some(obj) = value.as_object() else {
        return Ok(());
    };
    check_keys(key, obj, SITE)?;
    if let Some(paths) = obj.get("paths") {
        walk_array(&format!("{key}.paths"), paths, |path_key, path| {
            walk_object(path_key, path, PATH)
        })?;
    }
    if let Some(endpoints) = obj.get("endpoints") {
        walk_array(&format!("{key}.endpoints"), endpoints, walk_endpoint)?;
    }
    if let Some(scheduler) = obj.get("scheduler") {
        walk_object(&format!("{key}.scheduler"), scheduler, SCHEDULER)?;
    }
    Ok(())
}

fn walk_endpoint(key: &str, value: &Value) -> Result<(), ConfigError> {
    walk_object(key, value, ENDPOINT)?;
    if let Some(device) = value.get("device")
        && device.is_object()
    {
        walk_object(&format!("{key}.device"), device, FAUX_DEVICE)?;
    }
    Ok(())
}

fn walk_log(value: &Value) -> Result<(), ConfigError> {
    let Some(obj) = value.as_object() else {
        return Ok(());
    };
    check_keys("log", obj, LOG)?;
    Ok(())
}

fn walk_api(value: &Value) -> Result<(), ConfigError> {
    let Some(obj) = value.as_object() else {
        return Ok(());
    };
    check_keys("api", obj, API)?;
    if let Some(listeners) = obj.get("listeners") {
        walk_array("api.listeners", listeners, |key, listener| {
            walk_object(key, listener, LISTENER)
        })?;
    }
    if let Some(tls) = obj.get("tls") {
        walk_object("api.tls", tls, TLS)?;
    }
    if let Some(history) = obj.get("history") {
        walk_object("api.history", history, HISTORY)?;
    }
    Ok(())
}

fn walk_protect(value: &Value) -> Result<(), ConfigError> {
    let Some(obj) = value.as_object() else {
        return Ok(());
    };
    check_keys("protect", obj, PROTECT)?;
    if let Some(auth) = obj.get("auth") {
        walk_object("protect.auth", auth, PLUGIN)?;
    }
    if let Some(crypto) = obj.get("crypto") {
        walk_object("protect.crypto", crypto, PLUGIN)?;
    }
    Ok(())
}

fn walk_array(
    key: &str,
    value: &Value,
    walk: impl Fn(&str, &Value) -> Result<(), ConfigError>,
) -> Result<(), ConfigError> {
    let Some(items) = value.as_array() else {
        return Ok(());
    };
    for (index, item) in items.iter().enumerate() {
        walk(&format!("{key}[{index}]"), item)?;
    }
    Ok(())
}

fn walk_object(key: &str, value: &Value, allowed: &[&str]) -> Result<(), ConfigError> {
    let Some(obj) = value.as_object() else {
        return Ok(());
    };
    check_keys(key, obj, allowed)
}

fn check_keys(
    prefix: &str,
    obj: &serde_json::Map<String, Value>,
    allowed: &[&str],
) -> Result<(), ConfigError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            let full = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            return Err(ConfigError::unknown_field(full));
        }
    }
    Ok(())
}
