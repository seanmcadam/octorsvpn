// SPDX-License-Identifier: GPL-2.0-only

//! Embedded pin schema and JSON Schema validation.

use std::sync::OnceLock;

use jsonschema::Validator;
use serde_json::Value;

use crate::addr::{IpPrefix, ListenAddr};
use crate::error::ConfigError;
use crate::unknown::{reject_reserved_keys, reject_unknown_fields};

/// Pinned `schema/config.schema.json` text, compiled into the crate.
pub const CONFIG_SCHEMA_JSON: &str =
    include_str!("../../../third_party/octovpn-protocol/schema/config.schema.json");

static VALIDATOR: OnceLock<Result<Validator, String>> = OnceLock::new();

/// Compiled draft 2020-12 validator for the pinned schema.
pub fn validator() -> Result<&'static Validator, ConfigError> {
    match VALIDATOR.get_or_init(compile_validator) {
        Ok(validator) => Ok(validator),
        Err(err) => Err(ConfigError::invalid(format!(
            "embedded config schema failed to compile: {err}"
        ))),
    }
}

fn compile_validator() -> Result<Validator, String> {
    let schema: Value = serde_json::from_str(CONFIG_SCHEMA_JSON)
        .map_err(|err| format!("embedded schema JSON: {err}"))?;
    jsonschema::draft202012::options()
        .build(&schema)
        .map_err(|err| err.to_string())
}

/// Reject unknown fields, then validate `instance` against the pinned schema.
pub fn validate_schema(instance: &Value) -> Result<(), ConfigError> {
    reject_reserved_keys(instance)?;
    reject_unknown_fields(instance)?;
    reject_site_ids(instance)?;
    reject_path_roles(instance)?;
    reject_route_tables(instance)?;
    reject_history_pair(instance)?;
    reject_tls_mismatch(instance)?;
    reject_invalid_addresses(instance)?;

    let validator = validator()?;
    if validator.is_valid(instance) {
        return Ok(());
    }

    let mut reasons = Vec::new();
    let mut key = None;
    for error in validator.iter_errors(instance) {
        if key.is_none() {
            let path = error.instance_path().to_string();
            if !path.is_empty() {
                key = Some(path.trim_start_matches('/').replace('/', "."));
            }
        }
        reasons.push(error.to_string());
        if reasons.len() == 4 {
            break;
        }
    }
    let mut err = ConfigError::invalid(reasons.join("; "));
    if let Some(key) = key {
        err = err.key(key);
    }
    Err(err)
}

fn reject_site_ids(instance: &Value) -> Result<(), ConfigError> {
    let Some(sites) = instance.get("sites").and_then(Value::as_array) else {
        return Ok(());
    };
    for (index, site) in sites.iter().enumerate() {
        let Some(obj) = site.as_object() else {
            continue;
        };
        let key = format!("sites[{index}].id");
        match obj.get("id") {
            None => {
                return Err(ConfigError::invalid_site_id("site id is missing").key(key));
            }
            Some(Value::Number(number)) => {
                if let Some(id) = number.as_u64() {
                    if id == 0 || id > u64::from(u32::MAX) {
                        return Err(ConfigError::invalid_site_id(format!(
                            "site id {id} is reserved or out of range"
                        ))
                        .key(key)
                        .value(id.to_string()));
                    }
                } else {
                    return Err(ConfigError::invalid_site_id(
                        "site id MUST be an unsigned 32-bit integer",
                    )
                    .key(key));
                }
            }
            Some(other) => {
                return Err(ConfigError::invalid_site_id(
                    "site id MUST be an unsigned 32-bit integer",
                )
                .key(key)
                .value(other.to_string()));
            }
        }
    }
    Ok(())
}

fn reject_path_roles(instance: &Value) -> Result<(), ConfigError> {
    let Some(sites) = instance.get("sites").and_then(Value::as_array) else {
        return Ok(());
    };
    for (sindex, site) in sites.iter().enumerate() {
        let Some(paths) = site.get("paths").and_then(Value::as_array) else {
            continue;
        };
        for (pindex, path) in paths.iter().enumerate() {
            let Some(obj) = path.as_object() else {
                continue;
            };
            let key = format!("sites[{sindex}].paths[{pindex}]");
            let role = obj.get("role").and_then(Value::as_str);
            match role {
                None => {
                    return Err(ConfigError::invalid_path_role("path role is missing")
                        .key(format!("{key}.role")));
                }
                Some("server") => {
                    if !obj.contains_key("listen") {
                        return Err(
                            ConfigError::invalid_path_role("server path requires listen")
                                .key(format!("{key}.listen")),
                        );
                    }
                    if obj.contains_key("remote") {
                        return Err(ConfigError::invalid_path_role(
                            "server path MUST NOT set remote",
                        )
                        .key(format!("{key}.remote")));
                    }
                }
                Some("client") => {
                    if !obj.contains_key("remote") {
                        return Err(
                            ConfigError::invalid_path_role("client path requires remote")
                                .key(format!("{key}.remote")),
                        );
                    }
                    if obj.contains_key("listen") {
                        return Err(ConfigError::invalid_path_role(
                            "client path MUST NOT set listen",
                        )
                        .key(format!("{key}.listen")));
                    }
                }
                Some(other) => {
                    return Err(ConfigError::invalid_path_role(format!(
                        "path role {other:?} is not allowed"
                    ))
                    .key(format!("{key}.role"))
                    .value(other));
                }
            }
        }
    }
    Ok(())
}

fn reject_route_tables(instance: &Value) -> Result<(), ConfigError> {
    reject_endpoint_route_tables("endpoints", instance.get("endpoints"))?;
    if let Some(sites) = instance.get("sites").and_then(Value::as_array) {
        for (index, site) in sites.iter().enumerate() {
            reject_endpoint_route_tables(
                &format!("sites[{index}].endpoints"),
                site.get("endpoints"),
            )?;
        }
    }
    Ok(())
}

fn reject_endpoint_route_tables(
    prefix: &str,
    endpoints: Option<&Value>,
) -> Result<(), ConfigError> {
    let Some(items) = endpoints.and_then(Value::as_array) else {
        return Ok(());
    };
    for (index, endpoint) in items.iter().enumerate() {
        let Some(obj) = endpoint.as_object() else {
            continue;
        };
        let Some(value) = obj.get("route_table") else {
            continue;
        };
        let key = format!("{prefix}[{index}].route_table");
        let kind = obj.get("type").and_then(Value::as_str).unwrap_or("");
        if kind != "tun" {
            return Err(ConfigError::invalid_route_table(
                "route_table is valid only on a tun endpoint",
            )
            .key(key));
        }
        if !route_table_valid(value) {
            return Err(ConfigError::invalid_route_table(
                "route_table is not a Linux table name or number",
            )
            .key(key)
            .value(value.to_string()));
        }
    }
    Ok(())
}

fn route_table_valid(value: &Value) -> bool {
    match value {
        Value::Number(number) => number.as_u64().is_some_and(|id| id <= u64::from(u32::MAX)),
        Value::String(name) => route_table_name_valid(name),
        _ => false,
    }
}

fn route_table_name_valid(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-'))
}

fn reject_invalid_addresses(instance: &Value) -> Result<(), ConfigError> {
    if let Some(sites) = instance.get("sites").and_then(Value::as_array) {
        for (sindex, site) in sites.iter().enumerate() {
            check_prefix_array(&format!("sites[{sindex}].prefixes"), site.get("prefixes"))?;
            if let Some(paths) = site.get("paths").and_then(Value::as_array) {
                for (pindex, path) in paths.iter().enumerate() {
                    let key = format!("sites[{sindex}].paths[{pindex}]");
                    check_listen_field(&format!("{key}.listen"), path.get("listen"))?;
                    check_listen_field(&format!("{key}.remote"), path.get("remote"))?;
                }
            }
            check_endpoint_addresses(&format!("sites[{sindex}].endpoints"), site.get("endpoints"))?;
        }
    }
    check_endpoint_addresses("endpoints", instance.get("endpoints"))?;
    if let Some(api) = instance.get("api") {
        if let Some(listeners) = api.get("listeners").and_then(Value::as_array) {
            for (index, listener) in listeners.iter().enumerate() {
                check_listen_field(
                    &format!("api.listeners[{index}].address"),
                    listener.get("address"),
                )?;
            }
        }
        check_prefix_array("api.allow", api.get("allow"))?;
    }
    Ok(())
}

fn check_endpoint_addresses(prefix: &str, endpoints: Option<&Value>) -> Result<(), ConfigError> {
    let Some(items) = endpoints.and_then(Value::as_array) else {
        return Ok(());
    };
    for (index, endpoint) in items.iter().enumerate() {
        check_prefix_array(
            &format!("{prefix}[{index}].addresses"),
            endpoint.get("addresses"),
        )?;
        check_listen_field(&format!("{prefix}[{index}].listen"), endpoint.get("listen"))?;
    }
    Ok(())
}

fn check_prefix_array(prefix: &str, values: Option<&Value>) -> Result<(), ConfigError> {
    let Some(items) = values.and_then(Value::as_array) else {
        return Ok(());
    };
    for (index, value) in items.iter().enumerate() {
        if let Some(text) = value.as_str() {
            IpPrefix::parse(&format!("{prefix}[{index}]"), text)?;
        }
    }
    Ok(())
}

fn check_listen_field(key: &str, value: Option<&Value>) -> Result<(), ConfigError> {
    if let Some(text) = value.and_then(Value::as_str) {
        ListenAddr::parse(key, text)?;
    }
    Ok(())
}

fn reject_history_pair(instance: &Value) -> Result<(), ConfigError> {
    let Some(history) = instance.pointer("/api/history") else {
        return Ok(());
    };
    let Some(obj) = history.as_object() else {
        return Ok(());
    };
    let window = obj.get("window").and_then(Value::as_str);
    let max_bytes = obj.get("max_bytes").and_then(Value::as_u64);
    if window.is_some() && obj.contains_key("max_bytes") {
        return Err(ConfigError::history_window_and_cap(
            window.unwrap_or(""),
            max_bytes.unwrap_or(0),
        ));
    }
    Ok(())
}

fn reject_tls_mismatch(instance: &Value) -> Result<(), ConfigError> {
    let Some(tls) = instance.pointer("/api/tls") else {
        return Ok(());
    };
    let Some(obj) = tls.as_object() else {
        return Ok(());
    };
    let cert = obj.get("cert_file").and_then(Value::as_str).unwrap_or("");
    let key = obj.get("key_file").and_then(Value::as_str).unwrap_or("");
    if cert.is_empty() != key.is_empty() {
        return Err(ConfigError::tls_mismatch(cert, key));
    }
    Ok(())
}
