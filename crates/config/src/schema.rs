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
    reject_local_site_id(instance)?;
    reject_site_ids(instance)?;
    reject_path_roles(instance)?;
    reject_route_tables(instance)?;
    reject_generator_keys(instance)?;
    reject_faux_devices(instance)?;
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

fn reject_local_site_id(instance: &Value) -> Result<(), ConfigError> {
    match instance.get("site_id") {
        None => Err(ConfigError::invalid("local site_id is missing").key("site_id")),
        Some(Value::Number(number)) => {
            if let Some(id) = number.as_u64() {
                if id == 0 || id > u64::from(u32::MAX) {
                    return Err(ConfigError::invalid(format!(
                        "local site_id {id} is reserved or out of range"
                    ))
                    .key("site_id")
                    .value(id.to_string()));
                }
                Ok(())
            } else {
                Err(
                    ConfigError::invalid("local site_id MUST be an unsigned 32-bit integer")
                        .key("site_id"),
                )
            }
        }
        Some(other) => Err(ConfigError::invalid(
            "local site_id MUST be an unsigned 32-bit integer",
        )
        .key("site_id")
        .value(other.to_string())),
    }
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

fn reject_generator_keys(instance: &Value) -> Result<(), ConfigError> {
    reject_endpoint_generator_keys("endpoints", instance.get("endpoints"))?;
    if let Some(sites) = instance.get("sites").and_then(Value::as_array) {
        for (index, site) in sites.iter().enumerate() {
            reject_endpoint_generator_keys(
                &format!("sites[{index}].endpoints"),
                site.get("endpoints"),
            )?;
        }
    }
    Ok(())
}

const GENERATOR_KEYS: &[&str] = &["packet_size", "rate_pps", "family", "count"];

fn reject_endpoint_generator_keys(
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
        let present: Vec<&str> = GENERATOR_KEYS
            .iter()
            .copied()
            .filter(|key| obj.contains_key(*key))
            .collect();
        if present.is_empty() {
            continue;
        }
        let key_base = format!("{prefix}[{index}]");
        let kind = obj.get("type").and_then(Value::as_str).unwrap_or("");
        if kind != "generator" {
            return Err(ConfigError::invalid_generator(
                "generator keys are valid only on a generator endpoint",
            )
            .key(format!("{key_base}.{}", present[0])));
        }
        let family = match obj.get("family") {
            None => "both",
            Some(Value::String(family)) if matches!(family.as_str(), "ipv4" | "ipv6" | "both") => {
                family.as_str()
            }
            Some(other) => {
                return Err(
                    ConfigError::invalid_generator("family is not ipv4, ipv6, or both")
                        .key(format!("{key_base}.family"))
                        .value(other.to_string()),
                );
            }
        };
        if let Some(value) = obj.get("packet_size") {
            let Some(packet_size) = json_u64(value) else {
                return Err(ConfigError::invalid_generator(
                    "packet_size is not an unsigned integer",
                )
                .key(format!("{key_base}.packet_size"))
                .value(value.to_string()));
            };
            let minimum = if family == "ipv4" { 40 } else { 60 };
            if packet_size < minimum || packet_size > 1500 {
                return Err(ConfigError::invalid_generator(
                    "packet_size is outside the family minimum and endpoint MTU",
                )
                .key(format!("{key_base}.packet_size"))
                .value(packet_size.to_string()));
            }
        }
        if let Some(value) = obj.get("rate_pps") {
            let Some(rate_pps) = json_u64(value) else {
                return Err(
                    ConfigError::invalid_generator("rate_pps is not an unsigned integer")
                        .key(format!("{key_base}.rate_pps"))
                        .value(value.to_string()),
                );
            };
            if rate_pps < 1 {
                return Err(
                    ConfigError::invalid_generator("rate_pps MUST be at least 1")
                        .key(format!("{key_base}.rate_pps"))
                        .value(rate_pps.to_string()),
                );
            }
        }
        if let Some(value) = obj.get("count")
            && json_u64(value).is_none()
        {
            return Err(
                ConfigError::invalid_generator("count is not an unsigned 64-bit integer")
                    .key(format!("{key_base}.count"))
                    .value(value.to_string()),
            );
        }
    }
    Ok(())
}

fn reject_faux_devices(instance: &Value) -> Result<(), ConfigError> {
    reject_endpoint_faux_devices("endpoints", instance.get("endpoints"))?;
    if let Some(sites) = instance.get("sites").and_then(Value::as_array) {
        for (index, site) in sites.iter().enumerate() {
            reject_endpoint_faux_devices(
                &format!("sites[{index}].endpoints"),
                site.get("endpoints"),
            )?;
        }
    }
    Ok(())
}

fn reject_endpoint_faux_devices(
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
        let Some(device) = obj.get("device") else {
            continue;
        };
        let Some(faux) = device.as_object() else {
            continue;
        };
        let key = format!("{prefix}[{index}].device");
        let kind = faux.get("type").and_then(Value::as_str).unwrap_or("");
        let endpoint_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
        if kind == "fauxtun" && endpoint_type != "tun" {
            return Err(ConfigError::invalid("fauxtun requires endpoint type tun").key(key));
        }
        if kind == "fauxtap" && endpoint_type != "tap" {
            return Err(ConfigError::invalid("fauxtap requires endpoint type tap").key(key));
        }
        if obj.get("precreated").and_then(Value::as_bool) == Some(true) {
            return Err(ConfigError::invalid("faux device must not set precreated").key(key));
        }
        if kind == "fauxtun" && faux.contains_key("mac") {
            return Err(ConfigError::invalid("fauxtun must not set mac").key(format!("{key}.mac")));
        }
        if let Some(mac) = faux.get("mac").and_then(Value::as_str)
            && mac_is_multicast(mac)
        {
            return Err(ConfigError::invalid("fauxtap MAC MUST NOT be multicast")
                .key(format!("{key}.mac"))
                .value(mac));
        }
    }
    Ok(())
}

fn mac_is_multicast(mac: &str) -> bool {
    let Some(first) = mac.split(':').next() else {
        return false;
    };
    u8::from_str_radix(first, 16).is_ok_and(|octet| octet & 0x01 == 1)
}

fn json_u64(value: &Value) -> Option<u64> {
    value.as_u64()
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
