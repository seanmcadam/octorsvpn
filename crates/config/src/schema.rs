// SPDX-License-Identifier: GPL-2.0-only

//! Embedded pin schema and JSON Schema validation.

use std::sync::OnceLock;

use jsonschema::Validator;
use serde_json::Value;

use crate::error::ConfigError;
use crate::unknown::reject_unknown_fields;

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
    reject_unknown_fields(instance)?;
    reject_history_pair(instance)?;
    reject_tls_mismatch(instance)?;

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
