// SPDX-License-Identifier: GPL-2.0-only

//! Pretty-printed JSON: 2-space indent and a trailing newline.

use serde_json::Value;

use crate::error::ConfigError;

/// Minimal valid document written by `octorsvpncfg init`.
///
/// Pin fixtures use local `site_id` 100. `docs/CONFIG.md` requires the
/// key and does not name a default.
pub fn init_document() -> String {
    "{\n  \"site_id\": 100\n}\n".to_string()
}

/// Pretty-print JSON with a 2-space indent and a trailing newline.
///
/// Key order is preserved. Defaults are not injected. The result is
/// idempotent under a second `format_json` call.
pub fn format_json(input: &str) -> Result<String, ConfigError> {
    let value: Value = serde_json::from_str(input)
        .map_err(|err| ConfigError::invalid(format!("JSON parse failed: {err}")))?;
    format_value(&value)
}

/// Pretty-print a parsed JSON value.
pub fn format_value(value: &Value) -> Result<String, ConfigError> {
    let mut out = serde_json::to_string_pretty(value)
        .map_err(|err| ConfigError::invalid(format!("JSON format failed: {err}")))?;
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}
