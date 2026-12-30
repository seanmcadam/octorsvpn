// SPDX-License-Identifier: GPL-2.0-only

//! Pretty-printed JSON: 2-space indent and a trailing newline.

use std::fs::File;
use std::io::Read;

use serde_json::Value;

use crate::error::ConfigError;

/// Parse `--site-id`. `0` and values that are not a `u32` are usage errors.
pub fn parse_site_id_arg(text: &str) -> Result<u32, String> {
    let id: u32 = text
        .parse()
        .map_err(|_| format!("site-id {text:?} is not an unsigned 32-bit integer"))?;
    if id == 0 {
        return Err("site-id 0 is reserved".to_string());
    }
    Ok(id)
}

/// Random non-zero `u32` site id from `/dev/urandom`.
pub fn random_site_id() -> Result<u32, String> {
    random_site_id_with(&mut urandom_u32)
}

/// Random non-zero site id from `next`. Zero draws are retried.
pub fn random_site_id_with(next: &mut dyn FnMut() -> Result<u32, String>) -> Result<u32, String> {
    loop {
        let id = next()?;
        if id != 0 {
            return Ok(id);
        }
    }
}

/// Minimal valid document written by `octorsvpncfg init`.
///
/// `site_id` is required. Callers pass an explicit id or a generated one.
pub fn init_document_with_site_id(site_id: u32) -> Result<String, String> {
    if site_id == 0 {
        return Err("site-id 0 is reserved".to_string());
    }
    Ok(format!("{{\n  \"site_id\": {site_id}\n}}\n"))
}

/// Minimal document with a freshly generated non-zero `site_id`.
pub fn init_document() -> Result<String, String> {
    init_document_with_site_id(random_site_id()?)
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

fn urandom_u32() -> Result<u32, String> {
    let mut buf = [0u8; 4];
    let mut file = File::open("/dev/urandom").map_err(|err| format!("site-id: urandom: {err}"))?;
    file.read_exact(&mut buf)
        .map_err(|err| format!("site-id: urandom read: {err}"))?;
    Ok(u32::from_be_bytes(buf))
}
