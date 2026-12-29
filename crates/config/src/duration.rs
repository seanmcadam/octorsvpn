// SPDX-License-Identifier: GPL-2.0-only

//! Duration strings from `schema/config.schema.json` `$defs/duration`.

use std::time::Duration;

use crate::error::ConfigError;

/// Parse a schema duration: integer plus `ns`, `us`, `ms`, `s`, `m`, or `h`.
pub fn parse_duration(key: &str, value: &str) -> Result<Duration, ConfigError> {
    let (digits, unit) = split_duration(value).ok_or_else(|| {
        ConfigError::invalid(format!("duration {value:?} is missing a unit suffix")).key(key)
    })?;
    let amount: u64 = digits.parse().map_err(|_| {
        ConfigError::invalid(format!("duration {value:?} is out of range")).key(key)
    })?;
    let duration = match unit {
        "ns" => Duration::from_nanos(amount),
        "us" => Duration::from_micros(amount),
        "ms" => Duration::from_millis(amount),
        "s" => Duration::from_secs(amount),
        "m" => Duration::from_secs(amount.checked_mul(60).ok_or_else(|| {
            ConfigError::invalid(format!("duration {value:?} is out of range")).key(key)
        })?),
        "h" => Duration::from_secs(amount.checked_mul(3600).ok_or_else(|| {
            ConfigError::invalid(format!("duration {value:?} is out of range")).key(key)
        })?),
        _ => {
            return Err(
                ConfigError::invalid(format!("duration {value:?} has an unknown unit")).key(key),
            );
        }
    };
    Ok(duration)
}

fn split_duration(value: &str) -> Option<(&str, &str)> {
    for unit in ["ns", "us", "ms", "s", "m", "h"] {
        if let Some(digits) = value.strip_suffix(unit)
            && !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
        {
            return Some((digits, unit));
        }
    }
    None
}
