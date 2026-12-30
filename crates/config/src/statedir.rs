// SPDX-License-Identifier: GPL-2.0-only

//! Resolve the Node ID state directory.
//!
//! System level (root or systemd) defaults to `/var/lib/octovpn`.
//! A non-root process outside systemd MUST set `state_dir` (`OVPN-E2012`).
//! Draft.12 `docs/CONFIG.md`: `OVPN-E2012` is a startup check that
//! resolves the effective `state_dir`, not a load or schema error.

use std::fs;

use crate::error::ConfigError;

/// Shared system default. Both implementations use this path.
pub const SYSTEM_STATE_DIR: &str = "/var/lib/octovpn";

/// Resolve the directory that holds `node.id`.
pub fn resolve_state_dir(configured: Option<&str>) -> Result<String, ConfigError> {
    resolve_state_dir_for(configured, system_level())
}

/// Same resolution with the system-level flag injected for tests.
pub fn resolve_state_dir_for(
    configured: Option<&str>,
    system_level: bool,
) -> Result<String, ConfigError> {
    if let Some(dir) = configured {
        if dir.is_empty() {
            return Err(ConfigError::invalid("state_dir MUST be a non-empty path").key("state_dir"));
        }
        return Ok(dir.to_string());
    }
    if system_level {
        return Ok(SYSTEM_STATE_DIR.to_string());
    }
    Err(ConfigError::state_dir_required())
}

/// Root or systemd. Tests inject the flag instead of calling this.
pub fn system_level() -> bool {
    effective_uid() == 0 || running_under_systemd()
}

fn running_under_systemd() -> bool {
    std::env::var_os("INVOCATION_ID").is_some() || std::env::var_os("NOTIFY_SOCKET").is_some()
}

fn effective_uid() -> u32 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return u32::MAX;
    };
    for line in status.lines() {
        let Some(rest) = line.strip_prefix("Uid:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let _real = parts.next();
        if let Some(effective) = parts.next()
            && let Ok(uid) = effective.parse::<u32>()
        {
            return uid;
        }
    }
    u32::MAX
}
