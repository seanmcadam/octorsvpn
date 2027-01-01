// SPDX-License-Identifier: GPL-2.0-only

//! Resolve the Node ID state directory.
//!
//! System level (root or systemd) defaults to `/var/lib/octorsvpn`.
//! A non-root process outside systemd MUST set `state_dir` (`OVPN-E2012`).
//! Draft.12 `docs/CONFIG.md`: `OVPN-E2012` is a startup check that
//! resolves the effective `state_dir`, not a load or schema error.

use std::fs;

use crate::error::ConfigError;

/// System default for octorsvpn. octovpn uses `/var/lib/octovpn`.
pub const SYSTEM_STATE_DIR: &str = "/var/lib/octorsvpn";

/// Probe for whether this process is system-level (root or systemd).
pub trait SystemLevel {
    /// Effective uid of the calling process.
    fn effective_uid(&self) -> u32;
    /// True when systemd set `INVOCATION_ID` or `NOTIFY_SOCKET`.
    fn running_under_systemd(&self) -> bool;
}

/// Live `/proc` and systemd environment probe.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsSystemLevel;

impl SystemLevel for OsSystemLevel {
    fn effective_uid(&self) -> u32 {
        effective_uid()
    }

    fn running_under_systemd(&self) -> bool {
        running_under_systemd()
    }
}

/// Resolve the directory that holds `node.id`.
pub fn resolve_state_dir(configured: Option<&str>) -> Result<String, ConfigError> {
    resolve_state_dir_with(configured, &OsSystemLevel)
}

/// Same resolution with a [`SystemLevel`] probe injected for tests.
pub fn resolve_state_dir_with(
    configured: Option<&str>,
    probe: &dyn SystemLevel,
) -> Result<String, ConfigError> {
    resolve_state_dir_for(configured, system_level_from(probe))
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
    system_level_from(&OsSystemLevel)
}

fn system_level_from(probe: &dyn SystemLevel) -> bool {
    probe.effective_uid() == 0 || probe.running_under_systemd()
}

fn running_under_systemd() -> bool {
    systemd_from_env(
        std::env::var_os("INVOCATION_ID").as_deref(),
        std::env::var_os("NOTIFY_SOCKET").as_deref(),
    )
}

fn systemd_from_env(
    invocation: Option<&std::ffi::OsStr>,
    notify: Option<&std::ffi::OsStr>,
) -> bool {
    invocation.is_some() || notify.is_some()
}

fn effective_uid() -> u32 {
    uid_from_status_file("/proc/self/status")
}

fn uid_from_status_file(path: &str) -> u32 {
    match fs::read_to_string(path) {
        Ok(status) => uid_from_status(&status),
        Err(_) => u32::MAX,
    }
}

fn uid_from_status(status: &str) -> u32 {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn uid_from_status_reads_effective_field() {
        let status = "Name:\toctorsvpn\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n";
        assert_eq!(uid_from_status(status), 1000);
        assert_eq!(uid_from_status("Uid:\t0\t0\t0\t0\n"), 0);
    }

    #[test]
    fn uid_from_status_rejects_missing_and_unparsable() {
        assert_eq!(uid_from_status("Name:\tx\n"), u32::MAX);
        assert_eq!(uid_from_status("Uid:\t1000\n"), u32::MAX);
        assert_eq!(uid_from_status("Uid:\t1000\tnope\n"), u32::MAX);
        assert_eq!(uid_from_status(""), u32::MAX);
    }

    #[test]
    fn uid_from_status_file_missing_is_max() {
        assert_eq!(uid_from_status_file("/no/such/octorsvpn-status"), u32::MAX);
        assert_ne!(uid_from_status_file("/proc/self/status"), u32::MAX);
    }

    #[test]
    fn systemd_from_env_accepts_either_variable() {
        assert!(!systemd_from_env(None, None));
        assert!(systemd_from_env(Some(OsStr::new("abc")), None));
        assert!(systemd_from_env(None, Some(OsStr::new("/run/notify"))));
        assert!(systemd_from_env(
            Some(OsStr::new("abc")),
            Some(OsStr::new("/run/notify"))
        ));
    }
}
