// SPDX-License-Identifier: GPL-2.0-only

//! Catalog-coded configuration errors.

use std::fmt;

/// Provisional internal code for a missing non-root `state_dir`.
/// TODO(draft.10): swap this one constant for the assigned catalog code.
pub const PROVISIONAL_STATE_DIR_REQUIRED: &str = "octorsvpn-state-dir-required";

/// One configuration failure. `code` is an `OVPN-` catalog string.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigError {
    pub code: &'static str,
    pub reason: String,
    pub key: Option<String>,
    pub value: Option<String>,
    pub family: Option<String>,
}

impl ConfigError {
    pub fn new(code: &'static str, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
            key: None,
            value: None,
            family: None,
        }
    }

    pub fn key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }

    pub fn value(mut self, value: impl Into<String>) -> Self {
        self.value = Some(value.into());
        self
    }

    pub fn family(mut self, family: impl Into<String>) -> Self {
        self.family = Some(family.into());
        self
    }

    pub fn invalid(reason: impl Into<String>) -> Self {
        Self::new("OVPN-E2001", reason)
    }

    pub fn unknown_field(key: impl Into<String>) -> Self {
        let key = key.into();
        Self::new("OVPN-E2002", format!("unknown field {key}")).key(key)
    }

    /// Provisional until draft.10 assigns a catalog code.
    /// TODO(draft.10): replace [`PROVISIONAL_STATE_DIR_REQUIRED`] with the
    /// assigned `OVPN-` code. This is not a catalog code.
    pub fn state_dir_required() -> Self {
        Self::new(
            PROVISIONAL_STATE_DIR_REQUIRED,
            "state_dir MUST be set when not running as root or under systemd",
        )
        .key("state_dir")
    }

    pub fn history_window_and_cap(window: impl Into<String>, max_bytes: u64) -> Self {
        Self::new("OVPN-E2003", "history window and memory cap both set")
            .key("api.history")
            .value(format!("window={} max_bytes={max_bytes}", window.into()))
    }

    pub fn invalid_address(
        key: impl Into<String>,
        value: impl Into<String>,
        family: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self::new("OVPN-E2004", reason)
            .key(key)
            .value(value)
            .family(family)
    }

    pub fn tls_mismatch(cert_file: &str, key_file: &str) -> Self {
        Self::new(
            "OVPN-E2005",
            "TLS cert and key must both be set or both empty",
        )
        .key("api.tls")
        .value(format!("cert_file={cert_file} key_file={key_file}"))
    }

    pub fn invalid_site_id(reason: impl Into<String>) -> Self {
        Self::new("OVPN-E2006", reason)
    }

    pub fn reserved_key(key: impl Into<String>) -> Self {
        let key = key.into();
        Self::new("OVPN-E2007", format!("reserved config key {key}")).key(key)
    }

    pub fn invalid_path_role(reason: impl Into<String>) -> Self {
        Self::new("OVPN-E2008", reason)
    }

    pub fn invalid_route_table(reason: impl Into<String>) -> Self {
        Self::new("OVPN-E2009", reason)
    }

    pub fn invalid_generator(reason: impl Into<String>) -> Self {
        Self::new("OVPN-E2010", reason)
    }

    pub fn local_site_id_conflict(reason: impl Into<String>) -> Self {
        Self::new("OVPN-E2011", reason)
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.code, catalog_message(self.code))?;
        write!(f, " reason={:?}", self.reason)?;
        if let Some(key) = &self.key {
            write!(f, " key={key}")?;
        }
        if let Some(value) = &self.value {
            write!(f, " value={value}")?;
        }
        if let Some(family) = &self.family {
            write!(f, " family={family}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigError {}

fn catalog_message(code: &str) -> &'static str {
    match code {
        "OVPN-E2001" => "invalid config",
        "OVPN-E2002" => "unknown config field",
        "OVPN-E2003" => "history window and memory cap both set",
        "OVPN-E2004" => "invalid address or prefix",
        "OVPN-E2005" => "TLS cert and key must both be set or both empty",
        "OVPN-E2006" => "invalid site id",
        "OVPN-E2007" => "reserved config key",
        "OVPN-E2008" => "invalid path role",
        "OVPN-E2009" => "invalid route table",
        "OVPN-E2010" => "invalid generator config",
        "OVPN-E2011" => "local site id conflict",
        _ => "invalid config",
    }
}
