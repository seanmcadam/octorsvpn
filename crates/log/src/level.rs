// SPDX-License-Identifier: GPL-2.0-only

//! Eight syslog levels from `docs/LOGGING.md`.

use std::fmt;
use std::str::FromStr;

/// Syslog severity. A configured level includes every more-severe level.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Level {
    Emerg,
    Alert,
    Crit,
    Err,
    Warning,
    Notice,
    Info,
    Debug,
}

impl Level {
    /// Default `log.level` from `docs/CONFIG.md`.
    pub const DEFAULT: Self = Self::Info;

    /// All eight levels, most severe first.
    pub const ALL: [Self; 8] = [
        Self::Emerg,
        Self::Alert,
        Self::Crit,
        Self::Err,
        Self::Warning,
        Self::Notice,
        Self::Info,
        Self::Debug,
    ];

    /// Catalog / config spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Emerg => "EMERG",
            Self::Alert => "ALERT",
            Self::Crit => "CRIT",
            Self::Err => "ERR",
            Self::Warning => "WARNING",
            Self::Notice => "NOTICE",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }

    /// Syslog priority used by journal prefixes.
    ///
    /// `docs/LOGGING.md` leaves NOTICE versus INFO open if a platform
    /// collapses those levels. This build uses the standard mapping:
    /// NOTICE=5, INFO=6.
    pub fn syslog_priority(self) -> u8 {
        match self {
            Self::Emerg => 0,
            Self::Alert => 1,
            Self::Crit => 2,
            Self::Err => 3,
            Self::Warning => 4,
            Self::Notice => 5,
            Self::Info => 6,
            Self::Debug => 7,
        }
    }

    /// True when this record level is enabled by `configured`.
    pub fn enabled_by(self, configured: Self) -> bool {
        self <= configured
    }

    /// Records at ERR and above MUST include a stack trace.
    pub fn requires_stack(self) -> bool {
        self <= Self::Err
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Level {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        match value {
            "EMERG" => Ok(Self::Emerg),
            "ALERT" => Ok(Self::Alert),
            "CRIT" => Ok(Self::Crit),
            "ERR" => Ok(Self::Err),
            "WARNING" => Ok(Self::Warning),
            "NOTICE" => Ok(Self::Notice),
            "INFO" => Ok(Self::Info),
            "DEBUG" => Ok(Self::Debug),
            other => Err(format!("unknown syslog level {other:?}")),
        }
    }
}
