// SPDX-License-Identifier: GPL-2.0-only

//! Decode and encode errors. Catalog codes follow spec section 9.

use std::fmt;

/// Catalog code: malformed frame dropped.
pub const CODE_MALFORMED: &str = "OVPN-W3001";
/// Catalog code: unknown frame type dropped.
pub const CODE_UNKNOWN_TYPE: &str = "OVPN-W3002";
/// Catalog code: unknown critical extension.
pub const CODE_UNKNOWN_CRITICAL_EXT: &str = "OVPN-E3004";

/// Why a frame failed to decode.
///
/// `reason` is the `octovpn_wire_decode_errors_total{reason}` label.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecodeError {
    /// Truncation, length mismatch, or other decode failure.
    Malformed { reason: &'static str },
    /// Assigned type numbers are 1–13. Other values are dropped.
    UnknownType { frame_type: u8 },
    /// A critical TLV whose type this build does not know.
    UnknownCriticalExtension { ext_type: u8 },
    /// Header Auth / ext is nonzero. Spec §3.3: drop and count.
    AuthExt { scheme: u16 },
}

impl DecodeError {
    /// Catalog code when the spec names one.
    ///
    /// Nonzero Auth / ext has no catalog code in this pin (OQ-9).
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Malformed { .. } => Some(CODE_MALFORMED),
            Self::UnknownType { .. } => Some(CODE_UNKNOWN_TYPE),
            Self::UnknownCriticalExtension { .. } => Some(CODE_UNKNOWN_CRITICAL_EXT),
            Self::AuthExt { .. } => None,
        }
    }

    /// Metric label for `octovpn_wire_decode_errors_total{reason}`.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Malformed { reason } => reason,
            Self::UnknownType { .. } => "unknown_frame_type",
            Self::UnknownCriticalExtension { .. } => "unknown_critical_extension",
            Self::AuthExt { .. } => "auth_ext",
        }
    }

    pub(crate) fn malformed(reason: &'static str) -> Self {
        Self::Malformed { reason }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.code() {
            Some(code) => write!(f, "{code} {}", self.reason()),
            None => write!(f, "drop {}", self.reason()),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Why a frame could not be encoded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EncodeError {
    /// A field is outside the pin bounds or layout.
    Invalid { reason: &'static str },
}

impl EncodeError {
    pub(crate) fn invalid(reason: &'static str) -> Self {
        Self::Invalid { reason }
    }
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid { reason } => write!(f, "encode {reason}"),
        }
    }
}

impl std::error::Error for EncodeError {}
