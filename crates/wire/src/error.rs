// SPDX-License-Identifier: GPL-2.0-only

//! Decode and encode errors. Catalog codes follow spec section 9.

use std::fmt;

/// Catalog code: malformed frame dropped.
pub const CODE_MALFORMED: &str = "OVPN-W3001";
/// Catalog code: unknown frame type dropped.
pub const CODE_UNKNOWN_TYPE: &str = "OVPN-W3002";
/// Catalog code: unknown critical extension.
pub const CODE_UNKNOWN_CRITICAL_EXT: &str = "OVPN-E3004";
/// Catalog code: unsupported auth/ext scheme.
pub const CODE_AUTH_EXT: &str = "OVPN-W3005";

/// Why a frame failed to decode.
///
/// `reason` is the `wire_decode_errors_total{reason}` label.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecodeError {
    /// Truncation, length mismatch, or other decode failure.
    Malformed { reason: &'static str },
    /// Unassigned type numbers, and reserved types 7 and 8, are dropped.
    UnknownType { frame_type: u8 },
    /// A critical TLV whose type this build does not know.
    UnknownCriticalExtension { ext_type: u8 },
    /// Header Auth / ext is nonzero with no negotiated scheme. Spec §3.3:
    /// drop and count as `OVPN-W3005`.
    AuthExt { scheme: u16 },
}

impl DecodeError {
    /// Catalog code when the spec names one.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Malformed { .. } => Some(CODE_MALFORMED),
            Self::UnknownType { .. } => Some(CODE_UNKNOWN_TYPE),
            Self::UnknownCriticalExtension { .. } => Some(CODE_UNKNOWN_CRITICAL_EXT),
            Self::AuthExt { .. } => Some(CODE_AUTH_EXT),
        }
    }

    /// Metric label for `wire_decode_errors_total{reason}`.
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
        write!(
            f,
            "{} {}",
            self.code().expect("every decode error has a catalog code"),
            self.reason()
        )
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
