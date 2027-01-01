// SPDX-License-Identifier: GPL-2.0-only

//! Software version embedded at build time.

/// Version string from `git describe --tags --dirty`, or `v0.17.0-dev`.
///
/// Hello sends this string (OQ-29: include the full string, including
/// `-dev`).
pub const VERSION: &str = env!("OCTORSVPN_VERSION");

/// Git commit of this build, or `unknown`.
pub const COMMIT: &str = env!("OCTORSVPN_COMMIT");

/// Stable implementation id.
pub const IMPLEMENTATION_ID: &str = "octorsvpn";

/// Pinned protocol tag reported by `version --json`.
pub const PROTOCOL_PIN_TAG: &str = octorsvpn_config::PROTOCOL_PIN_TAG;
