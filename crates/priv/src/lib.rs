// SPDX-License-Identifier: GPL-2.0-only

//! Linux capability preflight for octorsvpn.
//!
//! Required capabilities come from the loaded config. Loop, sink, and
//! generator need none. TUN or TAP needs `CAP_NET_ADMIN` unless
//! `precreated` or the endpoint uses a faux device. A listener below
//! port 1024 needs `CAP_NET_BIND_SERVICE`.
//! Path `listen` counts only for `role` `server`.
//! Effective capabilities are read with `capget`, or injected in tests.

mod cap;
mod linux;
mod preflight;
mod required;

pub use cap::{CapSet, Capability, EffectiveCaps, StaticCaps};
pub use linux::{CapReader, LinuxCaps, LiveCapReader, caps_from_reader};
pub use preflight::{
    NAME_EFFECTIVE_CAPS, NAME_MISSING_CAPS, NAME_OK, NAME_REQUIRED_CAPS, PreflightReport,
    apply_metrics, current_exe_fix, run_preflight, setcap_fix,
};
pub use required::{DegradedEndpoint, Required, Requirement, required_from_config};

/// Catalog code: required Linux capabilities are missing.
pub const CODE_MISSING: &str = "OVPN-E6001";
/// Catalog code: startup aborted because capability preflight failed.
pub const CODE_ABORTED: &str = "OVPN-E6002";
/// Catalog code: pre-created TUN or TAP without `CAP_NET_ADMIN`.
pub const CODE_PRECREATED_DEGRADED: &str = "OVPN-W6003";

/// Privileged ports are those below this value (`capabilities(7)`).
pub const PRIVILEGED_PORT_LIMIT: u16 = 1024;
