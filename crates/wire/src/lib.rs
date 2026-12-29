// SPDX-License-Identifier: GPL-2.0-only

//! Wire crate for octorsvpn.
//!
//! M0 pins octovpn-protocol and loads the conformance vector corpus.
//! Encode and decode land in M4.

#![forbid(unsafe_code)]

pub mod pin;
pub mod semver;
pub mod vectors;

pub use pin::{
    PROTOCOL_PIN_COMMIT, PROTOCOL_PIN_TAG, PROTOCOL_SUBMODULE, check_protocol_pin,
    check_protocol_pin_at, protocol_root, workspace_root,
};
pub use vectors::{CLAIMED_RELEASE, HarnessReport, REQUIRED_VECTORS, run_harness};
