// SPDX-License-Identifier: GPL-2.0-only

//! Core crate for octorsvpn.
//!
//! Path, handshake, dedup, scheduler, MTU, fragment, and site state live
//! here in later milestones. M5 adds the injected [`Clock`] trait and the
//! test kit. The crate has no sockets and no async runtime.

#![forbid(unsafe_code)]

pub mod clock;
pub mod testkit;

pub use clock::{Clock, SystemClock};
pub use testkit::{
    FakeClock, Family, FamilyCoverage, ImpairmentConfig, ImpairmentShim, MemEnd, MemPathConfig,
    MemPathPair, MemSendError, MetricsAsserter,
};
