// SPDX-License-Identifier: GPL-2.0-only

//! Core crate for octorsvpn.
//!
//! Path, handshake, dedup, scheduler, MTU, fragment, and site state live
//! here. M5 adds the injected [`Clock`] trait and the test kit. M7 adds
//! the single [`Path`] that encodes and decodes frames. The crate has no
//! sockets and no async runtime.

#![forbid(unsafe_code)]

pub mod clock;
pub mod path;
pub mod testkit;

pub use clock::{Clock, SystemClock};
pub use path::{Agreed, DirMtu, Path, PathError, PathIds, PathState, PathUnderlay};
pub use testkit::{
    FakeClock, Family, FamilyCoverage, ImpairmentConfig, ImpairmentShim, MemEnd, MemPathConfig,
    MemPathPair, MemSendError, MetricsAsserter,
};
