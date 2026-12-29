// SPDX-License-Identifier: GPL-2.0-only

//! Test kit: fake clock, in-memory path pair, impairment, metrics, families.
//!
//! Later core tests drive handshake, ping, and MTU search through this kit
//! on a fake clock. Unit tests do not sleep.

mod clock;
mod family;
mod impair;
mod mempath;
mod metrics;
mod rng;

pub use clock::FakeClock;
pub use family::{Family, FamilyCoverage};
pub use impair::{ImpairmentConfig, ImpairmentShim};
pub use mempath::{MemEnd, MemPathConfig, MemPathPair, MemSendError};
pub use metrics::MetricsAsserter;
