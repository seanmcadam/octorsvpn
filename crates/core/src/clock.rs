// SPDX-License-Identifier: GPL-2.0-only

//! Clock trait injected into core.
//!
//! Tests use [`crate::testkit::FakeClock`]. Production uses [`SystemClock`].
//! Unit tests advance a fake clock; they do not sleep.

use std::sync::Arc;
use std::time::{Duration, Instant};

/// Monotonic clock used by core state machines.
///
/// Wire timestamps are monotonic microseconds (spec §2.2). [`Clock::now_us`]
/// is that unit.
pub trait Clock: Send + Sync {
    /// Monotonic time since this clock's origin.
    fn now(&self) -> Duration;

    /// Monotonic microseconds since this clock's origin.
    fn now_us(&self) -> u64 {
        u64::try_from(self.now().as_micros()).unwrap_or(u64::MAX)
    }
}

impl<T: Clock + ?Sized> Clock for &T {
    fn now(&self) -> Duration {
        (**self).now()
    }
}

impl<T: Clock + ?Sized> Clock for Arc<T> {
    fn now(&self) -> Duration {
        (**self).now()
    }
}

/// Production monotonic clock. Origin is construction time.
#[derive(Debug)]
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    /// Clock whose origin is now.
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.start.elapsed()
    }
}
