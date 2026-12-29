// SPDX-License-Identifier: GPL-2.0-only

//! Fake monotonic clock for unit tests.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::clock::Clock;

/// Manually advanced clock. Starts at 0 unless [`FakeClock::at`] is used.
#[derive(Clone, Debug)]
pub struct FakeClock {
    now_us: Arc<AtomicU64>,
}

impl FakeClock {
    /// Clock at time 0.
    pub fn new() -> Self {
        Self::at(Duration::ZERO)
    }

    /// Clock at `now`.
    pub fn at(now: Duration) -> Self {
        Self {
            now_us: Arc::new(AtomicU64::new(duration_us(now))),
        }
    }

    /// Move the clock forward by `delta`.
    pub fn advance(&self, delta: Duration) {
        self.now_us.fetch_add(duration_us(delta), Ordering::SeqCst);
    }

    /// Set the clock to `now`.
    pub fn set(&self, now: Duration) {
        self.now_us.store(duration_us(now), Ordering::SeqCst);
    }
}

impl Default for FakeClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Duration {
        Duration::from_micros(self.now_us.load(Ordering::SeqCst))
    }

    fn now_us(&self) -> u64 {
        self.now_us.load(Ordering::SeqCst)
    }
}

fn duration_us(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}
