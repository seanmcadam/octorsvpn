// SPDX-License-Identifier: GPL-2.0-only

//! Shared in-flight limiter for one path.
//!
//! One limiter covers Pings and Data. Hello and HelloAck take no slots.
//! A Ping holds a slot until its Pong arrives or it times out. Data
//! releases its slot after the write. Default capacity is 64 so the
//! MAJOR_LOSS ping rate fits in the 3 s Pong timeout. The minimum is 3.

use std::sync::atomic::{AtomicU32, Ordering};

/// Default in-flight cap. 64 covers 20 ping/s across the 3 s Pong timeout.
pub const DEFAULT_INFLIGHT_CAP: u32 = 64;
/// Minimum in-flight cap.
pub const MIN_INFLIGHT_CAP: u32 = 3;

/// Why a limiter could not be created.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LimiterError {
    /// Cap is below [`MIN_INFLIGHT_CAP`].
    CapTooSmall { cap: u32 },
}

/// Counts frames currently holding a slot on one path.
#[derive(Debug)]
pub struct InFlightLimiter {
    cap: u32,
    inflight: AtomicU32,
}

impl InFlightLimiter {
    /// Limiter with `cap`. `0` selects [`DEFAULT_INFLIGHT_CAP`].
    pub fn new(cap: u32) -> Result<Self, LimiterError> {
        let cap = if cap == 0 { DEFAULT_INFLIGHT_CAP } else { cap };
        if cap < MIN_INFLIGHT_CAP {
            return Err(LimiterError::CapTooSmall { cap });
        }
        Ok(Self {
            cap,
            inflight: AtomicU32::new(0),
        })
    }

    /// Capacity.
    pub fn cap(&self) -> u32 {
        self.cap
    }

    /// Slots currently held.
    pub fn inflight(&self) -> u32 {
        self.inflight.load(Ordering::SeqCst)
    }

    /// True when the next acquire would fail.
    pub fn is_full(&self) -> bool {
        self.inflight() >= self.cap
    }

    /// Take one slot. Returns false when the cap is full.
    pub fn try_acquire(&self) -> bool {
        loop {
            let current = self.inflight.load(Ordering::SeqCst);
            if current >= self.cap {
                return false;
            }
            if self
                .inflight
                .compare_exchange(current, current + 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return true;
            }
        }
    }

    /// Return one slot. Extra releases are ignored.
    pub fn release(&self) {
        loop {
            let current = self.inflight.load(Ordering::SeqCst);
            if current == 0 {
                return;
            }
            if self
                .inflight
                .compare_exchange(current, current - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return;
            }
        }
    }

    /// Drop every held slot. Used on Close and Down.
    pub fn release_all(&self) {
        self.inflight.store(0, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn default_and_min_and_reject_below_min() {
        let default = InFlightLimiter::new(0).expect("default");
        assert_eq!(default.cap(), DEFAULT_INFLIGHT_CAP);
        let min = InFlightLimiter::new(MIN_INFLIGHT_CAP).expect("min");
        assert_eq!(min.cap(), 3);
        assert_eq!(
            InFlightLimiter::new(2).expect_err("too small"),
            LimiterError::CapTooSmall { cap: 2 }
        );
    }

    #[test]
    fn acquire_until_full_then_release() {
        let lim = InFlightLimiter::new(3).expect("min");
        assert!(lim.try_acquire());
        assert!(lim.try_acquire());
        assert!(lim.try_acquire());
        assert!(lim.is_full());
        assert!(!lim.try_acquire());
        assert_eq!(lim.inflight(), 3);
        lim.release();
        assert_eq!(lim.inflight(), 2);
        assert!(lim.try_acquire());
        lim.release_all();
        assert_eq!(lim.inflight(), 0);
        lim.release();
        assert_eq!(lim.inflight(), 0);
    }

    #[test]
    fn concurrent_acquires_never_exceed_cap() {
        let lim = Arc::new(InFlightLimiter::new(3).expect("min"));
        let mut joins = Vec::new();
        for _ in 0..8 {
            let lim = Arc::clone(&lim);
            joins.push(thread::spawn(move || {
                let mut got = 0u32;
                for _ in 0..32 {
                    if lim.try_acquire() {
                        got += 1;
                    }
                }
                got
            }));
        }
        let total: u32 = joins.into_iter().map(|j| j.join().expect("join")).sum();
        assert_eq!(total, lim.inflight());
        assert!(lim.inflight() <= 3);
        assert!(lim.is_full());
    }
}
