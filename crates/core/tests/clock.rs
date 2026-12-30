// SPDX-License-Identifier: GPL-2.0-only

//! SystemClock default and FakeClock Default.

use octorsvpn_core::{Clock, FakeClock, SystemClock};

#[test]
fn system_clock_default_is_monotonic() {
    let clock = SystemClock::default();
    let first = clock.now();
    let second = clock.now();
    assert!(second >= first);
    assert!(clock.now_us() >= u64::try_from(first.as_micros()).unwrap_or(0));
}

#[test]
fn fake_clock_default_starts_at_zero() {
    let clock = FakeClock::default();
    assert_eq!(clock.now_us(), 0);
}
