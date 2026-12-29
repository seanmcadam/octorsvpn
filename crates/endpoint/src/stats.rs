// SPDX-License-Identifier: GPL-2.0-only

//! Per-family packet counters and a one-second bandwidth window.

use std::collections::BTreeMap;
use std::time::Duration;

use octorsvpn_core::Clock;
use octorsvpn_metrics::Gauge;

use crate::defaults::DEFAULT_BANDWIDTH_WINDOW;
use crate::packet::Family;

/// Transmit or receive bandwidth over [`DEFAULT_BANDWIDTH_WINDOW`].
pub struct Bandwidth {
    window: Duration,
    start_us: u64,
    bits: u64,
    gauge: Gauge,
}

impl Bandwidth {
    pub fn new(clock: &dyn Clock, gauge: Gauge) -> Self {
        Self {
            window: DEFAULT_BANDWIDTH_WINDOW,
            start_us: clock.now_us(),
            bits: 0,
            gauge,
        }
    }

    pub fn observe(&mut self, clock: &dyn Clock, bytes: usize) {
        self.bits = self.bits.saturating_add((bytes as u64).saturating_mul(8));
        let now = clock.now_us();
        let elapsed = now.saturating_sub(self.start_us);
        let window_us = u64::try_from(self.window.as_micros()).unwrap_or(u64::MAX);
        if elapsed >= window_us && elapsed > 0 {
            let seconds = elapsed as f64 / 1_000_000.0;
            self.gauge.set(self.bits as f64 / seconds);
            self.bits = 0;
            self.start_us = now;
        }
    }
}

/// Counters registered for both families at start so a snapshot lists them.
pub struct FamilyMeters {
    pub packets: BTreeMap<Family, octorsvpn_metrics::Counter>,
    pub bytes: BTreeMap<Family, octorsvpn_metrics::Counter>,
    pub bandwidth: BTreeMap<Family, Bandwidth>,
}

impl FamilyMeters {
    pub fn observe(
        &mut self,
        clock: &dyn Clock,
        family: Family,
        bytes: usize,
    ) -> Result<(), String> {
        self.packets
            .get(&family)
            .ok_or_else(|| format!("missing packet counter for {}", family.as_str()))?
            .inc();
        self.bytes
            .get(&family)
            .ok_or_else(|| format!("missing byte counter for {}", family.as_str()))?
            .add(bytes as u64);
        self.bandwidth
            .get_mut(&family)
            .ok_or_else(|| format!("missing bandwidth gauge for {}", family.as_str()))?
            .observe(clock, bytes);
        Ok(())
    }
}
