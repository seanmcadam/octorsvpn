// SPDX-License-Identifier: GPL-2.0-only

//! Path quality bands, ping rates, and site state. Spec §8.3 and §8.8.

use std::collections::VecDeque;
use std::time::Duration;

use crate::path::PathState;

/// Sliding window of completed pings.
pub const QUALITY_WINDOW: usize = 1000;
/// Completed pings required before MAJOR_LOSS or DOWN may be reported.
pub const QUALITY_MIN_SAMPLE: u32 = 100;
/// Usable and unsampled ping interval: 10 per second.
pub const PING_INTERVAL_USABLE: Duration = Duration::from_millis(100);
/// MAJOR_LOSS ping interval: 20 per second.
pub const PING_INTERVAL_MAJOR: Duration = Duration::from_millis(50);
/// Quality DOWN ping interval: 1 every 5 s.
pub const PING_INTERVAL_DOWN: Duration = Duration::from_secs(5);
/// Pong timeout used by the lifecycle Down rule.
pub const QUALITY_PONG_TIMEOUT_MS: u64 = 3_000;

/// Quality band. `path_quality` uses these numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QualityBand {
    /// `L <= 0.002`, or unsampled.
    Up,
    /// `0.002 < L < 0.007`.
    MinorLoss,
    /// `0.007 <= L < 0.020`.
    Degraded,
    /// `0.020 <= L < 0.050`.
    MajorLoss,
    /// `L >= 0.050`, or lifecycle neither Up nor Probing.
    Down,
}

impl QualityBand {
    /// Metric value.
    pub fn as_metric(self) -> f64 {
        match self {
            Self::Up => 0.0,
            Self::MinorLoss => 1.0,
            Self::Degraded => 2.0,
            Self::MajorLoss => 3.0,
            Self::Down => 4.0,
        }
    }

    /// Label used by `path_quality_changes_total`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "UP",
            Self::MinorLoss => "MINOR_LOSS",
            Self::Degraded => "DEGRADED",
            Self::MajorLoss => "MAJOR_LOSS",
            Self::Down => "DOWN",
        }
    }

    /// Parse a pin vector band name.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "UP" => Some(Self::Up),
            "MINOR_LOSS" => Some(Self::MinorLoss),
            "DEGRADED" => Some(Self::Degraded),
            "MAJOR_LOSS" => Some(Self::MajorLoss),
            "DOWN" => Some(Self::Down),
            _ => None,
        }
    }

    /// UP, MINOR_LOSS, and DEGRADED are usable.
    pub fn usable(self) -> bool {
        matches!(self, Self::Up | Self::MinorLoss | Self::Degraded)
    }

    /// Rank key. Lower is better.
    pub fn rank(self) -> u8 {
        self.as_metric() as u8
    }

    /// Ping interval while lifecycle is Up.
    pub fn ping_interval(self) -> Duration {
        match self {
            Self::MajorLoss => PING_INTERVAL_MAJOR,
            Self::Down => PING_INTERVAL_DOWN,
            Self::Up | Self::MinorLoss | Self::Degraded => PING_INTERVAL_USABLE,
        }
    }
}

/// Site usability. `site_state` uses these numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SiteState {
    /// Usable paths are at least `1+m_extra`.
    Ok,
    /// At least one usable path, fewer than `1+m_extra`.
    Degraded,
    /// No usable path remains.
    Down,
}

impl SiteState {
    /// Metric value.
    pub fn as_metric(self) -> f64 {
        match self {
            Self::Ok => 0.0,
            Self::Degraded => 1.0,
            Self::Down => 2.0,
        }
    }

    /// Catalog `from` / `to` text.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Degraded => "DEGRADED",
            Self::Down => "DOWN",
        }
    }

    /// Parse a pin vector site state.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "OK" => Some(Self::Ok),
            "DEGRADED" => Some(Self::Degraded),
            "DOWN" => Some(Self::Down),
            _ => None,
        }
    }
}

/// Classify loss ratio `L`. Zero completed pings is UP.
pub fn classify_ratio(completed: u32, lost: u32) -> QualityBand {
    if completed == 0 {
        return QualityBand::Up;
    }
    let ratio = f64::from(lost) / f64::from(completed);
    if ratio <= 0.002 {
        QualityBand::Up
    } else if ratio < 0.007 {
        QualityBand::MinorLoss
    } else if ratio < 0.020 {
        QualityBand::Degraded
    } else if completed < QUALITY_MIN_SAMPLE {
        // Until 100 pings have completed since Up, L >= 0.020 reports
        // DEGRADED. DEGRADED stays usable.
        QualityBand::Degraded
    } else if ratio < 0.050 {
        QualityBand::MajorLoss
    } else {
        QualityBand::Down
    }
}

/// Ping interval for a band. Until 1000 pings have completed since Up,
/// the path stays at the usable rate even when the band is MAJOR_LOSS
/// or DOWN.
pub fn ping_interval_for(completed: u32, band: QualityBand) -> Duration {
    if completed < QUALITY_WINDOW as u32 {
        PING_INTERVAL_USABLE
    } else {
        band.ping_interval()
    }
}

/// Band for a lifecycle state. Quality applies only while Up or Probing.
pub fn classify_lifecycle(state: PathState, completed: u32, lost: u32) -> QualityBand {
    if !matches!(state, PathState::Up | PathState::Probing) {
        return QualityBand::Down;
    }
    classify_ratio(completed, lost)
}

/// Site state from the usable-path count and `1+m_extra`.
pub fn site_state(usable: usize, want: usize) -> SiteState {
    if usable == 0 {
        SiteState::Down
    } else if usable < want {
        SiteState::Degraded
    } else {
        SiteState::Ok
    }
}

/// Last-1000 completed-ping window.
#[derive(Clone, Debug, Default)]
pub struct QualityWindow {
    samples: VecDeque<bool>,
    lost: u32,
}

impl QualityWindow {
    /// Empty window. Unsampled paths classify as UP.
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop every completed sample. Reconnect starts a new window.
    pub fn reset(&mut self) {
        self.samples.clear();
        self.lost = 0;
    }

    /// Record one completed ping. `true` means lost.
    pub fn push(&mut self, lost: bool) {
        if self.samples.len() == QUALITY_WINDOW
            && let Some(old) = self.samples.pop_front()
            && old
        {
            self.lost = self.lost.saturating_sub(1);
        }
        self.samples.push_back(lost);
        if lost {
            self.lost = self.lost.saturating_add(1);
        }
    }

    /// Completed pings currently in the window.
    pub fn completed(&self) -> u32 {
        self.samples.len() as u32
    }

    /// Lost pings currently in the window.
    pub fn lost(&self) -> u32 {
        self.lost
    }

    /// Window loss ratio. `None` when unsampled.
    pub fn loss_ratio(&self) -> Option<f64> {
        if self.samples.is_empty() {
            None
        } else {
            Some(f64::from(self.lost) / self.samples.len() as f64)
        }
    }

    /// Current band for `state`.
    pub fn band(&self, state: PathState) -> QualityBand {
        classify_lifecycle(state, self.completed(), self.lost())
    }
}

/// One ping observation for the lifecycle Down rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LivenessPing {
    /// Send time in microseconds.
    pub sent_us: u64,
    /// Pong arrival time, if a matching Pong arrived on time.
    pub pong_us: Option<u64>,
}

/// True when the path should go lifecycle Down.
///
/// `rate_down` selects the quality-DOWN consecutive-loss rule. Otherwise
/// the path goes Down when every ping in the last fully timed-out 3 s is
/// lost, at least 3 such pings were sent, and no Pong arrived in the last
/// 3 s.
pub fn lifecycle_down(
    pings: &[LivenessPing],
    now_us: u64,
    rate_down: bool,
    lost_limit: u32,
) -> bool {
    let timeout_us = QUALITY_PONG_TIMEOUT_MS.saturating_mul(1_000);
    if rate_down {
        let mut streak = 0u32;
        for ping in pings {
            if let Some(pong) = ping.pong_us
                && pong <= now_us
                && pong.saturating_sub(ping.sent_us) <= timeout_us
            {
                streak = 0;
            } else if now_us.saturating_sub(ping.sent_us) >= timeout_us {
                streak = streak.saturating_add(1);
            }
        }
        return streak >= lost_limit;
    }
    let span_start = now_us.saturating_sub(timeout_us.saturating_mul(2));
    let span_end = now_us.saturating_sub(timeout_us);
    let span: Vec<&LivenessPing> = pings
        .iter()
        .filter(|ping| ping.sent_us >= span_start && ping.sent_us <= span_end)
        .collect();
    if span.len() < 3 {
        return false;
    }
    let recent_pong = pings.iter().any(|ping| {
        ping.pong_us
            .is_some_and(|pong| pong >= span_end && pong <= now_us)
    });
    if recent_pong {
        return false;
    }
    span.iter().all(|ping| ping_lost(ping, now_us, timeout_us))
}

fn ping_lost(ping: &LivenessPing, now_us: u64, timeout_us: u64) -> bool {
    if let Some(pong) = ping.pong_us
        && pong.saturating_sub(ping.sent_us) <= timeout_us
    {
        return false;
    }
    now_us.saturating_sub(ping.sent_us) >= timeout_us
}

/// Count usable paths for `site_state`.
///
/// A Probing path is never counted. When `adaptive` is false, every
/// lifecycle-Up path counts. When `adaptive` is true, only usable bands
/// count.
pub fn usable_path_count(paths: &[(PathState, QualityBand)], adaptive: bool) -> usize {
    paths
        .iter()
        .filter(|(state, band)| *state == PathState::Up && (!adaptive || band.usable()))
        .count()
}
