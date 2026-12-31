// SPDX-License-Identifier: GPL-2.0-only

//! M12 scheduler selection. Spec §8.7 at pin draft.22.
//!
//! Rank eligible paths by quality band, then SRTT, when adaptive is true.
//! The site loop owns the scheduler: methods take `&mut self` and use
//! no lock. M13 wires the scheduler into the site loop.

use octorsvpn_metrics::{Counter, Gauge, Labels, Registry};

use crate::path::PathState;
use crate::quality::QualityBand;

/// Registry name: times fewer eligible paths existed than `1+m_extra`.
pub const NAME_SHORTFALL: &str = "sched_shortfall_total";
/// Registry name: times the selected path set changed after the first selection.
pub const NAME_RESELECT: &str = "sched_reselect_total";
/// Registry name: number of paths currently selected.
pub const NAME_SELECTED: &str = "sched_selected_paths";
/// Registry name: times the rank-0 selected path changed after the first selection.
pub const NAME_FAILOVERS: &str = "sched_failovers_total";
/// Registry name: redundant copies that arrived after the first complete copy.
pub const NAME_WASTED: &str = "sched_wasted_copies_total";

const HYSTERESIS_FLOOR_US: u64 = 2_000;
const HYSTERESIS_STREAK: u8 = 3;

/// `n`, `n+1`, or `n+m`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Redundancy {
    /// Select one path. `m_extra` is 0.
    N,
    /// Select two paths. `m_extra` is 1.
    NPlus1,
    /// Select `1+m` paths. `m` MUST be at least 2.
    NPlusM,
}

impl Redundancy {
    /// Config enum text.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::N => "n",
            Self::NPlus1 => "n+1",
            Self::NPlusM => "n+m",
        }
    }

    /// Parse the config enum.
    pub fn parse(value: &str) -> Result<Self, SchedError> {
        match value {
            "n" => Ok(Self::N),
            "n+1" => Ok(Self::NPlus1),
            "n+m" => Ok(Self::NPlusM),
            other => Err(SchedError::invalid(format!(
                "unknown scheduler redundancy {other}"
            ))),
        }
    }
}

/// Extra copies for a redundancy enum. Invalid combinations are `OVPN-E2001`.
pub fn m_extra(redundancy: Redundancy, m: Option<u32>) -> Result<u32, SchedError> {
    match (redundancy, m) {
        (Redundancy::N, None) => Ok(0),
        (Redundancy::NPlus1, None) => Ok(1),
        (Redundancy::NPlusM, Some(m)) if m >= 2 => Ok(m),
        (Redundancy::N, Some(_)) => Err(SchedError::invalid("redundancy n must not set m")),
        (Redundancy::NPlus1, Some(_)) => Err(SchedError::invalid("redundancy n+1 must not set m")),
        (Redundancy::NPlusM, None) => Err(SchedError::invalid("redundancy n+m requires m")),
        (Redundancy::NPlusM, Some(m)) => Err(SchedError::invalid(format!(
            "redundancy n+m requires m >= 2, got {m}"
        ))),
    }
}

/// One path snapshot the scheduler ranks.
#[derive(Clone, Debug, PartialEq)]
pub struct SchedPath {
    /// Sender-local path id.
    pub id: u16,
    /// Lifecycle state. Only Up is eligible.
    pub state: PathState,
    /// Smoothed RTT in milliseconds. `None` means unsampled.
    pub srtt_ms: Option<f64>,
    /// Quality band. Defaults to UP for M12 vectors.
    pub quality: QualityBand,
    /// Completed pings. Zero means unsampled.
    pub completed: u32,
}

impl SchedPath {
    /// M12 snapshot: Up/Probing quality defaults to UP.
    pub fn new(id: u16, state: PathState, srtt_ms: Option<f64>) -> Self {
        Self {
            id,
            state,
            srtt_ms,
            quality: QualityBand::Up,
            completed: if srtt_ms.is_some() { 1 } else { 0 },
        }
    }
}

/// Scheduler construction or input error. `code` is an `OVPN-` catalog string.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SchedError {
    /// Catalog code. Invalid redundancy combinations use `OVPN-E2001`.
    pub code: &'static str,
    /// Human-readable reason.
    pub reason: String,
}

impl SchedError {
    fn invalid(reason: impl Into<String>) -> Self {
        Self {
            code: "OVPN-E2001",
            reason: reason.into(),
        }
    }
}

impl std::fmt::Display for SchedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

impl std::error::Error for SchedError {}

/// Site-labeled scheduler metrics from `registry/metrics.json`.
#[derive(Clone, Debug)]
pub struct SchedMetrics {
    shortfall: Counter,
    reselect: Counter,
    selected: Gauge,
    failovers: Counter,
}

impl SchedMetrics {
    /// Register the M12 series and `sched_failovers_total` for one remote site.
    pub fn register(registry: &Registry, site: &str) -> Result<Self, String> {
        let labels = site_labels(site);
        Ok(Self {
            shortfall: registry.counter(NAME_SHORTFALL, labels.clone())?,
            reselect: registry.counter(NAME_RESELECT, labels.clone())?,
            selected: registry.gauge(NAME_SELECTED, labels.clone())?,
            failovers: registry.counter(NAME_FAILOVERS, labels)?,
        })
    }
}

#[derive(Clone, Debug)]
struct PathSlot {
    id: u16,
    state: PathState,
    srtt_us: Option<u64>,
    quality: QualityBand,
    completed: u32,
}

/// Standalone path selector. Spec §8.7.
#[derive(Clone, Debug)]
pub struct Scheduler {
    want: usize,
    m_extra: u32,
    paths: Vec<PathSlot>,
    selected: Vec<u16>,
    shortfall: u64,
    reselect: u64,
    streak: u8,
    streak_pair: Option<(u16, u16)>,
    started: bool,
    rank0: Option<u16>,
    failovers: u64,
    metrics: Option<SchedMetrics>,
    adaptive: bool,
}

impl Scheduler {
    /// Build a scheduler and take the first selection.
    pub fn new(
        redundancy: Redundancy,
        m: Option<u32>,
        paths: Vec<SchedPath>,
    ) -> Result<Self, SchedError> {
        Self::build(redundancy, m, paths, None, true)
    }

    /// Same as [`Scheduler::new`] with an explicit `adaptive` flag.
    pub fn with_adaptive(
        redundancy: Redundancy,
        m: Option<u32>,
        paths: Vec<SchedPath>,
        adaptive: bool,
    ) -> Result<Self, SchedError> {
        Self::build(redundancy, m, paths, None, adaptive)
    }

    /// Same as [`Scheduler::new`], counting the pin series for `site`.
    pub fn with_metrics(
        registry: &Registry,
        site: &str,
        redundancy: Redundancy,
        m: Option<u32>,
        paths: Vec<SchedPath>,
    ) -> Result<Self, String> {
        Self::with_metrics_adaptive(registry, site, redundancy, m, paths, true)
    }

    /// Register metrics and take the first selection with `adaptive`.
    pub fn with_metrics_adaptive(
        registry: &Registry,
        site: &str,
        redundancy: Redundancy,
        m: Option<u32>,
        paths: Vec<SchedPath>,
        adaptive: bool,
    ) -> Result<Self, String> {
        let metrics = SchedMetrics::register(registry, site)?;
        Self::build(redundancy, m, paths, Some(metrics), adaptive).map_err(|err| err.to_string())
    }

    fn build(
        redundancy: Redundancy,
        m: Option<u32>,
        paths: Vec<SchedPath>,
        metrics: Option<SchedMetrics>,
        adaptive: bool,
    ) -> Result<Self, SchedError> {
        let extra = m_extra(redundancy, m)?;
        let mut slots = Vec::with_capacity(paths.len());
        for path in paths {
            if slots.iter().any(|slot: &PathSlot| slot.id == path.id) {
                return Err(SchedError::invalid(format!(
                    "duplicate path id {}",
                    path.id
                )));
            }
            slots.push(PathSlot {
                id: path.id,
                state: path.state,
                srtt_us: srtt_us(path.srtt_ms)?,
                quality: path.quality,
                completed: path.completed,
            });
        }
        let mut sched = Self {
            want: 1 + extra as usize,
            m_extra: extra,
            paths: slots,
            selected: Vec::new(),
            shortfall: 0,
            reselect: 0,
            streak: 0,
            streak_pair: None,
            started: false,
            rank0: None,
            failovers: 0,
            metrics,
            adaptive,
        };
        sched.select_initial();
        Ok(sched)
    }

    /// Extra copies: `n` = 0, `n+1` = 1, `n+m` = `m`.
    pub fn m_extra(&self) -> u32 {
        self.m_extra
    }

    /// Paths the scheduler wants: `1+m_extra`.
    pub fn want(&self) -> usize {
        self.want
    }

    /// Selected path ids in rank order.
    pub fn selected(&self) -> Vec<u16> {
        let mut chosen: Vec<&PathSlot> = self
            .selected
            .iter()
            .filter_map(|id| self.paths.iter().find(|path| path.id == *id))
            .collect();
        chosen.sort_by_key(|path| self.rank_key(path));
        chosen.into_iter().map(|path| path.id).collect()
    }

    /// Shortfall events since construction.
    pub fn shortfall(&self) -> u64 {
        self.shortfall
    }

    /// Reselect events since construction. The first selection is not counted.
    pub fn reselect(&self) -> u64 {
        self.reselect
    }

    /// Rank-0 changes after the first selection.
    pub fn failovers(&self) -> u64 {
        self.failovers
    }

    /// Number of paths currently selected.
    pub fn selected_paths(&self) -> usize {
        self.selected.len()
    }

    /// Record one RTT sample and re-rank.
    pub fn sample(&mut self, id: u16, srtt_ms: f64) -> Result<(), SchedError> {
        let us = srtt_us(Some(srtt_ms))?.expect("sample srtt_ms is present");
        let slot = self
            .paths
            .iter_mut()
            .find(|path| path.id == id)
            .ok_or_else(|| SchedError::invalid(format!("sample for unknown path {id}")))?;
        slot.srtt_us = Some(us);
        self.recompute();
        Ok(())
    }

    /// Record a lifecycle change and recompute selection.
    pub fn set_state(&mut self, id: u16, state: PathState) -> Result<(), SchedError> {
        let slot = self
            .paths
            .iter_mut()
            .find(|path| path.id == id)
            .ok_or_else(|| SchedError::invalid(format!("state change for unknown path {id}")))?;
        slot.state = state;
        self.recompute();
        Ok(())
    }

    /// Record state and optional SRTT, then re-rank once.
    pub fn observe(
        &mut self,
        id: u16,
        state: PathState,
        srtt_ms: Option<f64>,
    ) -> Result<(), SchedError> {
        let us = srtt_us(srtt_ms)?;
        let slot = self
            .paths
            .iter_mut()
            .find(|path| path.id == id)
            .ok_or_else(|| SchedError::invalid(format!("observe for unknown path {id}")))?;
        slot.state = state;
        slot.srtt_us = us;
        self.recompute();
        Ok(())
    }

    /// Record quality and completed-ping count, then re-rank.
    pub fn set_quality(
        &mut self,
        id: u16,
        quality: QualityBand,
        completed: u32,
    ) -> Result<(), SchedError> {
        let slot = self
            .paths
            .iter_mut()
            .find(|path| path.id == id)
            .ok_or_else(|| SchedError::invalid(format!("quality change for unknown path {id}")))?;
        slot.quality = quality;
        slot.completed = completed;
        self.recompute();
        Ok(())
    }

    fn select_initial(&mut self) {
        let ranked = self.ranked_eligible();
        self.selected = ranked
            .into_iter()
            .take(self.want)
            .map(|path| path.id)
            .collect();
        self.note_shortfall();
        self.publish_selected();
        self.started = true;
        self.rank0 = self.selected().first().copied();
    }

    fn recompute(&mut self) {
        let prev_rank0 = self.selected().first().copied();
        self.recompute_inner();
        self.note_failover(prev_rank0);
    }

    fn recompute_inner(&mut self) {
        let before: std::collections::BTreeSet<u16> = self.selected.iter().copied().collect();
        let filled = self.fill_vacancies();
        self.note_shortfall();
        let after: std::collections::BTreeSet<u16> = self.selected.iter().copied().collect();
        if filled && after != before {
            self.note_reselect();
        }
        if self.selected.len() < self.want {
            self.reset_streak();
            self.publish_selected();
            return;
        }
        let remaining: Vec<PathSlot> = self
            .eligible()
            .into_iter()
            .filter(|path| !self.selected.contains(&path.id))
            .cloned()
            .collect();
        if remaining.is_empty() {
            self.reset_streak();
            self.publish_selected();
            return;
        }
        let challenger = ranked(self.adaptive, remaining)
            .into_iter()
            .next()
            .expect("challenger");
        let incumbent = ranked(
            self.adaptive,
            self.selected
                .iter()
                .filter_map(|id| self.paths.iter().find(|path| path.id == *id).cloned())
                .collect(),
        )
        .into_iter()
        .next_back()
        .expect("incumbent");
        if self.adaptive && challenger.quality.rank() < incumbent.quality.rank() {
            self.replace(incumbent.id, challenger.id);
            self.publish_selected();
            return;
        }
        if self.adaptive && challenger.quality != incumbent.quality {
            self.reset_streak();
            self.publish_selected();
            return;
        }
        if challenger.srtt_us.is_some() && incumbent.srtt_us.is_none() {
            self.replace(incumbent.id, challenger.id);
            self.publish_selected();
            return;
        }
        let (Some(challenger_us), Some(incumbent_us)) = (challenger.srtt_us, incumbent.srtt_us)
        else {
            self.reset_streak();
            self.publish_selected();
            return;
        };
        let pair = (challenger.id, incumbent.id);
        let delta = incumbent_us.saturating_sub(challenger_us);
        if challenger_us < incumbent_us && delta >= margin_us(incumbent_us) {
            if self.streak_pair != Some(pair) {
                self.streak = 0;
                self.streak_pair = Some(pair);
            }
            self.streak = self.streak.saturating_add(1);
            if self.streak >= HYSTERESIS_STREAK {
                self.replace(incumbent.id, challenger.id);
            }
            self.publish_selected();
            return;
        }
        self.reset_streak();
        self.publish_selected();
    }

    fn fill_vacancies(&mut self) -> bool {
        let mut changed = false;
        let adaptive = self.adaptive;
        let eligible_ids: Vec<u16> = self
            .paths
            .iter()
            .filter(|path| path.state == PathState::Up && (!adaptive || path.quality.usable()))
            .map(|path| path.id)
            .collect();
        self.selected.retain(|id| eligible_ids.contains(id));
        while self.selected.len() < self.want {
            let remaining: Vec<PathSlot> = self
                .eligible()
                .into_iter()
                .filter(|path| !self.selected.contains(&path.id))
                .cloned()
                .collect();
            let Some(best) = ranked(self.adaptive, remaining).into_iter().next() else {
                break;
            };
            self.selected.push(best.id);
            changed = true;
        }
        changed
    }

    fn replace(&mut self, incumbent: u16, challenger: u16) {
        for id in &mut self.selected {
            if *id == incumbent {
                *id = challenger;
            }
        }
        self.note_reselect();
        self.reset_streak();
    }

    fn note_shortfall(&mut self) {
        if self.eligible().len() < self.want {
            self.shortfall += 1;
            if let Some(metrics) = &self.metrics {
                metrics.shortfall.inc();
            }
        }
    }

    fn note_reselect(&mut self) {
        self.reselect += 1;
        if let Some(metrics) = &self.metrics {
            metrics.reselect.inc();
        }
    }

    fn note_failover(&mut self, prev_rank0: Option<u16>) {
        let next_rank0 = self.selected().first().copied();
        self.rank0 = next_rank0;
        if !self.started {
            return;
        }
        let (Some(prev), Some(next)) = (prev_rank0, next_rank0) else {
            return;
        };
        if prev == next {
            return;
        }
        self.failovers += 1;
        if let Some(metrics) = &self.metrics {
            metrics.failovers.inc();
        }
    }

    fn publish_selected(&self) {
        if let Some(metrics) = &self.metrics {
            metrics.selected.set(self.selected.len() as f64);
        }
    }

    fn reset_streak(&mut self) {
        self.streak = 0;
        self.streak_pair = None;
    }

    fn eligible(&self) -> Vec<&PathSlot> {
        self.paths
            .iter()
            .filter(|path| self.eligible_slot(path))
            .collect()
    }

    fn eligible_slot(&self, path: &PathSlot) -> bool {
        if path.state != PathState::Up {
            return false;
        }
        !self.adaptive || path.quality.usable()
    }

    fn ranked_eligible(&self) -> Vec<&PathSlot> {
        let mut paths = self.eligible();
        paths.sort_by_key(|path| self.rank_key(path));
        paths
    }

    fn rank_key(&self, path: &PathSlot) -> (u8, u8, u64, u16) {
        let band = if self.adaptive {
            path.quality.rank()
        } else {
            0
        };
        let sampled = if path.completed > 0 && path.srtt_us.is_some() {
            0
        } else {
            1
        };
        let srtt = path.srtt_us.unwrap_or(0);
        (band, sampled, srtt, path.id)
    }
}

fn ranked(adaptive: bool, mut paths: Vec<PathSlot>) -> Vec<PathSlot> {
    paths.sort_by_key(|path| {
        let band = if adaptive { path.quality.rank() } else { 0 };
        let sampled = if path.completed > 0 && path.srtt_us.is_some() {
            0
        } else {
            1
        };
        (band, sampled, path.srtt_us.unwrap_or(0), path.id)
    });
    paths
}

fn srtt_us(value: Option<f64>) -> Result<Option<u64>, SchedError> {
    let Some(ms) = value else {
        return Ok(None);
    };
    if !ms.is_finite() || ms < 0.0 {
        return Err(SchedError::invalid(format!(
            "srtt_ms must be a non-negative number or null, got {ms}"
        )));
    }
    Ok(Some((ms * 1000.0).round() as u64))
}

fn margin_us(incumbent_us: u64) -> u64 {
    (incumbent_us / 10).max(HYSTERESIS_FLOOR_US)
}

fn site_labels(site: &str) -> Labels {
    let mut labels = Labels::new();
    labels.insert("site".to_string(), site.to_string());
    labels
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redundancy_text_and_parse() {
        assert_eq!(Redundancy::N.as_str(), "n");
        assert_eq!(Redundancy::NPlus1.as_str(), "n+1");
        assert_eq!(Redundancy::NPlusM.as_str(), "n+m");
        assert_eq!(Redundancy::parse("n").unwrap(), Redundancy::N);
        assert_eq!(Redundancy::parse("n+1").unwrap(), Redundancy::NPlus1);
        assert_eq!(Redundancy::parse("n+m").unwrap(), Redundancy::NPlusM);
        let err = Redundancy::parse("n+2").unwrap_err();
        assert_eq!(err.code, "OVPN-E2001");
        assert!(err.to_string().contains("OVPN-E2001"));
    }
}
