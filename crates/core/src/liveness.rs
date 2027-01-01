// SPDX-License-Identifier: GPL-2.0-only

//! Ping, RTT, loss, path events, and the in-flight limiter. Spec §8.3.
//!
//! The machine is synchronous. Tests drive it with [`crate::FakeClock`].
//! Raw [`crate::Path`] values do not ping. Latency events wait for M12.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use octorsvpn_metrics::{Counter, Gauge, Labels, Registry};
use octorsvpn_wire::{
    Close, Frame, FrameType, HEADER_LEN, Header, MtuProbe, Payload, Ping, WIRE_VERSION,
};

use crate::clock::Clock;
use crate::handshake::{
    CONNECT_BACKOFF_START, HandshakeAction, HandshakePath, HandshakeState, next_backoff,
};
use crate::limiter::{DEFAULT_INFLIGHT_CAP, InFlightLimiter, LimiterError};
use crate::mtu::{
    DEFAULT_PROBE_INTERVAL_US, MtuEngine, MtuState, MtuStep, payload_mtu, upper_bound,
};
use crate::path::{PathError, PathState, PathUnderlay};
use crate::quality::{
    LivenessPing, PING_INTERVAL_USABLE, QualityBand, QualityWindow, lifecycle_down,
};

/// Ping interval default while the band is usable. Spec §8.3 and §8.8.
pub const PING_INTERVAL: Duration = PING_INTERVAL_USABLE;
/// Pong timeout default. Spec §8.3.
pub const PONG_TIMEOUT: Duration = Duration::from_secs(3);
/// Consecutive lost Pings that take the path Down. Spec §8.3.
pub const LOST_PING_LIMIT: u32 = 3;
/// Bandwidth sample window.
pub const BANDWIDTH_WINDOW: Duration = Duration::from_secs(1);

/// RFC 6298 alpha.
pub const RTT_ALPHA: f64 = 0.125;
/// RFC 6298 beta.
pub const RTT_BETA: f64 = 0.25;
/// RFC 6298 K.
pub const RTT_K: f64 = 4.0;
/// RFC 6298 minimum RTO.
pub const RTO_MIN: Duration = Duration::from_secs(1);
/// RFC 6298 suggested maximum RTO.
pub const RTO_MAX: Duration = Duration::from_secs(60);
/// Clock granularity used as G.
pub const RTO_G: Duration = Duration::from_micros(1);
/// Loss EWMA weight. Same 1/8 as RFC 6298 SRTT.
pub const LOSS_ALPHA: f64 = 0.125;

/// Catalog: path up.
pub const CODE_N4001: &str = "OVPN-N4001";
/// Catalog: path loss.
pub const CODE_W4001: &str = "OVPN-W4001";
/// Catalog: path down.
pub const CODE_E4001: &str = "OVPN-E4001";
/// Catalog: path saturated.
pub const CODE_W4004: &str = "OVPN-W4004";
/// Catalog: path MTU changed.
pub const CODE_N5007: &str = "OVPN-N5007";
/// Catalog: path MTU probe failed.
pub const CODE_W5008: &str = "OVPN-W5008";

/// One Ping waiting for a Pong.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingPing {
    /// Sequence written into the Ping.
    pub sequence: u32,
    /// Header Timestamp of the Ping, echoed by the Pong.
    pub timestamp_us: u64,
    /// Clock time at which the Ping is declared lost.
    pub deadline_us: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PingOutcome {
    Hit,
    Miss,
}

#[derive(Clone, Debug)]
struct SentPing {
    pending: PendingPing,
    outcome: Option<PingOutcome>,
    pong_us: Option<u64>,
}

/// Tracks outstanding Pings, send-order completions, SRTT, and the quality window.
#[derive(Clone, Debug)]
pub struct PingTracker {
    next_seq: u32,
    pending: BTreeMap<u32, PendingPing>,
    order: VecDeque<SentPing>,
    history: Vec<LivenessPing>,
    consecutive_lost: u32,
    srtt: Duration,
    rttvar: Duration,
    rto: Duration,
    have_rtt: bool,
    window: QualityWindow,
    loss: f64,
    have_loss: bool,
}

impl PingTracker {
    /// Empty tracker. First sequence sent is 1.
    pub fn new() -> Self {
        Self {
            next_seq: 0,
            pending: BTreeMap::new(),
            order: VecDeque::new(),
            history: Vec::new(),
            consecutive_lost: 0,
            srtt: Duration::ZERO,
            rttvar: Duration::ZERO,
            rto: RTO_MIN,
            have_rtt: false,
            window: QualityWindow::new(),
            loss: 0.0,
            have_loss: false,
        }
    }

    /// Next sequence. Counter starts at 0 so the first Ping is 1.
    /// Wraps as `u32`; 0 after `u32::MAX` is a normal sequence.
    pub fn next_sequence(&mut self) -> u32 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    /// Record a Ping that holds a limiter slot.
    pub fn insert(&mut self, pending: PendingPing) {
        self.history.push(LivenessPing {
            sent_us: pending.timestamp_us,
            pong_us: None,
        });
        self.order.push_back(SentPing {
            pending,
            outcome: None,
            pong_us: None,
        });
        self.pending.insert(pending.sequence, pending);
    }

    /// Match a Pong. Sequence and echoed Timestamp must both match.
    ///
    /// A later Pong does not update the consecutive-loss streak or the
    /// quality window until every earlier Ping has completed.
    pub fn take_pong(&mut self, sequence: u32, timestamp_us: u64) -> Option<PendingPing> {
        self.take_pong_at(sequence, timestamp_us, timestamp_us)
    }

    /// Match a Pong at `now_us`.
    pub fn take_pong_at(
        &mut self,
        sequence: u32,
        timestamp_us: u64,
        now_us: u64,
    ) -> Option<PendingPing> {
        let pending = match self.pending.get(&sequence) {
            Some(pending) if pending.timestamp_us == timestamp_us => {
                self.pending.remove(&sequence)?
            }
            _ => return None,
        };
        if let Some(sent) = self
            .order
            .iter_mut()
            .find(|item| item.pending.sequence == sequence)
        {
            sent.outcome = Some(PingOutcome::Hit);
            sent.pong_us = Some(now_us);
        }
        if let Some(item) = self
            .history
            .iter_mut()
            .find(|item| item.sent_us == pending.timestamp_us && item.pong_us.is_none())
        {
            item.pong_us = Some(now_us);
        }
        self.drain_completed();
        Some(pending)
    }

    /// Drop Pings whose deadline is strictly before `now_us`.
    /// A Pong that arrives at exactly 3 s is on time.
    pub fn expire(&mut self, now_us: u64) -> Vec<PendingPing> {
        let lost: Vec<u32> = self
            .pending
            .iter()
            .filter(|(_, pending)| now_us > pending.deadline_us)
            .map(|(seq, _)| *seq)
            .collect();
        let mut out = Vec::new();
        for seq in lost {
            if let Some(pending) = self.pending.remove(&seq) {
                if let Some(sent) = self
                    .order
                    .iter_mut()
                    .find(|item| item.pending.sequence == seq)
                {
                    sent.outcome = Some(PingOutcome::Miss);
                }
                out.push(pending);
            }
        }
        self.drain_completed();
        out
    }

    /// Drop every outstanding Ping and reset the loss window.
    /// Returns how many limiter slots to release. In-flight pings from
    /// the previous Up period do not enter the next window.
    pub fn clear(&mut self) -> usize {
        let n = self.pending.len();
        self.pending.clear();
        self.order.clear();
        self.history.clear();
        self.consecutive_lost = 0;
        self.window.reset();
        self.loss = 0.0;
        self.have_loss = false;
        n
    }

    fn drain_completed(&mut self) {
        while self
            .order
            .front()
            .is_some_and(|item| item.outcome.is_some())
        {
            let item = self.order.pop_front().expect("completed front");
            match item.outcome {
                Some(PingOutcome::Hit) => {
                    self.consecutive_lost = 0;
                    self.window.push(false);
                }
                Some(PingOutcome::Miss) => {
                    self.consecutive_lost = self.consecutive_lost.saturating_add(1);
                    self.window.push(true);
                }
                None => break,
            }
        }
        self.loss = self.window.loss_ratio().unwrap_or(0.0);
        self.have_loss = self.window.completed() > 0;
        self.prune_history();
    }

    fn prune_history(&mut self) {
        if self.history.len() <= 256 {
            return;
        }
        let drop = self.history.len() - 256;
        self.history.drain(..drop);
    }

    /// Outstanding Ping count.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Consecutive lost Pings since the last hit.
    pub fn consecutive_lost(&self) -> u32 {
        self.consecutive_lost
    }

    /// Reset the consecutive-loss counter after a Pong hit.
    pub fn note_hit(&mut self) {
        self.consecutive_lost = 0;
    }

    /// Count one lost Ping.
    pub fn note_miss(&mut self) {
        self.consecutive_lost = self.consecutive_lost.saturating_add(1);
    }

    /// RFC 6298 sample. First measurement sets SRTT=R and RTTVAR=R/2.
    pub fn note_rtt(&mut self, sample: Duration) {
        if !self.have_rtt {
            self.srtt = sample;
            self.rttvar = sample / 2;
            self.have_rtt = true;
        } else {
            let delta = abs_diff(self.srtt, sample);
            self.rttvar = duration_from_secs_f64(
                (1.0 - RTT_BETA) * self.rttvar.as_secs_f64() + RTT_BETA * delta.as_secs_f64(),
            );
            self.srtt = duration_from_secs_f64(
                (1.0 - RTT_ALPHA) * self.srtt.as_secs_f64() + RTT_ALPHA * sample.as_secs_f64(),
            );
        }
        self.rto = compute_rto(self.srtt, self.rttvar);
    }

    /// EWMA of ping hits (`0`) and misses (`1`), clamped to `0..=1`.
    pub fn note_loss_sample(&mut self, sample: f64) {
        let sample = sample.clamp(0.0, 1.0);
        if !self.have_loss {
            self.loss = sample;
            self.have_loss = true;
        } else {
            self.loss = ((1.0 - LOSS_ALPHA) * self.loss + LOSS_ALPHA * sample).clamp(0.0, 1.0);
        }
    }

    /// Smoothed RTT.
    pub fn srtt(&self) -> Duration {
        self.srtt
    }

    /// RTT variance.
    pub fn rttvar(&self) -> Duration {
        self.rttvar
    }

    /// RFC 6298 RTO.
    pub fn rto(&self) -> Duration {
        self.rto
    }

    /// Window loss ratio. Zero when unsampled.
    pub fn loss(&self) -> f64 {
        self.loss
    }

    /// Completed pings in the quality window.
    pub fn completed(&self) -> u32 {
        self.window.completed()
    }

    /// Quality band for `state`.
    pub fn band(&self, state: PathState) -> QualityBand {
        self.window.band(state)
    }

    /// True when the lifecycle Down rule fires at `now_us`.
    pub fn should_go_down(&self, now_us: u64, lost_limit: u32) -> bool {
        // The 1-per-5s rate, and the 3-consecutive-loss rule, apply only
        // after 1000 pings have completed since the path last came Up.
        let rate_down = self.window.completed() >= crate::quality::QUALITY_WINDOW as u32
            && self.window.band(PathState::Up) == QualityBand::Down;
        lifecycle_down(&self.history, now_us, rate_down, lost_limit)
    }

    /// True after the first RTT sample.
    pub fn have_rtt(&self) -> bool {
        self.have_rtt
    }

    /// Force the next sequence. Tests use this for wrap coverage.
    pub fn set_next_seq(&mut self, seq: u32) {
        self.next_seq = seq;
    }
}

impl Default for PingTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// RFC 6298 RTO = SRTT + max(G, K*RTTVAR), clamped to `[RTO_MIN, RTO_MAX]`.
pub fn compute_rto(srtt: Duration, rttvar: Duration) -> Duration {
    let var_k = duration_from_secs_f64(RTT_K * rttvar.as_secs_f64());
    let slack = if var_k > RTO_G { var_k } else { RTO_G };
    let mut rto = srtt.saturating_add(slack);
    if rto < RTO_MIN {
        rto = RTO_MIN;
    }
    if rto > RTO_MAX {
        rto = RTO_MAX;
    }
    rto
}

/// Snapshot of one path. [`LivePath::stats`] returns this value.
#[derive(Clone, Debug, PartialEq)]
pub struct PathStats {
    /// Path ID.
    pub id: u16,
    /// Config path name.
    pub name: String,
    /// Spec §8.1 state.
    pub state: PathState,
    /// Smoothed RTT.
    pub srtt: Duration,
    /// RTT variance.
    pub rttvar: Duration,
    /// RFC 6298 RTO.
    pub rto: Duration,
    /// Window ping-loss ratio.
    pub loss_ratio: f64,
    /// Slots currently held.
    pub inflight: u32,
    /// Limiter capacity.
    pub inflight_cap: u32,
    /// Frames sent.
    pub tx_frames: u64,
    /// Frames received.
    pub rx_frames: u64,
    /// Frame bytes sent.
    pub tx_bytes: u64,
    /// Frame bytes received.
    pub rx_bytes: u64,
    /// Send rate over the last 1 s window.
    pub tx_bits_per_second: f64,
    /// Receive rate over the last 1 s window.
    pub rx_bits_per_second: f64,
    /// Clock microseconds when the snapshot was taken.
    pub updated_us: u64,
}

/// Kind label for `path_events_total` and [`PathEvent`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathEventKind {
    /// Handshake accepted and ping started.
    Up,
    /// Path went Down.
    Down,
    /// One Ping missed its Pong.
    Loss,
    /// Send refused because the limiter was full.
    Saturated,
    /// Confirmed send or receive MTU changed.
    MtuChanged,
    /// The 1200-byte MTU base could not be confirmed.
    MtuProbeFailed,
}

impl PathEventKind {
    /// Metric label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
            Self::Loss => "loss",
            Self::Saturated => "saturated",
            Self::MtuChanged => "mtu_changed",
            Self::MtuProbeFailed => "mtu_probe_failed",
        }
    }

    /// Catalog code for this event.
    pub fn catalog(self) -> &'static str {
        match self {
            Self::Up => CODE_N4001,
            Self::Down => CODE_E4001,
            Self::Loss => CODE_W4001,
            Self::Saturated => CODE_W4004,
            Self::MtuChanged => CODE_N5007,
            Self::MtuProbeFailed => CODE_W5008,
        }
    }
}

/// One path event. Latency events wait for M12.
#[derive(Clone, Debug, PartialEq)]
pub struct PathEvent {
    /// Path ID.
    pub path_id: u16,
    /// Event kind.
    pub kind: PathEventKind,
    /// Stats at emit time.
    pub stats: PathStats,
    /// Clock microseconds.
    pub at_us: u64,
}

/// Ping, limiter, and timer settings.
#[derive(Clone, Debug)]
pub struct LivenessConfig {
    /// In-flight cap. `0` selects the default 64. Minimum 3.
    pub inflight_cap: u32,
    /// Ping interval.
    pub ping_interval: Duration,
    /// Pong timeout.
    pub pong_timeout: Duration,
    /// Consecutive losses that take the path Down.
    pub lost_limit: u32,
    /// `mtu.max`, the underlay IP MTU. Default 1500.
    pub mtu_max: u32,
    /// `mtu.probe_interval`. Default 10 min.
    pub probe_interval: Duration,
}

impl Default for LivenessConfig {
    fn default() -> Self {
        Self {
            inflight_cap: DEFAULT_INFLIGHT_CAP,
            ping_interval: PING_INTERVAL,
            pong_timeout: PONG_TIMEOUT,
            lost_limit: LOST_PING_LIMIT,
            mtu_max: 1500,
            probe_interval: Duration::from_micros(DEFAULT_PROBE_INTERVAL_US),
        }
    }
}

impl LivenessConfig {
    /// Defaults with `inflight_cap`.
    pub fn with_cap(inflight_cap: u32) -> Self {
        Self {
            inflight_cap,
            ..Self::default()
        }
    }
}

/// Bytes and frames produced by one receive.
#[derive(Clone, Debug, Default)]
pub struct LiveIo {
    /// Datagrams to write on the underlay.
    pub send: Vec<Vec<u8>>,
    /// Data frames delivered after Up.
    pub deliver: Vec<Frame>,
}

/// Handshake path plus ping, stats, and the in-flight limiter.
pub struct LivePath {
    hs: HandshakePath,
    config: LivenessConfig,
    limiter: InFlightLimiter,
    tracker: PingTracker,
    events: Vec<PathEvent>,
    pinging: bool,
    next_ping_us: u64,
    last_rate_us: u64,
    last_tx_bytes: u64,
    last_rx_bytes: u64,
    tx_bps: f64,
    rx_bps: f64,
    backoff: Duration,
    down_at_us: Option<u64>,
    ping_down: bool,
    state_g: Gauge,
    rtt_g: Gauge,
    loss_g: Gauge,
    quality_g: Gauge,
    quality_band: QualityBand,
    inflight_g: Gauge,
    tx_bps_g: Gauge,
    rx_bps_g: Gauge,
    pings_sent: Counter,
    pings_lost: Counter,
    limiter_rejects: Counter,
    mtu: MtuEngine,
    mtu_started: bool,
    tx_mtu_g: Gauge,
    rx_mtu_g: Gauge,
    tx_payload_g: Gauge,
    rx_payload_g: Gauge,
    tx_mtu_state_g: Gauge,
    rx_mtu_state_g: Gauge,
    probes_sent: Counter,
    probes_acked: Counter,
    probes_lost: Counter,
    tx_changes: Counter,
    rx_changes: Counter,
    published_tx: u64,
    published_acked: u64,
    published_lost: u64,
    last_mtu_change: Option<(&'static str, u16)>,
}

impl LivePath {
    /// Bind handshake, limiter, and M9 series.
    pub fn new(
        registry: &Registry,
        hs: HandshakePath,
        config: LivenessConfig,
    ) -> Result<Self, String> {
        let limiter = InFlightLimiter::new(config.inflight_cap).map_err(|err| match err {
            LimiterError::CapTooSmall { cap } => {
                format!("path: in-flight cap {cap} is below minimum 3")
            }
        })?;
        let name = hs.path().name().to_string();
        let family = hs.path().family().as_str();
        let fam = path_family_labels(&name, family);
        let plain = path_label(&name);
        let cap = limiter.cap();
        registry
            .gauge("path_inflight_cap", plain.clone())?
            .set(f64::from(cap));
        let inflight_g = registry.gauge("path_inflight", plain.clone())?;
        inflight_g.set(0.0);
        let state_g = registry.gauge("path_state", plain.clone())?;
        state_g.set(hs.path().state().as_metric());
        let quality_g = registry.gauge("path_quality", plain.clone())?;
        quality_g.set(QualityBand::Down.as_metric());
        let link_mtu = hs.path().link_mtu();
        let family = hs.path().family();
        let interval_us = duration_us(config.probe_interval);
        let mut tx_dir = plain.clone();
        tx_dir.insert("direction".to_string(), "tx".to_string());
        let mut rx_dir = plain.clone();
        rx_dir.insert("direction".to_string(), "rx".to_string());
        let tx_mtu_state_g = registry.gauge("path_mtu_state", tx_dir.clone())?;
        let rx_mtu_state_g = registry.gauge("path_mtu_state", rx_dir.clone())?;
        tx_mtu_state_g.set(MtuState::Unknown.as_metric());
        rx_mtu_state_g.set(MtuState::Unknown.as_metric());
        Ok(Self {
            hs,
            config: config.clone(),
            limiter,
            tracker: PingTracker::new(),
            events: Vec::new(),
            pinging: false,
            next_ping_us: 0,
            last_rate_us: 0,
            last_tx_bytes: 0,
            last_rx_bytes: 0,
            tx_bps: 0.0,
            rx_bps: 0.0,
            backoff: CONNECT_BACKOFF_START,
            down_at_us: None,
            ping_down: false,
            state_g,
            inflight_g,
            rtt_g: registry.gauge("path_rtt_seconds", fam.clone())?,
            loss_g: registry.gauge("path_loss_ratio", fam.clone())?,
            quality_g,
            quality_band: QualityBand::Down,
            tx_bps_g: registry.gauge("path_tx_bits_per_second", fam.clone())?,
            rx_bps_g: registry.gauge("path_rx_bits_per_second", fam.clone())?,
            pings_sent: registry.counter("path_pings_sent_total", fam.clone())?,
            pings_lost: registry.counter("path_pings_lost_total", fam.clone())?,
            limiter_rejects: registry.counter("path_limiter_rejects_total", plain)?,
            mtu: MtuEngine::new(family, config.mtu_max, link_mtu, interval_us),
            mtu_started: false,
            tx_mtu_g: registry.gauge("path_tx_mtu_bytes", fam.clone())?,
            rx_mtu_g: registry.gauge("path_rx_mtu_bytes", fam.clone())?,
            tx_payload_g: registry.gauge("path_tx_payload_mtu_bytes", fam.clone())?,
            rx_payload_g: registry.gauge("path_rx_payload_mtu_bytes", fam.clone())?,
            tx_mtu_state_g,
            rx_mtu_state_g,
            probes_sent: registry.counter("path_mtu_probes_sent_total", fam.clone())?,
            probes_acked: registry.counter("path_mtu_probes_acked_total", fam.clone())?,
            probes_lost: registry.counter("path_mtu_probes_lost_total", fam)?,
            tx_changes: registry.counter("path_mtu_changes_total", tx_dir)?,
            rx_changes: registry.counter("path_mtu_changes_total", rx_dir)?,
            published_tx: 0,
            published_acked: 0,
            published_lost: 0,
            last_mtu_change: None,
        })
    }

    /// Inner handshake path.
    pub fn handshake_path(&self) -> &HandshakePath {
        &self.hs
    }

    /// Inner handshake path, mutably.
    pub fn handshake_path_mut(&mut self) -> &mut HandshakePath {
        &mut self.hs
    }

    /// Spec §8.1 state.
    pub fn state(&self) -> PathState {
        self.hs.path().state()
    }

    /// Sender-local path id.
    pub fn id(&self) -> u16 {
        self.hs.path().id()
    }

    /// Local Session written into frames on this path.
    pub fn session(&self) -> u32 {
        self.hs.path().session()
    }

    /// Shared limiter.
    pub fn limiter(&self) -> &InFlightLimiter {
        &self.limiter
    }

    /// Ping tracker.
    pub fn tracker(&self) -> &PingTracker {
        &self.tracker
    }

    /// Ping tracker, mutably. Tests use this for sequence wrap.
    pub fn tracker_mut(&mut self) -> &mut PingTracker {
        &mut self.tracker
    }

    /// Current reconnect backoff.
    pub fn backoff(&self) -> Duration {
        self.backoff
    }

    /// True when a ping-triggered Down may reconnect.
    pub fn reconnect_ready(&self, clock: &dyn Clock) -> bool {
        if !self.ping_down {
            return false;
        }
        match self.down_at_us {
            Some(down_at) => {
                let wait = duration_us(self.backoff);
                clock.now_us() >= down_at.saturating_add(wait)
            }
            None => false,
        }
    }

    /// Start Hello. Hello and HelloAck take no limiter slots.
    pub fn start(&mut self, clock: &dyn Clock) -> Result<Vec<Vec<u8>>, PathError> {
        let actions = self.hs.start(clock);
        self.sync_state();
        self.encode_handshake_sends(&actions)
    }

    /// Advance handshake timers, ping, loss, and the 1 s bandwidth window.
    pub fn poll(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
    ) -> Result<Vec<Vec<u8>>, PathError> {
        let mut out = Vec::new();
        let timeout_actions = self.hs.poll_timeout(registry, clock);
        self.sync_state();
        out.extend(self.encode_handshake_sends(&timeout_actions)?);
        if self.hs.handshake().state() == HandshakeState::Accepted {
            out.extend(self.ensure_operational(registry, clock)?);
            if self.operational() {
                if !self.pinging {
                    self.begin_ping(registry, clock);
                }
                out.extend(self.tick(registry, clock)?);
            }
        }
        self.publish_quality(registry);
        Ok(out)
    }

    /// Decode one datagram, run handshake, then Ping/Pong/Close/Data.
    pub fn on_datagram(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
        datagram: &[u8],
    ) -> Result<LiveIo, PathError> {
        let actions = self.hs.on_datagram(registry, clock, datagram)?;
        self.sync_state();
        let mut io = LiveIo {
            send: self.encode_handshake_sends(&actions)?,
            deliver: Vec::new(),
        };
        if self.hs.handshake().state() == HandshakeState::Accepted {
            io.send.extend(self.ensure_operational(registry, clock)?);
            if self.operational() && !self.pinging {
                self.begin_ping(registry, clock);
            }
        }
        for action in actions {
            if let HandshakeAction::Deliver(frame) = action {
                self.on_delivered(registry, clock, *frame, datagram.len(), &mut io)?;
            }
        }
        self.publish_quality(registry);
        Ok(io)
    }

    /// Send one Data frame. Takes a limiter slot and releases it after the write.
    pub fn send_data(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
        payload: &[u8],
    ) -> Result<Vec<u8>, PathError> {
        if self.hs.path().state() != PathState::Up {
            return Err(
                if matches!(self.hs.path().state(), PathState::Down | PathState::Closing) {
                    PathError::Closed
                } else {
                    PathError::NotReady
                },
            );
        }
        if !self.limiter.try_acquire() {
            self.note_saturated(registry, clock);
            return Err(PathError::Saturated);
        }
        self.sync_inflight();
        let frame = data_frame(
            self.hs.path().id(),
            self.hs.path().session(),
            clock.now_us(),
            0,
            0,
            payload,
        );
        let encoded = self.hs.path_mut().encode_frame(&frame);
        self.limiter.release();
        self.sync_inflight();
        encoded
    }

    /// Send one Data copy with a site-assigned Session and Packet ID.
    ///
    /// `redundant` sets Flags bit 2. The site loop assigns the same
    /// Session and Packet ID to every copy of one inner packet.
    pub fn send_data_copy(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
        session: u32,
        packet_id: u64,
        redundant: bool,
        payload: &[u8],
    ) -> Result<Vec<u8>, PathError> {
        if packet_id == 0 {
            return Err(PathError::PacketIdExhausted);
        }
        if self.hs.path().state() != PathState::Up {
            return Err(
                if matches!(self.hs.path().state(), PathState::Down | PathState::Closing) {
                    PathError::Closed
                } else {
                    PathError::NotReady
                },
            );
        }
        if !self.limiter.try_acquire() {
            self.note_saturated(registry, clock);
            return Err(PathError::Saturated);
        }
        self.sync_inflight();
        let flags = if redundant {
            octorsvpn_wire::FLAG_REDUNDANT
        } else {
            0
        };
        let frame = data_frame(
            self.hs.path().id(),
            session,
            clock.now_us(),
            packet_id,
            flags,
            payload,
        );
        let encoded = self.hs.path_mut().encode_frame(&frame);
        self.limiter.release();
        self.sync_inflight();
        encoded
    }

    /// Local graceful shutdown. Paths in Up, Hello, or Connecting send
    /// Close catalog 0 once, best effort. Encode failure is ignored.
    /// Down and Closing send nothing. State goes straight to Down.
    pub fn close(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
    ) -> Result<Option<Vec<u8>>, PathError> {
        let state = self.hs.path().state();
        if matches!(state, PathState::Down | PathState::Closing) {
            return Ok(None);
        }
        let close = if matches!(
            state,
            PathState::Up | PathState::Probing | PathState::Hello | PathState::Connecting
        ) {
            let frame = close_frame(
                self.hs.path().id(),
                self.hs.path().session(),
                clock.now_us(),
            );
            self.hs.path_mut().encode_frame(&frame).ok()
        } else {
            None
        };
        self.go_down(registry, clock, false);
        Ok(close)
    }

    /// Reconnect after a ping-triggered Down once the backoff has elapsed.
    pub fn reconnect(&mut self, clock: &dyn Clock) -> Result<Vec<Vec<u8>>, PathError> {
        if !self.reconnect_ready(clock) {
            return Err(PathError::NotReady);
        }
        self.ping_down = false;
        self.down_at_us = None;
        self.backoff = next_backoff(self.backoff);
        self.tracker = PingTracker::new();
        self.limiter.release_all();
        self.sync_inflight();
        let _ = self.hs.reconnect();
        self.sync_state();
        self.start(clock)
    }

    /// Snapshot of path stats.
    pub fn stats(&self, clock: &dyn Clock) -> PathStats {
        PathStats {
            id: self.hs.path().id(),
            name: self.hs.path().name().to_string(),
            state: self.hs.path().state(),
            srtt: self.tracker.srtt(),
            rttvar: self.tracker.rttvar(),
            rto: self.tracker.rto(),
            loss_ratio: self.tracker.loss(),
            inflight: self.limiter.inflight(),
            inflight_cap: self.limiter.cap(),
            tx_frames: self.hs.path().tx_frames(),
            rx_frames: self.hs.path().rx_frames(),
            tx_bytes: self.hs.path().tx_bytes(),
            rx_bytes: self.hs.path().rx_bytes(),
            tx_bits_per_second: self.tx_bps,
            rx_bits_per_second: self.rx_bps,
            updated_us: clock.now_us(),
        }
    }

    /// Drain queued events.
    pub fn events(&mut self) -> Vec<PathEvent> {
        std::mem::take(&mut self.events)
    }

    fn begin_ping(&mut self, registry: &Registry, clock: &dyn Clock) {
        self.pinging = true;
        self.next_ping_us = clock.now_us();
        self.last_rate_us = clock.now_us();
        self.last_tx_bytes = self.hs.path().tx_bytes();
        self.last_rx_bytes = self.hs.path().rx_bytes();
        self.emit(registry, clock, PathEventKind::Up);
    }

    fn tick(&mut self, registry: &Registry, clock: &dyn Clock) -> Result<Vec<Vec<u8>>, PathError> {
        let mut out = Vec::new();
        self.expire_pings(registry, clock);
        if !self.operational() {
            return Ok(out);
        }
        out.extend(self.poll_mtu(registry, clock)?);
        if clock.now_us() >= self.next_ping_us {
            if let Some(bytes) = self.send_ping(registry, clock)? {
                out.push(bytes);
            }
            self.next_ping_us = clock
                .now_us()
                .saturating_add(duration_us(self.ping_interval()));
        }
        self.sample_rate(clock);
        Ok(out)
    }

    fn send_ping(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
    ) -> Result<Option<Vec<u8>>, PathError> {
        if !self.limiter.try_acquire() {
            self.note_saturated(registry, clock);
            return Ok(None);
        }
        self.sync_inflight();
        let seq = self.tracker.next_sequence();
        let ts = clock.now_us();
        let timeout_us = duration_us(self.config.pong_timeout);
        self.tracker.insert(PendingPing {
            sequence: seq,
            timestamp_us: ts,
            deadline_us: ts.saturating_add(timeout_us),
        });
        let frame = ping_frame(self.hs.path().id(), self.hs.path().session(), ts, seq);
        match self.hs.path_mut().encode_frame(&frame) {
            Ok(bytes) => {
                self.pings_sent.inc();
                Ok(Some(bytes))
            }
            Err(err) => {
                let _ = self.tracker.take_pong(seq, ts);
                self.limiter.release();
                self.sync_inflight();
                Err(err)
            }
        }
    }

    fn expire_pings(&mut self, registry: &Registry, clock: &dyn Clock) {
        let lost = self.tracker.expire(clock.now_us());
        for _ in lost {
            self.limiter.release();
            self.sync_inflight();
            self.pings_lost.inc();
            self.loss_g.set(self.tracker.loss());
            self.hs.path_mut().set_loss(self.tracker.loss());
            self.emit(registry, clock, PathEventKind::Loss);
        }
        self.publish_quality(registry);
        if self.operational()
            && self
                .tracker
                .should_go_down(clock.now_us(), self.config.lost_limit)
        {
            self.hs.path_mut().set_state(PathState::Closing);
            self.sync_state();
            self.go_down(registry, clock, true);
        }
    }

    fn on_delivered(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
        frame: Frame,
        frame_len: usize,
        io: &mut LiveIo,
    ) -> Result<(), PathError> {
        if let Payload::Close(close) = frame.payload {
            if close.catalog != 0 {
                self.hs.path_mut().set_state(PathState::Closing);
                self.sync_state();
            }
            self.go_down(registry, clock, false);
            return Ok(());
        }
        if !self.operational() {
            return Ok(());
        }
        match frame.payload {
            Payload::Ping(ping) => {
                let pong = pong_frame(
                    self.hs.path().id(),
                    self.hs.path().session(),
                    frame.header.timestamp_us,
                    ping.sequence,
                );
                io.send.push(self.hs.path_mut().encode_frame(&pong)?);
            }
            Payload::Pong(ping) => {
                self.on_pong(registry, clock, ping.sequence, frame.header.timestamp_us);
            }
            Payload::MtuProbe(ref probe) => {
                self.on_mtu_probe(registry, clock, &frame, probe, frame_len, io)?;
            }
            Payload::MtuProbeAck(probe) => {
                let step = self.mtu.on_ack(
                    clock.now_us(),
                    probe.sequence,
                    probe.direction,
                    probe.probed_size,
                );
                self.apply_mtu_step(registry, clock, step, io)?;
            }
            Payload::Data(_) => {
                if self.hs.path().state() == PathState::Up {
                    io.deliver.push(frame);
                }
            }
            _ => io.deliver.push(frame),
        }
        Ok(())
    }

    fn on_pong(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
        sequence: u32,
        timestamp_us: u64,
    ) {
        if !self.operational() {
            return;
        }
        let Some(pending) = self
            .tracker
            .take_pong_at(sequence, timestamp_us, clock.now_us())
        else {
            return;
        };
        self.limiter.release();
        self.sync_inflight();
        let rtt_us = clock.now_us().saturating_sub(pending.timestamp_us);
        self.tracker.note_rtt(Duration::from_micros(rtt_us));
        self.rtt_g.set(self.tracker.srtt().as_secs_f64());
        self.loss_g.set(self.tracker.loss());
        self.hs.path_mut().set_srtt(self.tracker.srtt());
        self.hs.path_mut().set_loss(self.tracker.loss());
        self.publish_quality(registry);
    }

    fn operational(&self) -> bool {
        matches!(self.hs.path().state(), PathState::Up | PathState::Probing)
    }

    fn ensure_operational(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
    ) -> Result<Vec<Vec<u8>>, PathError> {
        if self.hs.handshake().state() != HandshakeState::Accepted {
            return Ok(Vec::new());
        }
        if self.hs.path().underlay() == PathUnderlay::Tcp {
            let cap = upper_bound(
                self.config.mtu_max,
                self.hs.path().link_mtu(),
                self.hs.path().family(),
            );
            self.hs.path_mut().set_tx_mtu(cap, payload_mtu(cap));
            self.hs.path_mut().set_rx_mtu(cap, payload_mtu(cap));
            self.hs.path_mut().set_state(PathState::Up);
            self.sync_state();
            self.mtu_started = true;
            return Ok(Vec::new());
        }
        if self.mtu_started {
            return Ok(Vec::new());
        }
        self.mtu_started = true;
        if !self.mtu.first_done() {
            self.hs.path_mut().set_state(PathState::Probing);
            self.sync_state();
        }
        let step = self.mtu.start(clock.now_us(), false);
        let mut io = LiveIo::default();
        self.apply_mtu_step(registry, clock, step, &mut io)?;
        Ok(io.send)
    }

    fn poll_mtu(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
    ) -> Result<Vec<Vec<u8>>, PathError> {
        if self.hs.path().underlay() == PathUnderlay::Tcp {
            return Ok(Vec::new());
        }
        let pings_ok = !self.ping_down && self.hs.path().state() != PathState::Down;
        let step = self.mtu.poll(clock.now_us(), pings_ok);
        let mut io = LiveIo::default();
        self.apply_mtu_step(registry, clock, step, &mut io)?;
        Ok(io.send)
    }

    fn on_mtu_probe(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
        frame: &Frame,
        probe: &MtuProbe,
        frame_len: usize,
        io: &mut LiveIo,
    ) -> Result<(), PathError> {
        if self.hs.path().underlay() == PathUnderlay::Tcp {
            return Ok(());
        }
        let previous = self.mtu.rx_mtu();
        let len = u16::try_from(frame_len).unwrap_or(u16::MAX);
        if !self.mtu.on_probe(probe.direction, len) {
            return Ok(());
        }
        if let Some(rx) = self.mtu.take_rx_change(previous) {
            self.hs.path_mut().set_rx_mtu(rx, payload_mtu(rx));
            self.rx_changes.inc();
            self.last_mtu_change = Some(("rx", rx));
            self.emit(registry, clock, PathEventKind::MtuChanged);
        }
        self.publish_mtu();
        let ack = mtu_frame(
            FrameType::MtuProbeAck,
            self.hs.path().id(),
            self.hs.path().session(),
            frame.header.timestamp_us,
            mtu_probe(probe.sequence, probe.direction, probe.probed_size, 0),
        );
        io.send.push(self.hs.path_mut().encode_frame(&ack)?);
        Ok(())
    }

    fn apply_mtu_step(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
        step: MtuStep,
        io: &mut LiveIo,
    ) -> Result<(), PathError> {
        self.sync_probe_counters();
        if let Some(send) = step.send {
            let pad = send.size.saturating_sub(HEADER_LEN.saturating_add(8));
            let frame = mtu_frame(
                FrameType::MtuProbe,
                self.hs.path().id(),
                self.hs.path().session(),
                clock.now_us(),
                mtu_probe(send.sequence, 0, send.size, usize::from(pad)),
            );
            io.send.push(self.hs.path_mut().encode_frame(&frame)?);
        }
        if let Some(tx) = step.tx_changed {
            self.hs.path_mut().set_tx_mtu(tx, payload_mtu(tx));
            self.tx_changes.inc();
            self.last_mtu_change = Some(("tx", tx));
            self.emit(registry, clock, PathEventKind::MtuChanged);
        }
        if step.confirmed {
            self.hs.path_mut().set_state(PathState::Up);
            self.sync_state();
        }
        if step.failed {
            self.hs.path_mut().set_state(PathState::Probing);
            self.hs.path_mut().set_tx_mtu(0, 0);
            self.sync_state();
            self.emit(registry, clock, PathEventKind::MtuProbeFailed);
        } else if self.mtu.tx_state() == MtuState::Revalidating {
            self.hs.path_mut().set_state(PathState::Up);
            self.sync_state();
        } else if self.mtu.tx_state() == MtuState::Probing {
            self.hs.path_mut().set_state(PathState::Probing);
            self.sync_state();
        }
        self.publish_mtu();
        Ok(())
    }

    fn sync_probe_counters(&mut self) {
        let sent = self.mtu.probes_sent();
        let acked = self.mtu.probes_acked();
        let lost = self.mtu.probes_lost();
        while self.published_tx < sent {
            self.probes_sent.inc();
            self.published_tx += 1;
        }
        while self.published_acked < acked {
            self.probes_acked.inc();
            self.published_acked += 1;
        }
        while self.published_lost < lost {
            self.probes_lost.inc();
            self.published_lost += 1;
        }
    }

    fn publish_mtu(&self) {
        self.tx_mtu_state_g.set(self.mtu.tx_state().as_metric());
        self.rx_mtu_state_g.set(self.mtu.rx_state().as_metric());
        if let Some(tx) = self.mtu.send_mtu() {
            self.tx_mtu_g.set(f64::from(tx));
            self.tx_payload_g.set(f64::from(payload_mtu(tx)));
        }
        if let Some(rx) = self.mtu.rx_mtu() {
            self.rx_mtu_g.set(f64::from(rx));
            self.rx_payload_g.set(f64::from(payload_mtu(rx)));
        }
    }

    /// Local `EMSGSIZE` or underlay too-big. Re-runs the send search.
    pub fn note_too_big(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
    ) -> Result<Vec<Vec<u8>>, PathError> {
        self.hs.path().note_too_big();
        if !self.operational() && !self.mtu_started {
            return Ok(Vec::new());
        }
        let step = self.mtu.revalidate_now(clock.now_us());
        let mut io = LiveIo::default();
        self.apply_mtu_step(registry, clock, step, &mut io)?;
        Ok(io.send)
    }

    /// Local link MTU changed. Updates the search bound and re-probes.
    pub fn note_link_mtu(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
        link_mtu: u32,
    ) -> Result<Vec<Vec<u8>>, PathError> {
        self.hs.path_mut().set_link_mtu(link_mtu);
        let step = self.mtu.set_link_mtu(clock.now_us(), link_mtu);
        let mut io = LiveIo::default();
        self.apply_mtu_step(registry, clock, step, &mut io)?;
        Ok(io.send)
    }

    /// Send MTU state.
    pub fn tx_mtu_state(&self) -> MtuState {
        self.mtu.tx_state()
    }

    /// Receive MTU state.
    pub fn rx_mtu_state(&self) -> MtuState {
        self.mtu.rx_state()
    }

    /// Direction and frame size of the last `MTUChanged` event.
    pub fn last_mtu_change(&self) -> Option<(&'static str, u16)> {
        self.last_mtu_change
    }

    fn ping_interval(&self) -> Duration {
        if self.config.ping_interval != PING_INTERVAL {
            return self.config.ping_interval;
        }
        crate::quality::ping_interval_for(self.tracker.completed(), self.quality_band)
    }

    fn publish_quality(&mut self, registry: &Registry) {
        let band = self.tracker.band(self.hs.path().state());
        if band != self.quality_band {
            let mut labels = path_label(self.hs.path().name());
            labels.insert("from".to_string(), self.quality_band.as_str().to_string());
            labels.insert("to".to_string(), band.as_str().to_string());
            if let Ok(counter) = registry.counter("path_quality_changes_total", labels) {
                counter.inc();
            }
            self.quality_band = band;
        }
        self.quality_g.set(band.as_metric());
    }

    /// Current quality band.
    pub fn quality(&self) -> QualityBand {
        self.tracker.band(self.hs.path().state())
    }

    /// Completed pings in the quality window.
    pub fn quality_completed(&self) -> u32 {
        self.tracker.completed()
    }

    fn go_down(&mut self, registry: &Registry, clock: &dyn Clock, from_ping: bool) {
        let pending = self.tracker.clear();
        for _ in 0..pending {
            self.limiter.release();
        }
        self.limiter.release_all();
        self.sync_inflight();
        self.pinging = false;
        self.mtu.reset();
        self.mtu_started = false;
        self.hs.path_mut().clear_mtu();
        let _ = self.hs.reconnect();
        self.hs.path_mut().set_state(PathState::Down);
        self.sync_state();
        if from_ping {
            self.ping_down = true;
            self.down_at_us = Some(clock.now_us());
        } else {
            self.ping_down = false;
            self.down_at_us = None;
        }
        self.emit(registry, clock, PathEventKind::Down);
    }

    fn note_saturated(&mut self, registry: &Registry, clock: &dyn Clock) {
        self.limiter_rejects.inc();
        self.emit(registry, clock, PathEventKind::Saturated);
    }

    fn emit(&mut self, registry: &Registry, clock: &dyn Clock, kind: PathEventKind) {
        let mut labels = Labels::new();
        labels.insert("path".to_string(), self.hs.path().name().to_string());
        labels.insert("kind".to_string(), kind.as_str().to_string());
        if let Ok(counter) = registry.counter("path_events_total", labels) {
            counter.inc();
        }
        let event = PathEvent {
            path_id: self.hs.path().id(),
            kind,
            stats: self.stats(clock),
            at_us: clock.now_us(),
        };
        self.events.push(event);
        if kind == PathEventKind::Up {
            self.sync_state();
        }
    }

    fn sample_rate(&mut self, clock: &dyn Clock) {
        let now = clock.now_us();
        let window = duration_us(BANDWIDTH_WINDOW);
        if now < self.last_rate_us.saturating_add(window) {
            return;
        }
        let elapsed = (now - self.last_rate_us) as f64 / 1_000_000.0;
        if elapsed <= 0.0 {
            return;
        }
        let tx = self.hs.path().tx_bytes();
        let rx = self.hs.path().rx_bytes();
        self.tx_bps = (tx.saturating_sub(self.last_tx_bytes) as f64) * 8.0 / elapsed;
        self.rx_bps = (rx.saturating_sub(self.last_rx_bytes) as f64) * 8.0 / elapsed;
        self.last_tx_bytes = tx;
        self.last_rx_bytes = rx;
        self.last_rate_us = now;
        self.tx_bps_g.set(self.tx_bps);
        self.rx_bps_g.set(self.rx_bps);
    }

    fn encode_handshake_sends(
        &mut self,
        actions: &[HandshakeAction],
    ) -> Result<Vec<Vec<u8>>, PathError> {
        let mut out = Vec::new();
        for action in actions {
            if let HandshakeAction::Send(frame) = action {
                out.push(self.hs.encode_send(frame)?);
            }
            if matches!(action, HandshakeAction::Accepted { .. }) {
                self.sync_state();
            }
        }
        Ok(out)
    }

    fn sync_state(&self) {
        self.state_g.set(self.hs.path().state().as_metric());
    }

    fn sync_inflight(&self) {
        self.inflight_g.set(f64::from(self.limiter.inflight()));
    }
}

fn ping_frame(path_id: u16, session: u32, timestamp_us: u64, sequence: u32) -> Frame {
    Frame {
        header: Header {
            version: WIRE_VERSION,
            frame_type: FrameType::Ping.code(),
            flags: 0,
            path_id,
            header_len: HEADER_LEN,
            packet_id: 0,
            timestamp_us,
            session,
            payload_len: 8,
            auth_ext: 0,
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: Payload::Ping(Ping {
            sequence,
            reserved: 0,
        }),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    }
}

fn pong_frame(path_id: u16, session: u32, timestamp_us: u64, sequence: u32) -> Frame {
    Frame {
        header: Header {
            version: WIRE_VERSION,
            frame_type: FrameType::Pong.code(),
            flags: 0,
            path_id,
            header_len: HEADER_LEN,
            packet_id: 0,
            timestamp_us,
            session,
            payload_len: 8,
            auth_ext: 0,
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: Payload::Pong(Ping {
            sequence,
            reserved: 0,
        }),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    }
}

fn mtu_frame(
    frame_type: FrameType,
    path_id: u16,
    session: u32,
    timestamp_us: u64,
    probe: MtuProbe,
) -> Frame {
    let padding = probe.padding.len();
    Frame {
        header: Header {
            version: WIRE_VERSION,
            frame_type: frame_type.code(),
            flags: 0,
            path_id,
            header_len: HEADER_LEN,
            packet_id: 0,
            timestamp_us,
            session,
            payload_len: u16::try_from(8 + padding).unwrap_or(u16::MAX),
            auth_ext: 0,
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: if frame_type == FrameType::MtuProbeAck {
            Payload::MtuProbeAck(probe)
        } else {
            Payload::MtuProbe(probe)
        },
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    }
}

fn mtu_probe(sequence: u32, direction: u8, probed_size: u16, padding: usize) -> MtuProbe {
    MtuProbe {
        sequence,
        direction,
        reserved: 0,
        probed_size,
        padding: vec![0; padding],
    }
}

fn close_frame(path_id: u16, session: u32, timestamp_us: u64) -> Frame {
    Frame {
        header: Header {
            version: WIRE_VERSION,
            frame_type: FrameType::Close.code(),
            flags: 0,
            path_id,
            header_len: HEADER_LEN,
            packet_id: 0,
            timestamp_us,
            session,
            payload_len: 4,
            auth_ext: 0,
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: Payload::Close(Close {
            catalog: 0,
            reserved: 0,
        }),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    }
}

fn data_frame(
    path_id: u16,
    session: u32,
    timestamp_us: u64,
    packet_id: u64,
    flags: u16,
    payload: &[u8],
) -> Frame {
    Frame {
        header: Header {
            version: WIRE_VERSION,
            frame_type: FrameType::Data.code(),
            flags,
            path_id,
            header_len: HEADER_LEN,
            packet_id,
            timestamp_us,
            session,
            payload_len: payload.len() as u16,
            auth_ext: 0,
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: Payload::Data(payload.to_vec()),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    }
}

fn path_family_labels(name: &str, family: &str) -> Labels {
    let mut labels = Labels::new();
    labels.insert("path".to_string(), name.to_string());
    labels.insert("family".to_string(), family.to_string());
    labels
}

fn path_label(name: &str) -> Labels {
    let mut labels = Labels::new();
    labels.insert("path".to_string(), name.to_string());
    labels
}

fn duration_us(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

fn duration_from_secs_f64(secs: f64) -> Duration {
    if !secs.is_finite() || secs <= 0.0 {
        Duration::ZERO
    } else {
        Duration::from_secs_f64(secs)
    }
}

fn abs_diff(a: Duration, b: Duration) -> Duration {
    a.abs_diff(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_rtt_sample_sets_srtt_and_half_var() {
        let mut tracker = PingTracker::new();
        tracker.note_rtt(Duration::from_millis(100));
        assert_eq!(tracker.srtt(), Duration::from_millis(100));
        assert_eq!(tracker.rttvar(), Duration::from_millis(50));
        assert_eq!(tracker.rto(), RTO_MIN);
        assert!(tracker.have_rtt());
    }

    #[test]
    fn subsequent_rtt_follows_rfc6298() {
        let mut tracker = PingTracker::new();
        tracker.note_rtt(Duration::from_millis(100));
        tracker.note_rtt(Duration::from_millis(200));
        // SRTT = 0.875*100 + 0.125*200 = 112.5 ms
        let srtt = tracker.srtt().as_secs_f64();
        assert!((srtt - 0.1125).abs() < 1e-9, "{srtt}");
        // RTTVAR = 0.75*50 + 0.25*|100-200| = 62.5 ms
        let rttvar = tracker.rttvar().as_secs_f64();
        assert!((rttvar - 0.0625).abs() < 1e-9, "{rttvar}");
        // RTO = 112.5 + 4*62.5 = 362.5 ms, clamped to 1 s
        assert_eq!(tracker.rto(), RTO_MIN);
    }

    #[test]
    fn rto_uses_k_times_rttvar_when_above_one_second() {
        let rto = compute_rto(Duration::from_millis(800), Duration::from_millis(200));
        // 800 + 4*200 = 1600 ms
        assert_eq!(rto, Duration::from_millis(1600));
        let capped = compute_rto(Duration::from_secs(50), Duration::from_secs(10));
        assert_eq!(capped, RTO_MAX);
        let floor_g = compute_rto(Duration::ZERO, Duration::ZERO);
        assert_eq!(floor_g, RTO_MIN);
    }

    #[test]
    fn loss_ewma_starts_at_sample_and_stays_in_unit_interval() {
        let mut tracker = PingTracker::new();
        tracker.note_loss_sample(1.0);
        assert_eq!(tracker.loss(), 1.0);
        tracker.note_loss_sample(0.0);
        assert!((tracker.loss() - 0.875).abs() < 1e-12);
        tracker.note_loss_sample(2.0);
        assert!(tracker.loss() <= 1.0);
        tracker.note_loss_sample(-1.0);
        assert!(tracker.loss() >= 0.0);
    }

    #[test]
    fn sequence_starts_at_one_and_wraps_to_zero() {
        let mut tracker = PingTracker::new();
        assert_eq!(tracker.next_sequence(), 1);
        tracker.set_next_seq(u32::MAX);
        assert_eq!(tracker.next_sequence(), 0);
        assert_eq!(tracker.next_sequence(), 1);
    }

    #[test]
    fn consecutive_miss_saturates_and_hit_resets() {
        let mut tracker = PingTracker::new();
        tracker.note_miss();
        tracker.note_miss();
        assert_eq!(tracker.consecutive_lost(), 2);
        tracker.note_hit();
        assert_eq!(tracker.consecutive_lost(), 0);
        tracker.consecutive_lost = u32::MAX;
        tracker.note_miss();
        assert_eq!(tracker.consecutive_lost(), u32::MAX);
    }

    #[test]
    fn pong_requires_sequence_and_timestamp() {
        let mut tracker = PingTracker::new();
        tracker.insert(PendingPing {
            sequence: 1,
            timestamp_us: 50,
            deadline_us: 100,
        });
        assert!(tracker.take_pong(1, 49).is_none());
        assert!(tracker.take_pong(2, 50).is_none());
        assert!(tracker.take_pong(1, 50).is_some());
        assert!(tracker.take_pong(1, 50).is_none());
    }

    #[test]
    fn expire_and_clear_pending() {
        let mut tracker = PingTracker::new();
        tracker.insert(PendingPing {
            sequence: 1,
            timestamp_us: 1,
            deadline_us: 10,
        });
        tracker.insert(PendingPing {
            sequence: 2,
            timestamp_us: 2,
            deadline_us: 20,
        });
        let lost = tracker.expire(11);
        assert_eq!(lost.len(), 1);
        assert_eq!(tracker.pending_len(), 1);
        assert_eq!(tracker.clear(), 1);
        assert_eq!(tracker.pending_len(), 0);
    }

    #[test]
    fn event_kind_labels_and_catalog() {
        assert_eq!(PathEventKind::Up.as_str(), "up");
        assert_eq!(PathEventKind::Down.catalog(), CODE_E4001);
        assert_eq!(PathEventKind::Loss.catalog(), CODE_W4001);
        assert_eq!(PathEventKind::Saturated.catalog(), CODE_W4004);
        assert_eq!(PathEventKind::Up.catalog(), CODE_N4001);
        let _ = LivenessConfig::with_cap(3);
        assert_eq!(duration_from_secs_f64(f64::NAN), Duration::ZERO);
        assert_eq!(duration_from_secs_f64(-1.0), Duration::ZERO);
    }
}
