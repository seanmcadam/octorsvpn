// SPDX-License-Identifier: GPL-2.0-only

//! Per-path MTU discovery. Spec §5.9, §5.10, and §8.4.
//!
//! Probed size is the octovpn frame length. Direction 1 is reserved.
//! TCP paths skip this search; that underlay lands in M17.

use crate::testkit::Family;

/// Base probe size in octovpn frame bytes. Spec §8.4.
pub const MTU_BASE: u16 = 1200;
/// Probe acknowledgement timeout.
pub const PROBE_TIMEOUT_US: u64 = 1_000_000;
/// Tries for one probed size.
pub const PROBE_TRIES: u8 = 3;
/// Heartbeat and failed-search retry interval.
pub const HEARTBEAT_US: u64 = 30_000_000;
/// Consecutive lost heartbeats that start revalidation.
pub const HEARTBEAT_MISS_LIMIT: u8 = 3;
/// Plain payload overhead: 32-byte header and no protector.
pub const PAYLOAD_OVERHEAD: u16 = 32;
/// Default `mtu.probe_interval`.
pub const DEFAULT_PROBE_INTERVAL_US: u64 = 600_000_000;

/// `path_mtu_state` values. Spec §8.4.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MtuState {
    /// No confirmed MTU yet.
    Unknown,
    /// Search or heartbeat in progress before the first confirm, or a search.
    Probing,
    /// Confirmed.
    Confirmed,
    /// Re-running the search after a confirmed MTU.
    Revalidating,
    /// Base size could not be confirmed.
    Failed,
}

impl MtuState {
    /// Metric value.
    pub fn as_metric(self) -> f64 {
        match self {
            Self::Unknown => 0.0,
            Self::Probing => 1.0,
            Self::Confirmed => 2.0,
            Self::Revalidating => 3.0,
            Self::Failed => 4.0,
        }
    }
}

/// Underlay overhead excluded from the frame cap.
pub fn overhead(family: Family) -> u16 {
    match family {
        Family::Ipv4 => 28,
        Family::Ipv6 => 48,
    }
}

/// Search upper bound: min(mtu.max, link MTU) minus family overhead.
pub fn upper_bound(mtu_max: u32, link_mtu: u32, family: Family) -> u16 {
    let extra = u32::from(overhead(family));
    let cap = mtu_max.saturating_sub(extra);
    let link = link_mtu.saturating_sub(extra);
    u16::try_from(cap.min(link)).unwrap_or(u16::MAX)
}

/// Payload MTU for a confirmed frame MTU with the plain protector.
pub fn payload_mtu(frame_mtu: u16) -> u16 {
    frame_mtu.saturating_sub(PAYLOAD_OVERHEAD)
}

/// One probe the path should send.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeSend {
    /// Probe sequence.
    pub sequence: u32,
    /// Probed octovpn frame length.
    pub size: u16,
}

/// Result of one engine step.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MtuStep {
    /// Probe to send, if any.
    pub send: Option<ProbeSend>,
    /// Confirmed send MTU changed.
    pub tx_changed: Option<u16>,
    /// Confirmed receive MTU changed.
    pub rx_changed: Option<u16>,
    /// Base search failed.
    pub failed: bool,
    /// First search confirmed a send MTU.
    pub confirmed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Idle,
    Search,
    Heartbeat,
    FailedWait,
}

#[derive(Clone, Copy, Debug)]
struct Pending {
    sequence: u32,
    size: u16,
    tries: u8,
    deadline_us: u64,
    heartbeat: bool,
}

/// Send and receive MTU state for one UDP path.
#[derive(Clone, Debug)]
pub struct MtuEngine {
    family: Family,
    mtu_max: u32,
    link_mtu: u32,
    probe_interval_us: u64,
    tx_state: MtuState,
    rx_state: MtuState,
    send_mtu: Option<u16>,
    rx_mtu: Option<u16>,
    low: u16,
    high: u16,
    next_seq: u32,
    pending: Option<Pending>,
    phase: Phase,
    heartbeat_misses: u8,
    next_heartbeat_us: u64,
    next_interval_us: u64,
    retry_at_us: u64,
    first_done: bool,
    ignored_direction_1: u32,
    probes_sent: u64,
    probes_acked: u64,
    probes_lost: u64,
}

impl MtuEngine {
    /// Engine for one path. Search starts with [`Self::start`].
    pub fn new(family: Family, mtu_max: u32, link_mtu: u32, probe_interval_us: u64) -> Self {
        Self {
            family,
            mtu_max,
            link_mtu,
            probe_interval_us,
            tx_state: MtuState::Unknown,
            rx_state: MtuState::Unknown,
            send_mtu: None,
            rx_mtu: None,
            low: 0,
            high: 0,
            next_seq: 1,
            pending: None,
            phase: Phase::Idle,
            heartbeat_misses: 0,
            next_heartbeat_us: 0,
            next_interval_us: 0,
            retry_at_us: 0,
            first_done: false,
            ignored_direction_1: 0,
            probes_sent: 0,
            probes_acked: 0,
            probes_lost: 0,
        }
    }

    /// Send MTU state.
    pub fn tx_state(&self) -> MtuState {
        self.tx_state
    }

    /// Receive MTU state.
    pub fn rx_state(&self) -> MtuState {
        self.rx_state
    }

    /// Confirmed send frame MTU.
    pub fn send_mtu(&self) -> Option<u16> {
        self.send_mtu
    }

    /// Confirmed receive frame MTU.
    pub fn rx_mtu(&self) -> Option<u16> {
        self.rx_mtu
    }

    /// True after the first search confirms a send MTU.
    pub fn first_done(&self) -> bool {
        self.first_done
    }

    /// Direction 1 probes and acks ignored so far.
    pub fn ignored_direction_1(&self) -> u32 {
        self.ignored_direction_1
    }

    /// Probes sent.
    pub fn probes_sent(&self) -> u64 {
        self.probes_sent
    }

    /// Probes acknowledged.
    pub fn probes_acked(&self) -> u64 {
        self.probes_acked
    }

    /// Probes lost.
    pub fn probes_lost(&self) -> u64 {
        self.probes_lost
    }

    /// Current search upper bound.
    pub fn upper_bound(&self) -> u16 {
        upper_bound(self.mtu_max, self.link_mtu, self.family)
    }

    /// Start or restart the send search.
    pub fn start(&mut self, now_us: u64, revalidate: bool) -> MtuStep {
        self.pending = None;
        self.heartbeat_misses = 0;
        let upper = self.upper_bound();
        if upper < MTU_BASE {
            return self.fail(now_us);
        }
        self.tx_state = if revalidate && self.first_done {
            MtuState::Revalidating
        } else {
            MtuState::Probing
        };
        self.phase = Phase::Search;
        self.low = 0;
        self.high = upper;
        self.send_probe(now_us, MTU_BASE, false)
    }

    /// Advance timeouts, heartbeat, retry, and `mtu.probe_interval`.
    pub fn poll(&mut self, now_us: u64, pings_ok: bool) -> MtuStep {
        if let Some(pending) = self.pending
            && now_us >= pending.deadline_us
        {
            return self.on_timeout(now_us, pings_ok);
        }
        if self.phase == Phase::FailedWait && now_us >= self.retry_at_us {
            return self.start(now_us, false);
        }
        if self.phase == Phase::Heartbeat && self.pending.is_none() {
            if self.first_done && now_us >= self.next_interval_us {
                return self.start(now_us, true);
            }
            if now_us >= self.next_heartbeat_us
                && let Some(size) = self.send_mtu
            {
                return self.send_probe(now_us, size, true);
            }
        }
        MtuStep::default()
    }

    /// Apply one MTUProbeAck. Unknown sequences are ignored.
    pub fn on_ack(
        &mut self,
        now_us: u64,
        sequence: u32,
        direction: u8,
        probed_size: u16,
    ) -> MtuStep {
        if direction != 0 {
            self.ignored_direction_1 = self.ignored_direction_1.saturating_add(1);
            return MtuStep::default();
        }
        let Some(pending) = self.pending else {
            return MtuStep::default();
        };
        if pending.sequence != sequence || pending.size != probed_size {
            return MtuStep::default();
        }
        self.pending = None;
        self.probes_acked = self.probes_acked.saturating_add(1);
        if pending.heartbeat {
            self.heartbeat_misses = 0;
            self.phase = Phase::Heartbeat;
            self.next_heartbeat_us = now_us.saturating_add(HEARTBEAT_US);
            return MtuStep::default();
        }
        self.on_search_success(now_us, pending.size)
    }

    /// Record a received Direction 0 probe. Returns true when the caller should ack.
    pub fn on_probe(&mut self, direction: u8, frame_len: u16) -> bool {
        if direction != 0 {
            self.ignored_direction_1 = self.ignored_direction_1.saturating_add(1);
            return false;
        }
        let previous = self.rx_mtu;
        let learned = previous.map_or(frame_len, |old| old.max(frame_len));
        self.rx_mtu = Some(learned);
        self.rx_state = MtuState::Confirmed;
        true
    }

    /// Receive MTU change since the last publish, if the learned size grew.
    pub fn take_rx_change(&mut self, previous: Option<u16>) -> Option<u16> {
        match (previous, self.rx_mtu) {
            (Some(old), Some(new)) if new != old => Some(new),
            (None, Some(new)) => Some(new),
            _ => None,
        }
    }

    /// Local send failed because the datagram was too big, or the link MTU changed.
    pub fn revalidate_now(&mut self, now_us: u64) -> MtuStep {
        if self.first_done {
            self.start(now_us, true)
        } else if self.phase == Phase::Idle || self.phase == Phase::FailedWait {
            self.start(now_us, false)
        } else {
            MtuStep::default()
        }
    }

    /// Record a new local link MTU and re-probe when it changed.
    pub fn set_link_mtu(&mut self, now_us: u64, link_mtu: u32) -> MtuStep {
        if link_mtu == self.link_mtu {
            return MtuStep::default();
        }
        self.link_mtu = link_mtu;
        self.revalidate_now(now_us)
    }

    /// Drop in-flight probe state on path down.
    pub fn reset(&mut self) {
        let family = self.family;
        let mtu_max = self.mtu_max;
        let link_mtu = self.link_mtu;
        let interval = self.probe_interval_us;
        *self = Self::new(family, mtu_max, link_mtu, interval);
    }

    fn send_probe(&mut self, now_us: u64, size: u16, heartbeat: bool) -> MtuStep {
        let sequence = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.next_seq == 0 {
            self.next_seq = 1;
        }
        let tries = self
            .pending
            .map_or(1, |pending| pending.tries.saturating_add(1));
        self.pending = Some(Pending {
            sequence,
            size,
            tries: if heartbeat { 1 } else { tries.min(PROBE_TRIES) },
            deadline_us: now_us.saturating_add(PROBE_TIMEOUT_US),
            heartbeat,
        });
        self.probes_sent = self.probes_sent.saturating_add(1);
        MtuStep {
            send: Some(ProbeSend { sequence, size }),
            ..MtuStep::default()
        }
    }

    fn on_timeout(&mut self, now_us: u64, pings_ok: bool) -> MtuStep {
        let Some(pending) = self.pending else {
            return MtuStep::default();
        };
        self.probes_lost = self.probes_lost.saturating_add(1);
        if pending.heartbeat {
            self.pending = None;
            self.heartbeat_misses = self.heartbeat_misses.saturating_add(1);
            if self.heartbeat_misses >= HEARTBEAT_MISS_LIMIT && pings_ok {
                return self.start(now_us, true);
            }
            self.phase = Phase::Heartbeat;
            self.next_heartbeat_us = now_us.saturating_add(HEARTBEAT_US);
            return MtuStep::default();
        }
        if pending.tries < PROBE_TRIES {
            return self.send_probe(now_us, pending.size, false);
        }
        self.pending = None;
        if pending.size == MTU_BASE && self.low < MTU_BASE {
            return self.fail(now_us);
        }
        self.high = pending.size.saturating_sub(1);
        self.advance_search(now_us)
    }

    fn on_search_success(&mut self, now_us: u64, size: u16) -> MtuStep {
        if size == MTU_BASE && self.low < MTU_BASE {
            self.low = MTU_BASE;
            self.high = self.upper_bound();
        } else if size > self.low {
            self.low = size;
        }
        self.advance_search(now_us)
    }

    fn advance_search(&mut self, now_us: u64) -> MtuStep {
        if self.low < self.high {
            let candidate = self.low + (self.high - self.low).div_ceil(2);
            return self.send_probe(now_us, candidate, false);
        }
        self.finish(now_us)
    }

    fn finish(&mut self, now_us: u64) -> MtuStep {
        let previous = self.send_mtu;
        self.send_mtu = Some(self.low);
        self.tx_state = MtuState::Confirmed;
        self.phase = Phase::Heartbeat;
        self.first_done = true;
        self.heartbeat_misses = 0;
        self.next_heartbeat_us = now_us.saturating_add(HEARTBEAT_US);
        self.next_interval_us = now_us.saturating_add(self.probe_interval_us);
        MtuStep {
            tx_changed: if previous == Some(self.low) {
                None
            } else {
                Some(self.low)
            },
            confirmed: true,
            ..MtuStep::default()
        }
    }

    fn fail(&mut self, now_us: u64) -> MtuStep {
        self.pending = None;
        self.tx_state = MtuState::Failed;
        self.phase = Phase::FailedWait;
        self.retry_at_us = now_us.saturating_add(HEARTBEAT_US);
        self.send_mtu = None;
        self.first_done = false;
        MtuStep {
            failed: true,
            ..MtuStep::default()
        }
    }
}

/// Replay one search the way `tools/check_mtu.py` does.
pub fn search_sizes(
    mtu_max: u32,
    link_mtu: u32,
    family: Family,
    max_ok: u16,
) -> (Vec<u16>, MtuStep) {
    let mut engine = MtuEngine::new(family, mtu_max, link_mtu, DEFAULT_PROBE_INTERVAL_US);
    let mut probes = Vec::new();
    let mut now = 0u64;
    let mut step = engine.start(now, false);
    loop {
        if let Some(send) = step.send {
            probes.push(send.size);
            now = now.saturating_add(1);
            if send.size <= max_ok {
                step = engine.on_ack(now, send.sequence, 0, send.size);
            } else {
                let mut tries = 1;
                while tries < PROBE_TRIES {
                    now = now.saturating_add(PROBE_TIMEOUT_US);
                    step = engine.poll(now, true);
                    if step.send.is_some() {
                        tries += 1;
                    } else {
                        break;
                    }
                }
                if engine.pending_size() == Some(send.size) {
                    now = now.saturating_add(PROBE_TIMEOUT_US);
                    step = engine.poll(now, true);
                }
            }
            continue;
        }
        break;
    }
    (probes, step)
}

impl MtuEngine {
    fn pending_size(&self) -> Option<u16> {
        self.pending.map(|pending| pending.size)
    }
}
