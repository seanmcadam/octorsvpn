// SPDX-License-Identifier: GPL-2.0-only

//! M13 site loop: scheduler copies, per-site Session and Packet ID, dedup.
//!
//! One [`SiteLoop`] owns one remote site. The scheduler, dedup window,
//! Session, and Packet ID counter are lock-free and owned by this loop.
//! This module has no sockets and no async runtime.

use octorsvpn_metrics::{Counter, Labels, Registry};
use octorsvpn_wire::{FrameType, Payload};

use crate::clock::Clock;
use crate::dedup::{Verdict, Window};
use crate::liveness::LivePath;
use crate::path::{PathError, PathState};
use crate::quality::{SiteState, site_state, usable_path_count};
use crate::sched::{NAME_WASTED, Redundancy, SchedPath, Scheduler};

/// Registry name: inner packets routed to the site.
pub const NAME_ROUTED: &str = "site_packets_routed_total";
/// Registry name: site drops labeled by reason.
pub const NAME_DROPS: &str = "site_drops_total";

/// Why the site dropped a packet. Labels of `site_drops_total{site,reason}`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DropReason {
    /// No path on this site is Up.
    NoPath,
    /// Path send failed.
    Send,
    /// Local endpoint refused the inner packet.
    Endpoint,
    /// Delivered frame was not Data.
    NotData,
    /// Selected path write queue was full. That copy was skipped.
    Saturated,
    /// Selected path was not ready to send.
    NotReady,
}

impl DropReason {
    /// Metric label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoPath => "no_path",
            Self::Send => "send",
            Self::Endpoint => "endpoint",
            Self::NotData => "not_data",
            Self::Saturated => "saturated",
            Self::NotReady => "not_ready",
        }
    }

    /// Every reason registered at site start so a snapshot lists them.
    pub const ALL: [DropReason; 6] = [
        Self::NoPath,
        Self::Send,
        Self::Endpoint,
        Self::NotData,
        Self::Saturated,
        Self::NotReady,
    ];
}

/// Scheduler stub result. Kept so M10 tests can still name the shape.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteDecision {
    /// Send on this path index.
    Send { path: usize },
    /// Drop with this reason.
    Drop(DropReason),
}

/// M10 scheduler stub: the first path that is Up, in config order.
#[derive(Clone, Copy, Debug, Default)]
pub struct SchedulerStub;

impl SchedulerStub {
    /// Pick a path from the Up flags. Empty or all-down is [`DropReason::NoPath`].
    pub fn pick(self, up: &[bool]) -> RouteDecision {
        for (index, is_up) in up.iter().enumerate() {
            if *is_up {
                return RouteDecision::Send { path: index };
            }
        }
        RouteDecision::Drop(DropReason::NoPath)
    }
}

/// Site counters registered from `registry/metrics.json`.
#[derive(Clone, Debug)]
pub struct SiteMetrics {
    routed: Counter,
    drops: [Counter; 6],
    wasted: Counter,
}

impl SiteMetrics {
    /// Register routed, drop, and wasted-copy series for `site`.
    pub fn register(registry: &Registry, site: &str) -> Result<Self, String> {
        let mut site_label = Labels::new();
        site_label.insert("site".to_string(), site.to_string());
        let routed = registry.counter(NAME_ROUTED, site_label.clone())?;
        let wasted = registry.counter(NAME_WASTED, site_label)?;
        let mut drops = Vec::with_capacity(DropReason::ALL.len());
        for reason in DropReason::ALL {
            drops.push(drop_counter(registry, site, reason)?);
        }
        let drops: [Counter; 6] = drops
            .try_into()
            .map_err(|_| "site: drop counter count".to_string())?;
        Ok(Self {
            routed,
            drops,
            wasted,
        })
    }

    fn drop(&self, reason: DropReason) {
        let index = DropReason::ALL
            .iter()
            .position(|item| *item == reason)
            .expect("registered drop reason");
        self.drops[index].inc();
    }
}

fn drop_counter(registry: &Registry, site: &str, reason: DropReason) -> Result<Counter, String> {
    let mut labels = Labels::new();
    labels.insert("site".to_string(), site.to_string());
    labels.insert("reason".to_string(), reason.as_str().to_string());
    registry.counter(NAME_DROPS, labels)
}

/// Local packet source or sink used by the site loop. Packets, not frames.
pub trait SiteEndpoint: Send {
    /// Packet the endpoint wants to send toward the site, if one is ready.
    fn read_packet(&mut self) -> Option<Vec<u8>>;

    /// Packet arriving from the site. `false` is an endpoint drop.
    fn write_packet(&mut self, packet: &[u8]) -> bool;

    /// Flush capture files and check an optional expect file.
    fn finish(&mut self) -> Result<(), String> {
        Ok(())
    }
}

/// Datagrams one path wants written on its underlay.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PathIo {
    /// Index into [`SiteLoop::paths`].
    pub path: usize,
    /// Opened frame bytes, one datagram each. The caller seals them.
    pub datagrams: Vec<Vec<u8>>,
}

#[derive(Clone, Copy, Debug)]
struct Observed {
    state: PathState,
    srtt_ms: Option<f64>,
    quality: crate::quality::QualityBand,
    completed: u32,
}

/// One `site_state` transition. Runtime logs this as `OVPN-W5006`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SiteStateChange {
    /// Previous state text.
    pub from: &'static str,
    /// New state text.
    pub to: &'static str,
}

/// One remote site: paths, endpoints, scheduler, dedup window, Session.
pub struct SiteLoop {
    name: String,
    session: u32,
    next_packet_id: u64,
    paths: Vec<LivePath>,
    started: Vec<bool>,
    endpoints: Vec<Box<dyn SiteEndpoint>>,
    pending: Vec<Vec<u8>>,
    metrics: SiteMetrics,
    scheduler: Scheduler,
    window: Window,
    observed: Vec<Observed>,
    adaptive: bool,
    site_state: SiteState,
    site_state_g: octorsvpn_metrics::Gauge,
    pending_state_change: Option<SiteStateChange>,
}

impl SiteLoop {
    /// Bind paths and endpoints. Default redundancy is `n`.
    ///
    /// Every path MUST share one nonzero Session. That Session is the
    /// site sender Session chosen at start.
    pub fn new(
        registry: &Registry,
        name: impl Into<String>,
        paths: Vec<LivePath>,
        endpoints: Vec<Box<dyn SiteEndpoint>>,
    ) -> Result<Self, String> {
        Self::open(registry, name, paths, endpoints, Redundancy::N, None)
    }

    /// Bind paths with scheduler redundancy and the `adaptive` flag.
    pub fn open_adaptive(
        registry: &Registry,
        name: impl Into<String>,
        paths: Vec<LivePath>,
        endpoints: Vec<Box<dyn SiteEndpoint>>,
        redundancy: Redundancy,
        m: Option<u32>,
        adaptive: bool,
    ) -> Result<Self, String> {
        Self::open_inner(registry, name, paths, endpoints, redundancy, m, adaptive)
    }

    /// Bind paths and endpoints with an explicit scheduler redundancy.
    pub fn open(
        registry: &Registry,
        name: impl Into<String>,
        paths: Vec<LivePath>,
        endpoints: Vec<Box<dyn SiteEndpoint>>,
        redundancy: Redundancy,
        m: Option<u32>,
    ) -> Result<Self, String> {
        Self::open_inner(registry, name, paths, endpoints, redundancy, m, true)
    }

    fn open_inner(
        registry: &Registry,
        name: impl Into<String>,
        paths: Vec<LivePath>,
        endpoints: Vec<Box<dyn SiteEndpoint>>,
        redundancy: Redundancy,
        m: Option<u32>,
        adaptive: bool,
    ) -> Result<Self, String> {
        let name = name.into();
        if name.is_empty() {
            return Err("site: empty name".to_string());
        }
        let session = site_session(&paths)?;
        let started = vec![false; paths.len()];
        let observed = paths
            .iter()
            .map(|path| Observed {
                state: path.state(),
                srtt_ms: None,
                quality: path.quality(),
                completed: path.quality_completed(),
            })
            .collect();
        let sched_paths = paths
            .iter()
            .map(|path| {
                let mut snap = SchedPath::new(path.id(), path.state(), None);
                snap.quality = path.quality();
                snap.completed = path.quality_completed();
                snap
            })
            .collect();
        let scheduler = Scheduler::with_metrics_adaptive(
            registry,
            &name,
            redundancy,
            m,
            sched_paths,
            adaptive,
        )?;
        let window = Window::with_metrics(registry, &name)?;
        let metrics = SiteMetrics::register(registry, &name)?;
        let mut site_label = Labels::new();
        site_label.insert("site".to_string(), name.clone());
        let site_state_g = registry.gauge("site_state", site_label)?;
        let mut loop_ = Self {
            name,
            session,
            next_packet_id: 1,
            paths,
            started,
            endpoints,
            pending: Vec::new(),
            metrics,
            scheduler,
            window,
            observed,
            adaptive,
            site_state: SiteState::Down,
            site_state_g,
            pending_state_change: None,
        };
        loop_.publish_site_state();
        Ok(loop_)
    }

    /// Current site state.
    pub fn site_state(&self) -> SiteState {
        self.site_state
    }

    /// Take the latest site-state transition, if any.
    pub fn take_site_state_change(&mut self) -> Option<SiteStateChange> {
        self.pending_state_change.take()
    }

    /// Config site name. Metric label `site`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Sender Session shared by every path of this site.
    pub fn session(&self) -> u32 {
        self.session
    }

    /// Next Packet ID the site will assign.
    pub fn next_packet_id(&self) -> u64 {
        self.next_packet_id
    }

    /// Test helper: set the next site Packet ID. `0` means exhausted.
    pub fn set_next_packet_id(&mut self, id: u64) {
        self.next_packet_id = id;
    }

    /// Live paths in config order.
    pub fn paths(&self) -> &[LivePath] {
        &self.paths
    }

    /// Live paths, mutably.
    pub fn paths_mut(&mut self) -> &mut [LivePath] {
        &mut self.paths
    }

    /// Selected path ids in rank order.
    pub fn selected(&self) -> Vec<u16> {
        self.scheduler.selected()
    }

    /// Finish every endpoint: flush capture and check expect.
    pub fn finish_endpoints(&mut self) -> Result<(), String> {
        for endpoint in &mut self.endpoints {
            endpoint.finish()?;
        }
        Ok(())
    }

    /// True when path `index` has sent its first Hello.
    pub fn started(&self, index: usize) -> bool {
        self.started.get(index).copied().unwrap_or(false)
    }

    /// Start Hello on every path that has not started.
    pub fn start_all(&mut self, clock: &dyn Clock) -> Result<Vec<PathIo>, PathError> {
        let mut out = Vec::new();
        for index in 0..self.paths.len() {
            if let Some(io) = self.start_path(index, clock)? {
                out.push(io);
            }
        }
        self.observe_paths();
        Ok(out)
    }

    /// Start Hello on one path. A second call is a no-op.
    pub fn start_path(
        &mut self,
        index: usize,
        clock: &dyn Clock,
    ) -> Result<Option<PathIo>, PathError> {
        if index >= self.paths.len() || self.started[index] {
            return Ok(None);
        }
        let datagrams = self.paths[index].start(clock)?;
        self.started[index] = true;
        self.observe_paths();
        Ok(Some(PathIo {
            path: index,
            datagrams,
        }))
    }

    /// Advance handshake, ping, reconnect, then move endpoint packets.
    pub fn poll(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
    ) -> Result<Vec<PathIo>, PathError> {
        let mut out = Vec::new();
        for index in 0..self.paths.len() {
            if !self.started[index] {
                continue;
            }
            if self.paths[index].reconnect_ready(clock) {
                let datagrams = self.paths[index].reconnect(clock)?;
                self.started[index] = true;
                out.push(PathIo {
                    path: index,
                    datagrams,
                });
                continue;
            }
            let datagrams = self.paths[index].poll(registry, clock)?;
            if !datagrams.is_empty() {
                out.push(PathIo {
                    path: index,
                    datagrams,
                });
            }
        }
        self.observe_paths();
        // Hold endpoint reads while a path is still handshaking so
        // generator packets are not consumed as no_path drops. No paths,
        // or every path Down, still pumps and counts no_path.
        if !self.handshake_in_progress() {
            out.extend(self.pump_endpoints(registry, clock)?);
        }
        Ok(out)
    }

    /// Decode one opened datagram on `index` and deliver Data to endpoints.
    pub fn on_datagram(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
        index: usize,
        datagram: &[u8],
    ) -> Result<PathIo, PathError> {
        if index >= self.paths.len() {
            return Ok(PathIo::default());
        }
        if !self.started[index] {
            let _ = self.start_path(index, clock)?;
        }
        let io = self.paths[index].on_datagram(registry, clock, datagram)?;
        for frame in io.deliver {
            self.deliver_frame(frame);
        }
        self.observe_paths();
        Ok(PathIo {
            path: index,
            datagrams: io.send,
        })
    }

    /// Read endpoints and send copies on the scheduler selection.
    pub fn pump_endpoints(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
    ) -> Result<Vec<PathIo>, PathError> {
        self.observe_paths();
        let mut queued = std::mem::take(&mut self.pending);
        for endpoint in &mut self.endpoints {
            while let Some(packet) = endpoint.read_packet() {
                queued.push(packet);
            }
        }
        let mut by_path: Vec<Vec<Vec<u8>>> = vec![Vec::new(); self.paths.len()];
        for packet in queued {
            self.send_packet(registry, clock, &packet, &mut by_path)?;
        }
        let mut out = Vec::new();
        for (path, datagrams) in by_path.into_iter().enumerate() {
            if !datagrams.is_empty() {
                out.push(PathIo { path, datagrams });
            }
        }
        Ok(out)
    }

    fn handshake_in_progress(&self) -> bool {
        if self.paths.is_empty() {
            return false;
        }
        if self.paths.iter().any(|path| path.state() == PathState::Up) {
            return false;
        }
        self.paths.iter().enumerate().any(|(index, path)| {
            self.started[index]
                && matches!(
                    path.state(),
                    PathState::Connecting | PathState::Hello | PathState::Probing
                )
        })
    }

    /// Rank-0 selected path, or [`DropReason::NoPath`].
    pub fn route(&self) -> RouteDecision {
        let selected = self.scheduler.selected();
        let Some(id) = selected.first().copied() else {
            return RouteDecision::Drop(DropReason::NoPath);
        };
        match self.paths.iter().position(|path| path.id() == id) {
            Some(path) => RouteDecision::Send { path },
            None => RouteDecision::Drop(DropReason::NoPath),
        }
    }

    /// Graceful close: Close catalog 0 once per Up, Hello, or Connecting path.
    pub fn close(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
    ) -> Result<Vec<PathIo>, PathError> {
        let mut out = Vec::new();
        for index in 0..self.paths.len() {
            if let Some(bytes) = self.paths[index].close(registry, clock)? {
                out.push(PathIo {
                    path: index,
                    datagrams: vec![bytes],
                });
            }
        }
        self.observe_paths();
        Ok(out)
    }

    fn observe_paths(&mut self) {
        for index in 0..self.paths.len() {
            let state = self.paths[index].state();
            let srtt_ms = if self.paths[index].tracker().have_rtt() {
                Some(self.paths[index].tracker().srtt().as_secs_f64() * 1000.0)
            } else {
                None
            };
            let quality = self.paths[index].quality();
            let completed = self.paths[index].quality_completed();
            let prev = self.observed[index];
            if prev.state == state
                && prev.srtt_ms == srtt_ms
                && prev.quality == quality
                && prev.completed == completed
            {
                continue;
            }
            let id = self.paths[index].id();
            if self.scheduler.observe(id, state, srtt_ms).is_ok()
                && self.scheduler.set_quality(id, quality, completed).is_ok()
            {
                self.observed[index] = Observed {
                    state,
                    srtt_ms,
                    quality,
                    completed,
                };
            }
        }
        self.publish_site_state();
    }

    fn publish_site_state(&mut self) {
        let rows: Vec<(PathState, crate::quality::QualityBand)> = self
            .paths
            .iter()
            .map(|path| (path.state(), path.quality()))
            .collect();
        let usable = usable_path_count(&rows, self.adaptive);
        let next = site_state(usable, self.scheduler.want());
        if next != self.site_state {
            self.pending_state_change = Some(SiteStateChange {
                from: self.site_state.as_str(),
                to: next.as_str(),
            });
            self.site_state = next;
        }
        self.site_state_g.set(self.site_state.as_metric());
    }

    fn send_packet(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
        packet: &[u8],
        by_path: &mut [Vec<Vec<u8>>],
    ) -> Result<(), PathError> {
        let selected = self.scheduler.selected();
        if selected.is_empty() {
            self.metrics.drop(DropReason::NoPath);
            return Ok(());
        }
        if self.next_packet_id == 0 {
            self.metrics.drop(DropReason::Send);
            return Ok(());
        }
        let packet_id = self.next_packet_id;
        self.next_packet_id = if packet_id == u64::MAX {
            0
        } else {
            packet_id + 1
        };
        let redundant = selected.len() > 1;
        let mut sent = 0usize;
        for path_id in selected {
            let Some(index) = self.paths.iter().position(|path| path.id() == path_id) else {
                self.metrics.drop(DropReason::Send);
                continue;
            };
            match self.paths[index].send_data_copy(
                registry,
                clock,
                self.session,
                packet_id,
                redundant,
                packet,
            ) {
                Ok(bytes) => {
                    sent += 1;
                    by_path[index].push(bytes);
                }
                Err(PathError::Saturated) => self.metrics.drop(DropReason::Saturated),
                Err(PathError::NotReady) => self.metrics.drop(DropReason::NotReady),
                Err(PathError::Closed) => self.metrics.drop(DropReason::Send),
                Err(_) => self.metrics.drop(DropReason::Send),
            }
        }
        if sent > 0 {
            self.metrics.routed.inc();
        }
        Ok(())
    }

    fn deliver_frame(&mut self, frame: octorsvpn_wire::Frame) {
        if frame.header.frame_type != FrameType::Data.code() {
            self.metrics.drop(DropReason::NotData);
            return;
        }
        let packet = match frame.payload {
            Payload::Data(bytes) => bytes,
            _ => {
                self.metrics.drop(DropReason::NotData);
                return;
            }
        };
        match self
            .window
            .check(frame.header.session, frame.header.packet_id)
        {
            Verdict::New | Verdict::SessionReset => {}
            Verdict::Duplicate => {
                self.metrics.wasted.inc();
                return;
            }
            Verdict::TooOld | Verdict::Invalid => return,
        }
        if self.endpoints.is_empty() {
            self.metrics.drop(DropReason::Endpoint);
            return;
        }
        for endpoint in &mut self.endpoints {
            if endpoint.write_packet(&packet) {
                return;
            }
        }
        self.metrics.drop(DropReason::Endpoint);
    }
}

fn site_session(paths: &[LivePath]) -> Result<u32, String> {
    let Some(first) = paths.first() else {
        return Ok(1);
    };
    let session = first.session();
    if session == 0 {
        return Err("site: Session 0 is malformed".to_string());
    }
    if paths.iter().any(|path| path.session() != session) {
        return Err("site: paths must share one Session".to_string());
    }
    Ok(session)
}
