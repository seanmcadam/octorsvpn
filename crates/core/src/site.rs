// SPDX-License-Identifier: GPL-2.0-only

//! M10 site loop: join endpoints to paths and route inner packets.
//!
//! The scheduler stub picks the first path that is Up. Real ranking is
//! M12. Dedup is M11. This module has no sockets and no async runtime.

use octorsvpn_metrics::{Counter, Labels, Registry};
use octorsvpn_wire::{FrameType, Payload};

use crate::clock::Clock;
use crate::liveness::LivePath;
use crate::path::{PathError, PathState};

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
}

impl DropReason {
    /// Metric label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoPath => "no_path",
            Self::Send => "send",
            Self::Endpoint => "endpoint",
            Self::NotData => "not_data",
        }
    }

    /// Every reason registered at site start so a snapshot lists them.
    pub const ALL: [DropReason; 4] = [Self::NoPath, Self::Send, Self::Endpoint, Self::NotData];
}

/// Scheduler stub result. M12 replaces the stub with ranked selection.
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
    no_path: Counter,
    send: Counter,
    endpoint: Counter,
    not_data: Counter,
}

impl SiteMetrics {
    /// Register routed and drop series for `site` (the config site name).
    pub fn register(registry: &Registry, site: &str) -> Result<Self, String> {
        let mut site_label = Labels::new();
        site_label.insert("site".to_string(), site.to_string());
        let routed = registry.counter(NAME_ROUTED, site_label.clone())?;
        Ok(Self {
            routed,
            no_path: drop_counter(registry, site, DropReason::NoPath)?,
            send: drop_counter(registry, site, DropReason::Send)?,
            endpoint: drop_counter(registry, site, DropReason::Endpoint)?,
            not_data: drop_counter(registry, site, DropReason::NotData)?,
        })
    }

    fn drop(&self, reason: DropReason) {
        match reason {
            DropReason::NoPath => self.no_path.inc(),
            DropReason::Send => self.send.inc(),
            DropReason::Endpoint => self.endpoint.inc(),
            DropReason::NotData => self.not_data.inc(),
        }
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

/// One remote site: paths, endpoints, scheduler stub, and drop counters.
pub struct SiteLoop {
    name: String,
    paths: Vec<LivePath>,
    started: Vec<bool>,
    endpoints: Vec<Box<dyn SiteEndpoint>>,
    pending: Vec<Vec<u8>>,
    metrics: SiteMetrics,
    stub: SchedulerStub,
}

impl SiteLoop {
    /// Bind paths and endpoints. `name` is the config site name.
    pub fn new(
        registry: &Registry,
        name: impl Into<String>,
        paths: Vec<LivePath>,
        endpoints: Vec<Box<dyn SiteEndpoint>>,
    ) -> Result<Self, String> {
        let name = name.into();
        if name.is_empty() {
            return Err("site: empty name".to_string());
        }
        let started = vec![false; paths.len()];
        let metrics = SiteMetrics::register(registry, &name)?;
        Ok(Self {
            name,
            paths,
            started,
            endpoints,
            pending: Vec::new(),
            metrics,
            stub: SchedulerStub,
        })
    }

    /// Config site name. Metric label `site`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Live paths in config order.
    pub fn paths(&self) -> &[LivePath] {
        &self.paths
    }

    /// Live paths, mutably.
    pub fn paths_mut(&mut self) -> &mut [LivePath] {
        &mut self.paths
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
        Ok(PathIo {
            path: index,
            datagrams: io.send,
        })
    }

    /// Read endpoints and send on the stub-selected path.
    pub fn pump_endpoints(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
    ) -> Result<Vec<PathIo>, PathError> {
        let mut queued = std::mem::take(&mut self.pending);
        for endpoint in &mut self.endpoints {
            while let Some(packet) = endpoint.read_packet() {
                queued.push(packet);
            }
        }
        let mut by_path: Vec<Vec<Vec<u8>>> = vec![Vec::new(); self.paths.len()];
        for packet in queued {
            match self.route() {
                RouteDecision::Drop(reason) => self.metrics.drop(reason),
                RouteDecision::Send { path } => {
                    match self.paths[path].send_data(registry, clock, &packet) {
                        Ok(bytes) => {
                            self.metrics.routed.inc();
                            by_path[path].push(bytes);
                        }
                        Err(PathError::Saturated) => self.pending.push(packet),
                        Err(_) => self.metrics.drop(DropReason::Send),
                    }
                }
            }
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

    /// Scheduler stub over current path states.
    pub fn route(&self) -> RouteDecision {
        let up: Vec<bool> = self
            .paths
            .iter()
            .map(|path| path.state() == PathState::Up)
            .collect();
        self.stub.pick(&up)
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
        Ok(out)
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
