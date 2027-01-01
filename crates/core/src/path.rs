// SPDX-License-Identifier: GPL-2.0-only

//! Single path: Path ID, session, encode, decode, and M7 metrics.
//!
//! The crate has no sockets. A caller supplies datagram bytes from the
//! underlay after the plain protector opens them. Handshake lives in
//! [`crate::handshake`]. Ping, stats, and the limiter live in
//! [`crate::liveness`]. A raw `Path` encodes and decodes frames and
//! does not ping. MTU probe lives in [`crate::mtu`] and [`crate::liveness`].

use std::time::Duration;

use octorsvpn_metrics::{Counter, Gauge, Labels, Registry};
use octorsvpn_wire::{DecodeError, Frame, decode, encode};

use crate::testkit::Family;

/// Spec §8.1 path states.
///
/// Spec §8.1 path states. `path_state` encodes Down=0, Connecting=1,
/// Hello=2, Up=3, Closing=4. Probing is an MTU-search phase that reports
/// `path_state` 3 and is not selectable until the first probe search
/// completes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathState {
    Down,
    Connecting,
    Hello,
    Up,
    Probing,
    Closing,
}

impl PathState {
    /// Numeric `path_state` gauge value.
    pub fn as_metric(self) -> f64 {
        match self {
            Self::Down => 0.0,
            Self::Connecting => 1.0,
            Self::Hello => 2.0,
            Self::Up | Self::Probing => 3.0,
            Self::Closing => 4.0,
        }
    }
}

/// Underlay kind stored on the path. TCP waits for M17.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathUnderlay {
    Udp,
    Tcp,
}

/// Protocol release and feature bits after HelloAck. Filled in M8.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Agreed {
    pub protocol_major: u16,
    pub protocol_minor: u16,
    pub protocol_patch: u16,
    pub features: u64,
}

/// Confirmed underlay size in one direction. Probe results land in M16.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DirMtu {
    /// Confirmed underlay size in this direction.
    pub path_mtu: u16,
    /// `path_mtu` minus protector overhead, the 32-byte header, and extensions.
    pub payload_mtu: u16,
}

/// Why a path send or receive failed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PathError {
    /// Frame could not be encoded.
    Encode(&'static str),
    /// Datagram failed decode. The path stays up (spec §4).
    Decode(DecodeError),
    /// In-flight limiter is full. Catalog `OVPN-W4004`.
    Saturated,
    /// Path is Down or Closing.
    Closed,
    /// Handshake has not accepted yet.
    NotReady,
    /// Per-Session Data Packet ID space is exhausted.
    PacketIdExhausted,
}

impl PathError {
    /// True when this error is [`PathError::Saturated`].
    pub fn is_saturated(&self) -> bool {
        matches!(self, Self::Saturated)
    }
}

/// Local Path ID assignment. Config names the path; the wire carries this
/// `u16`. Path ID is sender-local and unique within a Session. The two
/// ends need not agree. A receiver identifies the path by the underlay
/// socket (OQ-21, closed in `v1.0.0-draft.8`).
#[derive(Clone, Debug)]
pub struct PathIds {
    next: u16,
}

impl PathIds {
    /// First assigned ID is 1.
    pub fn new() -> Self {
        Self { next: 1 }
    }

    /// Next local Path ID. Wraps after `u16::MAX` to 1.
    pub fn assign(&mut self) -> u16 {
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        if self.next == 0 {
            self.next = 1;
        }
        id
    }
}

impl Default for PathIds {
    fn default() -> Self {
        Self::new()
    }
}

/// One underlay connection. Metrics use `name` as the `path` label.
pub struct Path {
    id: u16,
    name: String,
    state: PathState,
    underlay: PathUnderlay,
    session: u32,
    peer_session: Option<u32>,
    agreed: Option<Agreed>,
    tx_mtu: DirMtu,
    rx_mtu: DirMtu,
    srtt: Duration,
    loss: f64,
    family: Family,
    next_packet_id: u64,
    tx_frames: u64,
    rx_frames: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    tx: Counter,
    rx: Counter,
    tx_bytes_metric: Counter,
    rx_bytes_metric: Counter,
    too_big: Counter,
    link_mtu: Gauge,
    link_mtu_value: u32,
}

impl Path {
    /// Create a UDP path and register M7 series.
    pub fn new(
        registry: &Registry,
        id: u16,
        name: impl Into<String>,
        session: u32,
        family: Family,
        link_mtu: u32,
    ) -> Result<Self, String> {
        if session == 0 {
            return Err("path: Session 0 is malformed".to_string());
        }
        let name = name.into();
        if name.is_empty() {
            return Err("path: empty name".to_string());
        }
        let labels = path_family_labels(&name, family);
        let tx = registry.counter("path_tx_frames_total", labels.clone())?;
        let rx = registry.counter("path_rx_frames_total", labels.clone())?;
        let tx_bytes_metric = registry.counter("path_tx_bytes_total", labels.clone())?;
        let rx_bytes_metric = registry.counter("path_rx_bytes_total", labels.clone())?;
        let too_big = registry.counter("underlay_msg_too_big_total", labels.clone())?;
        let link_mtu_gauge = registry.gauge("path_link_mtu_bytes", labels)?;
        link_mtu_gauge.set(f64::from(link_mtu));
        Ok(Self {
            id,
            name,
            state: PathState::Connecting,
            underlay: PathUnderlay::Udp,
            session,
            peer_session: None,
            agreed: None,
            tx_mtu: DirMtu::default(),
            rx_mtu: DirMtu::default(),
            srtt: Duration::ZERO,
            loss: 0.0,
            family,
            next_packet_id: 1,
            tx_frames: 0,
            rx_frames: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            tx,
            rx,
            tx_bytes_metric,
            rx_bytes_metric,
            too_big,
            link_mtu: link_mtu_gauge,
            link_mtu_value: link_mtu,
        })
    }

    /// Path ID written into frames.
    pub fn id(&self) -> u16 {
        self.id
    }

    /// Config path name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Current spec §8.1 state.
    pub fn state(&self) -> PathState {
        self.state
    }

    /// Underlay kind.
    pub fn underlay(&self) -> PathUnderlay {
        self.underlay
    }

    /// Local boot nonce.
    pub fn session(&self) -> u32 {
        self.session
    }

    /// Peer Session after the first decoded frame.
    pub fn peer_session(&self) -> Option<u32> {
        self.peer_session
    }

    /// Handshake verdict. `None` until the handshake accepts.
    pub fn agreed(&self) -> Option<Agreed> {
        self.agreed
    }

    /// Record the spec §8.1 state. Handshake and later milestones call this.
    pub fn set_state(&mut self, state: PathState) {
        self.state = state;
    }

    /// Record the agreed protocol release and features after HelloAck accept.
    pub fn set_agreed(&mut self, agreed: Agreed) {
        self.agreed = Some(agreed);
    }

    /// Clear the handshake verdict on reconnect.
    pub fn clear_agreed(&mut self) {
        self.agreed = None;
        self.peer_session = None;
    }

    /// Record the peer Session from a decoded frame.
    pub fn set_peer_session(&mut self, session: u32) {
        self.peer_session = Some(session);
    }

    /// Send-direction MTU. Probe fills this in M16.
    pub fn tx_mtu(&self) -> DirMtu {
        self.tx_mtu
    }

    /// Receive-direction MTU. Probe fills this in M16.
    pub fn rx_mtu(&self) -> DirMtu {
        self.rx_mtu
    }

    /// Smoothed RTT. Ping fills this in M9.
    pub fn srtt(&self) -> Duration {
        self.srtt
    }

    /// Loss ratio. Ping fills this in M9.
    pub fn loss(&self) -> f64 {
        self.loss
    }

    /// Record smoothed RTT from Ping/Pong.
    pub fn set_srtt(&mut self, srtt: Duration) {
        self.srtt = srtt;
    }

    /// Record the ping-loss EWMA.
    pub fn set_loss(&mut self, loss: f64) {
        self.loss = loss.clamp(0.0, 1.0);
    }

    /// Frames encoded on this path.
    pub fn tx_frames(&self) -> u64 {
        self.tx_frames
    }

    /// Frames decoded on this path.
    pub fn rx_frames(&self) -> u64 {
        self.rx_frames
    }

    /// Frame bytes encoded on this path.
    pub fn tx_bytes(&self) -> u64 {
        self.tx_bytes
    }

    /// Frame bytes decoded on this path.
    pub fn rx_bytes(&self) -> u64 {
        self.rx_bytes
    }

    /// Next Data Packet ID. Starts at 1.
    pub fn next_data_packet_id(&self) -> u64 {
        self.next_packet_id
    }

    /// Assign the next Data Packet ID. Never reused within a Session.
    /// After `u64::MAX` is assigned, further Data sends fail.
    pub fn assign_data_packet_id(&mut self) -> Result<u64, PathError> {
        if self.next_packet_id == 0 {
            return Err(PathError::PacketIdExhausted);
        }
        let id = self.next_packet_id;
        self.next_packet_id = if id == u64::MAX { 0 } else { id + 1 };
        Ok(id)
    }

    /// Test helper: set the next Data Packet ID.
    pub fn set_next_data_packet_id(&mut self, id: u64) {
        self.next_packet_id = id;
    }

    /// Underlay family.
    pub fn family(&self) -> Family {
        self.family
    }

    /// Local link MTU used by the search upper bound.
    pub fn link_mtu(&self) -> u32 {
        self.link_mtu_value
    }

    /// Record a new link MTU.
    pub fn set_link_mtu(&mut self, mtu: u32) {
        self.link_mtu_value = mtu;
        self.link_mtu.set(f64::from(mtu));
    }

    /// Record the underlay kind. TCP skips MTU probing in M17.
    pub fn set_underlay(&mut self, underlay: PathUnderlay) {
        self.underlay = underlay;
    }

    /// Record the confirmed send MTU.
    pub fn set_tx_mtu(&mut self, path_mtu: u16, payload_mtu: u16) {
        self.tx_mtu = DirMtu {
            path_mtu,
            payload_mtu,
        };
    }

    /// Record the confirmed receive MTU.
    pub fn set_rx_mtu(&mut self, path_mtu: u16, payload_mtu: u16) {
        self.rx_mtu = DirMtu {
            path_mtu,
            payload_mtu,
        };
    }

    /// Clear confirmed MTU values on reconnect.
    pub fn clear_mtu(&mut self) {
        self.tx_mtu = DirMtu::default();
        self.rx_mtu = DirMtu::default();
    }

    /// Count a send refused because the datagram exceeded the path or link MTU.
    pub fn note_too_big(&self) {
        self.too_big.inc();
    }

    /// Encode `frame` for the underlay. Session and Path ID are filled when
    /// the caller left them zero. Data Packet ID 0 takes the next
    /// per-Session counter value.
    pub fn encode_frame(&mut self, frame: &Frame) -> Result<Vec<u8>, PathError> {
        let mut prepared = frame.clone();
        if prepared.header.session == 0 {
            prepared.header.session = self.session;
        }
        if prepared.header.path_id == 0 {
            prepared.header.path_id = self.id;
        }
        if prepared.header.version == 0 {
            prepared.header.version = octorsvpn_wire::WIRE_VERSION;
        }
        if matches!(prepared.payload, octorsvpn_wire::Payload::Data(_)) {
            if prepared.header.packet_id == 0 {
                prepared.header.packet_id = self.assign_data_packet_id()?;
            }
            if prepared.header.packet_id == 0 {
                return Err(PathError::PacketIdExhausted);
            }
        }
        let bytes = encode(&prepared).map_err(|err| match err {
            octorsvpn_wire::EncodeError::Invalid { reason } => PathError::Encode(reason),
        })?;
        self.tx.inc();
        self.tx_frames = self.tx_frames.saturating_add(1);
        self.tx_bytes = self.tx_bytes.saturating_add(bytes.len() as u64);
        self.tx_bytes_metric.add(bytes.len() as u64);
        Ok(bytes)
    }

    /// Decode one opened datagram. Failures increment the live wire metrics
    /// and do not close the path.
    pub fn decode_datagram(
        &mut self,
        registry: &Registry,
        datagram: &[u8],
    ) -> Result<Frame, PathError> {
        match decode(datagram) {
            Ok(frame) => {
                for field in &frame.reserved_fields {
                    if let Ok(counter) =
                        registry.counter("wire_reserved_nonzero_total", field_label(field))
                    {
                        counter.inc();
                    }
                }
                if self.peer_session.is_none() {
                    self.peer_session = Some(frame.header.session);
                }
                self.rx.inc();
                self.rx_frames = self.rx_frames.saturating_add(1);
                self.rx_bytes = self.rx_bytes.saturating_add(datagram.len() as u64);
                self.rx_bytes_metric.add(datagram.len() as u64);
                Ok(frame)
            }
            Err(err) => {
                record_decode_error(registry, &err);
                Err(PathError::Decode(err))
            }
        }
    }

    /// Count a protector refusal as a decode error on this live path.
    pub fn note_protect_error(&self, registry: &Registry, reason: &'static str) {
        if let Ok(counter) = registry.counter("wire_decode_errors_total", reason_label(reason)) {
            counter.inc();
        }
    }
}

fn record_decode_error(registry: &Registry, err: &DecodeError) {
    if let Ok(counter) = registry.counter("wire_decode_errors_total", reason_label(err.reason())) {
        counter.inc();
    }
    if let DecodeError::UnknownType { frame_type } = err
        && let Ok(counter) = registry.counter("wire_unknown_type_total", type_label(*frame_type))
    {
        counter.inc();
    }
}

fn path_family_labels(name: &str, family: Family) -> Labels {
    let mut labels = Labels::new();
    labels.insert("path".to_string(), name.to_string());
    labels.insert("family".to_string(), family.as_str().to_string());
    labels
}

fn reason_label(reason: &str) -> Labels {
    let mut labels = Labels::new();
    labels.insert("reason".to_string(), reason.to_string());
    labels
}

fn type_label(frame_type: u8) -> Labels {
    let mut labels = Labels::new();
    labels.insert("type".to_string(), frame_type.to_string());
    labels
}

fn field_label(field: &str) -> Labels {
    let mut labels = Labels::new();
    labels.insert("field".to_string(), field.to_string());
    labels
}
