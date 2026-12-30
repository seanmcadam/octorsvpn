// SPDX-License-Identifier: GPL-2.0-only

//! Version handshake state machine. Spec §7 and §8.2.
//!
//! The machine is synchronous: [`Handshake::step`] takes a state and an
//! event and returns the next state plus actions. Tests drive it with
//! [`crate::FakeClock`]. Hello and HelloAck are control frames; this
//! milestone does not implement an in-flight limiter.

use std::time::Duration;

use octorsvpn_compat::{
    DenyRow, Identity, LOCAL_FEATURES, LOCAL_RELEASE, Table, Verdict, adopt, decide,
    embedded_table, local_decides, strip_software_version,
};
use octorsvpn_metrics::{Counter, Gauge, Labels, Registry};
use octorsvpn_wire::{
    Close, Frame, FrameType, HEADER_LEN, Header, Hello, HelloAck, Payload, ProtocolRelease,
    WIRE_VERSION,
};

use crate::clock::Clock;
use crate::path::{Agreed, Path, PathState};

/// Hello timeout default. Spec §8.2.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(1);
/// Hello retries after the first send. Spec §8.2.
pub const HELLO_RETRIES: u32 = 5;
/// Connect backoff start. Spec §8.1.
pub const CONNECT_BACKOFF_START: Duration = Duration::from_secs(1);
/// Connect backoff cap. Spec §8.1.
pub const CONNECT_BACKOFF_CAP: Duration = Duration::from_secs(30);

/// Catalog: Hello timeout.
pub const CODE_E7004: &str = "OVPN-E7004";
/// Catalog: data received before Hello.
pub const CODE_W3003: &str = "OVPN-W3003";

/// Handshake progress. Distinct from spec §8.1 [`PathState`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandshakeState {
    /// Not started.
    Idle,
    /// Hello sent. Waiting for the peer Hello. A HelloAck that arrives
    /// first is held until that Hello arrives.
    AwaitHello,
    /// Peer Hello received and HelloAck sent. Waiting for the peer HelloAck.
    AwaitHelloAck,
    /// Handshake accepted. Path is Up.
    Accepted,
    /// Handshake refused.
    Rejected,
    /// Hello retries exhausted (`OVPN-E7004`). Path is Down.
    TimedOut,
}

/// Input to [`Handshake::step`].
#[derive(Clone, Debug)]
pub enum HandshakeEvent {
    /// Underlay is connected. Send Hello.
    Start,
    /// Hello timeout elapsed.
    Timeout,
    /// Path reconnect. Clears the attempt, peer, pending verdict, and
    /// held HelloAck.
    Reconnect,
    /// One decoded frame from the path.
    Frame(Box<Frame>),
}

/// Output of [`Handshake::step`].
#[derive(Clone, Debug)]
pub enum HandshakeAction {
    /// Encode and send this frame. Hello and HelloAck do not take an
    /// in-flight limiter slot (M9).
    Send(Box<Frame>),
    /// Deliver a frame after the handshake accepted.
    Deliver(Box<Frame>),
    /// Non-Hello frame dropped before accept (`OVPN-W3003`).
    DropBeforeHello { frame_type: u8 },
    /// Peer HelloAck arrived before the peer Hello and is held.
    HoldHelloAck,
    /// Held HelloAck cleared because the handshake attempt ended.
    ClearHeldHelloAck,
    /// Handshake accepted.
    Accepted { agreed: Agreed },
    /// Handshake refused.
    Rejected { code: &'static str, reason: String },
    /// Log both identities and the verdict. Spec §7.4.
    LogVerdict {
        local: Box<Identity>,
        peer: Box<Identity>,
        verdict: Box<Verdict>,
    },
}

/// Local Hello identity and timer settings.
#[derive(Clone, Debug)]
pub struct HandshakeConfig {
    pub site_id: u32,
    pub node_id: [u8; 16],
    pub nonce: u64,
    pub session: u32,
    pub path_id: u16,
    pub implementation_id: String,
    pub software_version: String,
    pub protocol: ProtocolRelease,
    pub features: u64,
    pub wire_version: u8,
    pub min_wire_version: u8,
    pub deny: Vec<DenyRow>,
    pub hello_timeout: Duration,
    pub hello_retries: u32,
}

impl HandshakeConfig {
    /// Config with pin defaults. `site_id` is the top-level config
    /// `site_id` sent in Hello offset 12 and HelloAck offset 20.
    /// `software_version` is stripped of `+`.
    pub fn new(
        site_id: u32,
        node_id: [u8; 16],
        nonce: u64,
        session: u32,
        path_id: u16,
        software_version: impl Into<String>,
    ) -> Result<Self, String> {
        if site_id == 0 {
            return Err("handshake: site id 0 is reserved".to_string());
        }
        if node_id == [0u8; 16] {
            return Err("handshake: Node ID all-zero is invalid".to_string());
        }
        if session == 0 {
            return Err("handshake: Session 0 is malformed".to_string());
        }
        let software_version = strip_software_version(&software_version.into());
        if software_version.is_empty() || software_version.len() > 64 {
            return Err("handshake: software version length".to_string());
        }
        Ok(Self {
            site_id,
            node_id,
            nonce,
            session,
            path_id,
            implementation_id: "octorsvpn".to_string(),
            software_version,
            protocol: LOCAL_RELEASE,
            features: LOCAL_FEATURES,
            wire_version: WIRE_VERSION,
            min_wire_version: WIRE_VERSION,
            deny: Vec::new(),
            hello_timeout: HELLO_TIMEOUT,
            hello_retries: HELLO_RETRIES,
        })
    }

    fn identity(&self) -> Identity {
        Identity {
            wire_version: self.wire_version,
            min_wire_version: self.min_wire_version,
            protocol: self.protocol,
            site_id: self.site_id,
            features: self.features,
            node_id: self.node_id,
            nonce: self.nonce,
            implementation_id: self.implementation_id.clone(),
            software_version: self.software_version.clone(),
        }
    }
}

/// Synchronous handshake machine.
#[derive(Clone, Debug)]
pub struct Handshake {
    state: HandshakeState,
    local: Identity,
    session: u32,
    path_id: u16,
    table: Table,
    deny: Vec<DenyRow>,
    timeout: Duration,
    retries: u32,
    attempts: u32,
    deadline_us: Option<u64>,
    peer: Option<Identity>,
    /// One early HelloAck slot for the current handshake attempt.
    held_ack: Option<HelloAck>,
    pending: Option<Verdict>,
    decides: bool,
    acked: bool,
    agreed: Option<Agreed>,
}

impl Handshake {
    /// Machine in [`HandshakeState::Idle`].
    pub fn new(config: HandshakeConfig, table: Table) -> Self {
        Self {
            state: HandshakeState::Idle,
            local: config.identity(),
            session: config.session,
            path_id: config.path_id,
            table,
            deny: config.deny,
            timeout: config.hello_timeout,
            retries: config.hello_retries,
            attempts: 0,
            deadline_us: None,
            peer: None,
            held_ack: None,
            pending: None,
            decides: false,
            acked: false,
            agreed: None,
        }
    }

    /// Load the embedded table.
    pub fn with_embedded_table(config: HandshakeConfig) -> Result<Self, String> {
        Ok(Self::new(config, embedded_table()?))
    }

    /// Current handshake state.
    pub fn state(&self) -> HandshakeState {
        self.state
    }

    /// Local identity.
    pub fn local(&self) -> &Identity {
        &self.local
    }

    /// Peer identity after Hello.
    pub fn peer(&self) -> Option<&Identity> {
        self.peer.as_ref()
    }

    /// Agreed release and features after accept.
    pub fn agreed(&self) -> Option<Agreed> {
        self.agreed
    }

    /// Hello timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Deadline in clock microseconds, if a Hello is outstanding.
    pub fn deadline_us(&self) -> Option<u64> {
        self.deadline_us
    }

    /// True when `now_us` is at or past the Hello deadline.
    pub fn timed_out(&self, now_us: u64) -> bool {
        matches!(
            self.state,
            HandshakeState::AwaitHello | HandshakeState::AwaitHelloAck
        ) && self.deadline_us.is_some_and(|deadline| now_us >= deadline)
    }

    /// True when an early HelloAck is held for this attempt.
    pub fn has_held_helloack(&self) -> bool {
        self.held_ack.is_some()
    }

    /// Apply one event. Spec §8.2.
    pub fn step(&mut self, event: HandshakeEvent, now_us: u64) -> Vec<HandshakeAction> {
        match event {
            HandshakeEvent::Start => self.on_start(now_us),
            HandshakeEvent::Timeout => self.on_timeout(now_us),
            HandshakeEvent::Reconnect => self.on_reconnect(),
            HandshakeEvent::Frame(frame) => self.on_frame(*frame, now_us),
        }
    }

    fn on_start(&mut self, now_us: u64) -> Vec<HandshakeAction> {
        if self.state != HandshakeState::Idle && self.state != HandshakeState::TimedOut {
            return Vec::new();
        }
        self.state = HandshakeState::AwaitHello;
        self.attempts = 0;
        self.peer = None;
        self.held_ack = None;
        self.pending = None;
        self.acked = false;
        self.agreed = None;
        self.arm_deadline(now_us);
        vec![HandshakeAction::Send(Box::new(self.hello_frame(now_us)))]
    }

    fn on_timeout(&mut self, now_us: u64) -> Vec<HandshakeAction> {
        if !matches!(
            self.state,
            HandshakeState::AwaitHello | HandshakeState::AwaitHelloAck
        ) {
            return Vec::new();
        }
        self.attempts += 1;
        let mut actions = Vec::new();
        if self.attempts > self.retries {
            self.state = HandshakeState::TimedOut;
            self.deadline_us = None;
            actions.extend(self.clear_attempt());
            actions.push(HandshakeAction::Rejected {
                code: CODE_E7004,
                reason: "hello timeout".to_string(),
            });
            return actions;
        }
        // Retry keeps the held HelloAck: the Hello nonce is fixed for
        // this handshake instance, so the held ack still matches.
        self.arm_deadline(now_us);
        actions.push(HandshakeAction::Send(Box::new(self.hello_frame(now_us))));
        actions
    }

    fn on_reconnect(&mut self) -> Vec<HandshakeAction> {
        self.state = HandshakeState::Idle;
        self.deadline_us = None;
        self.attempts = 0;
        self.agreed = None;
        self.clear_attempt()
    }

    fn clear_attempt(&mut self) -> Vec<HandshakeAction> {
        self.peer = None;
        self.pending = None;
        self.acked = false;
        self.decides = false;
        if self.held_ack.take().is_some() {
            vec![HandshakeAction::ClearHeldHelloAck]
        } else {
            Vec::new()
        }
    }

    fn on_frame(&mut self, frame: Frame, now_us: u64) -> Vec<HandshakeAction> {
        match self.state {
            HandshakeState::Accepted => vec![HandshakeAction::Deliver(Box::new(frame))],
            HandshakeState::Rejected | HandshakeState::TimedOut => Vec::new(),
            HandshakeState::Idle => {
                if is_graceful_close(&frame) {
                    vec![HandshakeAction::Deliver(Box::new(frame))]
                } else {
                    Vec::new()
                }
            }
            HandshakeState::AwaitHello | HandshakeState::AwaitHelloAck => {
                if is_graceful_close(&frame) {
                    // Spec §5.6 and §7.1: Close catalog 0 is not W3003.
                    return vec![HandshakeAction::Deliver(Box::new(frame))];
                }
                match frame.payload {
                    Payload::Hello(hello) => self.on_hello(hello, now_us),
                    Payload::HelloAck(ack) => self.on_ack(ack, now_us),
                    _ => vec![HandshakeAction::DropBeforeHello {
                        frame_type: frame.header.frame_type,
                    }],
                }
            }
        }
    }

    fn on_hello(&mut self, hello: Hello, now_us: u64) -> Vec<HandshakeAction> {
        let peer = Identity::from_hello(&hello);
        self.peer = Some(peer.clone());
        self.decides = local_decides(&self.local, &peer);
        let equal = self.local.protocol == peer.protocol;
        let mut actions = Vec::new();

        if self.decides || equal {
            let verdict = decide(&self.local, &peer, &self.table, &self.deny);
            if self.decides || !verdict.accept {
                actions.push(HandshakeAction::Send(Box::new(
                    self.helloack_frame(&verdict, peer.nonce, now_us),
                )));
                actions.push(HandshakeAction::LogVerdict {
                    local: Box::new(self.local.clone()),
                    peer: Box::new(peer.clone()),
                    verdict: Box::new(verdict.clone()),
                });
                if !verdict.accept {
                    self.state = HandshakeState::Rejected;
                    self.deadline_us = None;
                    actions.push(HandshakeAction::Rejected {
                        code: reject_code(verdict.code, verdict.number),
                        reason: verdict.reason,
                    });
                    return actions;
                }
                self.pending = Some(verdict);
                self.state = HandshakeState::AwaitHelloAck;
                actions.extend(self.replay_held(now_us));
                if self.acked
                    && let Some(pending) = self.pending.clone()
                {
                    actions.extend(self.finish_accept(pending));
                }
                return actions;
            }
        }

        let defer = Verdict::defer();
        actions.push(HandshakeAction::Send(Box::new(
            self.helloack_frame(&defer, peer.nonce, now_us),
        )));
        self.state = HandshakeState::AwaitHelloAck;
        actions.extend(self.replay_held(now_us));
        actions
    }

    fn on_ack(&mut self, ack: HelloAck, now_us: u64) -> Vec<HandshakeAction> {
        if self.peer.is_none() {
            // Spec §8.2: hold at most one HelloAck; a later one replaces it.
            self.held_ack = Some(ack);
            return vec![HandshakeAction::HoldHelloAck];
        }
        if ack.nonce != self.local.nonce {
            return Vec::new();
        }
        if ack.reject() {
            let verdict = adopt(&self.local, &ack);
            self.state = HandshakeState::Rejected;
            self.deadline_us = None;
            let mut actions = Vec::new();
            if let Some(peer) = self.peer.clone() {
                actions.push(HandshakeAction::LogVerdict {
                    local: Box::new(self.local.clone()),
                    peer: Box::new(peer),
                    verdict: Box::new(verdict.clone()),
                });
            }
            actions.push(HandshakeAction::Rejected {
                code: reject_code(verdict.code, ack.reject_code),
                reason: verdict.reason,
            });
            return actions;
        }
        self.acked = true;
        if ack.defer() {
            if let Some(pending) = self.pending.clone() {
                return self.finish_accept(pending);
            }
            return Vec::new();
        }
        if ack.verdict_present() {
            let verdict = adopt(&self.local, &ack);
            if !verdict.accept {
                self.state = HandshakeState::Rejected;
                self.deadline_us = None;
                return vec![HandshakeAction::Rejected {
                    code: reject_code(verdict.code, ack.reject_code),
                    reason: verdict.reason,
                }];
            }
            if self.decides {
                // Full tie: both compute. Accept only if neither end rejects
                // and the agreed fields match. A reject keeps the sender's code.
                if let Some(pending) = self.pending.clone() {
                    if !pending.accept {
                        self.state = HandshakeState::Rejected;
                        self.deadline_us = None;
                        return vec![HandshakeAction::Rejected {
                            code: reject_code(pending.code, pending.number),
                            reason: pending.reason,
                        }];
                    }
                    if pending.agreed != verdict.agreed
                        || pending.agreed_features != verdict.agreed_features
                    {
                        self.state = HandshakeState::Rejected;
                        self.deadline_us = None;
                        let code = verdict
                            .code
                            .or(pending.code)
                            .expect("mismatched verdict carries a reject code");
                        return vec![HandshakeAction::Rejected {
                            code,
                            reason: if verdict.reason.is_empty() {
                                pending.reason
                            } else {
                                verdict.reason
                            },
                        }];
                    }
                    return self.finish_accept(verdict);
                }
            }
            return self.finish_accept(verdict);
        }
        let _ = now_us;
        Vec::new()
    }

    fn replay_held(&mut self, now_us: u64) -> Vec<HandshakeAction> {
        if let Some(ack) = self.held_ack.take() {
            self.on_ack(ack, now_us)
        } else {
            Vec::new()
        }
    }

    fn finish_accept(&mut self, verdict: Verdict) -> Vec<HandshakeAction> {
        let agreed = Agreed {
            protocol_major: verdict.agreed.major,
            protocol_minor: verdict.agreed.minor,
            protocol_patch: verdict.agreed.patch,
            features: verdict.agreed_features,
        };
        self.agreed = Some(agreed);
        self.state = HandshakeState::Accepted;
        self.deadline_us = None;
        let mut actions = Vec::new();
        if let Some(peer) = self.peer.clone()
            && self.pending.is_some()
        {
            actions.push(HandshakeAction::LogVerdict {
                local: Box::new(self.local.clone()),
                peer: Box::new(peer),
                verdict: Box::new(verdict),
            });
        }
        actions.push(HandshakeAction::Accepted { agreed });
        actions
    }

    fn arm_deadline(&mut self, now_us: u64) {
        let timeout_us = u64::try_from(self.timeout.as_micros()).unwrap_or(u64::MAX);
        self.deadline_us = Some(now_us.saturating_add(timeout_us));
    }

    fn hello_frame(&self, now_us: u64) -> Frame {
        Frame {
            header: Header {
                version: self.local.wire_version,
                frame_type: FrameType::Hello.code(),
                flags: 0,
                path_id: self.path_id,
                header_len: HEADER_LEN,
                packet_id: 0,
                timestamp_us: now_us,
                session: self.session,
                payload_len: 0,
                auth_ext: 0,
            },
            extensions: Vec::new(),
            extension_bytes: Vec::new(),
            payload: Payload::Hello(Hello {
                wire_version: self.local.wire_version,
                min_wire_version: self.local.min_wire_version,
                flags: 0,
                reserved: 0,
                protocol: self.local.protocol,
                site_id: self.local.site_id,
                features: self.local.features,
                node_id: self.local.node_id,
                nonce: self.local.nonce,
                implementation_id: self.local.implementation_id.clone(),
                software_version: self.local.software_version.clone(),
            }),
            reserved_payload_nonzero: false,
            reserved_fields: Vec::new(),
        }
    }

    fn helloack_frame(&self, verdict: &Verdict, nonce: u64, now_us: u64) -> Frame {
        let mut flags = 0u8;
        let mut agreed = ProtocolRelease {
            major: 0,
            minor: 0,
            patch: 0,
        };
        let mut agreed_features = 0u64;
        let mut reject_code = 0u16;
        let mut reason = String::new();
        if verdict.defer {
            flags |= 0x04;
        } else if verdict.accept {
            flags |= 0x02;
            agreed = verdict.agreed;
            agreed_features = verdict.agreed_features;
        } else {
            flags |= 0x03;
            reject_code = verdict.number;
            reason = verdict.reason.clone();
        }
        Frame {
            header: Header {
                version: self.local.wire_version,
                frame_type: FrameType::HelloAck.code(),
                flags: 0,
                path_id: self.path_id,
                header_len: HEADER_LEN,
                packet_id: 0,
                timestamp_us: now_us,
                session: self.session,
                payload_len: 0,
                auth_ext: 0,
            },
            extensions: Vec::new(),
            extension_bytes: Vec::new(),
            payload: Payload::HelloAck(HelloAck {
                wire_version: self.local.wire_version,
                min_wire_version: self.local.min_wire_version,
                flags,
                protocol: self.local.protocol,
                agreed,
                reject_code,
                site_id: self.local.site_id,
                features: self.local.features,
                agreed_features,
                node_id: self.local.node_id,
                nonce,
                implementation_id: self.local.implementation_id.clone(),
                software_version: self.local.software_version.clone(),
                reason,
            }),
            reserved_payload_nonzero: false,
            reserved_fields: Vec::new(),
        }
    }
}

/// Path plus handshake gate and M8 metrics.
pub struct HandshakePath {
    path: Path,
    handshake: Handshake,
    clock_timeouts: Counter,
    hello_sent: Counter,
    hello_received: Counter,
    hello_accepted: Counter,
    data_before: Counter,
    peer_info: Option<Gauge>,
}

impl HandshakePath {
    /// Bind a path to a handshake and register M8 series.
    pub fn new(registry: &Registry, path: Path, handshake: Handshake) -> Result<Self, String> {
        let name = path.name().to_string();
        let labels = path_label(&name);
        Ok(Self {
            hello_sent: registry.counter("hello_sent_total", labels.clone())?,
            hello_received: registry.counter("hello_received_total", labels.clone())?,
            hello_accepted: registry.counter("hello_accepted_total", labels.clone())?,
            clock_timeouts: registry.counter("hello_timeouts_total", labels.clone())?,
            data_before: registry.counter("path_data_before_hello_total", labels)?,
            peer_info: None,
            path,
            handshake,
        })
    }

    /// Inner path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Inner path, mutably.
    pub fn path_mut(&mut self) -> &mut Path {
        &mut self.path
    }

    /// Reset the handshake after Down so the path can Hello again.
    pub fn reconnect(&mut self) -> Vec<HandshakeAction> {
        self.path.clear_agreed();
        self.path.set_state(PathState::Connecting);
        self.handshake.step(HandshakeEvent::Reconnect, 0)
    }

    /// Handshake machine.
    pub fn handshake(&self) -> &Handshake {
        &self.handshake
    }

    /// Start the handshake. Path moves Connecting → Hello.
    pub fn start(&mut self, clock: &dyn Clock) -> Vec<HandshakeAction> {
        self.path.set_state(PathState::Hello);
        let actions = self.handshake.step(HandshakeEvent::Start, clock.now_us());
        self.note_sends(&actions);
        actions
    }

    /// Apply a Hello timeout if the clock has reached the deadline.
    pub fn poll_timeout(&mut self, registry: &Registry, clock: &dyn Clock) -> Vec<HandshakeAction> {
        if !self.handshake.timed_out(clock.now_us()) {
            return Vec::new();
        }
        self.clock_timeouts.inc();
        let actions = self.handshake.step(HandshakeEvent::Timeout, clock.now_us());
        self.apply_terminal(registry, &actions);
        self.note_sends(&actions);
        actions
    }

    /// Decode one datagram and run the handshake gate.
    pub fn on_datagram(
        &mut self,
        registry: &Registry,
        clock: &dyn Clock,
        datagram: &[u8],
    ) -> Result<Vec<HandshakeAction>, crate::path::PathError> {
        let frame = self.path.decode_datagram(registry, datagram)?;
        if matches!(frame.payload, Payload::Hello(_)) {
            self.hello_received.inc();
        }
        let actions = self
            .handshake
            .step(HandshakeEvent::Frame(Box::new(frame)), clock.now_us());
        for action in &actions {
            if matches!(action, HandshakeAction::DropBeforeHello { .. }) {
                self.data_before.inc();
            }
        }
        self.apply_terminal(registry, &actions);
        self.note_sends(&actions);
        Ok(actions)
    }

    /// Encode a frame for send. After accept, refuse a type whose feature
    /// bit is outside the agreed set. Hello and HelloAck always pass.
    pub fn encode_send(&mut self, frame: &Frame) -> Result<Vec<u8>, crate::path::PathError> {
        if self.handshake.state() == HandshakeState::Accepted
            && let Some(agreed) = self.handshake.agreed()
            && let Some(bit) = required_feature(frame.header.frame_type)
            && agreed.features & (1u64 << bit) == 0
        {
            return Err(crate::path::PathError::Encode("feature_not_agreed"));
        }
        if self.handshake.state() != HandshakeState::Accepted
            && !matches!(
                FrameType::from_code(frame.header.frame_type),
                Some(FrameType::Hello | FrameType::HelloAck)
            )
        {
            return Err(crate::path::PathError::Encode("handshake_incomplete"));
        }
        self.path.encode_frame(frame)
    }

    fn note_sends(&self, actions: &[HandshakeAction]) {
        for action in actions {
            if let HandshakeAction::Send(frame) = action
                && frame.header.frame_type == FrameType::Hello.code()
            {
                self.hello_sent.inc();
            }
        }
    }

    fn apply_terminal(&mut self, registry: &Registry, actions: &[HandshakeAction]) {
        for action in actions {
            match action {
                HandshakeAction::Accepted { agreed } => {
                    self.hello_accepted.inc();
                    self.path.set_agreed(*agreed);
                    self.path.set_state(PathState::Up);
                    if let Some(peer) = self.handshake.peer() {
                        let mut labels = Labels::new();
                        labels.insert("path".to_string(), self.path.name().to_string());
                        labels.insert("version".to_string(), peer.software_version.clone());
                        labels.insert("wire".to_string(), peer.wire_version.to_string());
                        if let Ok(gauge) = registry.gauge("path_peer_info", labels) {
                            gauge.set(1.0);
                            self.peer_info = Some(gauge);
                        }
                    }
                }
                HandshakeAction::Rejected { code, .. } => {
                    self.path.set_state(PathState::Down);
                    let mut labels = Labels::new();
                    labels.insert("reason".to_string(), (*code).to_string());
                    if let Ok(counter) = registry.counter("hello_rejected_total", labels) {
                        counter.inc();
                    }
                }
                HandshakeAction::Deliver(frame) if is_graceful_close(frame) => {
                    self.path.set_state(PathState::Down);
                }
                _ => {}
            }
        }
    }
}

fn is_graceful_close(frame: &Frame) -> bool {
    matches!(frame.payload, Payload::Close(Close { catalog: 0, .. }))
}

fn reject_code(code: Option<&'static str>, number: u16) -> &'static str {
    if let Some(code) = code {
        return code;
    }
    match number {
        7001 => "OVPN-E7001",
        7002 => "OVPN-E7002",
        7003 => "OVPN-E7003",
        7004 => "OVPN-E7004",
        7005 => "OVPN-E7005",
        7006 => "OVPN-E7006",
        7007 => "OVPN-E7007",
        7008 => "OVPN-E7008",
        _ => "OVPN-E7001",
    }
}

fn path_label(name: &str) -> Labels {
    let mut labels = Labels::new();
    labels.insert("path".to_string(), name.to_string());
    labels
}

fn required_feature(frame_type: u8) -> Option<u8> {
    match FrameType::from_code(frame_type) {
        Some(FrameType::Fragment) => Some(8),
        Some(FrameType::LoopProbe | FrameType::LoopReply) => Some(9),
        Some(FrameType::RouteAdv) => Some(10),
        Some(FrameType::AuthHandshake) => Some(11),
        _ => None,
    }
}

/// Next connect backoff: start at 1 s and double to 30 s.
pub fn next_backoff(current: Duration) -> Duration {
    let doubled = current.saturating_mul(2);
    if doubled > CONNECT_BACKOFF_CAP {
        CONNECT_BACKOFF_CAP
    } else if current < CONNECT_BACKOFF_START {
        CONNECT_BACKOFF_START
    } else {
        doubled
    }
}
