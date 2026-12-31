// SPDX-License-Identifier: GPL-2.0-only

//! M10 site loop on FakeClock and the memory path. Unit tests do not sleep.

use octorsvpn_core::{
    Clock, DropReason, FakeClock, Family, Handshake, HandshakeConfig, HandshakePath, LivePath,
    LivenessConfig, MemEnd, MemPathPair, MetricsAsserter, Path, PathState, RouteDecision,
    SchedulerStub, SiteEndpoint, SiteLoop,
};
use octorsvpn_metrics::Registry;
use octorsvpn_wire::{
    Frame, FrameType, HEADER_LEN, Header, MtuProbe, Payload, WIRE_VERSION, decode,
};
use std::collections::VecDeque;

fn registry() -> Registry {
    Registry::from_pinned_catalog().unwrap_or_else(|err| panic!("{err}"))
}

fn handshake(site: u32, node: u8, nonce: u64, session: u32, path_id: u16) -> HandshakeConfig {
    HandshakeConfig::new(site, [node; 16], nonce, session, path_id, "v0.8.0-dev")
        .unwrap_or_else(|err| panic!("{err}"))
}

fn live(
    registry: &Registry,
    name: &str,
    site: u32,
    node: u8,
    nonce: u64,
    session: u32,
    path_id: u16,
) -> LivePath {
    let path = Path::new(registry, path_id, name, session, Family::Ipv4, 1500).expect("path");
    let hs = Handshake::with_embedded_table(handshake(site, node, nonce, session, path.id()))
        .expect("hs");
    let hp = HandshakePath::new(registry, path, hs).expect("hp");
    LivePath::new(registry, hp, LivenessConfig::default()).expect("live")
}

struct Echo {
    pending: VecDeque<Vec<u8>>,
    refuse: bool,
}

impl Echo {
    fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            refuse: false,
        }
    }
}

impl SiteEndpoint for Echo {
    fn read_packet(&mut self) -> Option<Vec<u8>> {
        self.pending.pop_front()
    }

    fn write_packet(&mut self, packet: &[u8]) -> bool {
        if self.refuse {
            return false;
        }
        self.pending.push_back(packet.to_vec());
        true
    }
}

struct Source {
    packets: VecDeque<Vec<u8>>,
}

impl SiteEndpoint for Source {
    fn read_packet(&mut self) -> Option<Vec<u8>> {
        self.packets.pop_front()
    }

    fn write_packet(&mut self, _packet: &[u8]) -> bool {
        true
    }
}

struct Pair {
    a: SiteLoop,
    b: SiteLoop,
    a_end: MemEnd,
    b_end: MemEnd,
}

fn send_io(end: &MemEnd, ios: &[octorsvpn_core::PathIo]) {
    for io in ios {
        for datagram in &io.datagrams {
            end.send(datagram).expect("mem send");
        }
    }
}

fn pump(pair: &mut Pair, registry: &Registry, clock: &FakeClock) {
    for _ in 0..16 {
        let a_out = pair.a.poll(registry, clock).expect("poll a");
        send_io(&pair.a_end, &a_out);
        let b_out = pair.b.poll(registry, clock).expect("poll b");
        send_io(&pair.b_end, &b_out);
        let mut moved = false;
        for datagram in pair.a_end.recv_ready() {
            moved = true;
            let io = pair
                .a
                .on_datagram(registry, clock, 0, &datagram)
                .expect("a datagram");
            for bytes in io.datagrams {
                pair.a_end.send(&bytes).expect("a reply");
            }
        }
        for datagram in pair.b_end.recv_ready() {
            moved = true;
            let io = pair
                .b
                .on_datagram(registry, clock, 0, &datagram)
                .expect("b datagram");
            for bytes in io.datagrams {
                pair.b_end.send(&bytes).expect("b reply");
            }
        }
        if !moved && a_out.is_empty() && b_out.is_empty() {
            break;
        }
    }
}

fn open_pair(
    registry: &Registry,
    clock: FakeClock,
    a_eps: Vec<Box<dyn SiteEndpoint>>,
    b_eps: Vec<Box<dyn SiteEndpoint>>,
) -> Pair {
    let (a_end, b_end) = MemPathPair::open();
    let a = SiteLoop::new(
        registry,
        "east",
        vec![live(registry, "wan-a", 100, 1, 10, 0x1111_1111, 1)],
        a_eps,
    )
    .expect("site a");
    let b = SiteLoop::new(
        registry,
        "west",
        vec![live(registry, "wan-b", 200, 2, 20, 0x2222_2222, 2)],
        b_eps,
    )
    .expect("site b");
    let _ = clock;
    Pair { a, b, a_end, b_end }
}

fn handshake_up(pair: &mut Pair, registry: &Registry, clock: &FakeClock) {
    let a = pair.a.start_all(clock).expect("start a");
    send_io(&pair.a_end, &a);
    let b = pair.b.start_all(clock).expect("start b");
    send_io(&pair.b_end, &b);
    pump(pair, registry, clock);
    assert_eq!(pair.a.paths()[0].state(), PathState::Up);
    assert_eq!(pair.b.paths()[0].state(), PathState::Up);
}

#[test]
fn drop_reason_labels_match_the_ruling() {
    assert_eq!(DropReason::NoPath.as_str(), "no_path");
    assert_eq!(DropReason::Send.as_str(), "send");
    assert_eq!(DropReason::Endpoint.as_str(), "endpoint");
    assert_eq!(DropReason::NotData.as_str(), "not_data");
    assert_eq!(DropReason::ALL.len(), 4);
}

#[test]
fn scheduler_stub_picks_first_up_path() {
    let stub = SchedulerStub;
    assert_eq!(stub.pick(&[]), RouteDecision::Drop(DropReason::NoPath));
    assert_eq!(
        stub.pick(&[false, false]),
        RouteDecision::Drop(DropReason::NoPath)
    );
    assert_eq!(
        stub.pick(&[false, true, true]),
        RouteDecision::Send { path: 1 }
    );
    assert_eq!(stub.pick(&[true, true]), RouteDecision::Send { path: 0 });
}

#[test]
fn empty_site_name_is_rejected() {
    let registry = registry();
    let err = match SiteLoop::new(&registry, "", Vec::new(), Vec::new()) {
        Ok(_) => panic!("empty name must fail"),
        Err(err) => err,
    };
    assert!(err.contains("empty name"), "{err}");
}

#[test]
fn no_paths_drops_endpoint_reads_as_no_path() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut source = Source {
        packets: VecDeque::from(vec![b"pkt".to_vec()]),
    };
    let _ = source.read_packet();
    source.packets.push_back(b"pkt".to_vec());
    let mut site =
        SiteLoop::new(&registry, "east", Vec::new(), vec![Box::new(source)]).expect("site");
    site.poll(&registry, &clock).expect("poll");
    MetricsAsserter::new(&registry).assert_eq(
        "site_drops_total",
        &[("site", "east"), ("reason", "no_path")],
        1.0,
    );
}

#[test]
fn all_paths_down_drops_as_no_path() {
    let registry = registry();
    let clock = FakeClock::new();
    let source = Source {
        packets: VecDeque::from(vec![b"pkt".to_vec()]),
    };
    let mut site = SiteLoop::new(
        &registry,
        "east",
        vec![live(&registry, "wan", 100, 1, 10, 0x1111_1111, 1)],
        vec![Box::new(source)],
    )
    .expect("site");
    assert_eq!(site.route(), RouteDecision::Drop(DropReason::NoPath));
    site.poll(&registry, &clock).expect("poll");
    MetricsAsserter::new(&registry).assert_eq(
        "site_drops_total",
        &[("site", "east"), ("reason", "no_path")],
        1.0,
    );
}

#[test]
fn memory_path_routes_echo_and_counts_routed() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut pair = open_pair(
        &registry,
        clock.clone(),
        vec![Box::new(Source {
            packets: VecDeque::from(vec![b"hello-site".to_vec()]),
        })],
        vec![Box::new(Echo::new())],
    );
    handshake_up(&mut pair, &registry, &clock);
    for _ in 0..8 {
        pump(&mut pair, &registry, &clock);
    }
    MetricsAsserter::new(&registry).assert_eq(
        "site_packets_routed_total",
        &[("site", "east")],
        1.0,
    );
    MetricsAsserter::new(&registry).assert_eq(
        "site_packets_routed_total",
        &[("site", "west")],
        1.0,
    );
}

#[test]
fn data_packet_id_starts_at_one() {
    let registry = registry();
    let clock = FakeClock::new();
    let (a_end, b_end) = MemPathPair::open();
    let mut a = SiteLoop::new(
        &registry,
        "east",
        vec![live(&registry, "wan-a", 100, 1, 10, 0x1111_1111, 1)],
        vec![Box::new(Source {
            packets: VecDeque::from(vec![b"one".to_vec(), b"two".to_vec()]),
        })],
    )
    .expect("a");
    let mut b = SiteLoop::new(
        &registry,
        "west",
        vec![live(&registry, "wan-b", 200, 2, 20, 0x2222_2222, 2)],
        vec![Box::new(Echo::new())],
    )
    .expect("b");
    send_io(&a_end, &a.start_all(&clock).expect("start a"));
    send_io(&b_end, &b.start_all(&clock).expect("start b"));
    let mut ids = Vec::new();
    for _ in 0..48 {
        send_io(&a_end, &a.poll(&registry, &clock).expect("poll a"));
        send_io(&b_end, &b.poll(&registry, &clock).expect("poll b"));
        for datagram in a_end.recv_ready() {
            let io = a.on_datagram(&registry, &clock, 0, &datagram).expect("a");
            send_io_bytes(&a_end, &io.datagrams);
        }
        for datagram in b_end.recv_ready() {
            if let Ok(frame) = decode(&datagram)
                && frame.header.frame_type == FrameType::Data.code()
            {
                ids.push(frame.header.packet_id);
            }
            let io = b.on_datagram(&registry, &clock, 0, &datagram).expect("b");
            send_io_bytes(&b_end, &io.datagrams);
        }
        if ids.len() >= 2 {
            break;
        }
    }
    assert_eq!(ids, vec![1, 2]);
}

fn send_io_bytes(end: &MemEnd, datagrams: &[Vec<u8>]) {
    for datagram in datagrams {
        end.send(datagram).expect("send");
    }
}

#[test]
fn endpoint_refuse_counts_endpoint_drop() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut echo = Echo::new();
    echo.refuse = true;
    let mut pair = open_pair(
        &registry,
        clock.clone(),
        vec![Box::new(Source {
            packets: VecDeque::from(vec![b"drop-me".to_vec()]),
        })],
        vec![Box::new(echo)],
    );
    handshake_up(&mut pair, &registry, &clock);
    for _ in 0..8 {
        pump(&mut pair, &registry, &clock);
    }
    MetricsAsserter::new(&registry).assert_eq(
        "site_drops_total",
        &[("site", "west"), ("reason", "endpoint")],
        1.0,
    );
}

#[test]
fn no_endpoint_counts_endpoint_drop() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut pair = open_pair(
        &registry,
        clock.clone(),
        vec![Box::new(Source {
            packets: VecDeque::from(vec![b"orphan".to_vec()]),
        })],
        Vec::new(),
    );
    handshake_up(&mut pair, &registry, &clock);
    for _ in 0..8 {
        pump(&mut pair, &registry, &clock);
    }
    MetricsAsserter::new(&registry).assert_eq(
        "site_drops_total",
        &[("site", "west"), ("reason", "endpoint")],
        1.0,
    );
}

#[test]
fn non_data_frame_counts_not_data() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut pair = open_pair(
        &registry,
        clock.clone(),
        vec![Box::new(Echo::new())],
        vec![Box::new(Echo::new())],
    );
    handshake_up(&mut pair, &registry, &clock);
    let probe = Frame {
        header: Header {
            version: WIRE_VERSION,
            frame_type: FrameType::MtuProbe.code(),
            flags: 0,
            path_id: 0,
            header_len: HEADER_LEN,
            packet_id: 0,
            timestamp_us: clock.now_us(),
            session: 0,
            payload_len: 0,
            auth_ext: 0,
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: Payload::MtuProbe(MtuProbe {
            sequence: 1,
            direction: 0,
            reserved: 0,
            probed_size: 1280,
            padding: Vec::new(),
        }),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    };
    let bytes = pair.b.paths_mut()[0]
        .handshake_path_mut()
        .path_mut()
        .encode_frame(&probe)
        .expect("encode probe");
    pair.b_end.send(&bytes).expect("send probe");
    pump(&mut pair, &registry, &clock);
    MetricsAsserter::new(&registry).assert_eq(
        "site_drops_total",
        &[("site", "east"), ("reason", "not_data")],
        1.0,
    );
}

#[test]
fn send_error_counts_send_drop() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut path = live(&registry, "wan", 100, 1, 10, 0x1111_1111, 1);
    path.handshake_path_mut()
        .path_mut()
        .set_next_data_packet_id(0);
    // Force Up so route picks the path, then exhaust Packet IDs.
    let clock2 = clock.clone();
    let mut site = SiteLoop::new(
        &registry,
        "east",
        vec![path],
        vec![Box::new(Source {
            packets: VecDeque::from(vec![b"x".to_vec()]),
        })],
    )
    .expect("site");
    site.paths_mut()[0]
        .handshake_path_mut()
        .path_mut()
        .set_state(PathState::Up);
    site.pump_endpoints(&registry, &clock2).expect("pump");
    MetricsAsserter::new(&registry).assert_eq(
        "site_drops_total",
        &[("site", "east"), ("reason", "send")],
        1.0,
    );
}

#[test]
fn close_during_handshake_emits_close() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut site = SiteLoop::new(
        &registry,
        "east",
        vec![live(&registry, "wan", 100, 1, 10, 0x1111_1111, 1)],
        Vec::new(),
    )
    .expect("site");
    let started = site.start_all(&clock).expect("start");
    assert!(!started[0].datagrams.is_empty());
    assert_eq!(site.paths()[0].state(), PathState::Hello);
    let closed = site.close(&registry, &clock).expect("close");
    assert_eq!(closed.len(), 1);
    let frame = decode(&closed[0].datagrams[0]).expect("decode close");
    assert_eq!(frame.header.frame_type, FrameType::Close.code());
    match frame.payload {
        Payload::Close(close) => assert_eq!(close.catalog, 0),
        other => panic!("{other:?}"),
    }
    assert_eq!(site.paths()[0].state(), PathState::Down);
}

#[test]
fn start_path_out_of_range_is_none() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut site = SiteLoop::new(&registry, "east", Vec::new(), Vec::new()).expect("site");
    assert_eq!(site.name(), "east");
    assert!(site.start_path(3, &clock).expect("start").is_none());
    assert!(!site.started(0));
    let io = site
        .on_datagram(&registry, &clock, 0, b"xx")
        .expect("missing path");
    assert!(io.datagrams.is_empty());
}

#[test]
fn saturated_send_is_retried() {
    let registry = registry();
    let clock = FakeClock::new();
    let (a_end, b_end) = MemPathPair::open();
    let path_a = {
        let path = Path::new(&registry, 1, "wan-a", 0x1111_1111, Family::Ipv4, 1500).expect("path");
        let hs = Handshake::with_embedded_table(handshake(100, 1, 10, 0x1111_1111, 1)).expect("hs");
        let hp = HandshakePath::new(&registry, path, hs).expect("hp");
        LivePath::new(&registry, hp, LivenessConfig::with_cap(3)).expect("live")
    };
    let path_b = live(&registry, "wan-b", 200, 2, 20, 0x2222_2222, 2);
    let mut a = SiteLoop::new(
        &registry,
        "east",
        vec![path_a],
        vec![Box::new(Source {
            packets: VecDeque::new(),
        })],
    )
    .expect("a");
    let mut b =
        SiteLoop::new(&registry, "west", vec![path_b], vec![Box::new(Echo::new())]).expect("b");
    send_io(&a_end, &a.start_all(&clock).expect("start a"));
    send_io(&b_end, &b.start_all(&clock).expect("start b"));
    for _ in 0..16 {
        send_io(&a_end, &a.poll(&registry, &clock).expect("poll a"));
        send_io(&b_end, &b.poll(&registry, &clock).expect("poll b"));
        for datagram in a_end.recv_ready() {
            let io = a.on_datagram(&registry, &clock, 0, &datagram).expect("a");
            send_io_bytes(&a_end, &io.datagrams);
        }
        for datagram in b_end.recv_ready() {
            let io = b.on_datagram(&registry, &clock, 0, &datagram).expect("b");
            send_io_bytes(&b_end, &io.datagrams);
        }
    }
    assert_eq!(a.paths()[0].state(), PathState::Up);
    // Hold every limiter slot with outstanding Pings. Do not deliver Pongs.
    while a.paths()[0].limiter().inflight() < 3 {
        let pings = a.paths_mut()[0].poll(&registry, &clock).expect("ping");
        send_io_bytes(&a_end, &pings);
        clock.advance(std::time::Duration::from_secs(1));
    }
    assert_eq!(a.paths()[0].limiter().inflight(), 3);
    let err = a.paths_mut()[0]
        .send_data(&registry, &clock, b"queued")
        .expect_err("saturated");
    assert!(err.is_saturated());
}

#[test]
fn saturated_site_send_keeps_the_packet() {
    let registry = registry();
    let clock = FakeClock::new();
    let (a_end, b_end) = MemPathPair::open();
    let path_a = {
        let path = Path::new(&registry, 1, "wan-a", 0x1111_1111, Family::Ipv4, 1500).expect("path");
        let hs = Handshake::with_embedded_table(handshake(100, 1, 10, 0x1111_1111, 1)).expect("hs");
        let hp = HandshakePath::new(&registry, path, hs).expect("hp");
        LivePath::new(&registry, hp, LivenessConfig::with_cap(3)).expect("live")
    };
    let mut a = SiteLoop::new(
        &registry,
        "east",
        vec![path_a],
        vec![Box::new(Source {
            packets: VecDeque::from(vec![b"queued".to_vec()]),
        })],
    )
    .expect("a");
    let mut b = SiteLoop::new(
        &registry,
        "west",
        vec![live(&registry, "wan-b", 200, 2, 20, 0x2222_2222, 2)],
        vec![Box::new(Echo::new())],
    )
    .expect("b");
    send_io(&a_end, &a.start_all(&clock).expect("start a"));
    send_io(&b_end, &b.start_all(&clock).expect("start b"));
    for _ in 0..16 {
        // Handshake only: do not poll site A after start so the source
        // packet stays queued until the limiter is full.
        for datagram in a_end.recv_ready() {
            let io = a.on_datagram(&registry, &clock, 0, &datagram).expect("a");
            send_io_bytes(&a_end, &io.datagrams);
        }
        for datagram in b_end.recv_ready() {
            let io = b.on_datagram(&registry, &clock, 0, &datagram).expect("b");
            send_io_bytes(&b_end, &io.datagrams);
        }
        send_io(&b_end, &b.poll(&registry, &clock).expect("poll b"));
    }
    assert_eq!(a.paths()[0].state(), PathState::Up);
    while a.paths()[0].limiter().inflight() < 3 {
        let pings = a.paths_mut()[0].poll(&registry, &clock).expect("ping");
        send_io_bytes(&a_end, &pings);
        clock.advance(std::time::Duration::from_secs(1));
    }
    a.pump_endpoints(&registry, &clock).expect("saturated pump");
    MetricsAsserter::new(&registry).assert_eq(
        "site_packets_routed_total",
        &[("site", "east")],
        0.0,
    );
    // Deliver Pongs so slots free, then the kept packet routes.
    for datagram in b_end.recv_ready() {
        let io = b.on_datagram(&registry, &clock, 0, &datagram).expect("b");
        send_io_bytes(&b_end, &io.datagrams);
    }
    for datagram in a_end.recv_ready() {
        let io = a.on_datagram(&registry, &clock, 0, &datagram).expect("a");
        send_io_bytes(&a_end, &io.datagrams);
    }
    a.pump_endpoints(&registry, &clock).expect("retry pump");
    MetricsAsserter::new(&registry).assert_eq(
        "site_packets_routed_total",
        &[("site", "east")],
        1.0,
    );
}

#[test]
fn finish_endpoints_uses_the_default_site_endpoint_hook() {
    let registry = registry();
    let mut site =
        SiteLoop::new(&registry, "east", Vec::new(), vec![Box::new(Echo::new())]).expect("site");
    site.finish_endpoints().expect("finish");
}

#[test]
fn site_accessors_and_out_of_range_datagram() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut site = SiteLoop::new(
        &registry,
        "east",
        vec![live(&registry, "wan", 100, 1, 10, 0x1111_1111, 1)],
        Vec::new(),
    )
    .expect("site");
    assert_eq!(site.name(), "east");
    assert_eq!(site.paths().len(), 1);
    assert!(!site.started(0));
    assert!(!site.started(9));
    assert!(site.start_path(9, &clock).expect("oob").is_none());
    let started = site.start_path(0, &clock).expect("start").expect("hello");
    assert!(!started.datagrams.is_empty());
    assert!(site.started(0));
    assert!(site.start_path(0, &clock).expect("again").is_none());
    let io = site
        .on_datagram(&registry, &clock, 9, b"nope")
        .expect("oob datagram");
    assert!(io.datagrams.is_empty());
    let _ = site.paths_mut();
}

#[test]
fn site_reconnects_after_ping_loss() {
    let registry = registry();
    let clock = FakeClock::new();
    let (a_end, b_end) = MemPathPair::open();
    let mut a = SiteLoop::new(
        &registry,
        "east",
        vec![live(&registry, "wan-a", 100, 1, 10, 0x1111_1111, 1)],
        vec![Box::new(Echo::new())],
    )
    .expect("a");
    let mut b = SiteLoop::new(
        &registry,
        "west",
        vec![live(&registry, "wan-b", 200, 2, 20, 0x2222_2222, 2)],
        vec![Box::new(Echo::new())],
    )
    .expect("b");
    send_io(&a_end, &a.start_all(&clock).expect("start a"));
    send_io(&b_end, &b.start_all(&clock).expect("start b"));
    for _ in 0..16 {
        for datagram in a_end.recv_ready() {
            let io = a.on_datagram(&registry, &clock, 0, &datagram).expect("a");
            send_io_bytes(&a_end, &io.datagrams);
        }
        for datagram in b_end.recv_ready() {
            let io = b.on_datagram(&registry, &clock, 0, &datagram).expect("b");
            send_io_bytes(&b_end, &io.datagrams);
        }
        send_io(&a_end, &a.poll(&registry, &clock).expect("poll a"));
        send_io(&b_end, &b.poll(&registry, &clock).expect("poll b"));
    }
    assert_eq!(a.paths()[0].state(), PathState::Up);
    for _ in 0..4 {
        let _ = a.poll(&registry, &clock).expect("ping");
        clock.advance(std::time::Duration::from_secs(1));
    }
    clock.advance(std::time::Duration::from_secs(3));
    let _ = a.poll(&registry, &clock).expect("down");
    assert_eq!(a.paths()[0].state(), PathState::Down);
    clock.advance(std::time::Duration::from_secs(1));
    let again = a.poll(&registry, &clock).expect("reconnect");
    assert!(!again.is_empty());
    assert!(a.started(0));
}
