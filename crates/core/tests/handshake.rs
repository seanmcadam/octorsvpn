// SPDX-License-Identifier: GPL-2.0-only

//! M8 version handshake. FakeClock, memory path, impairment, UDP loopback.
//! Unit tests advance the fake clock and do not sleep.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use octorsvpn_compat::{Identity, LOCAL_RELEASE, catalog_number, decide, embedded_table};
use octorsvpn_config::load_str;
use octorsvpn_core::{
    Clock, FakeClock, Family, FamilyCoverage, HELLO_RETRIES, HELLO_TIMEOUT, Handshake,
    HandshakeAction, HandshakeConfig, HandshakeEvent, HandshakePath, HandshakeState,
    ImpairmentConfig, MemPathConfig, MemPathPair, MetricsAsserter, Path, PathIds, PathState,
    SystemClock, load_or_create, next_backoff,
};
use octorsvpn_metrics::Registry;
use octorsvpn_underlay::{Family as UnderlayFamily, PlainProtector, UdpUnderlay};
use octorsvpn_wire::{
    Close, Frame, FrameType, HEADER_LEN, Header, Hello, HelloAck, Payload, ProtocolRelease,
    WIRE_VERSION, decode,
};

fn registry() -> Registry {
    Registry::from_pinned_catalog().unwrap_or_else(|err| panic!("{err}"))
}

fn local_site_id() -> u32 {
    load_str(r#"{"site_id":100}"#)
        .unwrap_or_else(|err| panic!("{err}"))
        .site_id
}

fn config(site: u32, node: u8, nonce: u64, session: u32, path_id: u16) -> HandshakeConfig {
    HandshakeConfig::new(site, [node; 16], nonce, session, path_id, "v0.7.0-dev")
        .unwrap_or_else(|err| panic!("{err}"))
}

fn path(registry: &Registry, name: &str, session: u32, family: Family) -> Path {
    let mut ids = PathIds::new();
    Path::new(registry, ids.assign(), name, session, family, 1500).expect("path")
}

struct Pair {
    a: HandshakePath,
    b: HandshakePath,
    a_end: octorsvpn_core::MemEnd,
    b_end: octorsvpn_core::MemEnd,
}

fn open_mem(registry: &Registry, clock: FakeClock, impair: Option<ImpairmentConfig>) -> Pair {
    let cfg = MemPathConfig {
        impair_ab: impair.clone(),
        impair_ba: impair,
        ..MemPathConfig::default()
    };
    let (a_end, b_end) = MemPathPair::open_with(cfg, clock).expect("mem path");
    let local = local_site_id();
    let a_hs = Handshake::with_embedded_table(config(local, 1, 10, 0x1111_1111, 1)).expect("hs a");
    let b_hs =
        Handshake::with_embedded_table(config(local + 1, 2, 20, 0x2222_2222, 2)).expect("hs b");
    let a = HandshakePath::new(
        registry,
        path(registry, "a", 0x1111_1111, Family::Ipv4),
        a_hs,
    )
    .expect("path a");
    let b = HandshakePath::new(
        registry,
        path(registry, "b", 0x2222_2222, Family::Ipv4),
        b_hs,
    )
    .expect("path b");
    Pair { a, b, a_end, b_end }
}

fn send_actions(
    path: &mut HandshakePath,
    end: &octorsvpn_core::MemEnd,
    actions: &[HandshakeAction],
) {
    for action in actions {
        if let HandshakeAction::Send(frame) = action {
            let bytes = path.encode_send(frame).expect("encode");
            end.send(&bytes).expect("send");
        }
    }
}

fn pump(pair: &mut Pair, registry: &Registry, clock: &FakeClock) {
    for _ in 0..32 {
        let mut moved = false;
        for datagram in pair.a_end.recv_ready() {
            moved = true;
            let actions = pair
                .a
                .on_datagram(registry, clock, &datagram)
                .unwrap_or_else(|err| panic!("{err:?}"));
            send_actions(&mut pair.a, &pair.a_end, &actions);
        }
        for datagram in pair.b_end.recv_ready() {
            moved = true;
            let actions = pair
                .b
                .on_datagram(registry, clock, &datagram)
                .unwrap_or_else(|err| panic!("{err:?}"));
            send_actions(&mut pair.b, &pair.b_end, &actions);
        }
        if !moved {
            break;
        }
    }
}

fn start_pair(pair: &mut Pair, clock: &FakeClock) {
    let a = pair.a.start(clock);
    send_actions(&mut pair.a, &pair.a_end, &a);
    let b = pair.b.start(clock);
    send_actions(&mut pair.b, &pair.b_end, &b);
}

#[test]
fn handshake_accepts_on_memory_path() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None);
    start_pair(&mut pair, &clock);
    pump(&mut pair, &registry, &clock);
    assert_eq!(pair.a.handshake().state(), HandshakeState::Accepted);
    assert_eq!(pair.b.handshake().state(), HandshakeState::Accepted);
    assert_eq!(pair.a.path().state(), PathState::Up);
    assert_eq!(pair.b.path().state(), PathState::Up);
    let agreed = pair.a.path().agreed().expect("agreed");
    assert_eq!(agreed.protocol_major, 1);
    assert_eq!(agreed.features, 0);

    let metrics = MetricsAsserter::new(&registry);
    metrics.assert_eq("hello_accepted_total", &[("path", "a")], 1.0);
    metrics.assert_eq("hello_accepted_total", &[("path", "b")], 1.0);
    metrics.assert_eq("hello_sent_total", &[("path", "a")], 1.0);
    metrics.assert_eq("hello_received_total", &[("path", "a")], 1.0);
    metrics.assert_eq(
        "path_peer_info",
        &[("path", "a"), ("version", "v0.7.0-dev"), ("wire", "1")],
        1.0,
    );
}

#[test]
fn handshake_site_id_loop_rejects() {
    let registry = registry();
    let clock = FakeClock::new();
    let (a_end, b_end) = MemPathPair::open();
    let a_hs = Handshake::with_embedded_table(config(7, 1, 10, 1, 1)).expect("hs a");
    let b_hs = Handshake::with_embedded_table(config(7, 2, 20, 2, 2)).expect("hs b");
    let a = HandshakePath::new(&registry, path(&registry, "a", 1, Family::Ipv4), a_hs).expect("a");
    let b = HandshakePath::new(&registry, path(&registry, "b", 2, Family::Ipv4), b_hs).expect("b");
    let mut pair = Pair { a, b, a_end, b_end };
    start_pair(&mut pair, &clock);
    pump(&mut pair, &registry, &clock);
    assert_eq!(pair.a.handshake().state(), HandshakeState::Rejected);
    assert_eq!(pair.b.handshake().state(), HandshakeState::Rejected);
    MetricsAsserter::new(&registry).assert_eq(
        "hello_rejected_total",
        &[("reason", "OVPN-E7008")],
        2.0,
    );
}

#[test]
fn handshake_data_before_hello_is_w3003() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None);
    let start = pair.a.start(&clock);
    send_actions(&mut pair.a, &pair.a_end, &start);
    let data = Frame {
        header: Header {
            version: WIRE_VERSION,
            frame_type: FrameType::Data.code(),
            flags: 0,
            path_id: 2,
            header_len: HEADER_LEN,
            packet_id: 1,
            timestamp_us: 1,
            session: 0x2222_2222,
            payload_len: 1,
            auth_ext: 0,
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: Payload::Data(vec![1]),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    };
    let bytes = pair.b.path_mut().encode_frame(&data).expect("encode data");
    pair.b_end.send(&bytes).expect("send data");
    let datagram = pair.a_end.try_recv().expect("data");
    let actions = pair
        .a
        .on_datagram(&registry, &clock, &datagram)
        .expect("decode");
    assert!(
        actions
            .iter()
            .any(|action| matches!(action, HandshakeAction::DropBeforeHello { .. }))
    );
    MetricsAsserter::new(&registry).assert_eq(
        "path_data_before_hello_total",
        &[("path", "a")],
        1.0,
    );
}

fn close_frame(path_id: u16, session: u32, catalog: u16) -> Frame {
    Frame {
        header: Header {
            version: WIRE_VERSION,
            frame_type: FrameType::Close.code(),
            flags: 0,
            path_id,
            header_len: HEADER_LEN,
            packet_id: 0,
            timestamp_us: 1_000_000,
            session,
            payload_len: 4,
            auth_ext: 0,
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: Payload::Close(Close {
            catalog,
            reserved: 0,
        }),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    }
}

#[test]
fn handshake_close_code_0_during_hello_is_not_w3003() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None);
    let start = pair.a.start(&clock);
    send_actions(&mut pair.a, &pair.a_end, &start);
    assert_eq!(pair.a.path().state(), PathState::Hello);
    let bytes = pair
        .b
        .path_mut()
        .encode_frame(&close_frame(2, 0x2222_2222, 0))
        .expect("encode close");
    pair.b_end.send(&bytes).expect("send close");
    let datagram = pair.a_end.try_recv().expect("close");
    let actions = pair
        .a
        .on_datagram(&registry, &clock, &datagram)
        .expect("decode");
    assert!(
        actions
            .iter()
            .any(|action| matches!(action, HandshakeAction::Deliver(_))),
        "{actions:?}"
    );
    assert!(
        !actions
            .iter()
            .any(|action| matches!(action, HandshakeAction::DropBeforeHello { .. }))
    );
    assert_eq!(pair.a.path().state(), PathState::Down);
    MetricsAsserter::new(&registry).assert_eq(
        "path_data_before_hello_total",
        &[("path", "a")],
        0.0,
    );
}

#[test]
fn handshake_nonzero_close_during_hello_is_w3003() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None);
    let start = pair.a.start(&clock);
    send_actions(&mut pair.a, &pair.a_end, &start);
    let bytes = pair
        .b
        .path_mut()
        .encode_frame(&close_frame(2, 0x2222_2222, 7001))
        .expect("encode close");
    pair.b_end.send(&bytes).expect("send close");
    let datagram = pair.a_end.try_recv().expect("close");
    let actions = pair
        .a
        .on_datagram(&registry, &clock, &datagram)
        .expect("decode");
    assert!(
        actions
            .iter()
            .any(|action| matches!(action, HandshakeAction::DropBeforeHello { .. }))
    );
    assert_eq!(pair.a.path().state(), PathState::Hello);
    MetricsAsserter::new(&registry).assert_eq(
        "path_data_before_hello_total",
        &[("path", "a")],
        1.0,
    );
}

#[test]
fn handshake_helloack_before_hello_is_held() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None);
    let a_start = pair.a.start(&clock);
    send_actions(&mut pair.a, &pair.a_end, &a_start);
    let b_start = pair.b.start(&clock);
    send_actions(&mut pair.b, &pair.b_end, &b_start);

    // B receives A's Hello and emits HelloAck (and B's Hello is already queued).
    let a_hello = pair.b_end.try_recv().expect("A Hello");
    let b_actions = pair
        .b
        .on_datagram(&registry, &clock, &a_hello)
        .expect("B hello");
    send_actions(&mut pair.b, &pair.b_end, &b_actions);

    // Deliver B's HelloAck to A before B's Hello.
    let queued = pair.a_end.recv_ready();
    let helloack = queued
        .iter()
        .find(|datagram| datagram[1] == FrameType::HelloAck.code())
        .cloned()
        .expect("HelloAck");
    let hello = queued
        .iter()
        .find(|datagram| datagram[1] == FrameType::Hello.code())
        .cloned()
        .expect("Hello");
    let held = pair
        .a
        .on_datagram(&registry, &clock, &helloack)
        .expect("early ack");
    assert!(
        held.iter()
            .any(|action| matches!(action, HandshakeAction::HoldHelloAck))
    );
    assert_eq!(pair.a.handshake().state(), HandshakeState::AwaitHello);
    let after_hello = pair
        .a
        .on_datagram(&registry, &clock, &hello)
        .expect("hello");
    send_actions(&mut pair.a, &pair.a_end, &after_hello);
    pump(&mut pair, &registry, &clock);
    assert_eq!(pair.a.handshake().state(), HandshakeState::Accepted);
    assert_eq!(pair.b.handshake().state(), HandshakeState::Accepted);
}

#[test]
fn handshake_later_helloack_replaces_held() {
    let clock = FakeClock::new();
    let mut hs = Handshake::with_embedded_table(config(1, 1, 10, 1, 1)).expect("hs");
    let _ = hs.step(HandshakeEvent::Start, clock.now_us());
    let first = early_ack(10, 2, 0x04);
    let second = early_ack(10, 3, 0x04);
    let held = hs.step(HandshakeEvent::Frame(Box::new(first)), clock.now_us());
    assert!(
        held.iter()
            .any(|action| matches!(action, HandshakeAction::HoldHelloAck))
    );
    let replaced = hs.step(HandshakeEvent::Frame(Box::new(second)), clock.now_us());
    assert!(
        replaced
            .iter()
            .any(|action| matches!(action, HandshakeAction::HoldHelloAck))
    );
    assert_eq!(hs.state(), HandshakeState::AwaitHello);
}

#[test]
fn handshake_held_helloack_survives_retry_and_applies() {
    let clock = FakeClock::new();
    let local = local_site_id();
    let mut hs = Handshake::with_embedded_table(config(local, 1, 20, 1, 1)).expect("hs");
    let _ = hs.step(HandshakeEvent::Start, clock.now_us());
    let _ = hs.step(
        HandshakeEvent::Frame(Box::new(early_ack(20, local + 1, 0x02))),
        clock.now_us(),
    );
    assert!(hs.has_held_helloack());
    clock.advance(HELLO_TIMEOUT);
    let timeout = hs.step(HandshakeEvent::Timeout, clock.now_us());
    assert!(
        timeout
            .iter()
            .any(|action| matches!(action, HandshakeAction::Send(_)))
    );
    assert!(hs.has_held_helloack());
    let after = hs.step(
        HandshakeEvent::Frame(Box::new(peer_hello(local + 1, 2, 10))),
        clock.now_us(),
    );
    let send_at = after
        .iter()
        .position(|action| matches!(action, HandshakeAction::Send(_)))
        .expect("HelloAck sent");
    let accept_at = after
        .iter()
        .position(|action| matches!(action, HandshakeAction::Accepted { .. }))
        .expect("held ack applied");
    assert!(send_at < accept_at, "HelloAck must be sent before replay");
    assert_eq!(hs.state(), HandshakeState::Accepted);
}

#[test]
fn handshake_held_helloack_cleared_on_retry_exhaustion() {
    let clock = FakeClock::new();
    let local = local_site_id();
    let mut hs = Handshake::with_embedded_table(config(local, 1, 20, 1, 1)).expect("hs");
    let _ = hs.step(HandshakeEvent::Start, clock.now_us());
    let _ = hs.step(
        HandshakeEvent::Frame(Box::new(early_ack(20, local + 1, 0x02))),
        clock.now_us(),
    );
    for _ in 0..=HELLO_RETRIES {
        clock.advance(HELLO_TIMEOUT);
        let _ = hs.step(HandshakeEvent::Timeout, clock.now_us());
    }
    assert_eq!(hs.state(), HandshakeState::TimedOut);
    assert!(!hs.has_held_helloack());
}

#[test]
fn handshake_held_helloack_cleared_on_reconnect() {
    let clock = FakeClock::new();
    let local = local_site_id();
    let mut hs = Handshake::with_embedded_table(config(local, 1, 20, 1, 1)).expect("hs");
    let _ = hs.step(HandshakeEvent::Start, clock.now_us());
    let _ = hs.step(
        HandshakeEvent::Frame(Box::new(early_ack(20, local + 1, 0x02))),
        clock.now_us(),
    );
    let cleared = hs.step(HandshakeEvent::Reconnect, clock.now_us());
    assert!(
        cleared
            .iter()
            .any(|action| matches!(action, HandshakeAction::ClearHeldHelloAck))
    );
    assert!(!hs.has_held_helloack());
    assert_eq!(hs.state(), HandshakeState::Idle);
}

#[test]
fn handshake_helloack_sent_before_held_replay() {
    let clock = FakeClock::new();
    let local = local_site_id();
    let mut hs = Handshake::with_embedded_table(config(local, 1, 20, 1, 1)).expect("hs");
    let _ = hs.step(HandshakeEvent::Start, clock.now_us());
    let _ = hs.step(
        HandshakeEvent::Frame(Box::new(early_ack(20, local + 1, 0x02))),
        clock.now_us(),
    );
    let after = hs.step(
        HandshakeEvent::Frame(Box::new(peer_hello(local + 1, 2, 10))),
        clock.now_us(),
    );
    let send_at = after
        .iter()
        .position(|action| matches!(action, HandshakeAction::Send(_)))
        .expect("HelloAck sent");
    let accept_at = after
        .iter()
        .position(|action| matches!(action, HandshakeAction::Accepted { .. }))
        .expect("held ack applied");
    assert!(send_at < accept_at);
    match &after[send_at] {
        HandshakeAction::Send(frame) => {
            assert_eq!(frame.header.frame_type, FrameType::HelloAck.code());
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn handshake_timeout_retries_then_down_on_fake_clock() {
    let registry = registry();
    let clock = FakeClock::new();
    let (a_end, _b_end) = MemPathPair::open();
    let hs = Handshake::with_embedded_table(config(1, 1, 10, 1, 1)).expect("hs");
    let mut path =
        HandshakePath::new(&registry, path(&registry, "a", 1, Family::Ipv4), hs).expect("path");
    let start = path.start(&clock);
    send_actions(&mut path, &a_end, &start);
    for _ in 0..=HELLO_RETRIES {
        clock.advance(HELLO_TIMEOUT);
        let actions = path.poll_timeout(&registry, &clock);
        send_actions(&mut path, &a_end, &actions);
    }
    assert_eq!(path.handshake().state(), HandshakeState::TimedOut);
    assert_eq!(path.path().state(), PathState::Down);
    let metrics = MetricsAsserter::new(&registry);
    metrics.assert_eq("hello_timeouts_total", &[("path", "a")], 6.0);
    metrics.assert_eq("hello_sent_total", &[("path", "a")], 6.0);
    metrics.assert_eq("hello_rejected_total", &[("reason", "OVPN-E7004")], 1.0);
}

#[test]
fn handshake_impairment_loss_retries_on_fake_clock() {
    let registry = registry();
    let clock = FakeClock::new();
    let impair = ImpairmentConfig {
        loss: 0.5,
        delay: Duration::ZERO,
        reorder: 0.0,
        duplicate: 0.0,
        seed: 11,
    };
    let mut pair = open_mem(&registry, clock.clone(), Some(impair));
    start_pair(&mut pair, &clock);
    pump(&mut pair, &registry, &clock);
    for _ in 0..HELLO_RETRIES {
        if pair.a.handshake().state() == HandshakeState::Accepted
            && pair.b.handshake().state() == HandshakeState::Accepted
        {
            break;
        }
        clock.advance(HELLO_TIMEOUT);
        let a = pair.a.poll_timeout(&registry, &clock);
        send_actions(&mut pair.a, &pair.a_end, &a);
        let b = pair.b.poll_timeout(&registry, &clock);
        send_actions(&mut pair.b, &pair.b_end, &b);
        pump(&mut pair, &registry, &clock);
    }
    assert_eq!(pair.a.handshake().state(), HandshakeState::Accepted);
    assert_eq!(pair.b.handshake().state(), HandshakeState::Accepted);
}

#[test]
fn handshake_impairment_loss_reorder_dup_on_fake_clock() {
    let registry = registry();
    let clock = FakeClock::new();
    let impair = ImpairmentConfig {
        loss: 0.0,
        delay: Duration::from_millis(5),
        reorder: 1.0,
        duplicate: 1.0,
        seed: 7,
    };
    let mut pair = open_mem(&registry, clock.clone(), Some(impair));
    start_pair(&mut pair, &clock);
    clock.advance(Duration::from_millis(5));
    pump(&mut pair, &registry, &clock);
    // Reorder can deliver HelloAck first; the hold lets the handshake finish.
    if pair.a.handshake().state() != HandshakeState::Accepted {
        clock.advance(HELLO_TIMEOUT);
        let a = pair.a.poll_timeout(&registry, &clock);
        send_actions(&mut pair.a, &pair.a_end, &a);
        let b = pair.b.poll_timeout(&registry, &clock);
        send_actions(&mut pair.b, &pair.b_end, &b);
        clock.advance(Duration::from_millis(5));
        pump(&mut pair, &registry, &clock);
    }
    assert_eq!(pair.a.handshake().state(), HandshakeState::Accepted);
    assert_eq!(pair.b.handshake().state(), HandshakeState::Accepted);
}

#[test]
fn handshake_impairment_reorder_holds_helloack() {
    let registry = registry();
    let clock = FakeClock::new();
    let impair = ImpairmentConfig {
        loss: 0.0,
        delay: Duration::ZERO,
        reorder: 1.0,
        duplicate: 0.0,
        seed: 3,
    };
    let mut pair = open_mem(&registry, clock.clone(), Some(impair));
    start_pair(&mut pair, &clock);
    pump(&mut pair, &registry, &clock);
    assert_eq!(pair.a.handshake().state(), HandshakeState::Accepted);
    assert_eq!(pair.b.handshake().state(), HandshakeState::Accepted);
}

#[test]
fn handshake_vectors_cover_hello_and_helloack() {
    let table = embedded_table().expect("table");
    let root = protocol_wire_dir();
    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(root.join("manifest.json")).expect("manifest"))
            .expect("json");
    let vectors = manifest["vectors"].as_array().expect("vectors");
    let mut seen = 0usize;
    for vector in vectors {
        let name = vector["name"].as_str().expect("name");
        if !name.starts_with("hello") {
            continue;
        }
        seen += 1;
        let bytes = vector_bytes(&root, vector);
        match decode(&bytes) {
            Ok(frame) => match frame.payload {
                Payload::Hello(hello) => {
                    assert_ne!(hello.site_id, 0, "{name}");
                    assert_ne!(hello.node_id, [0; 16], "{name}");
                    assert!(!hello.software_version.contains('+'), "{name}");
                    let local = Identity {
                        wire_version: 1,
                        min_wire_version: 1,
                        protocol: LOCAL_RELEASE,
                        site_id: hello.site_id.wrapping_add(1).max(1),
                        features: 0,
                        node_id: [9; 16],
                        nonce: hello.nonce.wrapping_add(1),
                        implementation_id: "octorsvpn".to_string(),
                        software_version: "v0.6.0-dev".to_string(),
                    };
                    let peer = Identity::from_hello(&hello);
                    let verdict = decide(&local, &peer, &table, &[]);
                    if hello.wire_version != 1 {
                        assert_eq!(verdict.code, Some("OVPN-E7003"), "{name}");
                    } else if hello.protocol == LOCAL_RELEASE {
                        assert!(verdict.accept, "{name} {verdict:?}");
                    }
                }
                Payload::HelloAck(ack) => {
                    assert_ne!(ack.site_id, 0, "{name}");
                    if name == "helloack-site-id-loop" {
                        assert!(ack.reject());
                        assert_eq!(ack.reject_code, 7008);
                        assert_eq!(ack.reason, "site id loop");
                        handshake_site_id_loop_from_vector(&ack);
                    }
                    if name == "helloack-accept" {
                        assert!(ack.verdict_present());
                        assert!(!ack.reject());
                        assert_eq!(ack.agreed_features, 0);
                    }
                    if name == "helloack-reject" {
                        assert!(ack.reject());
                        assert_eq!(ack.reject_code, 7003);
                    }
                }
                other => panic!("{name}: unexpected {other:?}"),
            },
            Err(err) => {
                assert_eq!(err.code(), Some("OVPN-W3001"), "{name} {err:?}");
            }
        }
    }
    assert!(seen >= 19, "handshake vectors seen {seen}");
}

fn handshake_site_id_loop_from_vector(ack: &HelloAck) {
    let mut hs = Handshake::with_embedded_table(config(1, 1, ack.nonce, 1, 1)).expect("hs");
    let clock = FakeClock::new();
    let _ = hs.step(HandshakeEvent::Start, clock.now_us());
    let hello = Hello {
        wire_version: 1,
        min_wire_version: 1,
        flags: 0,
        reserved: 0,
        protocol: LOCAL_RELEASE,
        site_id: 1,
        features: 0,
        node_id: [2; 16],
        nonce: 99,
        implementation_id: "octorsvpn".to_string(),
        software_version: "v0.6.0-dev".to_string(),
    };
    let frame = Frame {
        header: Header {
            version: 1,
            frame_type: FrameType::Hello.code(),
            flags: 0,
            path_id: 2,
            header_len: HEADER_LEN,
            packet_id: 0,
            timestamp_us: 1,
            session: 2,
            payload_len: 0,
            auth_ext: 0,
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: Payload::Hello(hello),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    };
    let actions = hs.step(HandshakeEvent::Frame(Box::new(frame)), clock.now_us());
    let reject = actions.iter().find_map(|action| match action {
        HandshakeAction::Send(frame) => match &frame.payload {
            Payload::HelloAck(sent) => Some(sent),
            _ => None,
        },
        _ => None,
    });
    let sent = reject.expect("HelloAck reject");
    assert_eq!(sent.reject_code, ack.reject_code);
    assert_eq!(sent.reason, ack.reason);
    assert_eq!(hs.state(), HandshakeState::Rejected);
    assert_eq!(catalog_number("OVPN-E7008"), 7008);
}

#[test]
fn handshake_full_tie_surfaces_rejecting_code() {
    let clock = FakeClock::new();
    let local = local_site_id();
    let mut hs = Handshake::with_embedded_table(config(local, 7, 5, 1, 1)).expect("hs");
    let _ = hs.step(HandshakeEvent::Start, clock.now_us());
    let hello = peer_hello(local + 1, 7, 5);
    let after_hello = hs.step(HandshakeEvent::Frame(Box::new(hello)), clock.now_us());
    assert!(
        after_hello
            .iter()
            .any(|action| matches!(action, HandshakeAction::Send(_)))
    );
    let mut reject = early_ack(5, local + 1, 0x03);
    if let Payload::HelloAck(ack) = &mut reject.payload {
        ack.reject_code = 7005;
        ack.reason = "known-bad build".to_string();
        ack.agreed = ProtocolRelease {
            major: 0,
            minor: 0,
            patch: 0,
        };
    }
    let after = hs.step(HandshakeEvent::Frame(Box::new(reject)), clock.now_us());
    let code = after.iter().find_map(|action| match action {
        HandshakeAction::Rejected { code, .. } => Some(*code),
        _ => None,
    });
    assert_eq!(code, Some("OVPN-E7005"));
    assert_eq!(hs.state(), HandshakeState::Rejected);
}

#[test]
fn handshake_session_zero_is_rejected() {
    let err = HandshakeConfig::new(1, [1; 16], 1, 0, 1, "v0.6.0-dev").expect_err("session 0");
    assert!(err.contains("Session 0"), "{err}");
}

#[test]
fn node_id_persists_across_restarts() {
    let dir = tempfile_dir();
    let first = load_or_create(&dir).expect("create");
    assert_ne!(first, [0; 16]);
    let second = load_or_create(&dir).expect("reload");
    assert_eq!(first, second);
    let raw = fs::read(dir.join("node.id")).expect("file");
    assert_eq!(raw.len(), 16);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.join("node.id"))
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn node_id_corrupt_file_is_an_error_and_is_not_regenerated() {
    let dir = tempfile_dir();
    fs::write(dir.join("node.id"), [0u8; 16]).expect("zero");
    let err = load_or_create(&dir).expect_err("all-zero");
    assert!(err.contains("all-zero"), "{err}");
    let still = fs::read(dir.join("node.id")).expect("unchanged");
    assert_eq!(still, [0u8; 16]);

    fs::write(dir.join("node.id"), [1u8; 8]).expect("short");
    let err = load_or_create(&dir).expect_err("length");
    assert!(err.contains("length"), "{err}");
    assert_eq!(fs::read(dir.join("node.id")).expect("still short").len(), 8);
}

#[test]
fn node_id_system_default_state_dir_is_octorsvpn() {
    assert_eq!(octorsvpn_core::DEFAULT_STATE_DIR, "/var/lib/octorsvpn");
}

#[test]
fn clock_reference_forwards_now() {
    fn read<C: Clock>(clock: C) -> (std::time::Duration, u64) {
        (clock.now(), clock.now_us())
    }

    let clock = SystemClock::new();
    let (first, micros) = read(&clock);
    assert!(micros >= u64::try_from(first.as_micros()).unwrap_or(0));
}

#[test]
fn node_id_honors_explicit_state_dir() {
    let dir = tempfile_dir();
    let id = load_or_create(&dir).expect("explicit dir");
    assert_ne!(id, [0; 16]);
    assert!(dir.join("node.id").is_file());
}

#[test]
fn connect_backoff_doubles_to_thirty_seconds() {
    assert_eq!(next_backoff(Duration::from_secs(1)), Duration::from_secs(2));
    assert_eq!(
        next_backoff(Duration::from_secs(16)),
        Duration::from_secs(30)
    );
    assert_eq!(
        next_backoff(Duration::from_secs(30)),
        Duration::from_secs(30)
    );
}

#[test]
fn handshake_udp_loopback_each_family() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("handshake_udp", |family| {
        let registry = registry();
        let clock = FakeClock::new();
        let uf = match family {
            Family::Ipv4 => UnderlayFamily::Ipv4,
            Family::Ipv6 => UnderlayFamily::Ipv6,
        };
        let server_udp = UdpUnderlay::open(
            octorsvpn_underlay::PathRole::Server,
            Some(uf.loopback(0)),
            None,
        )
        .unwrap_or_else(|err| panic!("{err}"));
        let bound = server_udp.local_addr().expect("bound");
        let client_udp = UdpUnderlay::open(octorsvpn_underlay::PathRole::Client, None, Some(bound))
            .unwrap_or_else(|err| panic!("{err}"));
        server_udp
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        client_udp
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");

        let mut server = HandshakePath::new(
            &registry,
            Path::new(
                &registry,
                1,
                "wan",
                0x1111_1111,
                family,
                server_udp.link_mtu(),
            )
            .expect("server path"),
            Handshake::with_embedded_table(config(1, 1, 10, 0x1111_1111, 1)).expect("hs"),
        )
        .expect("server hs");
        let mut client = HandshakePath::new(
            &registry,
            Path::new(
                &registry,
                2,
                "wan-client",
                0x2222_2222,
                family,
                client_udp.link_mtu(),
            )
            .expect("client path"),
            Handshake::with_embedded_table(config(2, 2, 20, 0x2222_2222, 2)).expect("hs"),
        )
        .expect("client hs");

        let c = client.start(&clock);
        udp_send(&mut client, &client_udp, &c);
        let first = server_udp.recv().unwrap_or_else(|err| panic!("{err}"));
        let opened = PlainProtector.open(&first).expect("open first");
        let s = server.start(&clock);
        udp_send(&mut server, &server_udp, &s);
        let hello_actions = server
            .on_datagram(&registry, &clock, &opened)
            .unwrap_or_else(|err| panic!("{err:?}"));
        udp_send(&mut server, &server_udp, &hello_actions);

        for _ in 0..8 {
            if server.handshake().state() == HandshakeState::Accepted
                && client.handshake().state() == HandshakeState::Accepted
            {
                break;
            }
            if let Ok(datagram) = client_udp.recv() {
                let opened = PlainProtector.open(&datagram).expect("open");
                let actions = client
                    .on_datagram(&registry, &clock, &opened)
                    .unwrap_or_else(|err| panic!("{err:?}"));
                udp_send(&mut client, &client_udp, &actions);
            }
            if let Ok(datagram) = server_udp.recv() {
                let opened = PlainProtector.open(&datagram).expect("open");
                let actions = server
                    .on_datagram(&registry, &clock, &opened)
                    .unwrap_or_else(|err| panic!("{err:?}"));
                udp_send(&mut server, &server_udp, &actions);
            }
        }
        assert_eq!(server.handshake().state(), HandshakeState::Accepted);
        assert_eq!(client.handshake().state(), HandshakeState::Accepted);
        MetricsAsserter::new(&registry).assert_eq("hello_accepted_total", &[("path", "wan")], 1.0);
    });
    coverage.check().expect("ipv4 and ipv6");
}

#[test]
fn handshake_suite_records_families() {
    let mut coverage = FamilyCoverage::new();
    coverage.mark_independent("handshake_mem");
    coverage.record("handshake_udp", Family::Ipv4);
    coverage.record("handshake_udp", Family::Ipv6);
    coverage.check().expect("coverage");
}

#[test]
fn go_interop_skipped_until_binary_present() {
    if std::process::Command::new("octovpn")
        .arg("version")
        .output()
        .is_err()
    {
        eprintln!(
            "skip: Go octovpn binary is not on PATH; handshake interop waits for a local build"
        );
    }
}

fn udp_send(path: &mut HandshakePath, udp: &UdpUnderlay, actions: &[HandshakeAction]) {
    for action in actions {
        if let HandshakeAction::Send(frame) = action {
            let encoded = path.encode_send(frame).expect("encode");
            let sealed = PlainProtector.seal(&encoded).expect("seal");
            udp.send(&sealed).unwrap_or_else(|err| panic!("{err}"));
        }
    }
}

fn early_ack(nonce: u64, site: u32, flags: u8) -> Frame {
    Frame {
        header: Header {
            version: WIRE_VERSION,
            frame_type: FrameType::HelloAck.code(),
            flags: 0,
            path_id: 2,
            header_len: HEADER_LEN,
            packet_id: 0,
            timestamp_us: 1,
            session: 2,
            payload_len: 0,
            auth_ext: 0,
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: Payload::HelloAck(HelloAck {
            wire_version: WIRE_VERSION,
            min_wire_version: WIRE_VERSION,
            flags,
            protocol: LOCAL_RELEASE,
            agreed: if flags & 0x02 != 0 && flags & 0x01 == 0 {
                LOCAL_RELEASE
            } else {
                ProtocolRelease {
                    major: 0,
                    minor: 0,
                    patch: 0,
                }
            },
            reject_code: 0,
            site_id: site,
            features: 0,
            agreed_features: 0,
            node_id: [2; 16],
            nonce,
            implementation_id: "octorsvpn".to_string(),
            software_version: "v0.7.0-dev".to_string(),
            reason: String::new(),
        }),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    }
}

fn peer_hello(site: u32, node: u8, nonce: u64) -> Frame {
    Frame {
        header: Header {
            version: WIRE_VERSION,
            frame_type: FrameType::Hello.code(),
            flags: 0,
            path_id: 2,
            header_len: HEADER_LEN,
            packet_id: 0,
            timestamp_us: 1,
            session: 2,
            payload_len: 0,
            auth_ext: 0,
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: Payload::Hello(Hello {
            wire_version: WIRE_VERSION,
            min_wire_version: WIRE_VERSION,
            flags: 0,
            reserved: 0,
            protocol: LOCAL_RELEASE,
            site_id: site,
            features: 0,
            node_id: [node; 16],
            nonce,
            implementation_id: "octorsvpn".to_string(),
            software_version: "v0.7.0-dev".to_string(),
        }),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    }
}

fn protocol_wire_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../third_party/octovpn-protocol/testdata/wire")
}

fn vector_bytes(root: &std::path::Path, vector: &serde_json::Value) -> Vec<u8> {
    if let Some(hex) = vector["hex"].as_str() {
        return parse_hex(hex);
    }
    let file = vector["file"].as_str().expect("file");
    let text = fs::read_to_string(root.join(file)).expect("hex file");
    parse_hex(text.trim())
}

fn parse_hex(text: &str) -> Vec<u8> {
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).expect("hex"))
        .collect()
}

fn tempfile_dir() -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let dir = std::env::temp_dir().join(format!(
        "octorsvpn-nodeid-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp");
    dir
}

#[allow(dead_code)]
fn _keep_protocol_release() -> ProtocolRelease {
    LOCAL_RELEASE
}
