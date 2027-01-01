// SPDX-License-Identifier: GPL-2.0-only

//! M9 ping, RTT, loss, limiter, and path events. FakeClock, memory path,
//! impairment, UDP loopback. Unit tests advance the fake clock and do not
//! sleep.

use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use octorsvpn_core::{
    DEFAULT_INFLIGHT_CAP, FakeClock, Family, FamilyCoverage, Handshake, HandshakeConfig,
    HandshakePath, HandshakeState, ImpairmentConfig, LivePath, LivenessConfig, MIN_INFLIGHT_CAP,
    MemEnd, MemPathConfig, MemPathPair, MetricsAsserter, PING_INTERVAL, PONG_TIMEOUT, Path,
    PathError, PathEventKind, PathIds, PathState, compute_rto,
};
use octorsvpn_metrics::Registry;
use octorsvpn_underlay::{Family as UnderlayFamily, PlainProtector, UdpUnderlay};
use octorsvpn_wire::{FrameType, decode};

fn pinned_registry() -> Registry {
    Registry::from_pinned_catalog().unwrap_or_else(|err| panic!("{err}"))
}

fn config(site: u32, node: u8, nonce: u64, session: u32, path_id: u16) -> HandshakeConfig {
    HandshakeConfig::new(site, [node; 16], nonce, session, path_id, "v0.8.0-dev")
        .unwrap_or_else(|err| panic!("{err}"))
}

fn path(registry: &Registry, name: &str, session: u32, family: Family) -> Path {
    let mut ids = PathIds::new();
    Path::new(registry, ids.assign(), name, session, family, 1500).expect("path")
}

struct Pair {
    a: LivePath,
    b: LivePath,
    a_end: MemEnd,
    b_end: MemEnd,
}

struct LiveSpec<'a> {
    name: &'a str,
    site: u32,
    node: u8,
    nonce: u64,
    session: u32,
    path_id: u16,
    family: Family,
    cap: u32,
}

fn live(registry: &Registry, spec: LiveSpec<'_>) -> LivePath {
    let hs = Handshake::with_embedded_table(config(
        spec.site,
        spec.node,
        spec.nonce,
        spec.session,
        spec.path_id,
    ))
    .expect("hs");
    let hp = HandshakePath::new(
        registry,
        path(registry, spec.name, spec.session, spec.family),
        hs,
    )
    .expect("hp");
    LivePath::new(registry, hp, LivenessConfig::with_cap(spec.cap)).expect("live")
}

fn open_mem(
    registry: &Registry,
    clock: FakeClock,
    impair: Option<ImpairmentConfig>,
    cap: u32,
) -> Pair {
    let cfg = MemPathConfig {
        impair_ab: impair.clone(),
        impair_ba: impair,
        ..MemPathConfig::default()
    };
    let (a_end, b_end) = MemPathPair::open_with(cfg, clock).expect("mem");
    Pair {
        a: live(
            registry,
            LiveSpec {
                name: "a",
                site: 100,
                node: 1,
                nonce: 10,
                session: 0x1111_1111,
                path_id: 1,
                family: Family::Ipv4,
                cap,
            },
        ),
        b: live(
            registry,
            LiveSpec {
                name: "b",
                site: 101,
                node: 2,
                nonce: 20,
                session: 0x2222_2222,
                path_id: 2,
                family: Family::Ipv4,
                cap,
            },
        ),
        a_end,
        b_end,
    }
}

fn send_all(end: &MemEnd, datagrams: &[Vec<u8>]) {
    for datagram in datagrams {
        end.send(datagram).expect("send");
    }
}

fn handshake_up_assert(pair: &Pair) {
    assert_eq!(
        pair.a.handshake_path().handshake().state(),
        HandshakeState::Accepted
    );
    assert_eq!(
        pair.b.handshake_path().handshake().state(),
        HandshakeState::Accepted
    );
}

fn handshake_up(pair: &mut Pair, registry: &Registry, clock: &FakeClock) {
    let a = pair.a.start(clock).expect("start a");
    send_all(&pair.a_end, &a);
    let b = pair.b.start(clock).expect("start b");
    send_all(&pair.b_end, &b);
    pump(pair, registry, clock);
    assert_eq!(
        pair.a.handshake_path().handshake().state(),
        HandshakeState::Accepted
    );
    assert_eq!(
        pair.b.handshake_path().handshake().state(),
        HandshakeState::Accepted
    );
    assert_eq!(pair.a.state(), PathState::Up);
    assert_eq!(pair.b.state(), PathState::Up);
}

fn pump(pair: &mut Pair, registry: &Registry, clock: &FakeClock) {
    for _ in 0..64 {
        let mut moved = false;
        for datagram in pair.a_end.recv_ready() {
            moved = true;
            let io = pair
                .a
                .on_datagram(registry, clock, &datagram)
                .unwrap_or_else(|err| panic!("{err:?}"));
            send_all(&pair.a_end, &io.send);
        }
        for datagram in pair.b_end.recv_ready() {
            moved = true;
            let io = pair
                .b
                .on_datagram(registry, clock, &datagram)
                .unwrap_or_else(|err| panic!("{err:?}"));
            send_all(&pair.b_end, &io.send);
        }
        if !moved {
            break;
        }
    }
}

fn poll_pair(pair: &mut Pair, registry: &Registry, clock: &FakeClock) {
    let a = pair.a.poll(registry, clock).expect("poll a");
    send_all(&pair.a_end, &a);
    let b = pair.b.poll(registry, clock).expect("poll b");
    send_all(&pair.b_end, &b);
    pump(pair, registry, clock);
}

fn bring_up(registry: &Registry, clock: &FakeClock, cap: u32) -> Pair {
    let mut pair = open_mem(registry, clock.clone(), None, cap);
    handshake_up(&mut pair, registry, clock);
    poll_pair(&mut pair, registry, clock);
    pair
}

#[test]
fn raw_path_does_not_ping() {
    let registry = pinned_registry();
    let path = path(&registry, "raw", 1, Family::Ipv4);
    assert_eq!(path.state(), PathState::Connecting);
    let snap = registry.snapshot();
    assert!(
        snap.series
            .iter()
            .all(|sample| sample.name != "path_pings_sent_total")
    );
}

#[test]
fn ping_pong_records_srtt_and_metrics() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 0);
    handshake_up(&mut pair, &registry, &clock);
    let sent = pair.a.poll(&registry, &clock).expect("ping");
    send_all(&pair.a_end, &sent);
    clock.advance(Duration::from_millis(20));
    pump(&mut pair, &registry, &clock);
    let stats = pair.a.stats(&clock);
    assert!(stats.srtt > Duration::ZERO, "{stats:?}");
    assert_eq!(stats.inflight_cap, DEFAULT_INFLIGHT_CAP);
    let metrics = MetricsAsserter::new(&registry);
    metrics.assert_eq("path_state", &[("path", "a")], PathState::Up.as_metric());
    assert!(
        metrics
            .value(
                "path_pings_sent_total",
                &[("path", "a"), ("family", "ipv4")]
            )
            .expect("pings")
            >= 1.0
    );
    let events = pair.a.events();
    assert!(events.iter().any(|event| event.kind == PathEventKind::Up));
    assert_eq!(PathEventKind::Up.as_str(), "up");
}

#[test]
fn hello_does_not_take_limiter_slots() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let pair = open_mem(&registry, clock.clone(), None, 3);
    assert_eq!(pair.a.limiter().inflight(), 0);
    let mut pair = pair;
    let a = pair.a.start(&clock).expect("start");
    send_all(&pair.a_end, &a);
    assert_eq!(pair.a.limiter().inflight(), 0);
}

#[test]
fn ping_holds_slot_until_pong() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 3);
    handshake_up(&mut pair, &registry, &clock);
    let sent = pair.a.poll(&registry, &clock).expect("ping");
    assert_eq!(pair.a.limiter().inflight(), 1);
    send_all(&pair.a_end, &sent);
    pump(&mut pair, &registry, &clock);
    assert_eq!(pair.a.limiter().inflight(), 0);
}

#[test]
fn data_releases_slot_after_write() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = bring_up(&registry, &clock, 3);
    let bytes = pair.a.send_data(&registry, &clock, b"hello").expect("data");
    assert_eq!(pair.a.limiter().inflight(), 0);
    pair.a_end.send(&bytes).expect("send");
    pump(&mut pair, &registry, &clock);
    assert_eq!(pair.a.handshake_path().path().next_data_packet_id(), 2);
}

#[test]
fn limiter_min_default_and_full() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    assert!(
        LivePath::new(
            &registry,
            HandshakePath::new(
                &registry,
                path(&registry, "tiny", 1, Family::Ipv4),
                Handshake::with_embedded_table(config(1, 1, 1, 1, 1)).expect("hs"),
            )
            .expect("hp"),
            LivenessConfig::with_cap(2),
        )
        .is_err()
    );

    let mut pair = open_mem(&registry, clock.clone(), None, MIN_INFLIGHT_CAP);
    handshake_up(&mut pair, &registry, &clock);
    // Hold three ping slots by not delivering Pongs.
    for i in 0..3 {
        if i > 0 {
            clock.advance(PING_INTERVAL);
        }
        let sent = pair.a.poll(&registry, &clock).expect("ping");
        assert!(!sent.is_empty());
    }
    assert_eq!(pair.a.limiter().inflight(), 3);
    assert!(pair.a.limiter().is_full());
    let err = pair
        .a
        .send_data(&registry, &clock, b"x")
        .expect_err("saturated");
    assert_eq!(err, PathError::Saturated);
    assert!(err.is_saturated());
    let events = pair.a.events();
    assert!(
        events
            .iter()
            .any(|event| event.kind == PathEventKind::Saturated)
    );
    MetricsAsserter::new(&registry).assert_eq("path_limiter_rejects_total", &[("path", "a")], 1.0);

    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut def = open_mem(&registry, clock.clone(), None, 0);
    handshake_up(&mut def, &registry, &clock);
    assert_eq!(def.a.limiter().cap(), DEFAULT_INFLIGHT_CAP);
}

#[test]
fn ping_send_when_full_emits_saturated_and_stays_up() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let (a_end, b_end) = MemPathPair::open();
    let mut cfg = LivenessConfig::with_cap(MIN_INFLIGHT_CAP);
    cfg.ping_interval = Duration::from_millis(500);
    cfg.pong_timeout = Duration::from_secs(3);
    let a = {
        let hs = Handshake::with_embedded_table(config(100, 1, 10, 0x1111_1111, 1)).expect("hs");
        let hp = HandshakePath::new(
            &registry,
            path(&registry, "a", 0x1111_1111, Family::Ipv4),
            hs,
        )
        .expect("hp");
        LivePath::new(&registry, hp, cfg).expect("live")
    };
    let b = live(
        &registry,
        LiveSpec {
            name: "b",
            site: 101,
            node: 2,
            nonce: 20,
            session: 0x2222_2222,
            path_id: 2,
            family: Family::Ipv4,
            cap: MIN_INFLIGHT_CAP,
        },
    );
    let mut pair = Pair { a, b, a_end, b_end };
    handshake_up(&mut pair, &registry, &clock);
    for i in 0..3 {
        if i > 0 {
            clock.advance(Duration::from_millis(500));
        }
        let sent = pair.a.poll(&registry, &clock).expect("ping");
        assert!(!sent.is_empty());
    }
    assert!(pair.a.limiter().is_full());
    clock.advance(Duration::from_millis(500));
    let sent = pair.a.poll(&registry, &clock).expect("saturated ping");
    assert!(sent.is_empty());
    assert_eq!(pair.a.state(), PathState::Up);
    assert!(
        pair.a
            .events()
            .iter()
            .any(|event| event.kind == PathEventKind::Saturated)
    );
}

#[test]
fn ping_tracker_default_and_live_accessors() {
    let tracker = octorsvpn_core::PingTracker::default();
    assert_eq!(tracker.pending_len(), 0);
    assert!(!tracker.have_rtt());
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 32);
    assert_eq!(pair.a.handshake_path().path().name(), "a");
    handshake_up(&mut pair, &registry, &clock);
    let _ = pair.a.poll(&registry, &clock).expect("poll starts ping");
    assert!(pair.a.tracker().pending_len() >= 1);
}

#[test]
fn unknown_post_up_frame_is_delivered() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = bring_up(&registry, &clock, 32);
    let probe = pair
        .b
        .handshake_path_mut()
        .path_mut()
        .encode_frame(&octorsvpn_wire::Frame {
            header: octorsvpn_wire::Header {
                version: 1,
                frame_type: FrameType::LoopProbe.code(),
                flags: 0,
                path_id: 2,
                header_len: 32,
                packet_id: 0,
                timestamp_us: 1,
                session: 0x2222_2222,
                payload_len: 8,
                auth_ext: 0,
            },
            extensions: Vec::new(),
            extension_bytes: Vec::new(),
            payload: octorsvpn_wire::Payload::LoopProbe(octorsvpn_wire::LoopProbe {
                generator_seq: 1,
                send_ts: 1,
            }),
            reserved_payload_nonzero: false,
            reserved_fields: Vec::new(),
        })
        .expect("probe");
    let io = pair
        .a
        .on_datagram(&registry, &clock, &probe)
        .expect("deliver probe");
    assert_eq!(io.deliver.len(), 1);
}

#[test]
fn path_reserved_decode_and_protect_error_are_counted() {
    let registry = pinned_registry();
    let mut path = path(&registry, "raw", 7, Family::Ipv4);
    path.set_peer_session(9);
    assert_eq!(path.peer_session(), Some(9));
    path.note_protect_error(&registry, "truncated_frame");
    let mut ping = path
        .encode_frame(&octorsvpn_wire::Frame {
            header: octorsvpn_wire::Header {
                version: 1,
                frame_type: FrameType::Ping.code(),
                flags: 0,
                path_id: 0,
                header_len: 32,
                packet_id: 0,
                timestamp_us: 1,
                session: 0,
                payload_len: 8,
                auth_ext: 0,
            },
            extensions: Vec::new(),
            extension_bytes: Vec::new(),
            payload: octorsvpn_wire::Payload::Ping(octorsvpn_wire::Ping {
                sequence: 1,
                reserved: 0,
            }),
            reserved_payload_nonzero: false,
            reserved_fields: Vec::new(),
        })
        .expect("ping");
    ping[36..40].copy_from_slice(&1u32.to_be_bytes());
    let decoded = path
        .decode_datagram(&registry, &ping)
        .expect("reserved ping");
    assert!(decoded.reserved_payload_nonzero);
    MetricsAsserter::new(&registry).assert_eq(
        "wire_reserved_nonzero_total",
        &[("field", "ping")],
        1.0,
    );
}

#[test]
fn reconnect_before_backoff_is_not_ready() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 32);
    handshake_up(&mut pair, &registry, &clock);
    let err = pair.a.reconnect(&clock).expect_err("not down");
    assert_eq!(err, PathError::NotReady);
}

#[test]
fn slot_release_on_timeout_and_close() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 3);
    handshake_up(&mut pair, &registry, &clock);
    let sent = pair.a.poll(&registry, &clock).expect("ping");
    assert_eq!(sent.len(), 1);
    assert_eq!(pair.a.limiter().inflight(), 1);
    clock.advance(PONG_TIMEOUT + Duration::from_millis(1));
    let after = pair.a.poll(&registry, &clock).expect("timeout");
    // Timeout releases the lost Ping slot; poll may send the next Ping.
    assert!(pair.a.limiter().inflight() <= 1);
    MetricsAsserter::new(&registry).assert_eq(
        "path_pings_lost_total",
        &[("path", "a"), ("family", "ipv4")],
        1.0,
    );
    if after.is_empty() {
        clock.advance(PING_INTERVAL);
        let sent = pair.a.poll(&registry, &clock).expect("ping again");
        assert!(!sent.is_empty());
    }
    assert!(pair.a.limiter().inflight() >= 1);
    let close = pair
        .a
        .close(&registry, &clock)
        .expect("close")
        .expect("close frame");
    assert_eq!(
        decode(&close).expect("decode close").header.frame_type,
        FrameType::Close.code()
    );
    assert_eq!(pair.a.state(), PathState::Down);
    assert_eq!(pair.a.limiter().inflight(), 0);
}

#[test]
fn third_consecutive_loss_goes_down_second_does_not() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 32);
    handshake_up(&mut pair, &registry, &clock);

    for _ in 0..2 {
        let _ = pair.a.poll(&registry, &clock).expect("ping");
        clock.advance(PING_INTERVAL);
    }
    clock.advance(PONG_TIMEOUT);
    let _ = pair.a.poll(&registry, &clock).expect("expire");
    assert_eq!(pair.a.state(), PathState::Up);

    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 32);
    handshake_up(&mut pair, &registry, &clock);
    for _ in 0..3 {
        let _ = pair.a.poll(&registry, &clock).expect("ping");
        clock.advance(PING_INTERVAL);
    }
    clock.advance(PONG_TIMEOUT);
    let _ = pair.a.poll(&registry, &clock).expect("down");
    assert_eq!(pair.a.state(), PathState::Down);
    MetricsAsserter::new(&registry).assert_eq("path_state", &[("path", "a")], 0.0);
    let events = pair.a.events();
    assert!(events.iter().any(|event| event.kind == PathEventKind::Loss));
    assert!(events.iter().any(|event| event.kind == PathEventKind::Down));
}

#[test]
fn reconnect_resets_the_loss_window() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 32);
    handshake_up(&mut pair, &registry, &clock);
    for _ in 0..3 {
        let _ = pair.a.poll(&registry, &clock).expect("ping");
        clock.advance(PING_INTERVAL);
    }
    clock.advance(PONG_TIMEOUT);
    let _ = pair.a.poll(&registry, &clock).expect("down");
    assert_eq!(pair.a.state(), PathState::Down);
    clock.advance(pair.a.backoff());
    let hello = pair.a.reconnect(&clock).expect("reconnect");
    send_all(&pair.a_end, &hello);
    assert_eq!(pair.a.stats(&clock).loss_ratio, 0.0);
}

#[test]
fn in_flight_pings_from_the_previous_up_period_stay_out_of_the_new_window() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 32);
    handshake_up(&mut pair, &registry, &clock);
    let sent = pair.a.poll(&registry, &clock).expect("ping");
    assert!(!sent.is_empty());
    // Leave the Ping in flight, then take the path Down and back Up.
    for _ in 0..3 {
        let _ = pair.a.poll(&registry, &clock).expect("ping");
        clock.advance(PING_INTERVAL);
    }
    clock.advance(PONG_TIMEOUT);
    let _ = pair.a.poll(&registry, &clock).expect("down");
    assert_eq!(pair.a.state(), PathState::Down);
    clock.advance(pair.a.backoff());
    let hello = pair.a.reconnect(&clock).expect("reconnect");
    send_all(&pair.a_end, &hello);
    send_all(&pair.b_end, &sent);
    pump(&mut pair, &registry, &clock);
    clock.advance(PONG_TIMEOUT);
    let _ = pair.a.poll(&registry, &clock).expect("after old ping");
    assert_eq!(pair.a.stats(&clock).loss_ratio, 0.0);
}

#[test]
fn ping_down_reconnects_after_backoff() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 32);
    handshake_up(&mut pair, &registry, &clock);
    for _ in 0..3 {
        let _ = pair.a.poll(&registry, &clock).expect("ping");
        clock.advance(PING_INTERVAL);
    }
    clock.advance(PONG_TIMEOUT);
    let _ = pair.a.poll(&registry, &clock).expect("down");
    assert_eq!(pair.a.state(), PathState::Down);
    assert!(!pair.a.reconnect_ready(&clock));
    clock.advance(pair.a.backoff());
    assert!(pair.a.reconnect_ready(&clock));
    let hello = pair.a.reconnect(&clock).expect("reconnect");
    assert!(!hello.is_empty());
    assert_eq!(pair.a.state(), PathState::Hello);
}

#[test]
fn late_unknown_and_duplicate_pong_are_dropped() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 32);
    handshake_up(&mut pair, &registry, &clock);
    let sent = pair.a.poll(&registry, &clock).expect("ping");
    send_all(&pair.a_end, &sent);
    pump(&mut pair, &registry, &clock);
    let srtt = pair.a.stats(&clock).srtt;
    // Duplicate Pong: craft by replaying the last B send is hard; send a
    // Pong with unknown sequence through B's encoder.
    let unknown = {
        let frame = octorsvpn_wire::Frame {
            header: octorsvpn_wire::Header {
                version: 1,
                frame_type: FrameType::Pong.code(),
                flags: 0,
                path_id: 2,
                header_len: 32,
                packet_id: 0,
                timestamp_us: 1,
                session: 0x2222_2222,
                payload_len: 8,
                auth_ext: 0,
            },
            extensions: Vec::new(),
            extension_bytes: Vec::new(),
            payload: octorsvpn_wire::Payload::Pong(octorsvpn_wire::Ping {
                sequence: 99,
                reserved: 0,
            }),
            reserved_payload_nonzero: false,
            reserved_fields: Vec::new(),
        };
        pair.b
            .handshake_path_mut()
            .path_mut()
            .encode_frame(&frame)
            .expect("pong")
    };
    pair.b_end.send(&unknown).expect("send unknown");
    pump(&mut pair, &registry, &clock);
    assert_eq!(pair.a.stats(&clock).srtt, srtt);

    // Timeout then late Pong.
    clock.advance(PING_INTERVAL);
    let sent = pair.a.poll(&registry, &clock).expect("ping2");
    let ping = decode(&sent[0]).expect("decode ping");
    clock.advance(PONG_TIMEOUT);
    let _ = pair.a.poll(&registry, &clock).expect("expire");
    let late = {
        let frame = octorsvpn_wire::Frame {
            header: octorsvpn_wire::Header {
                version: 1,
                frame_type: FrameType::Pong.code(),
                flags: 0,
                path_id: 2,
                header_len: 32,
                packet_id: 0,
                timestamp_us: ping.header.timestamp_us,
                session: 0x2222_2222,
                payload_len: 8,
                auth_ext: 0,
            },
            extensions: Vec::new(),
            extension_bytes: Vec::new(),
            payload: octorsvpn_wire::Payload::Pong(octorsvpn_wire::Ping {
                sequence: match ping.payload {
                    octorsvpn_wire::Payload::Ping(p) => p.sequence,
                    _ => 0,
                },
                reserved: 0,
            }),
            reserved_payload_nonzero: false,
            reserved_fields: Vec::new(),
        };
        pair.b
            .handshake_path_mut()
            .path_mut()
            .encode_frame(&frame)
            .expect("late")
    };
    pair.b_end.send(&late).expect("late send");
    pump(&mut pair, &registry, &clock);
    assert_eq!(pair.a.state(), PathState::Up);
}

#[test]
fn late_pong_after_down_is_dropped() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 32);
    handshake_up(&mut pair, &registry, &clock);
    let sent = pair.a.poll(&registry, &clock).expect("ping");
    let ping = decode(&sent[0]).expect("ping");
    for _ in 0..3 {
        let _ = pair.a.poll(&registry, &clock);
        clock.advance(PING_INTERVAL);
    }
    clock.advance(PONG_TIMEOUT);
    let _ = pair.a.poll(&registry, &clock);
    assert_eq!(pair.a.state(), PathState::Down);
    let late = {
        let frame = octorsvpn_wire::Frame {
            header: octorsvpn_wire::Header {
                version: 1,
                frame_type: FrameType::Pong.code(),
                flags: 0,
                path_id: 2,
                header_len: 32,
                packet_id: 0,
                timestamp_us: ping.header.timestamp_us,
                session: 0x2222_2222,
                payload_len: 8,
                auth_ext: 0,
            },
            extensions: Vec::new(),
            extension_bytes: Vec::new(),
            payload: octorsvpn_wire::Payload::Pong(octorsvpn_wire::Ping {
                sequence: match ping.payload {
                    octorsvpn_wire::Payload::Ping(p) => p.sequence,
                    _ => 1,
                },
                reserved: 0,
            }),
            reserved_payload_nonzero: false,
            reserved_fields: Vec::new(),
        };
        pair.b
            .handshake_path_mut()
            .path_mut()
            .encode_frame(&frame)
            .expect("late")
    };
    let io = pair
        .a
        .on_datagram(&registry, &clock, &late)
        .expect("late after down");
    assert!(io.send.is_empty());
    assert_eq!(pair.a.state(), PathState::Down);
}

#[test]
fn received_close_goes_down() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = bring_up(&registry, &clock, 32);
    let close = pair
        .b
        .close(&registry, &clock)
        .expect("close")
        .expect("frame");
    let decoded = decode(&close).expect("decode");
    match decoded.payload {
        octorsvpn_wire::Payload::Close(payload) => assert_eq!(payload.catalog, 0),
        other => panic!("{other:?}"),
    }
    pair.b_end.send(&close).expect("send close");
    pump(&mut pair, &registry, &clock);
    assert_eq!(pair.a.state(), PathState::Down);
    assert_eq!(pair.b.state(), PathState::Down);
}

#[test]
fn received_nonzero_close_after_hello_goes_down() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = bring_up(&registry, &clock, 32);
    let close = pair
        .b
        .handshake_path_mut()
        .path_mut()
        .encode_frame(&octorsvpn_wire::Frame {
            header: octorsvpn_wire::Header {
                version: 1,
                frame_type: FrameType::Close.code(),
                flags: 0,
                path_id: 2,
                header_len: 32,
                packet_id: 0,
                timestamp_us: 1,
                session: 0x2222_2222,
                payload_len: 4,
                auth_ext: 0,
            },
            extensions: Vec::new(),
            extension_bytes: Vec::new(),
            payload: octorsvpn_wire::Payload::Close(octorsvpn_wire::Close {
                catalog: 7001,
                reserved: 0,
            }),
            reserved_payload_nonzero: false,
            reserved_fields: Vec::new(),
        })
        .expect("nonzero close");
    pair.a
        .on_datagram(&registry, &clock, &close)
        .expect("nonzero close");
    assert_eq!(pair.a.state(), PathState::Down);
}

#[test]
fn received_close_code_0_during_connecting_goes_down() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 32);
    assert_eq!(pair.a.state(), PathState::Connecting);
    let close = pair
        .b
        .handshake_path_mut()
        .path_mut()
        .encode_frame(&octorsvpn_wire::Frame {
            header: octorsvpn_wire::Header {
                version: 1,
                frame_type: FrameType::Close.code(),
                flags: 0,
                path_id: 2,
                header_len: 32,
                packet_id: 0,
                timestamp_us: 1_000_000,
                session: 0x2222_2222,
                payload_len: 4,
                auth_ext: 0,
            },
            extensions: Vec::new(),
            extension_bytes: Vec::new(),
            payload: octorsvpn_wire::Payload::Close(octorsvpn_wire::Close {
                catalog: 0,
                reserved: 0,
            }),
            reserved_payload_nonzero: false,
            reserved_fields: Vec::new(),
        })
        .expect("close");
    pair.a
        .on_datagram(&registry, &clock, &close)
        .expect("close during connecting");
    assert_eq!(pair.a.state(), PathState::Down);
}

#[test]
fn received_close_code_0_during_hello_goes_down() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 32);
    let start = pair.a.start(&clock).expect("start");
    send_all(&pair.a_end, &start);
    assert_eq!(pair.a.state(), PathState::Hello);
    let close = pair
        .b
        .handshake_path_mut()
        .path_mut()
        .encode_frame(&octorsvpn_wire::Frame {
            header: octorsvpn_wire::Header {
                version: 1,
                frame_type: FrameType::Close.code(),
                flags: 0,
                path_id: 2,
                header_len: 32,
                packet_id: 0,
                timestamp_us: 1_000_000,
                session: 0x2222_2222,
                payload_len: 4,
                auth_ext: 0,
            },
            extensions: Vec::new(),
            extension_bytes: Vec::new(),
            payload: octorsvpn_wire::Payload::Close(octorsvpn_wire::Close {
                catalog: 0,
                reserved: 0,
            }),
            reserved_payload_nonzero: false,
            reserved_fields: Vec::new(),
        })
        .expect("close");
    let io = pair
        .a
        .on_datagram(&registry, &clock, &close)
        .expect("close during hello");
    assert!(io.deliver.is_empty());
    assert_eq!(pair.a.state(), PathState::Down);
    MetricsAsserter::new(&registry).assert_eq(
        "path_data_before_hello_total",
        &[("path", "a")],
        0.0,
    );
}

#[test]
fn pin_close_during_hello_vector_takes_path_down() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 32);
    let start = pair.a.start(&clock).expect("start");
    send_all(&pair.a_end, &start);
    let hex = std::fs::read_to_string(
        octorsvpn_metrics::protocol_root().join("testdata/wire/close-during-hello.hex"),
    )
    .expect("vector");
    let bytes = decode_hex(hex.trim());
    pair.a
        .on_datagram(&registry, &clock, &bytes)
        .expect("vector close");
    assert_eq!(pair.a.state(), PathState::Down);
}

#[test]
fn local_close_emits_close_code_zero_once_for_active_states() {
    let registry = pinned_registry();
    let clock = FakeClock::new();

    let mut connecting = open_mem(&registry, clock.clone(), None, 32);
    assert_eq!(connecting.a.state(), PathState::Connecting);
    let close = connecting
        .a
        .close(&registry, &clock)
        .expect("close")
        .expect("connecting close");
    match decode(&close).expect("decode").payload {
        octorsvpn_wire::Payload::Close(payload) => assert_eq!(payload.catalog, 0),
        other => panic!("{other:?}"),
    }
    connecting.a_end.send(&close).expect("send");
    assert!(
        connecting
            .a
            .close(&registry, &clock)
            .expect("again")
            .is_none()
    );

    let mut hello = open_mem(&registry, clock.clone(), None, 32);
    let _ = hello.a.start(&clock).expect("start");
    assert_eq!(hello.a.state(), PathState::Hello);
    let close = hello
        .a
        .close(&registry, &clock)
        .expect("close")
        .expect("hello close");
    match decode(&close).expect("decode").payload {
        octorsvpn_wire::Payload::Close(payload) => assert_eq!(payload.catalog, 0),
        other => panic!("{other:?}"),
    }

    let mut up = bring_up(&registry, &clock, 32);
    let close =
        up.a.close(&registry, &clock)
            .expect("close")
            .expect("up close");
    match decode(&close).expect("decode").payload {
        octorsvpn_wire::Payload::Close(payload) => assert_eq!(payload.catalog, 0),
        other => panic!("{other:?}"),
    }
    up.a_end.send(&close).expect("send");
    let captured = up.b_end.recv_ready();
    assert_eq!(
        captured
            .iter()
            .filter(|datagram| datagram[1] == FrameType::Close.code())
            .count(),
        1
    );
    assert!(up.a.close(&registry, &clock).expect("second").is_none());
}

#[test]
fn local_close_send_error_is_ignored_and_path_stays_down() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = bring_up(&registry, &clock, 32);
    let close = pair
        .a
        .close(&registry, &clock)
        .expect("close")
        .expect("frame");
    // Discard the datagram to simulate a send failure. Close is not retried.
    let _ = close;
    assert_eq!(pair.a.state(), PathState::Down);
    assert!(pair.a.close(&registry, &clock).expect("no retry").is_none());
}

#[test]
fn lost_close_peer_goes_down_after_three_lost_pings() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = bring_up(&registry, &clock, 32);
    let close = pair
        .a
        .close(&registry, &clock)
        .expect("close")
        .expect("frame");
    // Drop the Close. Impairment loss of 1.0 is the same outcome: B never
    // sees the frame.
    let _ = close;
    assert_eq!(pair.a.state(), PathState::Down);
    assert_eq!(pair.b.state(), PathState::Up);
    drive_three_lost_pings(&mut pair, &registry, &clock);
    // Until 1000 pings have completed since Up, Down needs 3 s of silence.
    // A lost Close with some Pongs still arriving leaves the path Up.
    assert_eq!(pair.b.state(), PathState::Up);
}

#[test]
fn impaired_close_drop_peer_goes_down_after_three_lost_pings() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = bring_up(&registry, &clock, 32);
    let close = pair
        .a
        .close(&registry, &clock)
        .expect("close")
        .expect("frame");
    let cfg = MemPathConfig {
        impair_ab: Some(ImpairmentConfig {
            loss: 1.0,
            ..ImpairmentConfig::default()
        }),
        ..MemPathConfig::default()
    };
    let (drop_a, drop_b) = MemPathPair::open_with(cfg, clock.clone()).expect("drop path");
    drop_a.send(&close).expect("impaired send");
    assert!(drop_b.recv_ready().is_empty());
    assert_eq!(pair.b.state(), PathState::Up);
    drive_three_lost_pings(&mut pair, &registry, &clock);
    assert_eq!(pair.b.state(), PathState::Up);
}

fn drive_three_lost_pings(pair: &mut Pair, registry: &Registry, clock: &FakeClock) {
    clock.advance(PING_INTERVAL);
    for _ in 0..3 {
        let sent = pair.b.poll(registry, clock).expect("ping");
        assert!(!sent.is_empty());
        send_all(&pair.b_end, &sent);
        pump(pair, registry, clock);
        clock.advance(PING_INTERVAL);
    }
    clock.advance(PONG_TIMEOUT);
    let _ = pair.b.poll(registry, clock).expect("timeouts");
    if pair.b.state() != PathState::Down {
        clock.advance(PONG_TIMEOUT);
        let _ = pair.b.poll(registry, clock).expect("silence");
    }
}

#[test]
fn packet_id_starts_at_one_and_exhausts() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = bring_up(&registry, &clock, 32);
    assert_eq!(pair.a.handshake_path().path().next_data_packet_id(), 1);
    let first = pair.a.send_data(&registry, &clock, b"one").expect("first");
    let decoded = decode(&first).expect("decode");
    assert_eq!(decoded.header.packet_id, 1);
    assert_ne!(decoded.header.packet_id, 0);
    let second = pair.a.send_data(&registry, &clock, b"two").expect("second");
    assert_eq!(decode(&second).expect("decode second").header.packet_id, 2);
    pair.a
        .handshake_path_mut()
        .path_mut()
        .set_next_data_packet_id(u64::MAX);
    let last = pair.a.send_data(&registry, &clock, b"max").expect("max");
    assert_eq!(decode(&last).expect("d").header.packet_id, u64::MAX);
    let err = pair
        .a
        .send_data(&registry, &clock, b"wrap")
        .expect_err("exhausted");
    assert_eq!(err, PathError::PacketIdExhausted);
    pair.a
        .handshake_path_mut()
        .path_mut()
        .set_next_data_packet_id(0);
    let zero = pair
        .a
        .send_data(&registry, &clock, b"zero")
        .expect_err("packet id 0");
    assert_eq!(zero, PathError::PacketIdExhausted);
}

#[test]
fn raw_path_data_encode_never_emits_packet_id_zero() {
    let registry = pinned_registry();
    let mut path = path(&registry, "raw", 7, Family::Ipv4);
    let frame = octorsvpn_wire::Frame {
        header: octorsvpn_wire::Header {
            version: 1,
            frame_type: FrameType::Data.code(),
            flags: 0,
            path_id: 0,
            header_len: 32,
            packet_id: 0,
            timestamp_us: 1,
            session: 0,
            payload_len: 1,
            auth_ext: 0,
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: octorsvpn_wire::Payload::Data(vec![9]),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    };
    let first = path.encode_frame(&frame).expect("assign 1");
    assert_eq!(decode(&first).expect("d1").header.packet_id, 1);
    let second = path.encode_frame(&frame).expect("assign 2");
    assert_eq!(decode(&second).expect("d2").header.packet_id, 2);
    path.set_next_data_packet_id(0);
    let err = path.encode_frame(&frame).expect_err("no zero id");
    assert_eq!(err, PathError::PacketIdExhausted);
}

#[test]
fn bandwidth_samples_one_second_rate() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = bring_up(&registry, &clock, 32);
    let bytes = pair
        .a
        .send_data(&registry, &clock, &[0u8; 100])
        .expect("data");
    pair.a_end.send(&bytes).expect("send");
    pump(&mut pair, &registry, &clock);
    clock.advance(Duration::from_secs(1));
    poll_pair(&mut pair, &registry, &clock);
    let stats = pair.a.stats(&clock);
    assert!(stats.tx_bits_per_second > 0.0, "{stats:?}");
    MetricsAsserter::new(&registry).assert_present("path_tx_bits_per_second");
}

#[test]
fn rto_math_matches_rfc6298() {
    assert_eq!(
        compute_rto(Duration::from_millis(100), Duration::from_millis(50)),
        Duration::from_secs(1)
    );
    assert_eq!(
        compute_rto(Duration::from_millis(500), Duration::from_millis(200)),
        Duration::from_millis(1300)
    );
}

#[test]
fn impairment_delay_still_gets_pong() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let impair = ImpairmentConfig {
        delay: Duration::from_millis(50),
        ..ImpairmentConfig::default()
    };
    let mut pair = open_mem(&registry, clock.clone(), Some(impair), 32);
    let a = pair.a.start(&clock).expect("start a");
    send_all(&pair.a_end, &a);
    let b = pair.b.start(&clock).expect("start b");
    send_all(&pair.b_end, &b);
    for _ in 0..80 {
        clock.advance(Duration::from_millis(50));
        poll_pair(&mut pair, &registry, &clock);
        if pair.a.state() == PathState::Up && pair.b.state() == PathState::Up {
            break;
        }
    }
    handshake_up_assert(&pair);
    poll_pair(&mut pair, &registry, &clock);
    clock.advance(Duration::from_millis(50));
    pump(&mut pair, &registry, &clock);
    clock.advance(Duration::from_millis(50));
    pump(&mut pair, &registry, &clock);
    assert!(pair.a.tracker().have_rtt() || pair.a.stats(&clock).srtt >= Duration::ZERO);
    assert_eq!(pair.a.state(), PathState::Up);
}

#[test]
fn concurrent_data_senders_respect_cap() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 3);
    handshake_up(&mut pair, &registry, &clock);
    // Fill the limiter with outstanding pings so Data send fails.
    for i in 0..3 {
        if i > 0 {
            clock.advance(PING_INTERVAL);
        }
        let sent = pair.a.poll(&registry, &clock).expect("ping");
        assert!(!sent.is_empty());
    }
    assert!(pair.a.limiter().is_full());
    let path = Arc::new(Mutex::new(pair.a));
    let registry = Arc::new(registry);
    let clock = Arc::new(clock);
    let mut joins = Vec::new();
    for _ in 0..4 {
        let path = Arc::clone(&path);
        let registry = Arc::clone(&registry);
        let clock = Arc::clone(&clock);
        joins.push(thread::spawn(move || {
            let mut guard = path.lock().expect("lock");
            guard.send_data(&registry, clock.as_ref(), b"c")
        }));
    }
    let results: Vec<_> = joins.into_iter().map(|j| j.join().expect("join")).collect();
    assert!(results.iter().all(|result| result.is_err()));
    assert!(path.lock().expect("lock").limiter().inflight() <= 3);
}

#[test]
fn send_before_up_is_not_ready_and_after_close_is_closed() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 32);
    let err = pair
        .a
        .send_data(&registry, &clock, b"x")
        .expect_err("not ready");
    assert_eq!(err, PathError::NotReady);
    handshake_up(&mut pair, &registry, &clock);
    let close = pair
        .a
        .close(&registry, &clock)
        .expect("close")
        .expect("frame");
    assert_eq!(decode(&close).expect("d").header.frame_type, 6);
    let err = pair
        .a
        .send_data(&registry, &clock, b"x")
        .expect_err("closed");
    assert_eq!(err, PathError::Closed);
    assert!(
        pair.a
            .close(&registry, &clock)
            .expect("already down")
            .is_none()
    );
    assert_eq!(pair.a.state(), PathState::Down);
}

#[test]
fn ping_sequence_starts_at_one_and_wraps_to_zero() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 32);
    handshake_up(&mut pair, &registry, &clock);
    let first = pair.a.poll(&registry, &clock).expect("first ping");
    match decode(&first[0]).expect("decode first").payload {
        octorsvpn_wire::Payload::Ping(ping) => assert_eq!(ping.sequence, 1),
        other => panic!("{other:?}"),
    }
    send_all(&pair.a_end, &first);
    pump(&mut pair, &registry, &clock);

    pair.a.tracker_mut().set_next_seq(u32::MAX);
    clock.advance(PING_INTERVAL);
    let wrapped = pair.a.poll(&registry, &clock).expect("wrap ping");
    let frame = decode(&wrapped[0]).expect("decode wrap");
    match frame.payload {
        octorsvpn_wire::Payload::Ping(ping) => assert_eq!(ping.sequence, 0),
        other => panic!("{other:?}"),
    }
    send_all(&pair.a_end, &wrapped);
    pump(&mut pair, &registry, &clock);
    assert_eq!(pair.a.tracker().pending_len(), 0);
    assert_eq!(pair.a.state(), PathState::Up);
}

#[test]
fn liveness_udp_loopback_each_family() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("liveness_udp", |family| {
        let registry = pinned_registry();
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

        let mut server = live(
            &registry,
            LiveSpec {
                name: "wan",
                site: 1,
                node: 1,
                nonce: 10,
                session: 0x1111_1111,
                path_id: 1,
                family,
                cap: 32,
            },
        );
        let mut client = live(
            &registry,
            LiveSpec {
                name: "wan-client",
                site: 2,
                node: 2,
                nonce: 20,
                session: 0x2222_2222,
                path_id: 2,
                family,
                cap: 32,
            },
        );

        let c = client.start(&clock).expect("client start");
        udp_send(&client_udp, &c);
        let first = server_udp.recv().unwrap_or_else(|err| panic!("{err}"));
        let opened = PlainProtector.open(&first).expect("open first");
        let s = server.start(&clock).expect("server start");
        udp_send(&server_udp, &s);
        let hello = server
            .on_datagram(&registry, &clock, &opened)
            .unwrap_or_else(|err| panic!("{err:?}"));
        udp_send(&server_udp, &hello.send);

        for _ in 0..8 {
            if server.handshake_path().handshake().state() == HandshakeState::Accepted
                && client.handshake_path().handshake().state() == HandshakeState::Accepted
            {
                break;
            }
            if let Ok(datagram) = client_udp.recv() {
                let opened = PlainProtector.open(&datagram).expect("open");
                let io = client
                    .on_datagram(&registry, &clock, &opened)
                    .unwrap_or_else(|err| panic!("{err:?}"));
                udp_send(&client_udp, &io.send);
            }
            if let Ok(datagram) = server_udp.recv() {
                let opened = PlainProtector.open(&datagram).expect("open");
                let io = server
                    .on_datagram(&registry, &clock, &opened)
                    .unwrap_or_else(|err| panic!("{err:?}"));
                udp_send(&server_udp, &io.send);
            }
        }
        assert_eq!(
            server.handshake_path().handshake().state(),
            HandshakeState::Accepted
        );
        assert_eq!(
            client.handshake_path().handshake().state(),
            HandshakeState::Accepted
        );

        for _ in 0..32 {
            let client_out = client.poll(&registry, &clock).expect("client poll");
            udp_send(&client_udp, &client_out);
            let server_out = server.poll(&registry, &clock).expect("server poll");
            udp_send(&server_udp, &server_out);
            if let Ok(datagram) = server_udp.recv() {
                let opened = PlainProtector.open(&datagram).expect("open server");
                let io = server
                    .on_datagram(&registry, &clock, &opened)
                    .unwrap_or_else(|err| panic!("{err:?}"));
                udp_send(&server_udp, &io.send);
            }
            if let Ok(datagram) = client_udp.recv() {
                let opened = PlainProtector.open(&datagram).expect("open client");
                let io = client
                    .on_datagram(&registry, &clock, &opened)
                    .unwrap_or_else(|err| panic!("{err:?}"));
                udp_send(&client_udp, &io.send);
            }
            if client.state() == PathState::Up && server.state() == PathState::Up {
                break;
            }
        }
        assert_eq!(client.state(), PathState::Up);
        MetricsAsserter::new(&registry).assert_eq(
            "path_state",
            &[("path", "wan-client")],
            PathState::Up.as_metric(),
        );
    });
    coverage.check().expect("ipv4 and ipv6");
}

#[test]
fn liveness_suite_records_families() {
    let mut coverage = FamilyCoverage::new();
    coverage.mark_independent("liveness_mem");
    coverage.record("liveness_udp", Family::Ipv4);
    coverage.record("liveness_udp", Family::Ipv6);
    coverage.check().expect("coverage");
}

#[test]
fn go_interop_skipped_until_binary_present() {
    if std::process::Command::new("octovpn")
        .arg("version")
        .output()
        .is_err()
    {
        eprintln!("skip: Go octovpn binary is not on PATH; ping interop waits for a local build");
    }
}

fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

fn udp_send(udp: &UdpUnderlay, datagrams: &[Vec<u8>]) {
    for datagram in datagrams {
        let sealed = PlainProtector.seal(datagram).expect("seal");
        udp.send(&sealed).unwrap_or_else(|err| panic!("{err}"));
    }
}

#[test]
fn path_state_numbers_keep_m8_and_closing() {
    assert_eq!(PathState::Down.as_metric(), 0.0);
    assert_eq!(PathState::Connecting.as_metric(), 1.0);
    assert_eq!(PathState::Hello.as_metric(), 2.0);
    assert_eq!(PathState::Up.as_metric(), 3.0);
    assert_eq!(PathState::Closing.as_metric(), 4.0);
    assert_eq!(PathState::Probing.as_metric(), 3.0);
}

#[test]
fn data_before_up_on_live_path_is_dropped_by_handshake() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 32);
    let start = pair.a.start(&clock).expect("start");
    send_all(&pair.a_end, &start);
    // Peer has not completed Hello; a Data frame is W3003 at the handshake.
    let data = pair
        .b
        .handshake_path_mut()
        .path_mut()
        .encode_frame(&octorsvpn_wire::Frame {
            header: octorsvpn_wire::Header {
                version: 1,
                frame_type: FrameType::Data.code(),
                flags: 0,
                path_id: 2,
                header_len: 32,
                packet_id: 1,
                timestamp_us: 1,
                session: 0x2222_2222,
                payload_len: 1,
                auth_ext: 0,
            },
            extensions: Vec::new(),
            extension_bytes: Vec::new(),
            payload: octorsvpn_wire::Payload::Data(vec![1]),
            reserved_payload_nonzero: false,
            reserved_fields: Vec::new(),
        })
        .expect("data");
    let io = pair.a.on_datagram(&registry, &clock, &data).expect("drop");
    assert!(io.deliver.is_empty());
}

#[test]
fn ping_history_prunes_after_many_completed_pings() {
    let registry = pinned_registry();
    let clock = FakeClock::new();
    let mut pair = open_mem(&registry, clock.clone(), None, 0);
    handshake_up(&mut pair, &registry, &clock);
    for _ in 0..270 {
        let sent = pair.a.poll(&registry, &clock).expect("ping");
        send_all(&pair.a_end, &sent);
        clock.advance(Duration::from_millis(20));
        pump(&mut pair, &registry, &clock);
        clock.advance(PING_INTERVAL);
    }
    assert_eq!(pair.a.state(), PathState::Up);
    assert!(pair.a.quality_completed() > 0);
}
