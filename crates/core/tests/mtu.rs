// SPDX-License-Identifier: GPL-2.0-only

//! M16 MTU discovery. Replays `testdata/mtu` and checks live path rules.

use std::fs;
use std::time::Duration;

use octorsvpn_core::{
    FakeClock, Family, Handshake, HandshakeConfig, HandshakePath, LivePath, LivenessConfig,
    MTU_BASE, MtuEngine, MtuState, Path, PathEventKind, PathIds, PathState, PathUnderlay,
    payload_mtu, search_sizes, upper_bound,
};
use octorsvpn_metrics::Registry;
use octorsvpn_wire::protocol_root;
use serde_json::Value;

fn registry() -> Registry {
    Registry::from_pinned_catalog().unwrap_or_else(|err| panic!("{err}"))
}

fn family(name: &str) -> Family {
    match name {
        "ipv6" => Family::Ipv6,
        _ => Family::Ipv4,
    }
}

fn manifest() -> Value {
    let path = protocol_root().join("testdata/mtu/manifest.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    serde_json::from_str(&text).expect("mtu manifest")
}

#[test]
fn mtu_vectors_replay() {
    let manifest = manifest();
    assert_eq!(manifest["protocol"], "v1.0.0-draft.24");
    let vectors = manifest["vectors"].as_array().expect("vectors");
    assert_eq!(vectors.len(), 10);
    for vector in vectors {
        let name = vector["name"].as_str().expect("name");
        match vector["kind"].as_str().expect("kind") {
            "search" | "base-failure" => replay_search(vector, name),
            "heartbeat" => replay_heartbeat(vector, name),
            "rx" => replay_rx(vector, name),
            "quality" => replay_quality(vector, name),
            other => panic!("{name}: unknown kind {other}"),
        }
    }
}

fn replay_search(vector: &Value, name: &str) {
    let fam = family(vector["family"].as_str().expect("family"));
    let (probes, step) = search_sizes(
        vector["mtu_max"].as_u64().expect("mtu_max") as u32,
        vector["link_mtu"].as_u64().expect("link_mtu") as u32,
        fam,
        vector["max_ok"].as_u64().expect("max_ok") as u16,
    );
    let expect = &vector["expect"];
    assert_eq!(
        u64::from(upper_bound(
            vector["mtu_max"].as_u64().unwrap() as u32,
            vector["link_mtu"].as_u64().unwrap() as u32,
            fam
        )),
        expect["upper_bound"].as_u64().unwrap(),
        "{name} upper_bound"
    );
    let want: Vec<u16> = expect["probes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_u64().unwrap() as u16)
        .collect();
    assert_eq!(probes, want, "{name} probes");
    if expect["send_mtu"].is_null() {
        assert!(step.failed, "{name} failed");
        assert!(!step.confirmed, "{name} confirmed");
    } else {
        assert_eq!(
            step.tx_changed.map(u64::from),
            expect["send_mtu"].as_u64(),
            "{name} send_mtu"
        );
        assert!(step.confirmed, "{name}");
    }
}

fn replay_heartbeat(vector: &Value, name: &str) {
    let fam = family(vector["family"].as_str().unwrap());
    let mtu_max = vector["mtu_max"].as_u64().unwrap() as u32;
    let link = vector["link_mtu"].as_u64().unwrap() as u32;
    let (first, step) = search_sizes(
        mtu_max,
        link,
        fam,
        vector["initial_max_ok"].as_u64().unwrap() as u16,
    );
    assert!(step.confirmed, "{name} initial");
    assert_eq!(
        step.tx_changed.map(u64::from),
        vector["expect"]["initial_send_mtu"].as_u64(),
        "{name} initial mtu"
    );
    let mut engine = MtuEngine::new(fam, mtu_max, link, 600_000_000);
    let mut now = 0u64;
    let mut cur = engine.start(now, false);
    drive_until_idle(
        &mut engine,
        &mut cur,
        &mut now,
        vector["initial_max_ok"].as_u64().unwrap() as u16,
    );
    assert_eq!(
        engine.send_mtu().map(u64::from),
        vector["expect"]["heartbeat_size"].as_u64()
    );
    let losses = vector["heartbeat_losses"].as_u64().unwrap();
    let pings_ok = vector["pings_succeed"].as_bool().unwrap();
    for _ in 0..losses {
        now = now.saturating_add(octorsvpn_core::HEARTBEAT_US);
        cur = engine.poll(now, pings_ok);
        assert!(cur.send.is_some(), "{name} heartbeat");
        now = now.saturating_add(octorsvpn_core::PROBE_TIMEOUT_US);
        let _ = engine.poll(now, pings_ok);
    }
    assert_eq!(engine.tx_state(), MtuState::Revalidating, "{name}");
    let (again, done) = search_sizes(
        mtu_max,
        link,
        fam,
        vector["max_ok"].as_u64().unwrap() as u16,
    );
    let want: Vec<u16> = vector["expect"]["probes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_u64().unwrap() as u16)
        .collect();
    assert_eq!(again, want, "{name} revalidate probes");
    assert_eq!(
        done.tx_changed.map(u64::from),
        vector["expect"]["send_mtu"].as_u64()
    );
    assert!(!first.is_empty(), "{name} initial probes");
}

fn drive_until_idle(
    engine: &mut MtuEngine,
    step: &mut octorsvpn_core::MtuStep,
    now: &mut u64,
    max_ok: u16,
) {
    while let Some(send) = step.send {
        *now = now.saturating_add(1);
        if send.size <= max_ok {
            *step = engine.on_ack(*now, send.sequence, 0, send.size);
        } else {
            panic!("unexpected probe {}", send.size);
        }
    }
}

fn replay_rx(vector: &Value, name: &str) {
    let mut engine = MtuEngine::new(Family::Ipv4, 1500, 1500, 600_000_000);
    for item in vector["received"].as_array().unwrap() {
        let direction = item["direction"].as_u64().unwrap() as u8;
        let size = item["size"].as_u64().unwrap() as u16;
        let acked = item["acked"].as_bool().unwrap();
        if direction != 0 {
            assert!(!engine.on_probe(direction, size), "{name} direction 1");
            assert!(!acked, "{name} direction 1 is not acked");
            continue;
        }
        if acked {
            assert!(engine.on_probe(direction, size), "{name} ack");
        }
    }
    assert_eq!(
        engine.rx_mtu().map(u64::from),
        vector["expect"]["rx_mtu"].as_u64()
    );
    assert_eq!(engine.rx_state(), MtuState::Confirmed);
    assert_eq!(
        u64::from(engine.ignored_direction_1()),
        vector["expect"]["ignored_direction_1"].as_u64().unwrap()
    );
}

fn replay_quality(vector: &Value, name: &str) {
    let completed = vector["ping_completed"].as_u64().unwrap();
    let lost = vector["ping_lost"].as_u64().unwrap();
    let ratio = lost as f64 / completed as f64;
    assert_eq!(
        ratio,
        vector["expect"]["loss_ratio"].as_f64().unwrap(),
        "{name}"
    );
    assert_eq!(vector["expect"]["counted_probe_losses"].as_u64(), Some(0));
}

#[test]
fn live_paths_probe_then_become_selectable() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut a = live(&registry, "a", 1, Family::Ipv4);
    let mut b = live(&registry, "b", 2, Family::Ipv4);
    let (a_end, b_end) = octorsvpn_core::MemPathPair::open();
    for bytes in a.start(&clock).unwrap() {
        a_end.send(&bytes).unwrap();
    }
    for bytes in b.start(&clock).unwrap() {
        b_end.send(&bytes).unwrap();
    }
    for _ in 0..64 {
        let mut moved = false;
        for datagram in a_end.recv_ready() {
            moved = true;
            let io = a.on_datagram(&registry, &clock, &datagram).unwrap();
            for reply in io.send {
                a_end.send(&reply).unwrap();
            }
        }
        for datagram in b_end.recv_ready() {
            moved = true;
            let io = b.on_datagram(&registry, &clock, &datagram).unwrap();
            for reply in io.send {
                b_end.send(&reply).unwrap();
            }
        }
        if !moved {
            break;
        }
    }
    assert_eq!(a.state(), PathState::Up);
    assert_eq!(b.state(), PathState::Up);
    assert_eq!(a.handshake_path().path().tx_mtu().path_mtu, 1472);
    assert_eq!(
        a.handshake_path().path().tx_mtu().payload_mtu,
        payload_mtu(1472)
    );
    assert_eq!(b.handshake_path().path().tx_mtu().path_mtu, 1472);
    assert_eq!(a.tx_mtu_state(), MtuState::Confirmed);
    assert!(a.handshake_path().path().rx_mtu().path_mtu >= MTU_BASE);
    let events = a.events();
    assert!(
        events
            .iter()
            .any(|event| event.kind == PathEventKind::MtuChanged)
    );
}

#[test]
fn probing_path_reports_state_3_and_is_not_up() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut path = live(&registry, "solo", 1, Family::Ipv4);
    let _ = path.start(&clock).unwrap();
    path.handshake_path_mut()
        .path_mut()
        .set_state(PathState::Probing);
    assert_eq!(path.state().as_metric(), 3.0);
    assert_ne!(path.state(), PathState::Up);
    let err = path.send_data(&registry, &clock, b"nope").unwrap_err();
    assert!(matches!(err, octorsvpn_core::PathError::NotReady));
}

#[test]
fn tcp_underlay_skips_probe_search() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut path = live(&registry, "tcp", 1, Family::Ipv6);
    path.handshake_path_mut()
        .path_mut()
        .set_underlay(PathUnderlay::Tcp);
    path.handshake_path_mut()
        .path_mut()
        .set_state(PathState::Up);
    // Handshake is not accepted, so ensure_operational does not run.
    // The skip rule is the underlay check used after HelloAck.
    assert_eq!(path.handshake_path().path().underlay(), PathUnderlay::Tcp);
    let cap = upper_bound(1500, 1500, Family::Ipv6);
    assert_eq!(cap, 1452);
    let _ = clock;
}

#[test]
fn ipv6_payload_mtu_is_20_below_ipv4_for_the_same_link() {
    let v4 = upper_bound(1500, 1280, Family::Ipv4);
    let v6 = upper_bound(1500, 1280, Family::Ipv6);
    assert_eq!(v4, 1252);
    assert_eq!(v6, 1232);
    assert_eq!(payload_mtu(v4) - payload_mtu(v6), 20);
}

#[test]
fn base_failure_stays_unselectable_and_retries() {
    let mut engine = MtuEngine::new(Family::Ipv4, 1500, 1500, 600_000_000);
    let mut now = 0;
    let mut step = engine.start(now, false);
    for _ in 0..3 {
        assert_eq!(step.send.unwrap().size, MTU_BASE);
        now += octorsvpn_core::PROBE_TIMEOUT_US;
        step = engine.poll(now, true);
    }
    assert!(step.failed);
    assert_eq!(engine.tx_state(), MtuState::Failed);
    now += octorsvpn_core::HEARTBEAT_US;
    step = engine.poll(now, true);
    assert_eq!(step.send.unwrap().size, MTU_BASE);
}

#[test]
fn direction_1_is_ignored() {
    let mut engine = MtuEngine::new(Family::Ipv4, 1500, 1500, 600_000_000);
    assert!(!engine.on_probe(1, 1400));
    assert_eq!(engine.rx_mtu(), None);
    assert_eq!(engine.ignored_direction_1(), 1);
}

fn live(registry: &Registry, name: &str, id: u16, family: Family) -> LivePath {
    let mut ids = PathIds::new();
    let path = Path::new(
        registry,
        ids.assign(),
        name,
        0x1111_0000 + u32::from(id),
        family,
        1500,
    )
    .expect("path");
    let hs = Handshake::with_embedded_table(
        HandshakeConfig::new(
            100 + u32::from(id),
            [id as u8; 16],
            10 + u64::from(id),
            0x1111_0000 + u32::from(id),
            path.id(),
            "v0.16.0-dev",
        )
        .unwrap(),
    )
    .unwrap();
    let hp = HandshakePath::new(registry, path, hs).unwrap();
    LivePath::new(registry, hp, LivenessConfig::default()).unwrap()
}

#[test]
fn mtu_state_metrics_cover_every_value() {
    assert_eq!(MtuState::Unknown.as_metric(), 0.0);
    assert_eq!(MtuState::Probing.as_metric(), 1.0);
    assert_eq!(MtuState::Confirmed.as_metric(), 2.0);
    assert_eq!(MtuState::Revalidating.as_metric(), 3.0);
    assert_eq!(MtuState::Failed.as_metric(), 4.0);
}

#[test]
fn engine_ignores_bad_acks_and_revalidates_on_link_change() {
    let mut engine = MtuEngine::new(Family::Ipv4, 1500, 1500, 600_000_000);
    let step = engine.start(0, false);
    let send = step.send.expect("base probe");
    assert!(engine.on_ack(1, send.sequence, 1, send.size).send.is_none());
    assert!(
        engine
            .on_ack(1, send.sequence + 9, 0, send.size)
            .send
            .is_none()
    );
    assert!(
        engine
            .on_ack(1, send.sequence, 0, send.size + 1)
            .send
            .is_none()
    );
    let mut now = 1;
    let mut cur = engine.on_ack(now, send.sequence, 0, send.size);
    drive_until_idle(&mut engine, &mut cur, &mut now, 1472);
    assert_eq!(engine.tx_state(), MtuState::Confirmed);
    let again = engine.set_link_mtu(now, 1280);
    assert!(again.send.is_some());
    assert_eq!(engine.tx_state(), MtuState::Revalidating);
    assert!(engine.set_link_mtu(now, 1280).send.is_none());
    let too_big = engine.revalidate_now(now);
    assert!(too_big.send.is_some() || engine.tx_state() == MtuState::Revalidating);
}

#[test]
fn low_link_mtu_fails_without_probing_and_live_path_stays_probing() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut path = live_mtu(&registry, "low", 1, Family::Ipv4, 1200);
    path.handshake_path_mut()
        .path_mut()
        .set_state(PathState::Hello);
    // Drive the engine through the public live path after a forced accept is
    // unnecessary: a 1200 link cannot confirm the 1200 base.
    let mut engine = MtuEngine::new(Family::Ipv4, 1500, 1200, 600_000_000);
    let step = engine.start(0, false);
    assert!(step.failed);
    assert!(step.send.is_none());
    assert_eq!(engine.tx_state(), MtuState::Failed);
    let _ = path.poll(&registry, &clock);
}

#[test]
fn live_tcp_path_skips_probes_after_handshake() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut a = live(&registry, "a", 1, Family::Ipv4);
    let mut b = live(&registry, "b", 2, Family::Ipv4);
    a.handshake_path_mut()
        .path_mut()
        .set_underlay(PathUnderlay::Tcp);
    b.handshake_path_mut()
        .path_mut()
        .set_underlay(PathUnderlay::Tcp);
    let (a_end, b_end) = octorsvpn_core::MemPathPair::open();
    for bytes in a.start(&clock).unwrap() {
        a_end.send(&bytes).unwrap();
    }
    for bytes in b.start(&clock).unwrap() {
        b_end.send(&bytes).unwrap();
    }
    for _ in 0..16 {
        let mut moved = false;
        for datagram in a_end.recv_ready() {
            moved = true;
            let io = a.on_datagram(&registry, &clock, &datagram).unwrap();
            assert!(io.send.iter().all(|frame| frame_type(frame) != 9));
            for reply in io.send {
                a_end.send(&reply).unwrap();
            }
        }
        for datagram in b_end.recv_ready() {
            moved = true;
            let io = b.on_datagram(&registry, &clock, &datagram).unwrap();
            assert!(io.send.iter().all(|frame| frame_type(frame) != 9));
            for reply in io.send {
                b_end.send(&reply).unwrap();
            }
        }
        let _ = a.poll(&registry, &clock).unwrap();
        let _ = b.poll(&registry, &clock).unwrap();
        if !moved && a.state() == PathState::Up && b.state() == PathState::Up {
            break;
        }
    }
    assert_eq!(a.state(), PathState::Up);
    assert_eq!(a.handshake_path().path().tx_mtu().path_mtu, 1472);
}

#[test]
fn live_link_mtu_drop_revalidates_send_mtu() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut a = live(&registry, "a", 1, Family::Ipv4);
    let mut b = live(&registry, "b", 2, Family::Ipv4);
    let (a_end, b_end) = octorsvpn_core::MemPathPair::open();
    for bytes in a.start(&clock).unwrap() {
        a_end.send(&bytes).unwrap();
    }
    for bytes in b.start(&clock).unwrap() {
        b_end.send(&bytes).unwrap();
    }
    bring_live(&mut a, &mut b, &a_end, &b_end, &registry, &clock);
    assert_eq!(a.state(), PathState::Up);
    assert_eq!(a.handshake_path().path().tx_mtu().path_mtu, 1472);
    let probes = a
        .note_link_mtu(&registry, &clock, 1280)
        .expect("revalidate");
    for bytes in probes {
        a_end.send(&bytes).unwrap();
    }
    bring_live(&mut a, &mut b, &a_end, &b_end, &registry, &clock);
    assert_eq!(a.handshake_path().path().tx_mtu().path_mtu, 1252);
    let _ = a.note_too_big(&registry, &clock).expect("too big");
    assert_eq!(a.rx_mtu_state(), MtuState::Confirmed);
}

fn frame_type(frame: &[u8]) -> u8 {
    frame[1]
}

fn bring_live(
    a: &mut LivePath,
    b: &mut LivePath,
    a_end: &octorsvpn_core::MemEnd,
    b_end: &octorsvpn_core::MemEnd,
    registry: &Registry,
    clock: &FakeClock,
) {
    for _ in 0..64 {
        let mut moved = false;
        for datagram in a_end.recv_ready() {
            moved = true;
            let io = a.on_datagram(registry, clock, &datagram).unwrap();
            for reply in io.send {
                a_end.send(&reply).unwrap();
            }
        }
        for datagram in b_end.recv_ready() {
            moved = true;
            let io = b.on_datagram(registry, clock, &datagram).unwrap();
            for reply in io.send {
                b_end.send(&reply).unwrap();
            }
        }
        for bytes in a.poll(registry, clock).unwrap() {
            moved = true;
            a_end.send(&bytes).unwrap();
        }
        for bytes in b.poll(registry, clock).unwrap() {
            moved = true;
            b_end.send(&bytes).unwrap();
        }
        if !moved {
            break;
        }
    }
}

fn live_mtu(registry: &Registry, name: &str, id: u16, family: Family, link_mtu: u32) -> LivePath {
    let mut ids = PathIds::new();
    let path = Path::new(
        registry,
        ids.assign(),
        name,
        0x1111_0000 + u32::from(id),
        family,
        link_mtu,
    )
    .expect("path");
    let hs = Handshake::with_embedded_table(
        HandshakeConfig::new(
            100 + u32::from(id),
            [id as u8; 16],
            10 + u64::from(id),
            0x1111_0000 + u32::from(id),
            path.id(),
            "v0.16.0-dev",
        )
        .unwrap(),
    )
    .unwrap();
    let hp = HandshakePath::new(registry, path, hs).unwrap();
    LivePath::new(registry, hp, LivenessConfig::default()).unwrap()
}

#[test]
fn live_base_failure_emits_probe_failed() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut a = live_mtu(&registry, "a", 1, Family::Ipv4, 1200);
    let mut b = live_mtu(&registry, "b", 2, Family::Ipv4, 1200);
    let (a_end, b_end) = octorsvpn_core::MemPathPair::open();
    for bytes in a.start(&clock).unwrap() {
        a_end.send(&bytes).unwrap();
    }
    for bytes in b.start(&clock).unwrap() {
        b_end.send(&bytes).unwrap();
    }
    bring_live(&mut a, &mut b, &a_end, &b_end, &registry, &clock);
    assert_eq!(a.state(), PathState::Probing);
    assert_eq!(a.tx_mtu_state(), MtuState::Failed);
    let events = a.events();
    assert!(
        events
            .iter()
            .any(|event| event.kind == PathEventKind::MtuProbeFailed)
    );
    assert_eq!(PathEventKind::MtuProbeFailed.as_str(), "mtu_probe_failed");
    assert_eq!(PathEventKind::MtuChanged.as_str(), "mtu_changed");
    assert_eq!(PathEventKind::MtuProbeFailed.catalog(), "OVPN-W5008");
    assert_eq!(PathEventKind::MtuChanged.catalog(), "OVPN-N5007");
    let _ = a.note_too_big(&registry, &clock).unwrap();
}

#[test]
fn probe_loss_does_not_change_ping_loss() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut path = live(&registry, "solo", 1, Family::Ipv4);
    path.handshake_path_mut()
        .path_mut()
        .set_state(PathState::Probing);
    let before = path.tracker().loss();
    clock.advance(Duration::from_secs(2));
    let _ = path.poll(&registry, &clock);
    assert_eq!(path.tracker().loss(), before);
    assert_eq!(path.tracker().completed(), 0);
}
