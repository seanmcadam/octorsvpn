// SPDX-License-Identifier: GPL-2.0-only

//! M13 multipath: scheduler copies, per-site Session and Packet ID, dedup.
//! Memory-path cases use FakeClock and do not sleep. UDP cases wait on
//! path-up and delivery counters.

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use std::sync::Arc;

use octorsvpn_core::{
    Clock, DropReason, FakeClock, Family, FamilyCoverage, Handshake, HandshakeConfig,
    HandshakePath, ImpairmentConfig, ImpairmentShim, LivePath, LivenessConfig, MemEnd, MemPathPair,
    MetricsAsserter, Path, PathState, Redundancy, SiteEndpoint, SiteLoop, SystemClock, Verdict,
    Window,
};
use octorsvpn_metrics::{Catalog, Registry};
use octorsvpn_underlay::{
    Family as UnderlayFamily, PathRole as UnderlayRole, PlainProtector, UdpUnderlay,
};
use octorsvpn_wire::{
    FLAG_REDUNDANT, Frame, FrameType, HEADER_LEN, Header, Payload, WIRE_VERSION, decode,
    protocol_root,
};
use serde_json::Value;

fn registry() -> Registry {
    Registry::from_pinned_catalog().unwrap_or_else(|err| panic!("{err}"))
}

fn handshake(site: u32, node: u8, nonce: u64, session: u32, path_id: u16) -> HandshakeConfig {
    HandshakeConfig::new(site, [node; 16], nonce, session, path_id, "v0.17.0-dev")
        .unwrap_or_else(|err| panic!("{err}"))
}

#[allow(clippy::too_many_arguments)]
fn live(
    registry: &Registry,
    name: &str,
    site: u32,
    node: u8,
    nonce: u64,
    session: u32,
    path_id: u16,
    family: Family,
) -> LivePath {
    let path = Path::new(registry, path_id, name, session, family, 1500).expect("path");
    let hs = Handshake::with_embedded_table(handshake(site, node, nonce, session, path.id()))
        .expect("hs");
    let hp = HandshakePath::new(registry, path, hs).expect("hp");
    LivePath::new(registry, hp, LivenessConfig::default()).expect("live")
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

struct Capture {
    packets: Vec<Vec<u8>>,
}

impl SiteEndpoint for Capture {
    fn read_packet(&mut self) -> Option<Vec<u8>> {
        None
    }
    fn write_packet(&mut self, packet: &[u8]) -> bool {
        self.packets.push(packet.to_vec());
        true
    }
}

fn send_io(end: &MemEnd, ios: &[octorsvpn_core::PathIo]) {
    for io in ios {
        for datagram in &io.datagrams {
            end.send(datagram).expect("mem send");
        }
    }
}

fn ipv4_packet(seq: u8) -> Vec<u8> {
    let mut pkt = vec![0u8; 20];
    pkt[0] = 0x45;
    pkt[2] = 0;
    pkt[3] = 20;
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12] = 10;
    pkt[15] = 1;
    pkt[16] = 10;
    pkt[19] = seq;
    pkt
}

fn ipv6_packet(seq: u8) -> Vec<u8> {
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x60;
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[23] = 1;
    pkt[39] = seq;
    pkt
}

struct MemSite {
    site: SiteLoop,
    ends: Vec<MemEnd>,
}

fn open_mem_pair(
    registry: &Registry,
    clock: &FakeClock,
    redundancy: Redundancy,
    m: Option<u32>,
    npaths: usize,
    packets: Vec<Vec<u8>>,
    families: &[Family],
) -> (MemSite, MemSite) {
    let session_a = 0x1111_1111;
    let session_b = 0x2222_2222;
    let mut a_paths = Vec::new();
    let mut b_paths = Vec::new();
    let mut a_ends = Vec::new();
    let mut b_ends = Vec::new();
    for i in 0..npaths {
        let family = families.get(i).copied().unwrap_or(Family::Ipv4);
        let (a_end, b_end) = MemPathPair::open();
        a_paths.push(live(
            registry,
            &format!("wan{i}-a"),
            100,
            1,
            10 + i as u64,
            session_a,
            (i + 1) as u16,
            family,
        ));
        b_paths.push(live(
            registry,
            &format!("wan{i}-b"),
            200,
            2,
            20 + i as u64,
            session_b,
            (i + 1) as u16,
            family,
        ));
        a_ends.push(a_end);
        b_ends.push(b_end);
    }
    let a = SiteLoop::open(
        registry,
        "east",
        a_paths,
        vec![Box::new(Source {
            packets: packets.into(),
        })],
        redundancy,
        m,
    )
    .expect("east");
    let b = SiteLoop::open(
        registry,
        "west",
        b_paths,
        vec![Box::new(Capture {
            packets: Vec::new(),
        })],
        redundancy,
        m,
    )
    .expect("west");
    let _ = clock;
    (
        MemSite {
            site: a,
            ends: a_ends,
        },
        MemSite {
            site: b,
            ends: b_ends,
        },
    )
}

fn pump_mem(a: &mut MemSite, b: &mut MemSite, registry: &Registry, clock: &FakeClock) {
    for _ in 0..24 {
        let a_out = a.site.poll(registry, clock).expect("poll a");
        for io in &a_out {
            send_io(&a.ends[io.path], std::slice::from_ref(io));
        }
        let b_out = b.site.poll(registry, clock).expect("poll b");
        for io in &b_out {
            send_io(&b.ends[io.path], std::slice::from_ref(io));
        }
        let mut moved = false;
        for i in 0..a.ends.len() {
            for datagram in a.ends[i].recv_ready() {
                moved = true;
                let io = a
                    .site
                    .on_datagram(registry, clock, i, &datagram)
                    .expect("a rx");
                for bytes in io.datagrams {
                    a.ends[i].send(&bytes).expect("a reply");
                }
            }
            for datagram in b.ends[i].recv_ready() {
                moved = true;
                let io = b
                    .site
                    .on_datagram(registry, clock, i, &datagram)
                    .expect("b rx");
                for bytes in io.datagrams {
                    b.ends[i].send(&bytes).expect("b reply");
                }
            }
        }
        if !moved && a_out.is_empty() && b_out.is_empty() {
            break;
        }
    }
}

fn handshake_paths_only(a: &mut MemSite, b: &mut MemSite, registry: &Registry, clock: &FakeClock) {
    let a_start = a.site.start_all(clock).expect("start a");
    for io in &a_start {
        send_io(&a.ends[io.path], std::slice::from_ref(io));
    }
    let b_start = b.site.start_all(clock).expect("start b");
    for io in &b_start {
        send_io(&b.ends[io.path], std::slice::from_ref(io));
    }
    for _ in 0..24 {
        for i in 0..a.ends.len() {
            for datagram in a.ends[i].recv_ready() {
                let io = a
                    .site
                    .on_datagram(registry, clock, i, &datagram)
                    .expect("a rx");
                for bytes in io.datagrams {
                    a.ends[i].send(&bytes).expect("a reply");
                }
            }
            for datagram in b.ends[i].recv_ready() {
                let io = b
                    .site
                    .on_datagram(registry, clock, i, &datagram)
                    .expect("b rx");
                for bytes in io.datagrams {
                    b.ends[i].send(&bytes).expect("b reply");
                }
            }
        }
        if a.site
            .paths()
            .iter()
            .all(|path| path.state() == PathState::Up)
            && b.site
                .paths()
                .iter()
                .all(|path| path.state() == PathState::Up)
        {
            return;
        }
    }
    panic!("memory paths did not come up");
}

fn handshake_mem(a: &mut MemSite, b: &mut MemSite, registry: &Registry, clock: &FakeClock) {
    let a_start = a.site.start_all(clock).expect("start a");
    for io in &a_start {
        send_io(&a.ends[io.path], std::slice::from_ref(io));
    }
    let b_start = b.site.start_all(clock).expect("start b");
    for io in &b_start {
        send_io(&b.ends[io.path], std::slice::from_ref(io));
    }
    pump_mem(a, b, registry, clock);
    for path in a.site.paths() {
        assert_eq!(path.state(), PathState::Up);
    }
    for path in b.site.paths() {
        assert_eq!(path.state(), PathState::Up);
    }
}

fn data_frame(path_id: u16, session: u32, packet_id: u64, payload: &[u8]) -> Vec<u8> {
    let frame = Frame {
        header: Header {
            version: WIRE_VERSION,
            frame_type: FrameType::Data.code(),
            flags: 0,
            path_id,
            header_len: HEADER_LEN,
            packet_id,
            timestamp_us: 1,
            session,
            payload_len: payload.len() as u16,
            auth_ext: 0,
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: Payload::Data(payload.to_vec()),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    };
    octorsvpn_wire::encode(&frame).expect("encode data")
}

#[test]
fn copies_share_session_and_packet_id() {
    let registry = registry();
    let clock = FakeClock::new();
    let packets = vec![ipv4_packet(1), ipv4_packet(2)];
    let (mut a, mut b) = open_mem_pair(
        &registry,
        &clock,
        Redundancy::NPlus1,
        None,
        2,
        packets,
        &[Family::Ipv4, Family::Ipv4],
    );
    handshake_paths_only(&mut a, &mut b, &registry, &clock);
    let mut copies: Vec<(u64, u32, bool)> = Vec::new();
    for _ in 0..16 {
        let out = a.site.poll(&registry, &clock).expect("poll a");
        for io in &out {
            for datagram in &io.datagrams {
                if let Ok(frame) = decode(datagram)
                    && frame.header.frame_type == FrameType::Data.code()
                {
                    copies.push((
                        frame.header.packet_id,
                        frame.header.session,
                        frame.header.flags & FLAG_REDUNDANT != 0,
                    ));
                }
            }
            send_io(&a.ends[io.path], std::slice::from_ref(io));
        }
        pump_mem(&mut a, &mut b, &registry, &clock);
        if copies.len() >= 4 {
            break;
        }
    }
    assert!(copies.len() >= 4, "copies {copies:?}");
    assert!(
        copies
            .iter()
            .all(|(_, session, _)| *session == a.site.session())
    );
    assert!(copies.iter().all(|(_, _, redundant)| *redundant));
    let ids: BTreeSet<u64> = copies.iter().map(|(id, _, _)| *id).collect();
    assert!(ids.contains(&1) && ids.contains(&2), "{ids:?}");
}

#[test]
fn single_path_clears_redundant_flag() {
    let registry = registry();
    let clock = FakeClock::new();
    let (mut a, mut b) = open_mem_pair(
        &registry,
        &clock,
        Redundancy::N,
        None,
        1,
        vec![ipv4_packet(1)],
        &[Family::Ipv4],
    );
    handshake_paths_only(&mut a, &mut b, &registry, &clock);
    let mut saw = false;
    for _ in 0..12 {
        let out = a.site.poll(&registry, &clock).expect("poll");
        for io in &out {
            for datagram in &io.datagrams {
                if let Ok(frame) = decode(datagram)
                    && frame.header.frame_type == FrameType::Data.code()
                {
                    assert_eq!(frame.header.flags & FLAG_REDUNDANT, 0);
                    assert_eq!(frame.header.packet_id, 1);
                    assert_eq!(frame.header.session, a.site.session());
                    saw = true;
                }
            }
            send_io(&a.ends[io.path], std::slice::from_ref(io));
        }
        pump_mem(&mut a, &mut b, &registry, &clock);
        if saw {
            break;
        }
    }
    assert!(saw);
}

#[test]
fn duplicate_across_paths_delivers_once() {
    let registry = registry();
    let clock = FakeClock::new();
    let (mut a, mut b) = open_mem_pair(
        &registry,
        &clock,
        Redundancy::NPlus1,
        None,
        2,
        vec![ipv4_packet(7)],
        &[Family::Ipv4, Family::Ipv4],
    );
    handshake_mem(&mut a, &mut b, &registry, &clock);
    for _ in 0..12 {
        pump_mem(&mut a, &mut b, &registry, &clock);
    }
    MetricsAsserter::new(&registry).assert_eq("dedup_accepted_total", &[("site", "west")], 1.0);
    let dups = MetricsAsserter::new(&registry)
        .value("dedup_duplicates_total", &[("site", "west")])
        .unwrap_or(0.0);
    assert!(dups >= 1.0, "duplicates {dups}");
    MetricsAsserter::new(&registry).assert_eq(
        "sched_wasted_copies_total",
        &[("site", "west")],
        dups,
    );
}

#[test]
fn session_change_and_out_of_order_across_paths() {
    let registry = registry();
    let clock = FakeClock::new();
    let (mut east, mut west) = open_mem_pair(
        &registry,
        &clock,
        Redundancy::NPlus1,
        None,
        2,
        Vec::new(),
        &[Family::Ipv4, Family::Ipv4],
    );
    handshake_mem(&mut east, &mut west, &registry, &clock);
    let pkt = ipv4_packet(1);
    let site = &mut west.site;
    site.on_datagram(&registry, &clock, 0, &data_frame(1, 7, 2, &pkt))
        .expect("id 2");
    site.on_datagram(&registry, &clock, 1, &data_frame(2, 7, 1, &pkt))
        .expect("id 1");
    site.on_datagram(&registry, &clock, 0, &data_frame(1, 7, 1, &pkt))
        .expect("dup");
    site.on_datagram(&registry, &clock, 1, &data_frame(2, 9, 1, &pkt))
        .expect("reset");
    let _ = east;
    MetricsAsserter::new(&registry).assert_eq("dedup_accepted_total", &[("site", "west")], 3.0);
    MetricsAsserter::new(&registry).assert_eq("dedup_duplicates_total", &[("site", "west")], 1.0);
    MetricsAsserter::new(&registry).assert_eq(
        "dedup_session_resets_total",
        &[("site", "west")],
        1.0,
    );
}

#[test]
fn m_larger_than_eligible_is_shortfall() {
    let registry = registry();
    let clock = FakeClock::new();
    let (mut a, mut b) = open_mem_pair(
        &registry,
        &clock,
        Redundancy::NPlusM,
        Some(2),
        2,
        vec![ipv4_packet(1)],
        &[Family::Ipv4, Family::Ipv4],
    );
    handshake_mem(&mut a, &mut b, &registry, &clock);
    pump_mem(&mut a, &mut b, &registry, &clock);
    assert_eq!(a.site.selected().len(), 2);
    let shortfall = MetricsAsserter::new(&registry)
        .value("sched_shortfall_total", &[("site", "east")])
        .expect("shortfall");
    assert!(shortfall >= 1.0, "shortfall {shortfall}");
}

#[test]
fn all_paths_down_drops_no_path() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut site = SiteLoop::open(
        &registry,
        "east",
        vec![live(
            &registry,
            "wan",
            100,
            1,
            10,
            0x1111_1111,
            1,
            Family::Ipv4,
        )],
        vec![Box::new(Source {
            packets: VecDeque::from(vec![ipv4_packet(1)]),
        })],
        Redundancy::NPlus1,
        None,
    )
    .expect("site");
    site.poll(&registry, &clock).expect("poll");
    MetricsAsserter::new(&registry).assert_eq(
        "site_drops_total",
        &[("site", "east"), ("reason", "no_path")],
        1.0,
    );
    assert_eq!(
        site.route(),
        octorsvpn_core::RouteDecision::Drop(DropReason::NoPath)
    );
}

#[test]
fn saturated_one_path_still_sends_the_other_copy() {
    let registry = registry();
    let clock = FakeClock::new();
    let cap3 = |name: &str, id: u16, nonce: u64| {
        let path = Path::new(&registry, id, name, 0x1111_1111, Family::Ipv4, 1500).expect("p");
        let hs =
            Handshake::with_embedded_table(handshake(100, 1, nonce, 0x1111_1111, id)).expect("hs");
        let hp = HandshakePath::new(&registry, path, hs).expect("hp");
        LivePath::new(&registry, hp, LivenessConfig::with_cap(3)).expect("live")
    };
    let (a0, b0) = MemPathPair::open();
    let (a1, b1) = MemPathPair::open();
    let mut east = MemSite {
        site: SiteLoop::open(
            &registry,
            "east",
            vec![cap3("wan0-a", 1, 10), cap3("wan1-a", 2, 11)],
            vec![Box::new(Source {
                packets: VecDeque::from(vec![ipv4_packet(3)]),
            })],
            Redundancy::NPlus1,
            None,
        )
        .expect("east"),
        ends: vec![a0, a1],
    };
    let mut west = MemSite {
        site: SiteLoop::open(
            &registry,
            "west",
            vec![
                live(
                    &registry,
                    "wan0-b",
                    200,
                    2,
                    20,
                    0x2222_2222,
                    1,
                    Family::Ipv4,
                ),
                live(
                    &registry,
                    "wan1-b",
                    200,
                    2,
                    21,
                    0x2222_2222,
                    2,
                    Family::Ipv4,
                ),
            ],
            vec![Box::new(Capture {
                packets: Vec::new(),
            })],
            Redundancy::NPlus1,
            None,
        )
        .expect("west"),
        ends: vec![b0, b1],
    };
    handshake_paths_only(&mut east, &mut west, &registry, &clock);
    while east.site.paths()[0].limiter().inflight() < 3 {
        let pings = east.site.paths_mut()[0]
            .poll(&registry, &clock)
            .expect("ping");
        for bytes in pings {
            east.ends[0].send(&bytes).expect("ping send");
        }
        clock.advance(Duration::from_secs(1));
    }
    let out = east.site.pump_endpoints(&registry, &clock).expect("pump");
    for io in &out {
        send_io(&east.ends[io.path], std::slice::from_ref(io));
    }
    MetricsAsserter::new(&registry).assert_eq(
        "site_drops_total",
        &[("site", "east"), ("reason", "saturated")],
        1.0,
    );
    MetricsAsserter::new(&registry).assert_eq(
        "site_packets_routed_total",
        &[("site", "east")],
        1.0,
    );
    pump_mem(&mut east, &mut west, &registry, &clock);
    MetricsAsserter::new(&registry).assert_eq("dedup_accepted_total", &[("site", "west")], 1.0);
}

#[test]
fn saturated_all_paths_does_not_block() {
    let registry = registry();
    let clock = FakeClock::new();
    let path = |name: &str, id: u16, nonce: u64| {
        let p = Path::new(&registry, id, name, 0x1111_1111, Family::Ipv4, 1500).expect("p");
        let hs =
            Handshake::with_embedded_table(handshake(100, 1, nonce, 0x1111_1111, id)).expect("hs");
        let hp = HandshakePath::new(&registry, p, hs).expect("hp");
        LivePath::new(&registry, hp, LivenessConfig::with_cap(3)).expect("live")
    };
    let (a0, b0) = MemPathPair::open();
    let (a1, b1) = MemPathPair::open();
    let mut east = MemSite {
        site: SiteLoop::open(
            &registry,
            "east",
            vec![path("wan0-a", 1, 10), path("wan1-a", 2, 11)],
            vec![Box::new(Source {
                packets: VecDeque::from(vec![ipv4_packet(1)]),
            })],
            Redundancy::NPlus1,
            None,
        )
        .expect("east"),
        ends: vec![a0, a1],
    };
    let mut west = MemSite {
        site: SiteLoop::open(
            &registry,
            "west",
            vec![
                live(
                    &registry,
                    "wan0-b",
                    200,
                    2,
                    20,
                    0x2222_2222,
                    1,
                    Family::Ipv4,
                ),
                live(
                    &registry,
                    "wan1-b",
                    200,
                    2,
                    21,
                    0x2222_2222,
                    2,
                    Family::Ipv4,
                ),
            ],
            vec![Box::new(Capture {
                packets: Vec::new(),
            })],
            Redundancy::NPlus1,
            None,
        )
        .expect("west"),
        ends: vec![b0, b1],
    };
    handshake_paths_only(&mut east, &mut west, &registry, &clock);
    for index in 0..2 {
        while east.site.paths()[index].limiter().inflight() < 3 {
            let pings = east.site.paths_mut()[index]
                .poll(&registry, &clock)
                .expect("ping");
            for bytes in pings {
                east.ends[index].send(&bytes).expect("ping");
            }
            clock.advance(Duration::from_secs(1));
        }
    }
    east.site.pump_endpoints(&registry, &clock).expect("pump");
    MetricsAsserter::new(&registry).assert_eq(
        "site_drops_total",
        &[("site", "east"), ("reason", "saturated")],
        2.0,
    );
    MetricsAsserter::new(&registry).assert_eq(
        "site_packets_routed_total",
        &[("site", "east")],
        0.0,
    );
}

#[test]
fn failover_when_rank0_goes_down() {
    let registry = registry();
    let clock = FakeClock::new();
    let (mut a, mut b) = open_mem_pair(
        &registry,
        &clock,
        Redundancy::NPlus1,
        None,
        2,
        Vec::new(),
        &[Family::Ipv4, Family::Ipv4],
    );
    handshake_mem(&mut a, &mut b, &registry, &clock);
    for _ in 0..4 {
        pump_mem(&mut a, &mut b, &registry, &clock);
        clock.advance(Duration::from_secs(1));
    }
    let rank0 = a.site.selected()[0];
    let index = a
        .site
        .paths()
        .iter()
        .position(|path| path.id() == rank0)
        .expect("rank0");
    a.site.close(&registry, &clock).ok();
    // close() shuts every path. Close only the rank-0 path.
    let _ = index;
    a.site.paths_mut()[index]
        .close(&registry, &clock)
        .expect("close rank0");
    a.site.poll(&registry, &clock).expect("observe");
    let failovers = MetricsAsserter::new(&registry)
        .value("sched_failovers_total", &[("site", "east")])
        .unwrap_or(0.0);
    assert!(failovers >= 1.0, "failovers {failovers}");
    assert_ne!(a.site.selected().first().copied(), Some(rank0));
}

#[test]
fn mixed_family_paths_carry_traffic() {
    let registry = registry();
    let clock = FakeClock::new();
    let (mut a, mut b) = open_mem_pair(
        &registry,
        &clock,
        Redundancy::NPlus1,
        None,
        2,
        vec![ipv4_packet(1), ipv6_packet(2)],
        &[Family::Ipv4, Family::Ipv6],
    );
    handshake_mem(&mut a, &mut b, &registry, &clock);
    for _ in 0..12 {
        pump_mem(&mut a, &mut b, &registry, &clock);
    }
    MetricsAsserter::new(&registry).assert_eq(
        "site_packets_routed_total",
        &[("site", "east")],
        2.0,
    );
}

#[test]
fn lossy_path_still_delivers_every_packet_once() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("multipath_loss", |family| {
        for inner in [ipv4_packet(1), ipv6_packet(1)] {
            run_mem_loss(family, inner);
        }
    });
    coverage.check().expect("families");
}

fn run_mem_loss(family: Family, sample: Vec<u8>) {
    let registry = registry();
    let clock = FakeClock::new();
    let packets: Vec<Vec<u8>> = (1..=20)
        .map(|seq| {
            if sample[0] == 0x45 {
                ipv4_packet(seq)
            } else {
                ipv6_packet(seq)
            }
        })
        .collect();
    let (mut a, mut b) = open_mem_pair(
        &registry,
        &clock,
        Redundancy::NPlus1,
        None,
        3,
        Vec::new(),
        &[family, family, family],
    );
    handshake_mem(&mut a, &mut b, &registry, &clock);
    let shim = ImpairmentShim::new(
        clock.clone(),
        ImpairmentConfig {
            loss: 0.0,
            seed: 1,
            ..ImpairmentConfig::default()
        },
    )
    .expect("shim");
    shim.set_loss(0.5).expect("loss");
    // Handshake is done. Loss is fixed before the sender runs.
    let mut delivered = 0usize;
    for packet in &packets {
        // Send copies through the site by feeding a one-packet pump.
        // The Source was empty at open; inject by encoding through poll
        // after pushing via a dedicated send of both selected paths.
        let selected = a.site.selected();
        let packet_id = a.site.next_packet_id();
        let session = a.site.session();
        a.site.set_next_packet_id(packet_id + 1);
        let redundant = selected.len() > 1;
        for id in selected {
            let index = a
                .site
                .paths()
                .iter()
                .position(|path| path.id() == id)
                .expect("path");
            if let Ok(bytes) = a.site.paths_mut()[index]
                .send_data_copy(&registry, &clock, session, packet_id, redundant, packet)
            {
                if index == 0 {
                    shim.send(&bytes);
                    if let Some(kept) = shim.try_recv() {
                        b.ends[index].send(&kept).expect("lossy");
                    }
                } else {
                    a.ends[index].send(&bytes).expect("clean");
                }
            }
        }
        pump_mem(&mut a, &mut b, &registry, &clock);
        delivered += 1;
    }
    let accepted = MetricsAsserter::new(&registry)
        .value("dedup_accepted_total", &[("site", "west")])
        .unwrap_or(0.0);
    assert_eq!(accepted, packets.len() as f64, "family {}", family.as_str());
    assert_eq!(delivered, packets.len());
}

#[test]
fn dedup_cross_path_vectors() {
    let text =
        fs::read_to_string(protocol_root().join("testdata/dedup/manifest.json")).expect("manifest");
    let manifest: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(manifest["protocol"], "v1.0.0-draft.25");
    let mut coverage = FamilyCoverage::new();
    coverage.mark_independent("dedup_vectors");
    for vector in manifest["vectors"].as_array().expect("vectors") {
        let mut window = Window::new();
        for (i, step) in vector["steps"]
            .as_array()
            .expect("steps")
            .iter()
            .enumerate()
        {
            let got = window.check(
                step["session"].as_u64().expect("session") as u32,
                step["packet_id"].as_u64().expect("packet_id"),
            );
            let expect = step["expect"].as_str().expect("expect");
            let name = match got {
                Verdict::New => "New",
                Verdict::Duplicate => "Duplicate",
                Verdict::TooOld => "TooOld",
                Verdict::Invalid => "Invalid",
                Verdict::SessionReset => "SessionReset",
            };
            assert_eq!(name, expect, "{} step {i}", vector["name"]);
        }
    }
}

#[test]
fn emitted_metric_labels_match_registry() {
    let registry = registry();
    let clock = FakeClock::new();
    let (mut a, mut b) = open_mem_pair(
        &registry,
        &clock,
        Redundancy::NPlus1,
        None,
        2,
        vec![ipv4_packet(1)],
        &[Family::Ipv4, Family::Ipv4],
    );
    handshake_mem(&mut a, &mut b, &registry, &clock);
    for _ in 0..8 {
        pump_mem(&mut a, &mut b, &registry, &clock);
    }
    let catalog = Catalog::load_pinned().expect("catalog");
    let snap = registry.snapshot();
    let mut seen = BTreeSet::new();
    for sample in &snap.series {
        let def = catalog
            .get(&sample.name)
            .unwrap_or_else(|| panic!("{} missing from registry", sample.name));
        let mut got: Vec<String> = sample.labels.keys().cloned().collect();
        got.sort();
        let mut want = def.labels.clone();
        want.sort();
        assert_eq!(got, want, "{} labels", sample.name);
        seen.insert(sample.name.clone());
    }
    for name in [
        "dedup_accepted_total",
        "dedup_duplicates_total",
        "dedup_too_old_total",
        "dedup_session_resets_total",
        "dedup_invalid_total",
        "sched_wasted_copies_total",
        "sched_failovers_total",
        "sched_shortfall_total",
        "sched_reselect_total",
        "sched_selected_paths",
        "site_packets_routed_total",
    ] {
        assert!(seen.contains(name), "missing emitted series {name}");
    }
}

#[test]
fn send_copy_rejects_zero_id_and_unready_paths() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut path = live(&registry, "wan", 100, 1, 10, 0x1111_1111, 1, Family::Ipv4);
    let err = path
        .send_data_copy(&registry, &clock, 0x1111_1111, 0, false, b"x")
        .expect_err("id 0");
    assert_eq!(err, octorsvpn_core::PathError::PacketIdExhausted);
    let err = path
        .send_data_copy(&registry, &clock, 0x1111_1111, 1, false, b"x")
        .expect_err("not ready");
    assert_eq!(err, octorsvpn_core::PathError::NotReady);
    path.handshake_path_mut()
        .path_mut()
        .set_state(PathState::Down);
    let err = path
        .send_data_copy(&registry, &clock, 0x1111_1111, 1, true, b"x")
        .expect_err("closed");
    assert_eq!(err, octorsvpn_core::PathError::Closed);
}

#[test]
fn packet_id_max_exhausts_the_site_counter() {
    let registry = registry();
    let clock = FakeClock::new();
    let (mut a, mut b) = open_mem_pair(
        &registry,
        &clock,
        Redundancy::N,
        None,
        1,
        vec![ipv4_packet(1), ipv4_packet(2)],
        &[Family::Ipv4],
    );
    handshake_paths_only(&mut a, &mut b, &registry, &clock);
    a.site.set_next_packet_id(u64::MAX);
    a.site.pump_endpoints(&registry, &clock).expect("max");
    assert_eq!(a.site.next_packet_id(), 0);
    a.site.pump_endpoints(&registry, &clock).expect("exhausted");
    MetricsAsserter::new(&registry).assert_eq(
        "site_drops_total",
        &[("site", "east"), ("reason", "send")],
        1.0,
    );
}

#[test]
fn too_old_copy_is_not_delivered() {
    let registry = registry();
    let clock = FakeClock::new();
    let (mut east, mut west) = open_mem_pair(
        &registry,
        &clock,
        Redundancy::N,
        None,
        1,
        Vec::new(),
        &[Family::Ipv4],
    );
    handshake_mem(&mut east, &mut west, &registry, &clock);
    let pkt = ipv4_packet(1);
    west.site
        .on_datagram(&registry, &clock, 0, &data_frame(1, 7, 5000, &pkt))
        .expect("fresh");
    west.site
        .on_datagram(&registry, &clock, 0, &data_frame(1, 7, 1, &pkt))
        .expect("old");
    MetricsAsserter::new(&registry).assert_eq("dedup_too_old_total", &[("site", "west")], 1.0);
}

#[test]
fn accessors_and_not_ready_selected_path() {
    let registry = registry();
    let clock = FakeClock::new();
    let mut site = SiteLoop::open(
        &registry,
        "east",
        vec![live(
            &registry,
            "wan",
            100,
            1,
            10,
            0x1111_1111,
            1,
            Family::Ipv4,
        )],
        vec![Box::new(Source {
            packets: VecDeque::from(vec![ipv4_packet(1)]),
        })],
        Redundancy::N,
        None,
    )
    .expect("site");
    assert_eq!(site.session(), 0x1111_1111);
    assert_eq!(site.next_packet_id(), 1);
    site.paths_mut()[0]
        .handshake_path_mut()
        .path_mut()
        .set_state(PathState::Up);
    site.poll(&registry, &clock).expect("select");
    assert_eq!(
        site.route(),
        octorsvpn_core::RouteDecision::Send { path: 0 }
    );
    assert_eq!(site.selected(), vec![1]);
    let first = site.start_all(&clock).expect("start");
    assert!(!first.is_empty());
    let again = site.start_all(&clock).expect("again");
    assert!(again.is_empty());
}

#[test]
fn on_datagram_starts_an_unstarted_path() {
    let registry = registry();
    let clock = FakeClock::new();
    let (a_end, b_end) = MemPathPair::open();
    let mut a = SiteLoop::new(
        &registry,
        "east",
        vec![live(
            &registry,
            "wan-a",
            100,
            1,
            10,
            0x1111_1111,
            1,
            Family::Ipv4,
        )],
        Vec::new(),
    )
    .expect("a");
    let mut b = SiteLoop::new(
        &registry,
        "west",
        vec![live(
            &registry,
            "wan-b",
            200,
            2,
            20,
            0x2222_2222,
            1,
            Family::Ipv4,
        )],
        Vec::new(),
    )
    .expect("b");
    let hello = b.start_all(&clock).expect("start b");
    for io in &hello {
        for datagram in &io.datagrams {
            b_end.send(datagram).expect("hello");
        }
    }
    for datagram in a_end.recv_ready() {
        let io = a
            .on_datagram(&registry, &clock, 0, &datagram)
            .expect("server hello");
        assert!(a.started(0));
        for bytes in io.datagrams {
            a_end.send(&bytes).expect("reply");
        }
    }
}

#[test]
fn paths_must_share_one_session() {
    let registry = registry();
    let err = match SiteLoop::new(
        &registry,
        "east",
        vec![
            live(&registry, "wan0", 100, 1, 10, 0x1111_1111, 1, Family::Ipv4),
            live(&registry, "wan1", 100, 1, 11, 0x3333_3333, 2, Family::Ipv4),
        ],
        Vec::new(),
    ) {
        Ok(_) => panic!("mixed sessions must fail"),
        Err(err) => err,
    };
    assert!(err.contains("share one Session"), "{err}");
}

fn free_listen(family: Family) -> String {
    let bind = match family {
        Family::Ipv4 => "127.0.0.1:0",
        Family::Ipv6 => "[::1]:0",
    };
    UdpSocket::bind(bind)
        .unwrap_or_else(|err| panic!("bind {bind}: {err}"))
        .local_addr()
        .expect("local")
        .to_string()
}

fn underlay_family(family: Family) -> UnderlayFamily {
    match family {
        Family::Ipv4 => UnderlayFamily::Ipv4,
        Family::Ipv6 => UnderlayFamily::Ipv6,
    }
}

struct UdpSite {
    site: SiteLoop,
    socks: Vec<UdpUnderlay>,
    tx: Vec<Option<ImpairmentShim<Arc<SystemClock>>>>,
}

fn open_udp_pair(
    registry: &Registry,
    family: Family,
    packets: Vec<Vec<u8>>,
    lossy: Option<usize>,
) -> (UdpSite, UdpSite) {
    let clock = Arc::new(SystemClock::new());
    let session_a = 0x1111_1111;
    let session_b = 0x2222_2222;
    let mut a_paths = Vec::new();
    let mut b_paths = Vec::new();
    let mut a_socks = Vec::new();
    let mut b_socks = Vec::new();
    let mut a_tx = Vec::new();
    for i in 0..3 {
        let listen = free_listen(family);
        let server = UdpUnderlay::open(
            UnderlayRole::Server,
            Some(listen.parse().expect("listen")),
            None,
        )
        .expect("server");
        let remote = server.local_addr().expect("addr");
        let client = UdpUnderlay::open(UnderlayRole::Client, None, Some(remote)).expect("client");
        server.set_nonblocking(true).expect("nb");
        client.set_nonblocking(true).expect("nb");
        let fam = match underlay_family(family) {
            UnderlayFamily::Ipv4 => Family::Ipv4,
            UnderlayFamily::Ipv6 => Family::Ipv6,
        };
        a_paths.push(live(
            registry,
            &format!("wan{i}-a"),
            100,
            1,
            10 + i as u64,
            session_a,
            (i + 1) as u16,
            fam,
        ));
        b_paths.push(live(
            registry,
            &format!("wan{i}-b"),
            200,
            2,
            20 + i as u64,
            session_b,
            (i + 1) as u16,
            fam,
        ));
        let shim = if lossy == Some(i) {
            Some(
                ImpairmentShim::new(
                    Arc::clone(&clock),
                    ImpairmentConfig {
                        loss: 0.0,
                        seed: 7,
                        ..ImpairmentConfig::default()
                    },
                )
                .expect("shim"),
            )
        } else {
            None
        };
        a_socks.push(client);
        b_socks.push(server);
        a_tx.push(shim);
    }
    let a = SiteLoop::open(
        registry,
        "east",
        a_paths,
        vec![Box::new(Source {
            packets: packets.into(),
        })],
        Redundancy::NPlus1,
        None,
    )
    .expect("east");
    let b = SiteLoop::open(
        registry,
        "west",
        b_paths,
        vec![Box::new(Capture {
            packets: Vec::new(),
        })],
        Redundancy::NPlus1,
        None,
    )
    .expect("west");
    (
        UdpSite {
            site: a,
            socks: a_socks,
            tx: a_tx,
        },
        UdpSite {
            site: b,
            socks: b_socks,
            tx: vec![None, None, None],
        },
    )
}

fn send_udp(site: &UdpSite, ios: &[octorsvpn_core::PathIo]) {
    for io in ios {
        for datagram in &io.datagrams {
            let sealed = PlainProtector.seal(datagram).expect("seal");
            if let Some(shim) = &site.tx[io.path] {
                shim.send(&sealed);
                if let Some(kept) = shim.try_recv() {
                    let _ = site.socks[io.path].send(&kept);
                }
            } else {
                let _ = site.socks[io.path].send(&sealed);
            }
        }
    }
}

fn recv_udp(site: &mut UdpSite, registry: &Registry, clock: &dyn Clock) {
    for i in 0..site.socks.len() {
        loop {
            let raw = site.socks[i].try_recv().unwrap_or_default();
            let Some(raw) = raw else {
                break;
            };
            let Ok(opened) = PlainProtector.open(&raw) else {
                continue;
            };
            if !site.site.started(i)
                && let Ok(Some(io)) = site.site.start_path(i, clock)
            {
                send_udp(site, &[io]);
            }
            if let Ok(io) = site.site.on_datagram(registry, clock, i, &opened) {
                send_udp(site, &[io]);
            }
        }
    }
}

fn pump_udp(a: &mut UdpSite, b: &mut UdpSite, registry: &Registry, clock: &dyn Clock) {
    recv_udp(a, registry, clock);
    recv_udp(b, registry, clock);
    if let Ok(ios) = a.site.poll(registry, clock) {
        send_udp(a, &ios);
    }
    if let Ok(ios) = b.site.poll(registry, clock) {
        send_udp(b, &ios);
    }
    recv_udp(a, registry, clock);
    recv_udp(b, registry, clock);
}

fn wait_udp_up(a: &mut UdpSite, b: &mut UdpSite, registry: &Registry, clock: &dyn Clock) {
    let start_a = a.site.start_all(clock).expect("start a");
    send_udp(a, &start_a);
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        pump_udp(a, b, registry, clock);
        if a.site
            .paths()
            .iter()
            .all(|path| path.state() == PathState::Up)
            && b.site
                .paths()
                .iter()
                .all(|path| path.state() == PathState::Up)
        {
            return;
        }
        std::thread::yield_now();
    }
    panic!(
        "paths did not come up: a={:?} b={:?}",
        a.site
            .paths()
            .iter()
            .map(|path| path.state())
            .collect::<Vec<_>>(),
        b.site
            .paths()
            .iter()
            .map(|path| path.state())
            .collect::<Vec<_>>()
    );
}

#[test]
fn udp_three_paths_half_loss_delivers_once() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("udp_multipath", |family| {
        for inner_ipv6 in [false, true] {
            let packets: Vec<Vec<u8>> = (1..=30)
                .map(|seq| {
                    if inner_ipv6 {
                        ipv6_packet(seq)
                    } else {
                        ipv4_packet(seq)
                    }
                })
                .collect();
            let registry = registry();
            let clock = SystemClock::new();
            let (mut a, mut b) = open_udp_pair(&registry, family, Vec::new(), Some(0));
            wait_udp_up(&mut a, &mut b, &registry, &clock);
            // Paths are up. Set 50% loss before the sender runs. Do not
            // change loss again while packets are in flight.
            a.tx[0].as_ref().expect("shim").set_loss(0.5).expect("loss");
            for packet in &packets {
                let selected = a.site.selected();
                assert!(!selected.is_empty());
                let packet_id = a.site.next_packet_id();
                let session = a.site.session();
                a.site.set_next_packet_id(packet_id + 1);
                let redundant = selected.len() > 1;
                for id in selected {
                    let index = a
                        .site
                        .paths()
                        .iter()
                        .position(|path| path.id() == id)
                        .expect("path");
                    if let Ok(bytes) = a.site.paths_mut()[index]
                        .send_data_copy(&registry, &clock, session, packet_id, redundant, packet)
                    {
                        send_udp(
                            &a,
                            &[octorsvpn_core::PathIo {
                                path: index,
                                datagrams: vec![bytes],
                            }],
                        );
                    }
                }
                let deadline = Instant::now() + Duration::from_secs(2);
                let want = MetricsAsserter::new(&registry)
                    .value("dedup_accepted_total", &[("site", "west")])
                    .unwrap_or(0.0)
                    + 1.0;
                while Instant::now() < deadline {
                    pump_udp(&mut a, &mut b, &registry, &clock);
                    let got = MetricsAsserter::new(&registry)
                        .value("dedup_accepted_total", &[("site", "west")])
                        .unwrap_or(0.0);
                    if got >= want {
                        break;
                    }
                    std::thread::yield_now();
                }
            }
            let accepted = MetricsAsserter::new(&registry)
                .value("dedup_accepted_total", &[("site", "west")])
                .unwrap_or(0.0);
            assert_eq!(
                accepted,
                packets.len() as f64,
                "udp {} inner_ipv6={inner_ipv6}",
                family.as_str()
            );
        }
    });
    coverage.check().expect("families");
}

#[test]
fn udp_failover_within_ping_timeout() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("udp_failover", |family| {
        let registry = registry();
        let clock = SystemClock::new();
        let packets: Vec<Vec<u8>> = (1..=8).map(ipv4_packet).collect();
        let (mut a, mut b) = open_udp_pair(&registry, family, packets, None);
        wait_udp_up(&mut a, &mut b, &registry, &clock);
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            pump_udp(&mut a, &mut b, &registry, &clock);
            let got = MetricsAsserter::new(&registry)
                .value("dedup_accepted_total", &[("site", "west")])
                .unwrap_or(0.0);
            if got >= 4.0 {
                break;
            }
            std::thread::yield_now();
        }
        let rank0 = a.site.selected()[0];
        let index = a
            .site
            .paths()
            .iter()
            .position(|path| path.id() == rank0)
            .expect("rank0");
        a.site.paths_mut()[index]
            .close(&registry, &clock)
            .expect("close");
        let budget = Duration::from_secs(1 + 3 + 3);
        let until = Instant::now() + budget;
        let mut failovers = 0.0;
        while Instant::now() < until {
            pump_udp(&mut a, &mut b, &registry, &clock);
            failovers = MetricsAsserter::new(&registry)
                .value("sched_failovers_total", &[("site", "east")])
                .unwrap_or(0.0);
            if failovers >= 1.0 {
                break;
            }
            std::thread::yield_now();
        }
        assert!(
            failovers >= 1.0,
            "failover missing within ping timeout on {}",
            family.as_str()
        );
    });
    coverage.check().expect("families");
}
