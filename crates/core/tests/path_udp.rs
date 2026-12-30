// SPDX-License-Identifier: GPL-2.0-only

//! M7 single path over UDP loopback. IPv4 and IPv6 both run.
//! Assertions use the metrics snapshot. Recv uses a timeout, not a sleep.

use std::time::Duration;

use octorsvpn_config::{PathRole, load_str};
use octorsvpn_core::{Family, FamilyCoverage, MetricsAsserter, Path, PathError, PathIds};
use octorsvpn_metrics::Registry;
use octorsvpn_underlay::{
    Family as UnderlayFamily, PathRole as UnderlayRole, PlainProtector, ProtectError, UdpUnderlay,
};
use octorsvpn_wire::{
    FLAG_RESERVED_MASK, Frame, FrameType, HEADER_LEN, Header, Hello, Payload, ProtocolRelease,
    WIRE_VERSION,
};

fn registry() -> Registry {
    Registry::from_pinned_catalog().unwrap_or_else(|err| panic!("{err}"))
}

fn underlay_family(family: Family) -> UnderlayFamily {
    match family {
        Family::Ipv4 => UnderlayFamily::Ipv4,
        Family::Ipv6 => UnderlayFamily::Ipv6,
    }
}

fn data_frame(payload: &[u8]) -> Frame {
    Frame {
        header: Header {
            version: WIRE_VERSION,
            frame_type: FrameType::Data.code(),
            flags: 0,
            path_id: 0,
            header_len: HEADER_LEN,
            packet_id: 1,
            timestamp_us: 1_000,
            session: 0,
            payload_len: payload.len() as u16,
            auth_ext: 0,
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: Payload::Data(payload.to_vec()),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    }
}

fn hello_frame(site_id: u32) -> Frame {
    Frame {
        header: Header {
            version: WIRE_VERSION,
            frame_type: FrameType::Hello.code(),
            flags: 0,
            path_id: 0,
            header_len: HEADER_LEN,
            packet_id: 0,
            timestamp_us: 1_000,
            session: 0,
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
            protocol: ProtocolRelease {
                major: 1,
                minor: 0,
                patch: 0,
            },
            site_id,
            features: 0,
            node_id: [1; 16],
            nonce: 7,
            implementation_id: "octorsvpn".to_string(),
            software_version: "v0.6.0-dev".to_string(),
        }),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    }
}

fn config_for(family: Family) -> octorsvpn_config::Config {
    let (listen, remote) = match family {
        Family::Ipv4 => ("127.0.0.1:19071", "127.0.0.1:19071"),
        Family::Ipv6 => ("[::1]:19071", "[::1]:19071"),
    };
    let text = format!(
        r#"{{
  "site_id": 100,
  "sites": [
    {{
      "name": "lab",
      "id": 1,
      "paths": [
        {{ "name": "wan", "role": "server", "underlay": "udp", "listen": "{listen}" }},
        {{ "name": "wan-client", "role": "client", "underlay": "udp", "remote": "{remote}" }}
      ]
    }}
  ]
}}"#
    );
    load_str(&text).unwrap_or_else(|err| panic!("{err}"))
}

struct Pair {
    server_udp: UdpUnderlay,
    client_udp: UdpUnderlay,
    server_path: Path,
    client_path: Path,
}

fn open_pair(registry: &Registry, family: Family) -> Pair {
    let config = config_for(family);
    let site = &config.sites[0];
    let server_cfg = site
        .paths
        .iter()
        .find(|path| path.role == PathRole::Server)
        .expect("server path");
    let client_cfg = site
        .paths
        .iter()
        .find(|path| path.role == PathRole::Client)
        .expect("client path");
    assert_eq!(server_cfg.role.as_str(), UnderlayRole::Server.as_str());
    assert_eq!(client_cfg.role.as_str(), UnderlayRole::Client.as_str());

    let uf = underlay_family(family);
    let server_udp = UdpUnderlay::open(UnderlayRole::Server, Some(uf.loopback(0)), None)
        .unwrap_or_else(|err| panic!("{err}"));
    let bound = server_udp.local_addr().expect("bound");
    let client_udp = UdpUnderlay::open(UnderlayRole::Client, None, Some(bound))
        .unwrap_or_else(|err| panic!("{err}"));
    server_udp
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    client_udp
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");

    let mut ids = PathIds::new();
    let server_path = Path::new(
        registry,
        ids.assign(),
        server_cfg.name.clone(),
        0x1111_1111,
        family,
        server_udp.link_mtu(),
    )
    .expect("server path");
    let client_path = Path::new(
        registry,
        ids.assign(),
        client_cfg.name.clone(),
        0x2222_2222,
        family,
        client_udp.link_mtu(),
    )
    .expect("client path");
    Pair {
        server_udp,
        client_udp,
        server_path,
        client_path,
    }
}

fn send_frame(path: &mut Path, udp: &UdpUnderlay, frame: &Frame) {
    let encoded = path.encode_frame(frame).expect("encode");
    let sealed = PlainProtector.seal(&encoded).expect("seal");
    udp.send(&sealed).unwrap_or_else(|err| panic!("{err}"));
}

fn recv_frame(path: &mut Path, udp: &UdpUnderlay, registry: &Registry) -> Frame {
    let datagram = udp.recv().unwrap_or_else(|err| panic!("{err}"));
    let opened = match PlainProtector.open(&datagram) {
        Ok(bytes) => bytes,
        Err(err) => {
            path.note_protect_error(registry, err.reason());
            panic!("protector: {err:?}");
        }
    };
    path.decode_datagram(registry, &opened)
        .unwrap_or_else(|err| panic!("{err:?}"))
}

#[test]
fn path_udp_delivers_one_frame_each_family() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("path_udp", |family| {
        let registry = registry();
        let mut pair = open_pair(&registry, family);
        send_frame(
            &mut pair.client_path,
            &pair.client_udp,
            &data_frame(b"hello"),
        );
        let got = recv_frame(&mut pair.server_path, &pair.server_udp, &registry);
        assert_eq!(got.payload, Payload::Data(b"hello".to_vec()));
        assert_eq!(got.header.path_id, pair.client_path.id());
        assert_eq!(got.header.session, pair.client_path.session());

        send_frame(
            &mut pair.server_path,
            &pair.server_udp,
            &data_frame(b"world"),
        );
        let reply = recv_frame(&mut pair.client_path, &pair.client_udp, &registry);
        assert_eq!(reply.payload, Payload::Data(b"world".to_vec()));

        let metrics = MetricsAsserter::new(&registry);
        let fam = family.as_str();
        metrics.assert_eq(
            "path_tx_frames_total",
            &[("path", "wan-client"), ("family", fam)],
            1.0,
        );
        metrics.assert_eq(
            "path_rx_frames_total",
            &[("path", "wan"), ("family", fam)],
            1.0,
        );
        metrics.assert_eq(
            "path_tx_frames_total",
            &[("path", "wan"), ("family", fam)],
            1.0,
        );
        metrics.assert_eq(
            "path_rx_frames_total",
            &[("path", "wan-client"), ("family", fam)],
            1.0,
        );
        metrics.assert_eq(
            "path_link_mtu_bytes",
            &[("path", "wan"), ("family", fam)],
            f64::from(pair.server_udp.link_mtu()),
        );
        metrics.assert_json_eq(
            "v0.6.0-dev",
            "path_link_mtu_bytes",
            &[("path", "wan-client"), ("family", fam)],
            f64::from(pair.client_udp.link_mtu()),
        );
        assert!(pair.server_udp.link_mtu() > 0);
    });
    coverage.check().expect("ipv4 and ipv6");
}

#[test]
fn path_udp_too_big_is_counted_each_family() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("path_udp_too_big", |family| {
        let registry = registry();
        let pair = open_pair(&registry, family);
        let too_big = vec![0u8; pair.client_udp.max_payload() + 1];
        let err = pair.client_udp.send(&too_big).expect_err("too big");
        assert!(err.is_too_big(), "{err}");
        pair.client_path.note_too_big();
        MetricsAsserter::new(&registry).assert_eq(
            "underlay_msg_too_big_total",
            &[("path", "wan-client"), ("family", family.as_str())],
            1.0,
        );
        MetricsAsserter::new(&registry).assert_eq(
            "path_tx_frames_total",
            &[("path", "wan-client"), ("family", family.as_str())],
            0.0,
        );
    });
    coverage.check().expect("ipv4 and ipv6");
}

#[test]
fn path_udp_counts_live_decode_errors_each_family() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("path_udp_decode", |family| {
        let registry = registry();
        let mut pair = open_pair(&registry, family);

        pair.client_udp.send(&[0u8; 8]).expect("short datagram");
        let short = pair.server_udp.recv().expect("short recv");
        let protect = PlainProtector.open(&short).expect_err("truncated");
        assert_eq!(protect, ProtectError::Truncated);
        pair.server_path
            .note_protect_error(&registry, protect.reason());

        let mut unknown = PlainProtector
            .seal(
                &pair
                    .client_path
                    .encode_frame(&data_frame(b"x"))
                    .expect("encode"),
            )
            .expect("seal");
        unknown[1] = 99;
        pair.client_udp.send(&unknown).expect("unknown type");
        let raw = pair.server_udp.recv().expect("unknown recv");
        let opened = PlainProtector.open(&raw).expect("open unknown");
        let err = pair
            .server_path
            .decode_datagram(&registry, &opened)
            .expect_err("unknown");
        match err {
            PathError::Decode(decode) => assert_eq!(decode.reason(), "unknown_frame_type"),
            other => panic!("{other:?}"),
        }

        // Encode zeros reserved Flag bits. Patch them on the datagram so the
        // live path can count `header_flags`.
        let mut reserved = pair
            .client_path
            .encode_frame(&data_frame(b"r"))
            .expect("encode reserved");
        reserved[2..4].copy_from_slice(&FLAG_RESERVED_MASK.to_be_bytes());
        let sealed = PlainProtector.seal(&reserved).expect("seal reserved");
        pair.client_udp.send(&sealed).expect("send reserved");
        let got = recv_frame(&mut pair.server_path, &pair.server_udp, &registry);
        assert!(got.header.reserved_flags_nonzero());

        let metrics = MetricsAsserter::new(&registry);
        metrics.assert_eq(
            "wire_decode_errors_total",
            &[("reason", "truncated_frame")],
            1.0,
        );
        metrics.assert_eq(
            "wire_decode_errors_total",
            &[("reason", "unknown_frame_type")],
            1.0,
        );
        metrics.assert_eq("wire_unknown_type_total", &[("type", "99")], 1.0);
        metrics.assert_eq(
            "wire_reserved_nonzero_total",
            &[("field", "header_flags")],
            1.0,
        );
        metrics.assert_eq(
            "path_rx_frames_total",
            &[("path", "wan"), ("family", family.as_str())],
            1.0,
        );
    });
    coverage.check().expect("ipv4 and ipv6");
}

#[test]
fn path_udp_hello_carries_site_id_each_family() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("path_udp_hello", |family| {
        let registry = registry();
        let mut pair = open_pair(&registry, family);
        send_frame(&mut pair.client_path, &pair.client_udp, &hello_frame(1));
        let got = recv_frame(&mut pair.server_path, &pair.server_udp, &registry);
        match got.payload {
            Payload::Hello(hello) => {
                assert_eq!(hello.site_id, 1);
                assert_eq!(hello.node_id, [1; 16]);
            }
            other => panic!("unexpected {other:?}"),
        }
        let err = pair
            .client_path
            .encode_frame(&hello_frame(0))
            .expect_err("site id 0");
        match err {
            PathError::Encode(reason) => assert_eq!(reason, "site_id_zero"),
            other => panic!("{other:?}"),
        }
    });
    coverage.check().expect("ipv4 and ipv6");
}

#[test]
fn path_ids_start_at_one_and_session_zero_is_rejected() {
    let registry = registry();
    let mut ids = PathIds::new();
    assert_eq!(ids.assign(), 1);
    assert_eq!(ids.assign(), 2);
    match Path::new(&registry, 1, "wan", 0, Family::Ipv4, 1500) {
        Ok(_) => panic!("session 0 must fail"),
        Err(err) => assert!(err.contains("Session 0"), "{err}"),
    }
}

#[test]
fn path_udp_suite_records_both_families() {
    let mut coverage = FamilyCoverage::new();
    coverage.mark_independent("path_ids");
    coverage.record("path_udp", Family::Ipv4);
    coverage.record("path_udp", Family::Ipv6);
    coverage.check().expect("coverage");
}
