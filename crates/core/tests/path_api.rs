// SPDX-License-Identifier: GPL-2.0-only

//! Path constructors, getters, Path ID wrap, and decode-error metrics.
//! Does not open sockets.

use octorsvpn_core::{Family, MetricsAsserter, Path, PathError, PathIds, PathState, PathUnderlay};
use octorsvpn_metrics::Registry;
use octorsvpn_wire::{Frame, FrameType, HEADER_LEN, Header, Payload, Ping, WIRE_VERSION, decode};

fn registry() -> Registry {
    Registry::from_pinned_catalog().unwrap_or_else(|err| panic!("{err}"))
}

fn ping_frame(session: u32, path_id: u16) -> Frame {
    Frame {
        header: Header {
            version: WIRE_VERSION,
            frame_type: FrameType::Ping.code(),
            flags: 0,
            path_id,
            header_len: HEADER_LEN,
            packet_id: 0,
            timestamp_us: 1,
            session,
            payload_len: 0,
            auth_ext: 0,
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: Payload::Ping(Ping {
            sequence: 1,
            reserved: 0,
        }),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    }
}

#[test]
fn path_ids_start_at_one_and_wrap_to_one() {
    let mut ids = PathIds::default();
    assert_eq!(ids.assign(), 1);
    assert_eq!(ids.assign(), 2);

    let mut wrap = PathIds::new();
    for _ in 0..u16::MAX {
        wrap.assign();
    }
    assert_eq!(wrap.assign(), 1);
}

#[test]
fn path_new_rejects_session_zero_and_empty_name() {
    let registry = registry();
    let session = match Path::new(&registry, 1, "wan", 0, Family::Ipv4, 1500) {
        Ok(_) => panic!("session 0 must fail"),
        Err(err) => err,
    };
    assert!(session.contains("Session 0"), "{session}");
    let name = match Path::new(&registry, 1, "", 7, Family::Ipv4, 1500) {
        Ok(_) => panic!("empty name must fail"),
        Err(err) => err,
    };
    assert!(name.contains("empty name"), "{name}");
}

#[test]
fn path_getters_and_encode_fill_session_path_and_version() {
    let registry = registry();
    let mut path = Path::new(&registry, 9, "wan", 0x1111_1111, Family::Ipv6, 1400).expect("path");
    assert_eq!(path.id(), 9);
    assert_eq!(path.name(), "wan");
    assert_eq!(path.state(), PathState::Connecting);
    assert_eq!(path.underlay(), PathUnderlay::Udp);
    assert_eq!(path.session(), 0x1111_1111);
    assert_eq!(path.peer_session(), None);
    assert_eq!(path.agreed(), None);
    assert_eq!(path.tx_mtu().path_mtu, 0);
    assert_eq!(path.rx_mtu().payload_mtu, 0);
    assert_eq!(path.srtt(), std::time::Duration::ZERO);
    assert_eq!(path.loss(), 0.0);
    assert_eq!(path.family(), Family::Ipv6);

    let mut frame = ping_frame(0, 0);
    frame.header.version = 0;
    let bytes = path.encode_frame(&frame).expect("encode");
    let decoded = decode(&bytes).expect("decode");
    assert_eq!(decoded.header.session, 0x1111_1111);
    assert_eq!(decoded.header.path_id, 9);
    assert_eq!(decoded.header.version, WIRE_VERSION);

    path.set_link_mtu(1280);
    path.note_too_big();
    let metrics = MetricsAsserter::new(&registry);
    metrics.assert_eq(
        "path_link_mtu_bytes",
        &[("path", "wan"), ("family", "ipv6")],
        1280.0,
    );
    metrics.assert_eq(
        "underlay_msg_too_big_total",
        &[("path", "wan"), ("family", "ipv6")],
        1.0,
    );
    metrics.assert_eq(
        "path_tx_frames_total",
        &[("path", "wan"), ("family", "ipv6")],
        1.0,
    );
}

#[test]
fn decode_error_and_protect_error_count_metrics() {
    let registry = registry();
    let mut path = Path::new(&registry, 1, "wan", 7, Family::Ipv4, 1500).expect("path");
    let err = path
        .decode_datagram(&registry, &[0x01, 0x02])
        .expect_err("truncated");
    assert!(matches!(err, PathError::Decode(_)));

    path.note_protect_error(&registry, "truncated_frame");

    let metrics = MetricsAsserter::new(&registry);
    metrics.assert_eq(
        "wire_decode_errors_total",
        &[("reason", "truncated_frame")],
        2.0,
    );

    let mut unknown = octorsvpn_wire::encode(&ping_frame(7, 1)).unwrap();
    unknown[1] = 99;
    let err = path
        .decode_datagram(&registry, &unknown)
        .expect_err("unknown");
    assert!(matches!(err, PathError::Decode(_)));
    metrics.assert_eq("wire_unknown_type_total", &[("type", "99")], 1.0);
}

#[test]
fn successful_decode_records_peer_session_and_rx() {
    let registry = registry();
    let mut path = Path::new(&registry, 1, "wan", 7, Family::Ipv4, 1500).expect("path");
    let bytes = octorsvpn_wire::encode(&ping_frame(42, 3)).unwrap();
    let frame = path.decode_datagram(&registry, &bytes).expect("decode");
    assert_eq!(frame.header.session, 42);
    assert_eq!(path.peer_session(), Some(42));
    MetricsAsserter::new(&registry).assert_eq(
        "path_rx_frames_total",
        &[("path", "wan"), ("family", "ipv4")],
        1.0,
    );
}

#[test]
fn encode_error_is_path_encode() {
    let registry = registry();
    let mut path = Path::new(&registry, 1, "wan", 7, Family::Ipv4, 1500).expect("path");
    let mut frame = ping_frame(7, 1);
    frame.payload = Payload::Data(b"x".to_vec());
    let err = path.encode_frame(&frame).expect_err("payload type");
    assert!(matches!(err, PathError::Encode("payload_type")));
}
