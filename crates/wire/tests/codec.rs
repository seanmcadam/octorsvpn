// SPDX-License-Identifier: GPL-2.0-only

//! Codec behavior beyond the pin vectors: round trip, reserved bits, TLV skip.

use octorsvpn_wire::{
    Close, DecodeError, EncodeError, FLAG_EXTENSION, FLAG_RESERVED_MASK, Frame, FrameType,
    HEADER_LEN, Header, Hello, HelloAck, LoopProbe, MtuProbe, Payload, Ping, ProtocolRelease, Tlv,
    WIRE_VERSION, decode, encode,
};

fn header(frame_type: FrameType, payload_len: u16) -> Header {
    Header {
        version: WIRE_VERSION,
        frame_type: frame_type.code(),
        flags: 0,
        path_id: 1,
        header_len: HEADER_LEN,
        packet_id: if matches!(frame_type, FrameType::Data | FrameType::Fragment) {
            1
        } else {
            0
        },
        timestamp_us: 1_000_000,
        session: 0xa1b2_c3d4,
        payload_len,
        auth_ext: 0,
    }
}

fn frame(frame_type: FrameType, payload: Payload) -> Frame {
    Frame {
        header: header(frame_type, 0),
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload,
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    }
}

fn round_trip(original: &Frame) {
    let bytes = encode(original).unwrap_or_else(|err| panic!("{err}"));
    let decoded = decode(&bytes).unwrap_or_else(|err| panic!("{err}"));
    let again = encode(&decoded).unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(bytes, again);
    assert_eq!(decoded.payload, original.payload);
}

#[test]
fn round_trip_each_writable_type() {
    round_trip(&frame(FrameType::Data, Payload::Data(b"inner".to_vec())));
    round_trip(&frame(
        FrameType::Ping,
        Payload::Ping(Ping {
            sequence: 1,
            reserved: 0,
        }),
    ));
    round_trip(&frame(
        FrameType::Pong,
        Payload::Pong(Ping {
            sequence: 1,
            reserved: 0,
        }),
    ));
    round_trip(&frame(
        FrameType::Close,
        Payload::Close(Close {
            catalog: 7003,
            reserved: 0,
        }),
    ));
    round_trip(&frame(
        FrameType::MtuProbe,
        Payload::MtuProbe(MtuProbe {
            sequence: 1,
            direction: 0,
            reserved: 0,
            probed_size: 1200,
            padding: vec![0; 16],
        }),
    ));
    round_trip(&frame(
        FrameType::MtuProbeAck,
        Payload::MtuProbeAck(MtuProbe {
            sequence: 1,
            direction: 0,
            reserved: 0,
            probed_size: 1200,
            padding: vec![0; 16],
        }),
    ));
    round_trip(&frame(
        FrameType::Hello,
        Payload::Hello(Hello {
            wire_version: 1,
            min_wire_version: 1,
            flags: 0,
            reserved: 0,
            protocol: ProtocolRelease {
                major: 1,
                minor: 0,
                patch: 0,
            },
            site_id: 1,
            features: 0,
            node_id: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
            nonce: 7,
            implementation_id: "octorsvpn".to_string(),
            software_version: "v0.3.0-dev".to_string(),
        }),
    ));
    round_trip(&frame(
        FrameType::HelloAck,
        Payload::HelloAck(HelloAck {
            wire_version: 1,
            min_wire_version: 1,
            flags: 0x02,
            protocol: ProtocolRelease {
                major: 1,
                minor: 0,
                patch: 0,
            },
            agreed: ProtocolRelease {
                major: 1,
                minor: 0,
                patch: 0,
            },
            reject_code: 0,
            site_id: 1,
            features: 0,
            agreed_features: 0,
            node_id: [1; 16],
            nonce: 7,
            implementation_id: "octorsvpn".to_string(),
            software_version: "v0.3.0-dev".to_string(),
            reason: String::new(),
        }),
    ));
}

#[test]
fn reserved_header_flags_are_ignored_and_reencoded_as_zero() {
    let mut original = frame(
        FrameType::Ping,
        Payload::Ping(Ping {
            sequence: 1,
            reserved: 0,
        }),
    );
    let bytes = encode(&original).unwrap();
    let mut with_reserved = bytes.clone();
    let flags = u16::from_be_bytes([with_reserved[2], with_reserved[3]]) | 0x0008;
    with_reserved[2..4].copy_from_slice(&flags.to_be_bytes());
    let decoded = decode(&with_reserved).unwrap();
    assert!(decoded.header.reserved_flags_nonzero());
    assert_eq!(decoded.header.flags & FLAG_RESERVED_MASK, 0x0008);
    original.header.flags = decoded.header.flags;
    let encoded = encode(&decoded).unwrap();
    assert_eq!(encoded, bytes);
}

#[test]
fn truncated_input_is_malformed() {
    let err = decode(&[0x01, 0x02]).unwrap_err();
    assert_eq!(err.code(), Some("OVPN-W3001"));
    assert_eq!(err.reason(), "truncated_frame");
}

#[test]
fn unknown_type_is_dropped() {
    let mut bytes = encode(&frame(
        FrameType::Ping,
        Payload::Ping(Ping {
            sequence: 1,
            reserved: 0,
        }),
    ))
    .unwrap();
    bytes[1] = 99;
    let err = decode(&bytes).unwrap_err();
    assert_eq!(err, DecodeError::UnknownType { frame_type: 99 });
    assert_eq!(err.code(), Some("OVPN-W3002"));
}

#[test]
fn unknown_noncritical_tlv_is_skipped() {
    let mut original = frame(FrameType::Data, Payload::Data(b"x".to_vec()));
    original.extensions.push(Tlv {
        ext_type: 99,
        flags: 0,
        value: vec![1, 2, 3],
        padding_len: 0,
    });
    // encode writes the TLV; decode keeps the unknown non-critical type
    // and does not act on it.
    let bytes = encode(&original).unwrap();
    assert!(bytes.len() > HEADER_LEN as usize + 1);
    assert_eq!(
        u16::from_be_bytes([bytes[2], bytes[3]]) & FLAG_EXTENSION,
        FLAG_EXTENSION
    );
    let decoded = decode(&bytes).unwrap();
    assert_eq!(decoded.extensions.len(), 1);
    assert_eq!(decoded.extensions[0].ext_type, 99);
    match decoded.payload {
        Payload::Data(data) => assert_eq!(data, b"x"),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn unknown_critical_tlv_is_rejected() {
    let mut original = frame(FrameType::Data, Payload::Data(b"x".to_vec()));
    original.extensions.push(Tlv {
        ext_type: 99,
        flags: 1,
        value: vec![1, 2, 3],
        padding_len: 0,
    });
    let bytes = encode(&original).unwrap();
    let err = decode(&bytes).unwrap_err();
    assert_eq!(err.code(), Some("OVPN-E3004"));
}

#[test]
fn hello_with_unsupported_header_version_still_decodes() {
    let mut hello = frame(
        FrameType::Hello,
        Payload::Hello(Hello {
            wire_version: 2,
            min_wire_version: 1,
            flags: 0,
            reserved: 0,
            protocol: ProtocolRelease {
                major: 1,
                minor: 0,
                patch: 0,
            },
            site_id: 1,
            features: 0,
            node_id: [1; 16],
            nonce: 1,
            implementation_id: "octorsvpn".to_string(),
            software_version: "v0.3.0-dev".to_string(),
        }),
    );
    hello.header.version = 2;
    let bytes = encode(&hello).unwrap();
    let decoded = decode(&bytes).unwrap();
    assert_eq!(decoded.header.version, 2);
}

#[test]
fn nonzero_auth_ext_is_dropped() {
    let mut bytes = encode(&frame(
        FrameType::Ping,
        Payload::Ping(Ping {
            sequence: 1,
            reserved: 0,
        }),
    ))
    .unwrap();
    bytes[30] = 0;
    bytes[31] = 1;
    let err = decode(&bytes).unwrap_err();
    assert_eq!(err, DecodeError::AuthExt { scheme: 1 });
    assert_eq!(err.code(), Some("OVPN-W3005"));
}

#[test]
fn reserved_types_7_and_8_are_unknown() {
    for frame_type in [7_u8, 8] {
        let mut bytes = encode(&frame(
            FrameType::Ping,
            Payload::Ping(Ping {
                sequence: 1,
                reserved: 0,
            }),
        ))
        .unwrap();
        bytes[1] = frame_type;
        let err = decode(&bytes).unwrap_err();
        assert_eq!(err, DecodeError::UnknownType { frame_type });
        assert_eq!(err.code(), Some("OVPN-W3002"));
    }
}

#[test]
fn helloack_accept_allows_agreed_features_zero() {
    let ack = frame(
        FrameType::HelloAck,
        Payload::HelloAck(HelloAck {
            wire_version: 1,
            min_wire_version: 1,
            flags: 0x02,
            protocol: ProtocolRelease {
                major: 1,
                minor: 0,
                patch: 0,
            },
            agreed: ProtocolRelease {
                major: 1,
                minor: 0,
                patch: 0,
            },
            reject_code: 0,
            site_id: 1,
            features: 0,
            agreed_features: 0,
            node_id: [1; 16],
            nonce: 7,
            implementation_id: "octorsvpn".to_string(),
            software_version: "v0.5.0-dev".to_string(),
            reason: String::new(),
        }),
    );
    let bytes = encode(&ack).unwrap();
    let decoded = decode(&bytes).unwrap();
    match decoded.payload {
        Payload::HelloAck(helloack) => {
            assert!(!helloack.reject());
            assert!(helloack.verdict_present());
            assert_eq!(helloack.agreed_features, 0);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn loop_probe_round_trip() {
    round_trip(&frame(
        FrameType::LoopProbe,
        Payload::LoopProbe(LoopProbe {
            generator_seq: 9,
            send_ts: 11,
        }),
    ));
}

#[test]
fn session_zero_is_malformed() {
    let mut bytes = encode(&frame(
        FrameType::Ping,
        Payload::Ping(Ping {
            sequence: 1,
            reserved: 0,
        }),
    ))
    .unwrap();
    bytes[24..28].copy_from_slice(&0u32.to_be_bytes());
    let err = decode(&bytes).unwrap_err();
    assert_eq!(err.code(), Some("OVPN-W3001"));
    assert_eq!(err.reason(), "session_zero");
}

#[test]
fn reply_header_echoes_request_timestamp() {
    let ping = frame(
        FrameType::Ping,
        Payload::Ping(Ping {
            sequence: 1,
            reserved: 0,
        }),
    );
    let reply = Frame::reply_header(&ping.header, FrameType::Pong, 0x1111_1111);
    assert_eq!(reply.timestamp_us, ping.header.timestamp_us);
    assert_eq!(reply.packet_id, 0);
    assert_eq!(reply.frame_type, FrameType::Pong.code());
}

#[test]
fn decode_never_panics_on_prefixes_of_a_ping() {
    let bytes = encode(&frame(
        FrameType::Ping,
        Payload::Ping(Ping {
            sequence: 1,
            reserved: 0,
        }),
    ))
    .unwrap();
    for n in 0..bytes.len() {
        let _ = decode(&bytes[..n]);
    }
    for n in 0..32 {
        let err = decode(&bytes[..n]).unwrap_err();
        assert_eq!(err.code(), Some("OVPN-W3001"), "prefix {n}");
    }
}

fn sample_hello() -> Frame {
    frame(
        FrameType::Hello,
        Payload::Hello(Hello {
            wire_version: 1,
            min_wire_version: 1,
            flags: 0,
            reserved: 0,
            protocol: ProtocolRelease {
                major: 1,
                minor: 0,
                patch: 0,
            },
            site_id: 1,
            features: 0,
            node_id: [1; 16],
            nonce: 7,
            implementation_id: "octorsvpn".to_string(),
            software_version: "v0.5.0-dev".to_string(),
        }),
    )
}

#[test]
fn hello_site_id_zero_is_malformed() {
    let mut hello = sample_hello();
    if let Payload::Hello(payload) = &mut hello.payload {
        payload.site_id = 0;
    }
    let err = encode(&hello).unwrap_err();
    assert_eq!(
        err,
        EncodeError::Invalid {
            reason: "site_id_zero"
        }
    );
    let mut bytes = encode(&sample_hello()).unwrap();
    // Hello payload starts at byte 32; site id is payload offset 12.
    bytes[44..48].copy_from_slice(&0u32.to_be_bytes());
    let err = decode(&bytes).unwrap_err();
    assert_eq!(err.code(), Some("OVPN-W3001"));
    assert_eq!(err.reason(), "site_id_zero");
}

#[test]
fn hello_software_version_plus_is_malformed() {
    let mut hello = sample_hello();
    if let Payload::Hello(payload) = &mut hello.payload {
        payload.software_version = "v0.5.0+meta".to_string();
    }
    assert!(encode(&hello).is_err());
}

#[test]
fn hello_all_zero_node_id_is_malformed() {
    let mut hello = sample_hello();
    if let Payload::Hello(payload) = &mut hello.payload {
        payload.node_id = [0; 16];
    }
    assert!(encode(&hello).is_err());
    let mut bytes = encode(&sample_hello()).unwrap();
    bytes[56..72].fill(0);
    let err = decode(&bytes).unwrap_err();
    assert_eq!(err.code(), Some("OVPN-W3001"));
    assert_eq!(err.reason(), "node_id_zero");
}

#[test]
fn hello_header_version_mismatch_is_malformed() {
    let mut bytes = encode(&sample_hello()).unwrap();
    // Payload Wire version is at header_len 32.
    bytes[32] = 2;
    let err = decode(&bytes).unwrap_err();
    assert_eq!(err.code(), Some("OVPN-W3001"));
    assert_eq!(err.reason(), "hello_version_mismatch");
}

#[test]
fn data_and_fragment_packet_id_zero_are_rejected() {
    let mut data = frame(FrameType::Data, Payload::Data(b"inner".to_vec()));
    data.header.packet_id = 0;
    let err = encode(&data).unwrap_err();
    assert_eq!(
        err,
        EncodeError::Invalid {
            reason: "packet_id_zero"
        }
    );

    data.header.packet_id = 1;
    let mut bytes = encode(&data).unwrap();
    bytes[8..16].fill(0);
    let err = decode(&bytes).unwrap_err();
    assert_eq!(err.code(), Some("OVPN-W3001"));
    assert_eq!(err.reason(), "packet_id_zero");

    let fragment = Frame {
        header: Header {
            packet_id: 0,
            header_len: 44,
            ..header(FrameType::Fragment, 1)
        },
        extensions: Vec::new(),
        extension_bytes: Vec::new(),
        payload: Payload::Fragment(octorsvpn_wire::Fragment {
            offset: 0,
            original_length: 1,
            flags: 0,
            reserved: 0,
            reserved2: 0,
            bytes: vec![1],
        }),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    };
    let err = encode(&fragment).unwrap_err();
    assert_eq!(
        err,
        EncodeError::Invalid {
            reason: "packet_id_zero"
        }
    );

    let mut frag_bytes = hex_to_bytes(
        "010b00010001002c000000000000000100000000000f4240a1b2c3d4000800000101000800000008000000000102030405060708",
    );
    frag_bytes[8..16].fill(0);
    let err = decode(&frag_bytes).unwrap_err();
    assert_eq!(err.code(), Some("OVPN-W3001"));
    assert_eq!(err.reason(), "packet_id_zero");
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
