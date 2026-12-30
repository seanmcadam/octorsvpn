// SPDX-License-Identifier: GPL-2.0-only

//! Decode/encode error codes, remaining codec rejects, TLV helpers, JSON compare.

use octorsvpn_wire::semver::{compare_labels, parse};
use octorsvpn_wire::{
    Close, DecodeError, EncodeError, FLAG_CRITICAL, Frame, FrameType, HEADER_LEN, Header, Hello,
    Payload, Ping, ProtocolRelease, Tlv, WIRE_VERSION, compare_decode_json, decode, encode,
    frame_to_decode_json, is_control_frame,
};
use serde_json::json;

fn header(frame_type: FrameType, payload_len: u16) -> Header {
    Header {
        version: WIRE_VERSION,
        frame_type: frame_type.code(),
        flags: 0,
        path_id: 1,
        header_len: HEADER_LEN,
        packet_id: 0,
        timestamp_us: 1,
        session: 0xa1b2_c3d4,
        payload_len,
        auth_ext: 0,
    }
}

fn ping_frame() -> Frame {
    Frame {
        header: header(FrameType::Ping, 0),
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
fn decode_and_encode_error_display_reason_and_code() {
    let malformed = DecodeError::Malformed {
        reason: "truncated_frame",
    };
    assert_eq!(malformed.code(), Some("OVPN-W3001"));
    assert_eq!(malformed.reason(), "truncated_frame");
    assert_eq!(malformed.to_string(), "OVPN-W3001 truncated_frame");

    let unknown = DecodeError::UnknownType { frame_type: 99 };
    assert_eq!(unknown.reason(), "unknown_frame_type");
    assert_eq!(unknown.to_string(), "OVPN-W3002 unknown_frame_type");

    let critical = DecodeError::UnknownCriticalExtension { ext_type: 99 };
    assert_eq!(critical.code(), Some("OVPN-E3004"));
    assert_eq!(critical.reason(), "unknown_critical_extension");
    assert_eq!(
        critical.to_string(),
        "OVPN-E3004 unknown_critical_extension"
    );

    let auth = DecodeError::AuthExt { scheme: 7 };
    assert_eq!(auth.reason(), "auth_ext");
    assert_eq!(auth.to_string(), "OVPN-W3005 auth_ext");

    let encode = EncodeError::Invalid {
        reason: "session_zero",
    };
    assert_eq!(encode.to_string(), "encode session_zero");
}

#[test]
fn frame_type_names_and_control_classification() {
    for (code, name) in [
        (1, "Data"),
        (2, "Ping"),
        (3, "Pong"),
        (4, "LoopProbe"),
        (5, "LoopReply"),
        (6, "Close"),
        (7, "AuthHandshake"),
        (8, "RouteAdv"),
        (9, "MTUProbe"),
        (10, "MTUProbeAck"),
        (11, "Fragment"),
        (12, "Hello"),
        (13, "HelloAck"),
    ] {
        let frame_type = FrameType::from_code(code).expect("assigned");
        assert_eq!(frame_type.name(), name);
        assert_eq!(frame_type.code(), code);
    }
    assert!(FrameType::from_code(0).is_none());
    assert!(is_control_frame(FrameType::Ping));
    assert!(!is_control_frame(FrameType::Data));
    assert!(!is_control_frame(FrameType::Fragment));
}

#[test]
fn header_helpers_and_encode_rejects() {
    let mut hdr = header(FrameType::Ping, 8);
    hdr.flags = 0x0008;
    assert!(hdr.reserved_flags_nonzero());
    assert_eq!(hdr.flags_without_reserved(), 0);

    let mut frame = ping_frame();
    frame.header.session = 0;
    let err = encode(&frame).unwrap_err();
    assert_eq!(
        err,
        EncodeError::Invalid {
            reason: "session_zero"
        }
    );

    let mut mismatch = ping_frame();
    mismatch.payload = Payload::Close(Close {
        catalog: 1,
        reserved: 0,
    });
    let err = encode(&mismatch).unwrap_err();
    assert_eq!(
        err,
        EncodeError::Invalid {
            reason: "payload_type"
        }
    );

    let mut auth = ping_frame();
    auth.header.auth_ext = 1;
    let bytes = encode(&auth).expect("encode zeros Auth / ext");
    assert_eq!(u16::from_be_bytes([bytes[30], bytes[31]]), 0);
}

#[test]
fn codec_rejects_length_version_and_payload_shape() {
    let bytes = encode(&ping_frame()).unwrap();

    let mut short_header = bytes.clone();
    short_header[6..8].copy_from_slice(&16u16.to_be_bytes());
    let err = decode(&short_header).unwrap_err();
    assert_eq!(err.reason(), "header_length");

    let mut extra = bytes.clone();
    extra.push(0);
    let err = decode(&extra).unwrap_err();
    assert_eq!(err.reason(), "length_mismatch");

    let mut truncated = bytes.clone();
    truncated.pop();
    let err = decode(&truncated).unwrap_err();
    assert_eq!(err.reason(), "truncated_frame");

    let mut version = bytes.clone();
    version[0] = 2;
    let err = decode(&version).unwrap_err();
    assert_eq!(err.reason(), "unsupported_version");

    let mut ping_len = bytes.clone();
    ping_len[28..30].copy_from_slice(&4u16.to_be_bytes());
    ping_len.truncate(36);
    let err = decode(&ping_len).unwrap_err();
    assert_eq!(err.reason(), "ping_length");

    let mut critical = bytes;
    let flags = FLAG_CRITICAL;
    critical[2..4].copy_from_slice(&flags.to_be_bytes());
    let err = decode(&critical).unwrap_err();
    assert_eq!(err.reason(), "critical_without_extension");
}

#[test]
fn tlv_known_and_critical_flags() {
    let known = Tlv {
        ext_type: 1,
        flags: 1,
        value: vec![0; 8],
        padding_len: 0,
    };
    assert!(known.known());
    assert!(known.critical());
    let unknown = Tlv {
        ext_type: 99,
        flags: 0,
        value: vec![1],
        padding_len: 3,
    };
    assert!(!unknown.known());
    assert!(!unknown.critical());
}

#[test]
fn hello_encode_rejects_empty_ids_and_header_mismatch() {
    let mut hello = Frame {
        header: header(FrameType::Hello, 0),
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
            site_id: 1,
            features: 0,
            node_id: [1; 16],
            nonce: 1,
            implementation_id: String::new(),
            software_version: "v0.7.0-dev".to_string(),
        }),
        reserved_payload_nonzero: false,
        reserved_fields: Vec::new(),
    };
    let err = encode(&hello).unwrap_err();
    assert_eq!(
        err,
        EncodeError::Invalid {
            reason: "implementation_id_length"
        }
    );

    if let Payload::Hello(payload) = &mut hello.payload {
        payload.implementation_id = "octorsvpn".to_string();
        payload.software_version = String::new();
    }
    let err = encode(&hello).unwrap_err();
    assert_eq!(
        err,
        EncodeError::Invalid {
            reason: "software_version_length"
        }
    );

    if let Payload::Hello(payload) = &mut hello.payload {
        payload.software_version = "v0.7.0-dev".to_string();
    }
    hello.header.version = 2;
    let err = encode(&hello).unwrap_err();
    assert_eq!(
        err,
        EncodeError::Invalid {
            reason: "hello_version_mismatch"
        }
    );
}

#[test]
fn decode_json_and_compare_report_mismatches() {
    let decoded = decode(&encode(&ping_frame()).unwrap()).unwrap();
    let json = frame_to_decode_json(&decoded);
    compare_decode_json("ping", &json, &json).unwrap();

    let missing = compare_decode_json("ping", &json!({ "nope": 1 }), &json).unwrap_err();
    assert!(missing.contains("missing field"), "{missing}");

    let wrong = compare_decode_json("ping", &json!({ "type": 99 }), &json).unwrap_err();
    assert!(wrong.contains("expected 99"), "{wrong}");
}

#[test]
fn semver_parse_build_metadata_and_empty() {
    assert!(parse("v").is_err());
    assert!(parse("").is_err());
    assert!(parse("1.0.0+").is_err());
    assert!(parse("1.0.0+bad ident").is_err());
    parse("1.0.0+build.1").unwrap();
    parse("v1.0.0-draft.12+meta").unwrap();
    assert_eq!(
        compare_labels("v1.0.0+a", "v1.0.0+b").unwrap(),
        std::cmp::Ordering::Equal
    );
    assert!(compare_labels("nope", "v1.0.0").is_err());
}
