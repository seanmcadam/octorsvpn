// SPDX-License-Identifier: GPL-2.0-only

//! Underlay error Display, protector reasons, and family helpers.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use octorsvpn_underlay::{
    Family, OVERHEAD_IPV4, OVERHEAD_IPV6, PathRole, PlainProtector, ProtectError, UdpUnderlay,
    UnderlayError, max_udp_payload,
};
use octorsvpn_wire::{HEADER_LEN, WIRE_VERSION};

#[test]
fn underlay_error_display_and_too_big() {
    let too_big = UnderlayError::TooBig {
        len: 1600,
        max: 1472,
    };
    assert!(too_big.is_too_big());
    assert_eq!(
        too_big.to_string(),
        "underlay: message too big (1600 > 1472)"
    );

    let no_peer = UnderlayError::NoPeer;
    assert!(!no_peer.is_too_big());
    assert_eq!(no_peer.to_string(), "underlay: peer not accepted");

    let closed = UnderlayError::Closed;
    assert_eq!(closed.to_string(), "underlay: closed");

    let role = UnderlayError::Role("server requires listen");
    assert_eq!(role.to_string(), "underlay: server requires listen");

    let io_err = UnderlayError::Io(io::Error::other("boom"));
    assert_eq!(io_err.to_string(), "underlay: boom");
    assert!(std::error::Error::source(&io_err).is_some());
    assert!(std::error::Error::source(&no_peer).is_none());
}

#[test]
fn emsgsize_maps_to_too_big() {
    let err = UnderlayError::from(io::Error::from_raw_os_error(libc::EMSGSIZE));
    assert!(err.is_too_big(), "{err}");
    match err {
        UnderlayError::TooBig { len, max } => {
            assert_eq!(len, 0);
            assert_eq!(max, 0);
        }
        other => panic!("unexpected {other}"),
    }

    let other = UnderlayError::from(io::Error::from_raw_os_error(libc::ECONNREFUSED));
    assert!(!other.is_too_big(), "{other}");
    assert!(matches!(other, UnderlayError::Io(_)));
}

#[test]
fn server_send_before_peer_is_no_peer() {
    let server = UdpUnderlay::listen(Family::Ipv4.loopback(0)).expect("listen");
    assert!(server.peer_addr().is_none());
    let err = server.send(b"early").expect_err("no peer");
    assert!(matches!(err, UnderlayError::NoPeer), "{err}");
    assert_eq!(err.to_string(), "underlay: peer not accepted");
}

#[test]
fn role_and_family_labels() {
    assert_eq!(PathRole::Server.as_str(), "server");
    assert_eq!(PathRole::Client.as_str(), "client");
    assert_eq!(Family::Ipv4.as_str(), "ipv4");
    assert_eq!(Family::Ipv6.as_str(), "ipv6");
    assert_eq!(Family::ALL, [Family::Ipv4, Family::Ipv6]);
    assert_eq!(Family::Ipv4.overhead(), OVERHEAD_IPV4);
    assert_eq!(Family::Ipv6.overhead(), OVERHEAD_IPV6);
    assert_eq!(
        Family::of(SocketAddr::from((Ipv4Addr::LOCALHOST, 9))),
        Family::Ipv4
    );
    assert_eq!(
        Family::of(SocketAddr::from((Ipv6Addr::LOCALHOST, 9))),
        Family::Ipv6
    );
    assert_eq!(Family::Ipv4.loopback(4500).to_string(), "127.0.0.1:4500");
    assert_eq!(Family::Ipv6.loopback(4500).to_string(), "[::1]:4500");
}

#[test]
fn max_udp_payload_respects_link_mtu_and_length_cap() {
    assert_eq!(max_udp_payload(1500, Family::Ipv4), 1472);
    assert_eq!(max_udp_payload(1500, Family::Ipv6), 1452);
    assert_eq!(max_udp_payload(20, Family::Ipv4), 0);
    let ipv4_cap = 65535 - 20 - 8;
    assert_eq!(max_udp_payload(u32::MAX, Family::Ipv4), ipv4_cap);
    let ipv6_cap = 65535 - 8;
    assert_eq!(max_udp_payload(u32::MAX, Family::Ipv6), ipv6_cap);
}

fn sample_frame() -> Vec<u8> {
    let mut frame = vec![0u8; HEADER_LEN as usize];
    frame[0] = WIRE_VERSION;
    frame[1] = 1;
    frame[6] = 0;
    frame[7] = HEADER_LEN as u8;
    frame
}

#[test]
fn protector_reasons_cover_truncated_length_and_version() {
    let protector = PlainProtector;
    let frame = sample_frame();

    let truncated = protector.open(&frame[..16]).expect_err("short");
    assert_eq!(truncated, ProtectError::Truncated);
    assert_eq!(truncated.reason(), "truncated_frame");

    let mut short_header = frame.clone();
    short_header[7] = 16;
    let length = protector.open(&short_header).expect_err("header_len");
    assert_eq!(length, ProtectError::Length);
    assert_eq!(length.reason(), "length_mismatch");

    let mut extra = frame.clone();
    extra.push(0);
    let mismatch = protector.open(&extra).expect_err("trailing");
    assert_eq!(mismatch, ProtectError::Length);

    let mut claimed = frame.clone();
    claimed[28] = 0;
    claimed[29] = 4;
    let short_payload = protector.open(&claimed).expect_err("payload truncated");
    assert_eq!(short_payload, ProtectError::Truncated);

    let mut bad_version = frame;
    bad_version[0] = 2;
    let version = protector.open(&bad_version).expect_err("version");
    assert_eq!(version, ProtectError::Version { version: 2 });
    assert_eq!(version.reason(), "unsupported_version");
}
