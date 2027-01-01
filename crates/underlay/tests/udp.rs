// SPDX-License-Identifier: GPL-2.0-only

//! M7 UDP underlay: loopback datagrams, DF, link MTU, too-big, roles.
//! IPv4 and IPv6 both run.

use std::time::Duration;

use octorsvpn_core::{Family as KitFamily, FamilyCoverage};
use octorsvpn_underlay::{Family, PathRole, PlainProtector, UdpUnderlay, UnderlayError};

fn pair(family: Family) -> (UdpUnderlay, UdpUnderlay) {
    let server = UdpUnderlay::listen(family.loopback(0)).expect("listen");
    let remote = server.local_addr().expect("server addr");
    let client = UdpUnderlay::dial(remote).expect("dial");
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("server timeout");
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("client timeout");
    (server, client)
}

#[test]
fn udp_loopback_one_datagram_each_family() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("udp_loopback", |kit| {
        let family = match kit {
            KitFamily::Ipv4 => Family::Ipv4,
            KitFamily::Ipv6 => Family::Ipv6,
        };
        let (server, client) = pair(family);
        assert!(server.dont_fragment_is_do().expect("server DF"));
        assert!(client.dont_fragment_is_do().expect("client DF"));
        assert!(server.link_mtu() > 0, "link MTU");
        assert_eq!(server.link_mtu(), client.link_mtu());

        client.send(b"one-frame").expect("client send");
        let got = server.recv().expect("server recv");
        assert_eq!(got, b"one-frame");
        server.send(b"reply").expect("server send");
        let reply = client.recv().expect("client recv");
        assert_eq!(reply, b"reply");
    });
    coverage.check().expect("ipv4 and ipv6");
}

#[test]
fn oversize_send_is_too_big_each_family() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("udp_too_big", |kit| {
        let family = match kit {
            KitFamily::Ipv4 => Family::Ipv4,
            KitFamily::Ipv6 => Family::Ipv6,
        };
        let (_server, client) = pair(family);
        let too_big = vec![0u8; client.max_payload() + 1];
        let err = client.send(&too_big).expect_err("oversize");
        assert!(err.is_too_big(), "{err}");
        match err {
            UnderlayError::TooBig { len, max } => {
                assert_eq!(len, too_big.len());
                assert_eq!(max, client.max_payload());
            }
            other => panic!("unexpected {other}"),
        }
    });
    coverage.check().expect("ipv4 and ipv6");
}

#[test]
fn server_accepts_only_the_first_peer() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("udp_first_peer", |kit| {
        let family = match kit {
            KitFamily::Ipv4 => Family::Ipv4,
            KitFamily::Ipv6 => Family::Ipv6,
        };
        let server = UdpUnderlay::listen(family.loopback(0)).expect("listen");
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let remote = server.local_addr().expect("addr");
        let first = UdpUnderlay::dial(remote).expect("first");
        let second = UdpUnderlay::dial(remote).expect("second");
        first
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");

        first.send(b"first").expect("first send");
        assert_eq!(server.recv().expect("accept"), b"first");
        second.send(b"second").expect("second send");
        first.send(b"again").expect("again");
        assert_eq!(server.recv().expect("first peer only"), b"again");
    });
    coverage.check().expect("ipv4 and ipv6");
}

#[test]
fn open_enforces_server_and_client_roles() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("udp_roles", |kit| {
        let family = match kit {
            KitFamily::Ipv4 => Family::Ipv4,
            KitFamily::Ipv6 => Family::Ipv6,
        };
        let listen = family.loopback(0);
        let remote = family.loopback(9);
        assert!(UdpUnderlay::open(PathRole::Server, Some(listen), Some(remote)).is_err());
        assert!(UdpUnderlay::open(PathRole::Client, Some(listen), Some(remote)).is_err());
        let server = UdpUnderlay::open(PathRole::Server, Some(listen), None).expect("server");
        let bound = server.local_addr().expect("bound");
        let client = UdpUnderlay::open(PathRole::Client, None, Some(bound)).expect("client");
        assert_eq!(server.role(), PathRole::Server);
        assert_eq!(client.role(), PathRole::Client);
        assert_eq!(server.family(), family);
        assert_eq!(client.family(), family);
    });
    coverage.check().expect("ipv4 and ipv6");
}

#[test]
fn plain_protector_copies_and_checks_length_and_version() {
    let protector = PlainProtector;
    assert_eq!(protector.overhead(), 0);

    let mut frame = vec![0u8; 32];
    frame[0] = 1; // version
    frame[1] = 1; // Data
    frame[6] = 0;
    frame[7] = 32; // header_len
    frame[24] = 1; // session nonzero, unused by protector
    let sealed = protector.seal(&frame).expect("seal");
    assert_eq!(sealed, frame);
    let opened = protector.open(&sealed).expect("open");
    assert_eq!(opened, frame);

    assert!(protector.open(&frame[..16]).is_err());

    let mut long = frame.clone();
    long.push(0);
    assert!(protector.open(&long).is_err());

    let mut bad_version = frame.clone();
    bad_version[0] = 2;
    assert!(protector.open(&bad_version).is_err());

    let mut hello = frame;
    hello[0] = 2;
    hello[1] = 12; // Hello may carry a foreign Version (spec §3.2)
    protector.open(&hello).expect("hello version mismatch");
}

#[test]
fn try_recv_none_when_nonblocking_and_idle() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("try_recv_idle", |kit| {
        let family = match kit {
            KitFamily::Ipv4 => Family::Ipv4,
            KitFamily::Ipv6 => Family::Ipv6,
        };
        let (server, client) = pair(family);
        server.set_nonblocking(true).expect("nonblocking");
        server.set_buffer_bytes(1 << 20).expect("buffers");
        client.set_buffer_bytes(1 << 20).expect("buffers");
        assert!(server.try_recv().expect("idle").is_none());
        client.send(b"ready").expect("send");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let got = loop {
            if let Some(datagram) = server.try_recv().expect("try_recv") {
                break datagram;
            }
            if std::time::Instant::now() > deadline {
                panic!("datagram did not arrive");
            }
        };
        assert_eq!(got, b"ready");
        server.set_nonblocking(false).expect("blocking");
    });
    coverage.check().expect("coverage");
}

#[test]
fn connected_send_to_closed_port_is_an_error_each_family() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("udp_closed_port", |kit| {
        let family = match kit {
            KitFamily::Ipv4 => Family::Ipv4,
            KitFamily::Ipv6 => Family::Ipv6,
        };
        let client = UdpUnderlay::dial(family.loopback(1)).expect("dial closed port");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let mut saw_err = false;
        for _ in 0..20 {
            if client.send(b"probe").is_err() {
                saw_err = true;
                break;
            }
        }
        assert!(saw_err, "connected UDP send to a closed port must fail");
    });
    coverage.check().expect("ipv4 and ipv6");
}

#[test]
fn refresh_link_mtu_is_stable_on_loopback() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("udp_refresh_mtu", |kit| {
        let family = match kit {
            KitFamily::Ipv4 => Family::Ipv4,
            KitFamily::Ipv6 => Family::Ipv6,
        };
        let (_server, mut client) = pair(family);
        assert_eq!(client.refresh_link_mtu().expect("refresh"), None);
        assert!(client.link_mtu() > 0);
        let before = client.max_payload();
        assert_eq!(client.apply_link_mtu(client.link_mtu()), None);
        assert_eq!(client.apply_link_mtu(1280), Some(1280));
        assert_eq!(client.link_mtu(), 1280);
        assert!(client.max_payload() < before);
    });
    coverage.check().expect("ipv4 and ipv6");
}

#[test]
fn underlay_suite_records_both_families() {
    let mut coverage = FamilyCoverage::new();
    coverage.mark_independent("plain_protector");
    coverage.record("udp_loopback", KitFamily::Ipv4);
    coverage.record("udp_loopback", KitFamily::Ipv6);
    coverage.check().expect("coverage helper");
}
