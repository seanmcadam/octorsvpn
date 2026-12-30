// SPDX-License-Identifier: GPL-2.0-only

//! Loop, sink, and generator reject paths. FakeClock; no sleeps.

use std::sync::Arc;
use std::time::Duration;

use octorsvpn_config::{GeneratorFamily, GeneratorSettings};
use octorsvpn_core::{FakeClock, MetricsAsserter};
use octorsvpn_endpoint::{
    Endpoint, EndpointError, Family, Generator, Loop, Sink, classify, swap_addresses,
};
use octorsvpn_metrics::Registry;

fn registry() -> Registry {
    Registry::from_pinned_catalog().unwrap_or_else(|err| panic!("{err}"))
}

fn clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new())
}

fn sample(family: Family) -> Vec<u8> {
    let mut generator = Generator::new(
        "g",
        1500,
        GeneratorSettings {
            packet_size: 128,
            rate_pps: 100,
            family: match family {
                Family::Ipv4 => GeneratorFamily::Ipv4,
                Family::Ipv6 => GeneratorFamily::Ipv6,
            },
            count: 1,
        },
        &[],
        clock(),
        &registry(),
    )
    .expect("generator");
    generator.read_packet().expect("packet")
}

#[test]
fn family_helpers() {
    assert_eq!(Family::Ipv4.as_str(), "ipv4");
    assert_eq!(Family::Ipv6.as_str(), "ipv6");
    assert_eq!(Family::Ipv4.header_len(), 20);
    assert_eq!(Family::Ipv6.header_len(), 40);
    assert_eq!(Family::ALL, [Family::Ipv4, Family::Ipv6]);
    assert!(classify(&[]).is_none());
    assert!(classify(&[0x40]).is_none());
}

#[test]
fn loop_and_sink_reject_bad_mtu_oversize_and_non_ip() {
    let registry = registry();
    let clock = clock();
    let mut loop_ep =
        Loop::with_defaults("loop0", Arc::clone(&clock) as Arc<_>, &registry).unwrap();
    assert_eq!(loop_ep.name(), "loop0");
    assert_eq!(loop_ep.kind(), octorsvpn_config::EndpointKind::Loop);
    assert_eq!(loop_ep.mtu(), 1500);
    let err = loop_ep.set_mtu(575).unwrap_err();
    assert_eq!(err, EndpointError::MtuTooSmall { mtu: 575 });
    loop_ep.set_mtu(576).unwrap();
    assert_eq!(loop_ep.mtu(), 576);

    let err = loop_ep.write_packet(&[0u8; 8]).unwrap_err();
    assert_eq!(err, EndpointError::NotIp);
    let mut big = sample(Family::Ipv4);
    big.resize(600, 0);
    let err = loop_ep.write_packet(&big).unwrap_err();
    assert!(matches!(err, EndpointError::TooBig { mtu: 576, .. }));

    let mut sink = Sink::with_defaults("sink0", clock as Arc<_>, &registry).unwrap();
    assert_eq!(sink.name(), "sink0");
    assert_eq!(sink.kind(), octorsvpn_config::EndpointKind::Sink);
    assert!(sink.read_packet().is_none());
    sink.set_mtu(1400).unwrap();
    assert_eq!(sink.mtu(), 1400);
    let err = sink.set_mtu(100).unwrap_err();
    assert_eq!(err, EndpointError::MtuTooSmall { mtu: 100 });
}

#[test]
fn generator_settings_and_count_are_enforced() {
    let registry = registry();
    let clock = clock();
    let rate = match Generator::new(
        "gen0",
        1500,
        GeneratorSettings {
            packet_size: 128,
            rate_pps: 0,
            family: GeneratorFamily::Ipv4,
            count: 0,
        },
        &[],
        Arc::clone(&clock) as Arc<_>,
        &registry,
    ) {
        Ok(_) => panic!("rate_pps 0 must fail"),
        Err(err) => err,
    };
    assert!(rate.contains("rate_pps"), "{rate}");

    let small = match Generator::new(
        "gen0",
        1500,
        GeneratorSettings {
            packet_size: 20,
            rate_pps: 1,
            family: GeneratorFamily::Ipv4,
            count: 0,
        },
        &[],
        Arc::clone(&clock) as Arc<_>,
        &registry,
    ) {
        Ok(_) => panic!("undersize packet must fail"),
        Err(err) => err,
    };
    assert!(small.contains("below"), "{small}");

    let over = match Generator::new(
        "gen0",
        64,
        GeneratorSettings {
            packet_size: 128,
            rate_pps: 1,
            family: GeneratorFamily::Ipv4,
            count: 0,
        },
        &[],
        Arc::clone(&clock) as Arc<_>,
        &registry,
    ) {
        Ok(_) => panic!("packet_size above MTU must fail"),
        Err(err) => err,
    };
    assert!(over.contains("exceeds MTU"), "{over}");

    let mut generator = Generator::new(
        "gen0",
        1500,
        GeneratorSettings {
            packet_size: 600,
            rate_pps: 100,
            family: GeneratorFamily::Ipv4,
            count: 1,
        },
        &[],
        Arc::clone(&clock) as Arc<_>,
        &registry,
    )
    .unwrap();
    assert_eq!(generator.name(), "gen0");
    assert_eq!(generator.kind(), octorsvpn_config::EndpointKind::Generator);
    assert_eq!(generator.mtu(), 1500);
    assert!(generator.read_packet().is_some());
    clock.advance(Duration::from_secs(1));
    assert!(generator.read_packet().is_none());

    let err = generator.set_mtu(575).unwrap_err();
    assert_eq!(err, EndpointError::MtuTooSmall { mtu: 575 });
    let err = generator.set_mtu(576).unwrap_err();
    assert!(matches!(err, EndpointError::TooBig { mtu: 576, .. }));
    generator.set_mtu(1400).unwrap();
    assert_eq!(generator.mtu(), 1400);
}

#[test]
fn generator_rejects_oversize_non_reply_and_ignores_duplicate_seq() {
    let registry = registry();
    let clock = clock();
    let mut generator = Generator::new(
        "gen0",
        1500,
        GeneratorSettings {
            packet_size: 128,
            rate_pps: 1,
            family: GeneratorFamily::Ipv4,
            count: 0,
        },
        &[],
        Arc::clone(&clock) as Arc<_>,
        &registry,
    )
    .unwrap();
    let request = generator.read_packet().expect("request");
    let mut reply = request.clone();
    swap_addresses(&mut reply).unwrap();

    let mut big = reply.clone();
    big.resize(1600, 0);
    let err = generator.write_packet(&big).unwrap_err();
    assert!(matches!(err, EndpointError::TooBig { .. }));

    let err = generator.write_packet(&request).unwrap_err();
    assert_eq!(err, EndpointError::NotReply);

    generator.write_packet(&reply).unwrap();
    generator.write_packet(&reply).unwrap();
    MetricsAsserter::new(&registry).assert_eq(
        "gen_received_total",
        &[("endpoint", "gen0"), ("family", "ipv4")],
        1.0,
    );
}

#[test]
fn generator_with_defaults_emits() {
    let registry = registry();
    let mut generator =
        Generator::with_defaults("gen0", clock() as Arc<_>, &registry).expect("defaults");
    let packet = generator.read_packet().expect("packet");
    assert!(classify(&packet).is_some());
}

#[test]
fn swap_addresses_rejects_truncated_ipv4() {
    let mut short = vec![0x45, 0, 0, 20];
    let err = swap_addresses(&mut short).unwrap_err();
    assert_eq!(err, EndpointError::NotIp);

    let mut ihl = vec![0u8; 20];
    ihl[0] = 0x41;
    let err = swap_addresses(&mut ihl).unwrap_err();
    assert_eq!(err, EndpointError::Truncated);
}
