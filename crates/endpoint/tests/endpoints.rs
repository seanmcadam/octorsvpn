// SPDX-License-Identifier: GPL-2.0-only

//! M6 loop, sink, and generator. Inner IPv4 and IPv6 both run.
//! FakeClock advances time; tests do not sleep.

use std::sync::Arc;
use std::time::Duration;

use octorsvpn_config::{GeneratorFamily, GeneratorSettings, load_str};
use octorsvpn_core::{
    FakeClock, Family as KitFamily, FamilyCoverage, ImpairmentConfig, MemPathConfig, MemPathPair,
    MetricsAsserter,
};
use octorsvpn_endpoint::{
    Endpoint, Family, Generator, Loop, Sink, classify, open_config_endpoints, swap_addresses,
};
use octorsvpn_metrics::Registry;

fn registry() -> Registry {
    Registry::from_pinned_catalog().unwrap_or_else(|err| panic!("{err}"))
}

fn clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new())
}

fn sample_packet(family: Family) -> Vec<u8> {
    let clock = clock();
    let registry = registry();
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
            count: 0,
        },
        &[],
        clock,
        &registry,
    )
    .expect("generator");
    generator.read_packet().expect("packet")
}

#[test]
fn sink_discards_ipv4_and_ipv6() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("sink_discards", |kit| {
        let family = match kit {
            KitFamily::Ipv4 => Family::Ipv4,
            KitFamily::Ipv6 => Family::Ipv6,
        };
        let registry = registry();
        let clock = clock();
        let mut sink = Sink::with_defaults("sink0", clock, &registry).expect("sink");
        let packet = sample_packet(family);
        sink.write_packet(&packet).expect("write");
        assert!(sink.read_packet().is_none());
        let metrics = MetricsAsserter::new(&registry);
        metrics.assert_eq("sink_discarded_total", &[("endpoint", "sink0")], 1.0);
        metrics.assert_eq("endpoint_discards_total", &[("endpoint", "sink0")], 1.0);
        metrics.assert_eq(
            "endpoint_packets_written_total",
            &[("endpoint", "sink0"), ("family", family.as_str())],
            1.0,
        );
        metrics.assert_eq(
            "endpoint_bytes_written_total",
            &[("endpoint", "sink0"), ("family", family.as_str())],
            packet.len() as f64,
        );
        metrics.assert_eq("endpoint_mtu_bytes", &[("endpoint", "sink0")], 1500.0);
        metrics.assert_json_eq(
            "v0.5.0-dev",
            "sink_discarded_total",
            &[("endpoint", "sink0")],
            1.0,
        );
    });
    coverage.check().expect("family coverage");
}

#[test]
fn loop_bounces_ipv4_and_ipv6_in_order() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("loop_bounce", |kit| {
        let family = match kit {
            KitFamily::Ipv4 => Family::Ipv4,
            KitFamily::Ipv6 => Family::Ipv6,
        };
        let registry = registry();
        let clock = clock();
        let mut loop_ep = Loop::with_defaults("loop0", clock, &registry).expect("loop");
        let mut originals = Vec::new();
        for _ in 1..=32 {
            let packet = sample_packet(family);
            originals.push(packet.clone());
            loop_ep.write_packet(&packet).expect("write");
        }
        for original in &originals {
            let bounced = loop_ep.read_packet().expect("bounce");
            let mut expected = original.clone();
            swap_addresses(&mut expected).expect("swap");
            assert_eq!(bounced, expected);
            assert_eq!(classify(&bounced), Some(family));
        }
        assert!(loop_ep.read_packet().is_none());
        let metrics = MetricsAsserter::new(&registry);
        metrics.assert_eq("loop_bounced_total", &[("endpoint", "loop0")], 32.0);
        metrics.assert_eq(
            "endpoint_packets_written_total",
            &[("endpoint", "loop0"), ("family", family.as_str())],
            32.0,
        );
        metrics.assert_eq(
            "endpoint_packets_read_total",
            &[("endpoint", "loop0"), ("family", family.as_str())],
            32.0,
        );
    });
    coverage.check().expect("family coverage");
}

#[test]
fn generator_emits_both_families_on_fake_clock() {
    let registry = registry();
    let clock = clock();
    let mut generator = Generator::new(
        "gen0",
        1500,
        GeneratorSettings {
            packet_size: 128,
            rate_pps: 100,
            family: GeneratorFamily::Both,
            count: 0,
        },
        &[],
        Arc::clone(&clock) as Arc<_>,
        &registry,
    )
    .expect("generator");

    let first_v4 = generator.read_packet().expect("ipv4");
    assert_eq!(classify(&first_v4), Some(Family::Ipv4));
    assert!(generator.read_packet().is_none());

    clock.advance(Duration::from_millis(10));
    let first_v6 = generator.read_packet().expect("ipv6");
    assert_eq!(classify(&first_v6), Some(Family::Ipv6));

    clock.advance(Duration::from_millis(10));
    let second_v4 = generator.read_packet().expect("ipv4 again");
    assert_eq!(classify(&second_v4), Some(Family::Ipv4));

    let metrics = MetricsAsserter::new(&registry);
    metrics.assert_eq(
        "gen_sent_total",
        &[("endpoint", "gen0"), ("family", "ipv4")],
        2.0,
    );
    metrics.assert_eq(
        "gen_sent_total",
        &[("endpoint", "gen0"), ("family", "ipv6")],
        1.0,
    );
    metrics.assert_eq(
        "endpoint_packets_read_total",
        &[("endpoint", "gen0"), ("family", "ipv4")],
        2.0,
    );
    metrics.assert_present("gen_rtt_seconds");
    metrics.assert_present("gen_out_of_order_total");
    metrics.assert_present("endpoint_tx_bits_per_second");
    metrics.assert_present("endpoint_rx_bits_per_second");
}

#[test]
fn generator_loop_generator_reports_rtt() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("gen_loop", |kit| {
        let family = match kit {
            KitFamily::Ipv4 => Family::Ipv4,
            KitFamily::Ipv6 => Family::Ipv6,
        };
        let registry = registry();
        let clock = clock();
        let mut generator = Generator::new(
            "gen0",
            1500,
            GeneratorSettings {
                packet_size: 128,
                rate_pps: 1,
                family: match family {
                    Family::Ipv4 => GeneratorFamily::Ipv4,
                    Family::Ipv6 => GeneratorFamily::Ipv6,
                },
                count: 0,
            },
            &[],
            Arc::clone(&clock) as Arc<_>,
            &registry,
        )
        .expect("generator");
        let mut loop_ep =
            Loop::with_defaults("loop0", Arc::clone(&clock) as Arc<_>, &registry).expect("loop");

        let request = generator.read_packet().expect("request");
        loop_ep.write_packet(&request).expect("loop write");
        clock.advance(Duration::from_millis(4));
        let reply = loop_ep.read_packet().expect("reply");
        generator.write_packet(&reply).expect("gen write");

        let metrics = MetricsAsserter::new(&registry);
        metrics.assert_eq(
            "gen_received_total",
            &[("endpoint", "gen0"), ("family", family.as_str())],
            1.0,
        );
        metrics.assert_eq("gen_rtt_seconds", &[("endpoint", "gen0")], 0.004);
        metrics.assert_eq("loop_bounced_total", &[("endpoint", "loop0")], 1.0);
        metrics.assert_eq("gen_out_of_order_total", &[("endpoint", "gen0")], 0.0);
    });
    coverage.check().expect("family coverage");
}

#[test]
fn generator_counts_out_of_order_replies() {
    let registry = registry();
    let clock = clock();
    let mut generator = Generator::new(
        "gen0",
        1500,
        GeneratorSettings {
            packet_size: 128,
            rate_pps: 100,
            family: GeneratorFamily::Ipv4,
            count: 0,
        },
        &[],
        Arc::clone(&clock) as Arc<_>,
        &registry,
    )
    .expect("generator");
    let first = generator.read_packet().expect("first");
    clock.advance(Duration::from_millis(10));
    let second = generator.read_packet().expect("second");
    let mut loop_ep =
        Loop::with_defaults("loop0", Arc::clone(&clock) as Arc<_>, &registry).expect("loop");
    loop_ep.write_packet(&second).expect("loop second");
    loop_ep.write_packet(&first).expect("loop first");
    let second_reply = loop_ep.read_packet().expect("second reply");
    let first_reply = loop_ep.read_packet().expect("first reply");
    generator.write_packet(&second_reply).expect("second first");
    generator.write_packet(&first_reply).expect("first late");
    let metrics = MetricsAsserter::new(&registry);
    metrics.assert_eq(
        "gen_received_total",
        &[("endpoint", "gen0"), ("family", "ipv4")],
        2.0,
    );
    metrics.assert_eq("gen_out_of_order_total", &[("endpoint", "gen0")], 1.0);
}

#[test]
fn memory_path_carries_generator_to_loop() {
    let registry = registry();
    let clock = FakeClock::new();
    let (left, right) =
        MemPathPair::open_with(MemPathConfig::default(), clock.clone()).expect("pair");
    let gen_clock = Arc::new(clock.clone());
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
        gen_clock,
        &registry,
    )
    .expect("generator");
    let mut loop_ep = Loop::with_defaults("loop0", Arc::new(clock), &registry).expect("loop");
    let request = generator.read_packet().expect("request");
    left.send(&request).expect("send");
    let delivered = right.try_recv().expect("recv");
    loop_ep.write_packet(&delivered).expect("loop");
    let bounced = loop_ep.read_packet().expect("bounce");
    right.send(&bounced).expect("return");
    let back = left.try_recv().expect("back");
    generator.write_packet(&back).expect("score");
    MetricsAsserter::new(&registry).assert_eq(
        "gen_received_total",
        &[("endpoint", "gen0"), ("family", "ipv4")],
        1.0,
    );
}

#[test]
fn impairment_delay_holds_generator_packet_until_clock_advances() {
    let registry = registry();
    let clock = FakeClock::new();
    let (left, right) = MemPathPair::open_with(
        MemPathConfig {
            impair_ab: Some(ImpairmentConfig {
                delay: Duration::from_millis(5),
                seed: 1,
                ..ImpairmentConfig::default()
            }),
            ..MemPathConfig::default()
        },
        clock.clone(),
    )
    .expect("pair");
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
        Arc::new(clock.clone()),
        &registry,
    )
    .expect("generator");
    let request = generator.read_packet().expect("request");
    left.send(&request).expect("send");
    assert!(right.try_recv().is_none());
    clock.advance(Duration::from_millis(5));
    assert_eq!(right.try_recv().as_deref(), Some(request.as_slice()));
}

#[test]
fn open_config_starts_loop_sink_generator_and_skips_tun() {
    let config = load_str(
        r#"{
          "site_id": 100,
          "endpoints": [
            {"name": "loop0", "type": "loop"},
            {"name": "sink0", "type": "sink"},
            {"name": "gen0", "type": "generator"}
          ]
        }"#,
    )
    .expect("config");
    let registry = registry();
    let opened = open_config_endpoints(&config, clock() as Arc<_>, &registry).expect("open");
    let names: Vec<_> = opened.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, ["loop0", "sink0", "gen0"]);
    let metrics = MetricsAsserter::new(&registry);
    metrics.assert_present("loop_bounced_total");
    metrics.assert_present("sink_discarded_total");
    metrics.assert_present("gen_sent_total");
    let generator = config
        .endpoints
        .iter()
        .find(|endpoint| endpoint.name == "gen0")
        .expect("gen0");
    let settings = generator
        .generator
        .as_ref()
        .expect("typed generator settings");
    assert_eq!(settings.packet_size, 128);
    assert_eq!(settings.rate_pps, 100);
    assert_eq!(settings.family, GeneratorFamily::Both);
    assert_eq!(settings.count, 0);
}

#[test]
fn open_config_uses_typed_generator_settings_from_pin_example() {
    let path = octorsvpn_config::config_examples_dir().join("valid-generator.json");
    let config = octorsvpn_config::load_path(&path).expect("valid-generator");
    let generator = config
        .endpoints
        .iter()
        .find(|endpoint| endpoint.name == "gen0")
        .expect("gen0");
    let settings = generator.generator.clone().expect("typed settings");
    assert_eq!(settings.packet_size, 128);
    assert_eq!(settings.rate_pps, 100);
    assert_eq!(settings.family, GeneratorFamily::Both);
    assert_eq!(settings.count, 0);
    let registry = registry();
    let opened = open_config_endpoints(&config, clock() as Arc<_>, &registry).expect("open");
    let names: Vec<_> = opened.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, ["gen0", "loop0", "sink0"]);
}

#[test]
fn oversize_and_non_ip_are_discarded() {
    let registry = registry();
    let clock = clock();
    let mut sink = Sink::new("sink0", 576, clock, &registry).expect("sink");
    let err = sink.write_packet(&[0u8; 8]).expect_err("not ip");
    assert!(matches!(err, octorsvpn_endpoint::EndpointError::NotIp));
    let mut big = sample_packet(Family::Ipv4);
    big.resize(600, 0);
    let err = sink.write_packet(&big).expect_err("too big");
    assert!(matches!(
        err,
        octorsvpn_endpoint::EndpointError::TooBig { mtu: 576, .. }
    ));
    MetricsAsserter::new(&registry).assert_eq(
        "endpoint_discards_total",
        &[("endpoint", "sink0")],
        2.0,
    );
}

#[test]
fn bandwidth_gauge_updates_after_one_second() {
    let registry = registry();
    let clock = clock();
    let mut sink =
        Sink::with_defaults("sink0", Arc::clone(&clock) as Arc<_>, &registry).expect("sink");
    let packet = sample_packet(Family::Ipv4);
    sink.write_packet(&packet).expect("write");
    clock.advance(Duration::from_secs(1));
    sink.write_packet(&packet).expect("write again");
    let value = MetricsAsserter::new(&registry)
        .value(
            "endpoint_tx_bits_per_second",
            &[("endpoint", "sink0"), ("family", "ipv4")],
        )
        .expect("gauge");
    assert!(value > 0.0, "tx bits/s {value}");
}
