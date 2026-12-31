// SPDX-License-Identifier: GPL-2.0-only

//! M5 test kit: fake clock, memory path, impairment, metrics, families.
//!
//! Family-independent except the dual-stack helper demonstration.

use std::sync::Arc;
use std::time::Duration;

use octorsvpn_core::{
    Clock, FakeClock, Family, FamilyCoverage, ImpairmentConfig, ImpairmentShim, MemPathConfig,
    MemPathPair, MemSendError, MetricsAsserter, SystemClock,
};
use octorsvpn_metrics::{Labels, Registry};

fn payload(n: u8) -> Vec<u8> {
    vec![n]
}

#[test]
fn fake_clock_starts_at_zero_and_advances_without_sleep() {
    let clock = FakeClock::new();
    assert_eq!(clock.now(), Duration::ZERO);
    assert_eq!(clock.now_us(), 0);
    clock.advance(Duration::from_millis(3));
    assert_eq!(clock.now(), Duration::from_millis(3));
    assert_eq!(clock.now_us(), 3_000);
    clock.set(Duration::from_secs(1));
    assert_eq!(clock.now_us(), 1_000_000);
}

#[test]
fn clock_trait_is_injected_as_a_reference() {
    let fake = FakeClock::new();
    fake.advance(Duration::from_micros(7));
    let clock: &dyn Clock = &fake;
    assert_eq!(clock.now_us(), 7);

    let shared = Arc::new(FakeClock::new());
    shared.advance(Duration::from_micros(9));
    let clock: Arc<dyn Clock> = shared;
    assert_eq!(clock.now_us(), 9);

    let system = SystemClock::new();
    let first = system.now_us();
    let second = system.now_us();
    assert!(second >= first);
}

#[test]
fn memory_path_delivers_both_directions() {
    let (a, b) = MemPathPair::open();
    a.send(b"ab").expect("a send");
    b.send(b"ba").expect("b send");
    assert_eq!(b.try_recv().as_deref(), Some(&b"ab"[..]));
    assert_eq!(a.try_recv().as_deref(), Some(&b"ba"[..]));
    assert!(a.try_recv().is_none());
    assert!(b.try_recv().is_none());
}

#[test]
fn memory_path_drops_oversize_datagrams_per_direction() {
    let clock = FakeClock::new();
    let (a, b) = MemPathPair::open_with(
        MemPathConfig {
            mtu_ab: Some(4),
            mtu_ba: Some(8),
            ..MemPathConfig::default()
        },
        clock,
    )
    .expect("path");

    a.send(&[1, 2, 3, 4]).expect("at mtu");
    assert_eq!(
        a.send(&[1, 2, 3, 4, 5]),
        Err(MemSendError::TooBig { len: 5, mtu: 4 })
    );
    assert_eq!(b.recv_ready(), vec![vec![1, 2, 3, 4]]);

    b.send(&[9; 8]).expect("b at mtu");
    assert_eq!(
        b.send(&[9; 9]),
        Err(MemSendError::TooBig { len: 9, mtu: 8 })
    );
    assert_eq!(a.recv_ready(), vec![vec![9; 8]]);
}

#[test]
fn impairment_same_seed_same_result() {
    let run = |seed| {
        let clock = FakeClock::new();
        let shim = ImpairmentShim::new(
            clock,
            ImpairmentConfig {
                loss: 0.3,
                delay: Duration::ZERO,
                reorder: 0.4,
                duplicate: 0.2,
                seed,
            },
        )
        .expect("shim");
        for n in 0..64 {
            shim.send(&[n]);
        }
        shim.recv_ready()
    };
    assert_eq!(run(42), run(42));
    assert_ne!(run(42), run(43));
}

#[test]
fn impairment_loss_rate_matches_seed_within_tolerance() {
    let clock = FakeClock::new();
    let n = 10_000u64;
    let loss = 0.10;
    let shim = ImpairmentShim::new(
        clock,
        ImpairmentConfig {
            loss,
            seed: 7,
            ..ImpairmentConfig::default()
        },
    )
    .expect("shim");
    for i in 0..n {
        shim.send(&i.to_be_bytes());
    }
    let delivered = shim.recv_ready().len() as u64;
    let dropped = shim.dropped();
    assert_eq!(delivered + dropped, n);
    let rate = dropped as f64 / n as f64;
    assert!(
        (rate - loss).abs() < 0.02,
        "loss rate {rate} not within 0.02 of {loss}"
    );
}

#[test]
fn impairment_delay_holds_until_fake_clock_advances() {
    let clock = FakeClock::new();
    let shim = ImpairmentShim::new(
        clock.clone(),
        ImpairmentConfig {
            delay: Duration::from_millis(10),
            seed: 1,
            ..ImpairmentConfig::default()
        },
    )
    .expect("shim");
    shim.send(&payload(1));
    assert!(shim.try_recv().is_none());
    assert_eq!(shim.queued(), 1);
    clock.advance(Duration::from_millis(9));
    assert!(shim.try_recv().is_none());
    clock.advance(Duration::from_millis(1));
    assert_eq!(shim.try_recv(), Some(payload(1)));
    assert_eq!(shim.queued(), 0);
}

#[test]
fn impairment_rejects_probability_outside_unit_interval() {
    let clock = FakeClock::new();
    let err = match ImpairmentShim::new(
        clock,
        ImpairmentConfig {
            loss: 1.5,
            seed: 1,
            ..ImpairmentConfig::default()
        },
    ) {
        Ok(_) => panic!("loss 1.5 must fail"),
        Err(err) => err,
    };
    assert!(err.contains("outside 0.0..=1.0"), "{err}");
}

#[test]
fn impairment_set_loss_is_read_on_the_next_send() {
    let clock = FakeClock::new();
    let shim = ImpairmentShim::new(
        clock,
        ImpairmentConfig {
            loss: 0.0,
            seed: 1,
            ..ImpairmentConfig::default()
        },
    )
    .expect("shim");
    assert_eq!(shim.loss(), 0.0);
    shim.set_loss(1.0).expect("loss");
    assert_eq!(shim.loss(), 1.0);
    shim.send(&payload(1));
    assert!(shim.recv_ready().is_empty());
    assert_eq!(shim.dropped(), 1);
    let err = shim.set_loss(1.5).expect_err("bad loss");
    assert!(err.contains("outside 0.0..=1.0"), "{err}");
}

#[test]
fn impairment_reorder_swaps_delivery_order() {
    let clock = FakeClock::new();
    let shim = ImpairmentShim::new(
        clock,
        ImpairmentConfig {
            reorder: 1.0,
            seed: 1,
            ..ImpairmentConfig::default()
        },
    )
    .expect("shim");
    shim.send(&payload(1));
    shim.send(&payload(2));
    shim.send(&payload(3));
    // Each later datagram swaps sequence with the previous queue slot.
    // Recv orders by sequence: [3, 1, 2].
    assert_eq!(shim.recv_ready(), vec![payload(3), payload(1), payload(2)]);
    assert_eq!(shim.reordered(), 2);
}

#[test]
fn impairment_duplicate_emits_a_second_copy() {
    let clock = FakeClock::new();
    let shim = ImpairmentShim::new(
        clock,
        ImpairmentConfig {
            duplicate: 1.0,
            seed: 1,
            ..ImpairmentConfig::default()
        },
    )
    .expect("shim");
    shim.send(&payload(9));
    assert_eq!(shim.recv_ready(), vec![payload(9), payload(9)]);
    assert_eq!(shim.duplicated(), 1);
}

#[test]
fn memory_path_applies_impairment_and_mtu_together() {
    let clock = FakeClock::new();
    let (a, b) = MemPathPair::open_with(
        MemPathConfig {
            mtu_ab: Some(2),
            impair_ab: Some(ImpairmentConfig {
                delay: Duration::from_millis(5),
                seed: 1,
                ..ImpairmentConfig::default()
            }),
            ..MemPathConfig::default()
        },
        clock.clone(),
    )
    .expect("path");
    a.send(&[1, 2]).expect("fits");
    assert!(b.try_recv().is_none());
    clock.advance(Duration::from_millis(5));
    assert_eq!(b.try_recv(), Some(vec![1, 2]));
    assert_eq!(
        a.send(&[1, 2, 3]),
        Err(MemSendError::TooBig { len: 3, mtu: 2 })
    );
}

#[test]
fn metrics_asserter_reads_snapshot_and_json() {
    let registry = Registry::from_pinned_catalog().expect("catalog");
    let mut labels = Labels::new();
    labels.insert("reason".to_string(), "truncated".to_string());
    registry
        .counter("wire_decode_errors_total", labels)
        .expect("counter")
        .add(3);

    let asserter = MetricsAsserter::new(&registry);
    asserter.assert_present("wire_decode_errors_total");
    asserter.assert_eq("wire_decode_errors_total", &[("reason", "truncated")], 3.0);
    asserter.assert_json_eq(
        "v0.4.0-dev",
        "wire_decode_errors_total",
        &[("reason", "truncated")],
        3.0,
    );
    registry
        .counter("config_reload_restart_required_total", Labels::new())
        .expect("unlabeled counter")
        .inc();
    asserter.assert_json_eq(
        "v0.4.0-dev",
        "config_reload_restart_required_total",
        &[],
        1.0,
    );

    let missing = asserter.value("wire_decode_errors_total", &[("reason", "other")]);
    assert!(missing.is_err(), "{missing:?}");
    let misnamed = asserter.value("not_a_registered_series", &[]);
    assert!(misnamed.is_err(), "{misnamed:?}");

    let sample = asserter
        .sample("wire_decode_errors_total", &[("reason", "truncated")])
        .expect("sample");
    assert_eq!(sample.value, 3.0);
    assert!(
        asserter
            .sample("wire_decode_errors_total", &[("reason", "other")])
            .is_none()
    );
    let json_missing = asserter.json_value(
        "v0.4.0-dev",
        "wire_decode_errors_total",
        &[("reason", "other")],
    );
    assert!(json_missing.is_err(), "{json_missing:?}");
    let empty_version = asserter.json("");
    assert!(empty_version.is_err(), "{empty_version:?}");
}

#[test]
fn family_helper_runs_ipv4_and_ipv6() {
    let mut coverage = FamilyCoverage::new();
    let mut seen = Vec::new();
    coverage.run_dual_stack("demo", |family| {
        seen.push(family.as_str());
    });
    assert_eq!(seen, vec!["ipv4", "ipv6"]);
    coverage.check().expect("both families");
    assert_eq!(
        coverage.families_run("demo"),
        [Family::Ipv4, Family::Ipv6].into_iter().collect()
    );
}

#[test]
fn family_helper_fails_a_single_family_test() {
    let mut coverage = FamilyCoverage::new();
    coverage.record("single", Family::Ipv4);
    let err = coverage.check().expect_err("missing ipv6");
    assert!(err.contains("ipv6"), "{err}");
    assert!(err.contains("single"), "{err}");
}

#[test]
fn family_independent_mark_skips_dual_stack_requirement() {
    let mut coverage = FamilyCoverage::new();
    coverage.mark_independent("codec");
    coverage.check().expect("independent");
}

#[test]
fn testkit_suite_is_family_independent() {
    let mut coverage = FamilyCoverage::new();
    coverage.mark_independent("testkit");
    coverage.check().expect("family-independent");
}
