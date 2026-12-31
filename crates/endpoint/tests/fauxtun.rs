// SPDX-License-Identifier: GPL-2.0-only

//! fauxtun device, pin vectors, and corner cases. FakeClock; no sleeps.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use octorsvpn_config::{FauxDevice, FauxKind, FauxMatch, load_path};
use octorsvpn_core::{FakeClock, MetricsAsserter};
use octorsvpn_endpoint::{
    CapturedFrame, Endpoint, FauxTun, InvalidReason, decode_hex, encode_hex, match_capture,
    open_config_endpoints, read_script, swap_addresses, validate_fauxtun,
};
use octorsvpn_log::{Catalog, LoggerBuilder};
use octorsvpn_metrics::Registry;
use serde_json::Value;

const GOOD4: &str = "4500001c0000000040fdf5e1c0000201c00002020000000000000000";
const GOOD6: &str = "600000000008fd4020010db800000000000000000000000120010db80000000000000000000000020000000000000000";

fn registry() -> Registry {
    Registry::from_pinned_catalog().unwrap_or_else(|err| panic!("{err}"))
}

fn clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new())
}

fn protocol_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../third_party/octovpn-protocol")
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "octorsvpn-fauxtun-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn write(path: &Path, body: &str) {
    fs::write(path, body).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
}

fn device(
    inject: &Path,
    capture: &Path,
    expect: Option<&Path>,
    mtu: u32,
    mode: FauxMatch,
) -> FauxDevice {
    FauxDevice {
        kind: FauxKind::Tun,
        inject: inject.to_string_lossy().into_owned(),
        capture: capture.to_string_lossy().into_owned(),
        expect: expect.map(|path| path.to_string_lossy().into_owned()),
        match_mode: mode,
        mtu,
        mac: None,
    }
}

fn open_dev(
    name: &str,
    inject: &Path,
    capture: &Path,
    expect: Option<&Path>,
    mtu: u32,
    clock: Arc<FakeClock>,
    registry: &Registry,
) -> FauxTun {
    FauxTun::open(
        name,
        &device(inject, capture, expect, mtu, FauxMatch::Ordered),
        clock,
        registry,
    )
    .unwrap_or_else(|err| panic!("open fauxtun: {err}"))
}

fn metric(registry: &Registry, name: &str, labels: &[(&str, &str)]) -> f64 {
    MetricsAsserter::new(registry)
        .value(name, labels)
        .unwrap_or(0.0)
}

#[test]
fn pin_fauxtun_vectors_replay_byte_for_byte() {
    let dir = protocol_root().join("vectors/faux");
    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(dir.join("manifest.json")).expect("manifest"))
            .expect("json");
    assert_eq!(manifest["protocol"], "v1.0.0-draft.20");
    let mut ran = 0;
    for vector in manifest["vectors"].as_array().expect("vectors") {
        if vector["kind"] != "fauxtun" {
            continue;
        }
        let name = vector["name"].as_str().expect("name");
        if let Some(code) = vector["expect_config_error"].as_str() {
            let inject = dir.join(vector["inject"].as_str().expect("inject"));
            let work = temp_dir(name);
            let config = work.join("config.json");
            write(
                &config,
                &format!(
                    r#"{{"site_id":100,"endpoints":[{{"name":"ft0","type":"tun","device":{{"type":"fauxtun","inject":"{}","capture":"capture.jsonl"}}}}]}}"#,
                    inject.display()
                ),
            );
            let err = load_path(&config).expect_err(name);
            assert_eq!(err.code, code, "{name}");
            let _ = fs::remove_dir_all(&work);
            ran += 1;
            continue;
        }
        let work = temp_dir(name);
        let capture = work.join("capture.jsonl");
        let expect = vector["expect_capture"]
            .as_str()
            .or_else(|| vector["loopback_capture"].as_str())
            .map(|file| dir.join(file));
        let mtu = vector["mtu"].as_u64().unwrap_or(1500) as u32;
        let mode = match vector["match"].as_str().unwrap_or("ordered") {
            "set" => FauxMatch::Set,
            _ => FauxMatch::Ordered,
        };
        let registry = registry();
        let clock = clock();
        let inject = dir.join(vector["inject"].as_str().expect("inject"));
        let mut dev = FauxTun::open(
            name,
            &device(&inject, &capture, expect.as_deref(), mtu, mode),
            Arc::clone(&clock) as Arc<_>,
            &registry,
        )
        .unwrap_or_else(|err| panic!("{name}: {err}"));
        drain_due(&mut dev, clock.as_ref());
        if let Some(expect_invalid) = vector["expect_invalid"].as_array() {
            for item in expect_invalid {
                let reason = item["reason"].as_str().expect("reason");
                assert_eq!(
                    metric(&registry, "fauxtun_invalid_total", &[("reason", reason)]),
                    1.0,
                    "{name} {reason}"
                );
            }
        }
        if let Some(expect) = expect.as_ref() {
            dev.finish().unwrap_or_else(|err| panic!("{name}: {err}"));
            let got = read_script(&capture).expect("capture");
            let want = read_script(expect).expect("expect");
            match_capture(&got, &want, mode).unwrap_or_else(|err| panic!("{name}: {err}"));
            assert_eq!(dev.captured(), want.as_slice(), "{name}");
        } else {
            dev.finish().expect("finish");
        }
        let _ = fs::remove_dir_all(&work);
        ran += 1;
    }
    assert!(ran >= 8, "expected fauxtun vectors, ran {ran}");
}

fn drain_due(dev: &mut FauxTun, clock: &FakeClock) {
    let mut guard = 0;
    while !dev.inject_done() {
        guard += 1;
        assert!(guard < 10_000, "inject did not finish");
        match dev.read_packet() {
            Some(packet) => dev.write_packet(&packet).expect("loopback write"),
            None => clock.advance(Duration::from_micros(1)),
        }
    }
}

#[test]
fn empty_script_delivers_nothing() {
    let dir = temp_dir("empty");
    let inject = dir.join("empty.jsonl");
    write(&inject, "");
    let registry = registry();
    let mut dev = open_dev(
        "ft0",
        &inject,
        &dir.join("cap.jsonl"),
        None,
        1500,
        clock(),
        &registry,
    );
    assert!(dev.read_packet().is_none());
    assert!(dev.inject_done());
    assert!(dev.captured().is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn equal_t_us_delivers_both_frames() {
    let dir = temp_dir("equal");
    let inject = dir.join("equal.jsonl");
    write(
        &inject,
        &format!("{{\"t_us\":7,\"hex\":\"{GOOD4}\"}}\n{{\"t_us\":7,\"hex\":\"{GOOD4}\"}}\n"),
    );
    let clock = clock();
    let registry = registry();
    let mut dev = open_dev(
        "ft0",
        &inject,
        &dir.join("cap.jsonl"),
        None,
        1500,
        Arc::clone(&clock),
        &registry,
    );
    assert!(dev.read_packet().is_none());
    clock.advance(Duration::from_micros(7));
    let first = dev.read_packet().expect("first");
    let second = dev.read_packet().expect("second");
    assert_eq!(encode_hex(&first), GOOD4);
    assert_eq!(encode_hex(&second), GOOD4);
    dev.write_packet(&first).expect("w1");
    dev.write_packet(&second).expect("w2");
    assert_eq!(dev.captured()[0].t_us, 7);
    assert_eq!(dev.captured()[1].t_us, 7);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn decreasing_t_us_is_rejected_at_open() {
    let dir = temp_dir("dec");
    let inject = dir.join("dec.jsonl");
    write(
        &inject,
        &format!("{{\"t_us\":2,\"hex\":\"{GOOD4}\"}}\n{{\"t_us\":1,\"hex\":\"{GOOD4}\"}}\n"),
    );
    let err = FauxTun::open(
        "ft0",
        &device(
            &inject,
            &dir.join("cap.jsonl"),
            None,
            1500,
            FauxMatch::Ordered,
        ),
        clock() as Arc<_>,
        &registry(),
    )
    .err()
    .expect("decreasing");
    assert!(
        err.contains("OVPN-E2013") || err.contains("decreases"),
        "{err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn each_invalid_reason_is_dropped_and_counted() {
    let header = decode_hex("440000140000000040fdf5e1c0000201c0000202").expect("ihl 4");
    let oversize = decode_hex(GOOD4).expect("good4");
    let cases: &[(&[u8], u16, InvalidReason)] = &[
        (&[], 1500, InvalidReason::Empty),
        (&[0x45, 0x00], 1500, InvalidReason::Short),
        (&header, 1500, InvalidReason::Header),
        (
            &decode_hex("4500001c0000000040fdf5e1c0000201c0000202").expect("trunc"),
            1500,
            InvalidReason::Length,
        ),
        (
            &decode_hex("4500001c0000000040fd0ae1c0000201c00002020000000000000000")
                .expect("bad sum"),
            1500,
            InvalidReason::Ipv4Checksum,
        ),
        (&[0x00, 0x00, 0x00, 0x00], 1500, InvalidReason::Version),
        (
            &decode_hex(GOOD4).expect("v4"),
            500,
            InvalidReason::MtuFloor,
        ),
        (
            &decode_hex(GOOD6).expect("v6"),
            1000,
            InvalidReason::MtuFloor,
        ),
        (&oversize, 20, InvalidReason::Oversize),
    ];
    for (packet, mtu, reason) in cases {
        let got = validate_fauxtun(packet, *mtu);
        if *reason == InvalidReason::Oversize {
            // mtu 20 is also below the IPv4 floor; oversize is checked after the floor.
            assert_eq!(got, Some(InvalidReason::MtuFloor));
            assert_eq!(
                validate_fauxtun(packet, 576),
                if packet.len() > 576 {
                    Some(InvalidReason::Oversize)
                } else {
                    None
                }
            );
            let mut big = vec![0u8; 600];
            big[0] = 0x45;
            big[2] = 0x02;
            big[3] = 0x58;
            big[8] = 64;
            big[9] = 253;
            // Fill a valid checksum after building the header.
            big[10] = 0;
            big[11] = 0;
            let sum = ipv4_sum(&big[..20]);
            big[10] = (sum >> 8) as u8;
            big[11] = (sum & 0xff) as u8;
            assert_eq!(validate_fauxtun(&big, 576), Some(InvalidReason::Oversize));
            continue;
        }
        assert_eq!(got, Some(*reason), "{}", reason.as_str());
    }

    // Device path: invalid inject is dropped and not captured.
    let dir = temp_dir("invalid");
    let inject = dir.join("bad.jsonl");
    write(
        &inject,
        "{\"t_us\":0,\"hex\":\"4500001c0000000040fd0ae1c0000201c00002020000000000000000\"}\n",
    );
    let registry = registry();
    let mut dev = open_dev(
        "ft0",
        &inject,
        &dir.join("cap.jsonl"),
        None,
        1500,
        clock(),
        &registry,
    );
    assert!(dev.read_packet().is_none());
    assert!(dev.inject_done());
    assert!(dev.captured().is_empty());
    assert_eq!(
        metric(
            &registry,
            "fauxtun_invalid_total",
            &[("reason", "ipv4_checksum")]
        ),
        1.0
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ipv4_header_and_short_and_length_drop_on_inject() {
    let dir = temp_dir("drops");
    let cases = [
        ("short", "4500", "short"),
        (
            "header",
            "440000140000000040fdf5e1c0000201c0000202",
            "header",
        ),
        (
            "length",
            "450000200000000040fdf5e1c0000201c00002020000000000000000",
            "length",
        ),
        ("version", "00", "version"),
        ("empty", "", "empty"),
        ("v6short", "6000", "short"),
        (
            "v6len",
            "600000000008fd4020010db800000000000000000000000120010db8000000000000000000000002",
            "length",
        ),
    ];
    for (label, hex, reason) in cases {
        let inject = dir.join(format!("{label}.jsonl"));
        write(&inject, &format!("{{\"t_us\":0,\"hex\":\"{hex}\"}}\n"));
        let registry = registry();
        let mut dev = open_dev(
            "ft0",
            &inject,
            &dir.join(format!("{label}.cap")),
            None,
            1500,
            clock(),
            &registry,
        );
        assert!(dev.read_packet().is_none(), "{label}");
        assert!(dev.captured().is_empty(), "{label}");
        assert_eq!(
            metric(&registry, "fauxtun_invalid_total", &[("reason", reason)]),
            1.0,
            "{label}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oversize_and_ipv6_mtu_floor_drop() {
    let dir = temp_dir("mtu");
    let over = protocol_root().join("vectors/faux/fauxtun-oversize.jsonl");
    let registry = registry();
    let mut dev = open_dev(
        "ft0",
        &over,
        &dir.join("over.cap"),
        None,
        576,
        clock(),
        &registry,
    );
    assert!(dev.read_packet().is_none());
    assert_eq!(
        metric(
            &registry,
            "fauxtun_invalid_total",
            &[("reason", "oversize")]
        ),
        1.0
    );

    let inject = dir.join("v6.jsonl");
    write(&inject, &format!("{{\"t_us\":0,\"hex\":\"{GOOD6}\"}}\n"));
    let registry_v6 = Registry::from_pinned_catalog().expect("registry");
    let mut dev = open_dev(
        "ft0",
        &inject,
        &dir.join("v6.cap"),
        None,
        1000,
        clock(),
        &registry_v6,
    );
    assert!(dev.read_packet().is_none());
    assert_eq!(
        metric(
            &registry_v6,
            "fauxtun_invalid_total",
            &[("reason", "mtu_floor")]
        ),
        1.0
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn loopback_capture_uses_inject_offset() {
    let dir = temp_dir("offset");
    let inject = protocol_root().join("vectors/faux/fauxtun-loopback-inject-offset.jsonl");
    let expect = protocol_root().join("vectors/faux/fauxtun-loopback-inject-offset.expect.jsonl");
    let clock = clock();
    let registry = registry();
    let mut dev = open_dev(
        "ft0",
        &inject,
        &dir.join("cap.jsonl"),
        Some(&expect),
        1500,
        Arc::clone(&clock),
        &registry,
    );
    drain_due(&mut dev, clock.as_ref());
    assert_eq!(dev.captured()[0].t_us, 1000);
    assert_eq!(dev.captured()[1].t_us, 2500);
    dev.finish().expect("expect");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_capture_uses_microseconds_since_start() {
    let dir = temp_dir("live");
    let inject = dir.join("empty.jsonl");
    write(&inject, "");
    let clock = clock();
    let registry = registry();
    let mut dev = open_dev(
        "ft0",
        &inject,
        &dir.join("cap.jsonl"),
        None,
        1500,
        Arc::clone(&clock),
        &registry,
    );
    clock.advance(Duration::from_micros(42));
    let packet = decode_hex(GOOD4).expect("packet");
    dev.write_packet(&packet).expect("write");
    assert_eq!(dev.captured()[0].t_us, 42);
    assert_eq!(dev.captured()[0].hex, GOOD4);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ordered_and_set_mismatch_increment_metric() {
    let dir = temp_dir("match");
    let inject = dir.join("empty.jsonl");
    write(&inject, "");
    let expect = dir.join("expect.jsonl");
    write(&expect, "{\"t_us\":0,\"hex\":\"aa\"}\n");
    let registry = registry();
    let mut ordered = FauxTun::open(
        "ft0",
        &device(
            &inject,
            &dir.join("ord.cap"),
            Some(&expect),
            1500,
            FauxMatch::Ordered,
        ),
        clock() as Arc<_>,
        &registry,
    )
    .expect("ordered");
    ordered.write_packet(&[0xbb]).expect("write");
    let err = ordered.finish().expect_err("ordered mismatch");
    assert!(err.contains("expected aa"), "{err}");
    assert_eq!(metric(&registry, "fauxtun_mismatch_total", &[]), 1.0);

    write(
        &expect,
        "{\"t_us\":9,\"hex\":\"aa\"}\n{\"t_us\":8,\"hex\":\"aa\"}\n",
    );
    let registry_set = Registry::from_pinned_catalog().expect("registry");
    let mut set = FauxTun::open(
        "ft0",
        &device(
            &inject,
            &dir.join("set.cap"),
            Some(&expect),
            1500,
            FauxMatch::Set,
        ),
        clock() as Arc<_>,
        &registry_set,
    )
    .expect("set");
    set.write_packet(&[0xaa]).expect("one");
    let err = set.check_expect().expect_err("missing duplicate");
    assert!(err.contains("set mismatch"), "{err}");
    set.write_packet(&[0xaa]).expect("two");
    set.check_expect().expect("set match ignores t_us");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn uppercase_hex_and_missing_inject_fail_open() {
    let dir = temp_dir("hex");
    let inject = dir.join("upper.jsonl");
    write(&inject, "{\"t_us\":0,\"hex\":\"ABCD\"}\n");
    let err = FauxTun::open(
        "ft0",
        &device(
            &inject,
            &dir.join("cap.jsonl"),
            None,
            1500,
            FauxMatch::Ordered,
        ),
        clock() as Arc<_>,
        &registry(),
    )
    .err()
    .expect("uppercase");
    assert!(err.contains("lowercase"), "{err}");
    let missing = FauxTun::open(
        "ft0",
        &device(
            &dir.join("missing.jsonl"),
            &dir.join("cap.jsonl"),
            None,
            1500,
            FauxMatch::Ordered,
        ),
        clock() as Arc<_>,
        &registry(),
    )
    .err()
    .expect("missing");
    assert!(missing.contains("read faux script"), "{missing}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn relative_paths_from_loaded_config_open() {
    let path = octorsvpn_config::config_examples_dir().join("valid-fauxtun.json");
    let config = load_path(&path).expect("valid-fauxtun");
    let registry = registry();
    let opened = open_config_endpoints(&config, clock() as Arc<_>, &registry).expect("open");
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].name, "ft0");
    assert_eq!(opened[0].kind.as_str(), "tun");
}

#[test]
fn invalid_frame_logs_w9004() {
    let dir = temp_dir("log");
    let inject = dir.join("bad.jsonl");
    write(&inject, "{\"t_us\":0,\"hex\":\"00\"}\n");
    let registry = registry();
    let catalog = Catalog::load_pinned().expect("catalog");
    let logger = LoggerBuilder::new(catalog, "v0.13.0-dev")
        .buffer_sink()
        .build()
        .expect("logger");
    let mut dev = open_dev(
        "ft0",
        &inject,
        &dir.join("cap.jsonl"),
        None,
        1500,
        clock(),
        &registry,
    );
    dev.attach_logger(logger.clone());
    assert!(dev.read_packet().is_none());
    let records = logger.ring();
    assert!(
        records.iter().any(|record| record.code == "OVPN-W9004"),
        "{records:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn endpoint_metrics_count_read_and_write() {
    let dir = temp_dir("metrics");
    let inject = dir.join("one.jsonl");
    write(&inject, &format!("{{\"t_us\":0,\"hex\":\"{GOOD4}\"}}\n"));
    let registry = registry();
    let mut dev = open_dev(
        "ft0",
        &inject,
        &dir.join("cap.jsonl"),
        None,
        1500,
        clock(),
        &registry,
    );
    let packet = dev.read_packet().expect("read");
    dev.write_packet(&packet).expect("write");
    assert_eq!(metric(&registry, "fauxtun_injected_total", &[]), 1.0);
    assert_eq!(metric(&registry, "fauxtun_captured_total", &[]), 1.0);
    assert_eq!(
        metric(
            &registry,
            "endpoint_packets_read_total",
            &[("endpoint", "ft0"), ("family", "ipv4")]
        ),
        1.0
    );
    let mut bounced = packet.clone();
    swap_addresses(&mut bounced).expect("swap");
    let _ = bounced;
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn set_mtu_and_empty_write_and_finish_twice() {
    let dir = temp_dir("mtu-set");
    let inject = dir.join("empty.jsonl");
    write(&inject, "");
    let registry = registry();
    let mut dev = open_dev(
        "ft0",
        &inject,
        &dir.join("cap.jsonl"),
        None,
        1500,
        clock(),
        &registry,
    );
    assert_eq!(dev.name(), "ft0");
    assert_eq!(dev.mtu(), 1500);
    dev.set_mtu(1280).expect("mtu");
    assert_eq!(dev.mtu(), 1280);
    assert!(dev.set_mtu(500).is_err());
    assert!(dev.write_packet(&[]).is_err());
    dev.finish().expect("finish");
    dev.finish().expect("finish again");
    assert!(dev.read_packet().is_none());
    assert!(dev.write_packet(&[0x45]).is_err());
    let _ = capture_path_exists(&dev);
    let _ = fs::remove_dir_all(&dir);
}

fn capture_path_exists(dev: &FauxTun) -> bool {
    dev.capture_path().exists()
}

#[test]
fn open_rejects_non_fauxtun_and_tiny_mtu() {
    let dir = temp_dir("open");
    let inject = dir.join("empty.jsonl");
    write(&inject, "");
    let mut faux = device(
        &inject,
        &dir.join("cap.jsonl"),
        None,
        1500,
        FauxMatch::Ordered,
    );
    faux.kind = FauxKind::Tap;
    assert!(FauxTun::open("ft0", &faux, clock() as Arc<_>, &registry()).is_err());
    faux.kind = FauxKind::Tun;
    faux.mtu = 500;
    assert!(FauxTun::open("ft0", &faux, clock() as Arc<_>, &registry()).is_err());
    faux.mtu = 70_000;
    assert!(FauxTun::open("ft0", &faux, clock() as Arc<_>, &registry()).is_err());
    let _ = fs::remove_dir_all(&dir);
}

fn ipv4_sum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in header.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from(chunk[0]) << 8
        };
        sum += u32::from(word);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[test]
fn captured_frame_round_trip_hex() {
    let bytes = decode_hex(GOOD4).expect("decode");
    assert_eq!(encode_hex(&bytes), GOOD4);
    assert!(decode_hex("0x00").is_err());
    assert!(decode_hex("abc").is_err());
    let rows = vec![CapturedFrame {
        t_us: 1,
        hex: "aa".to_string(),
    }];
    match_capture(&rows, &rows, FauxMatch::Ordered).expect("ordered");
}

#[test]
fn kind_script_errors_and_match_count_mismatch() {
    let dir = temp_dir("script");
    let inject = dir.join("empty.jsonl");
    write(&inject, "");
    let registry = registry();
    let dev = open_dev(
        "ft0",
        &inject,
        &dir.join("cap.jsonl"),
        None,
        1500,
        clock(),
        &registry,
    );
    assert_eq!(dev.kind(), octorsvpn_config::EndpointKind::Tun);

    write(&dir.join("badjson.jsonl"), "{\n");
    assert!(read_script(&dir.join("badjson.jsonl")).is_err());
    write(&dir.join("nohex.jsonl"), "{\"t_us\":0}\n");
    assert!(read_script(&dir.join("nohex.jsonl")).is_err());
    write(&dir.join("notime.jsonl"), "{\"hex\":\"00\"}\n");
    assert!(read_script(&dir.join("notime.jsonl")).is_err());
    write(&dir.join("upper.jsonl"), "{\"t_us\":0,\"hex\":\"AA\"}\n");
    assert!(read_script(&dir.join("upper.jsonl")).is_err());

    let got = vec![CapturedFrame {
        t_us: 0,
        hex: "aa".to_string(),
    }];
    let err = match_capture(&got, &[], FauxMatch::Ordered).expect_err("count");
    assert!(err.contains("capture count"), "{err}");

    let mut v6 = vec![0u8; 48];
    v6[0] = 0x60;
    v6[5] = 8;
    assert_eq!(validate_fauxtun(&v6, 40), Some(InvalidReason::MtuFloor));
    assert_eq!(validate_fauxtun(&v6, 1280), None);
    let mut big6 = vec![0u8; 1400];
    big6[0] = 0x60;
    big6[4] = 0x05;
    big6[5] = 0x50;
    assert_eq!(validate_fauxtun(&big6, 1280), Some(InvalidReason::Oversize));

    let nested = dir.join("nested").join("deep");
    let mut nested_dev = FauxTun::open(
        "ft0",
        &device(
            &inject,
            &nested.join("cap.jsonl"),
            None,
            1500,
            FauxMatch::Ordered,
        ),
        clock() as Arc<_>,
        &Registry::from_pinned_catalog().expect("reg"),
    )
    .expect("nested capture dir");
    nested_dev.finish().expect("finish nested");

    let blocker = dir.join("not-a-dir");
    write(&blocker, "x");
    assert!(
        FauxTun::open(
            "ft0",
            &device(
                &inject,
                &blocker.join("cap.jsonl"),
                None,
                1500,
                FauxMatch::Ordered,
            ),
            clock() as Arc<_>,
            &Registry::from_pinned_catalog().expect("reg"),
        )
        .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn open_skips_os_tun_and_fauxtap() {
    let dir = temp_dir("skip");
    let inject = dir.join("in.jsonl");
    write(&inject, "");
    let config_path = dir.join("config.json");
    write(
        &config_path,
        &format!(
            r#"{{"site_id":100,"endpoints":[{{"name":"tun0","type":"tun"}},{{"name":"fp0","type":"tap","device":{{"type":"fauxtap","inject":"{}","capture":"cap.jsonl"}}}}]}}"#,
            inject.display()
        ),
    );
    let config = load_path(&config_path).expect("load");
    let opened = open_config_endpoints(&config, clock() as Arc<_>, &registry()).expect("open");
    assert!(opened.is_empty());
    let _ = fs::remove_dir_all(&dir);
}
