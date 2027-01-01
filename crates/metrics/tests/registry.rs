// SPDX-License-Identifier: GPL-2.0-only

use std::collections::BTreeSet;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use octorsvpn_metrics::{
    Catalog, Labels, NAME_BUILD_INFO, NAME_LAST_RELOAD, NAME_LOADS, NAME_SERIES, NAME_START_TIME,
    Registry, check_protocol_pin, record_load, record_reload, record_reload_restart_required,
    record_reload_success, record_validation_error, register_process, register_reload_timestamp,
};
use serde_json::Value;

fn labels(pairs: &[(&str, &str)]) -> Labels {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn registry() -> Registry {
    Registry::from_pinned_catalog().unwrap_or_else(|err| panic!("{err}"))
}

fn snapshot_json(registry: &Registry) -> (String, Value) {
    let mut snap = registry.snapshot();
    snap.version = "v0.0.1-dev".to_string();
    let json = snap.to_pretty_json().unwrap_or_else(|err| panic!("{err}"));
    assert!(
        json.contains("\n  "),
        "snapshot JSON is not pretty-printed:\n{json}"
    );
    let value: Value = serde_json::from_str(&json).expect("snapshot JSON parses");
    (json, value)
}

fn find_sample<'a>(snap: &'a Value, name: &str, want: &Labels) -> &'a Value {
    let series = snap["series"].as_array().expect("series array");
    series
        .iter()
        .find(|sample| sample["name"] == name && labels_from_json(sample.get("labels")) == *want)
        .unwrap_or_else(|| panic!("series {name}{want:?} not found in {snap}"))
}

fn labels_from_json(value: Option<&Value>) -> Labels {
    match value {
        None | Some(Value::Null) => Labels::new(),
        Some(Value::Object(map)) => map
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
            .collect(),
        other => panic!("unexpected labels {other:?}"),
    }
}

#[test]
fn pin_and_catalog_load() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    let catalog = Catalog::load_pinned().unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(catalog.len(), 146);
    assert!(catalog.get("path_state").is_some());
    assert!(catalog.get("fauxtun_injected_total").is_some());
    assert!(catalog.get("fauxtap_invalid_total").is_some());
    let invalid = catalog
        .get("dedup_invalid_total")
        .expect("dedup_invalid_total");
    assert_eq!(invalid.labels, vec!["site".to_string()]);
    assert_eq!(
        catalog
            .get("dedup_accepted_total")
            .expect("dedup_accepted_total")
            .labels,
        vec!["site".to_string()]
    );
    assert_eq!(
        catalog
            .get("dedup_duplicates_total")
            .expect("dedup_duplicates_total")
            .labels,
        vec!["site".to_string()]
    );
    assert_eq!(
        catalog
            .get("dedup_too_old_total")
            .expect("dedup_too_old_total")
            .labels,
        vec!["site".to_string()]
    );
    assert_eq!(
        catalog
            .get("dedup_session_resets_total")
            .expect("dedup_session_resets_total")
            .labels,
        vec!["site".to_string()]
    );
    assert_eq!(
        catalog
            .get("sched_wasted_copies_total")
            .expect("sched_wasted_copies_total")
            .labels,
        vec!["site".to_string()]
    );
    assert!(catalog.get("sched_reselect_total").is_some());
    assert!(catalog.get("sched_selected_paths").is_some());
    assert!(catalog.get("path_quality").is_some());
    assert!(catalog.get("path_quality_changes_total").is_some());
    assert!(catalog.get("site_state").is_some());
    assert!(catalog.get("path_fallbacks_total").is_some());
    assert!(catalog.get("path_underlay_info").is_some());
    assert!(catalog.get("underlay_reconnects_total").is_some());
    let udp_returns = catalog
        .get("path_udp_returns_total")
        .expect("path_udp_returns_total");
    assert_eq!(
        udp_returns.labels,
        vec!["path".to_string(), "family".to_string()]
    );
    let metrics_text =
        std::fs::read_to_string(octorsvpn_metrics::protocol_root().join("registry/metrics.json"))
            .expect("metrics.json");
    let metrics: Value = serde_json::from_str(&metrics_text).expect("metrics JSON");
    let path_state = metrics["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|entry| entry["name"] == "path_state")
        .expect("path_state");
    assert_eq!(
        path_state["description"],
        "Path state encoded as a number. Down=0, Connecting=1, Hello=2, Up=3, Closing=4."
    );
    let path_mtu_state = metrics["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|entry| entry["name"] == "path_mtu_state")
        .expect("path_mtu_state");
    assert_eq!(
        path_mtu_state["description"],
        "MTU probe state per direction. Unknown=0, Probing=1, Confirmed=2, Revalidating=3, Failed=4. Label direction is tx or rx."
    );
    assert_eq!(
        catalog
            .get("path_mtu_state")
            .expect("path_mtu_state")
            .labels,
        vec!["path".to_string(), "direction".to_string()]
    );
    let reserved = catalog
        .get("wire_reserved_nonzero_total")
        .expect("wire_reserved_nonzero_total");
    assert_eq!(reserved.labels, vec!["field".to_string()]);
    assert!(reserved.deprecated_in.is_empty());
    let decode_errors = catalog
        .get("wire_decode_errors_total")
        .expect("wire_decode_errors_total");
    assert_eq!(decode_errors.labels, vec!["reason".to_string()]);
    assert!(decode_errors.deprecated_in.is_empty());
    let unknown_type = catalog
        .get("wire_unknown_type_total")
        .expect("wire_unknown_type_total");
    assert_eq!(unknown_type.labels, vec!["type".to_string()]);
    let deprecated = catalog
        .get("octovpn_wire_decode_errors_total")
        .expect("octovpn_wire_decode_errors_total");
    assert_eq!(deprecated.labels, vec!["reason".to_string()]);
    assert_eq!(deprecated.deprecated_in, "v1.0.0-draft.7");
    assert!(catalog.get("config_loads_total").is_some());
    assert!(catalog.get("config_validation_errors_total").is_some());
    assert!(catalog.get("config_reloads_total").is_some());
    assert!(
        catalog
            .get("config_reload_restart_required_total")
            .is_some()
    );
    assert!(
        catalog
            .get("config_last_reload_success_timestamp_seconds")
            .is_some()
    );
    assert!(catalog.get(NAME_BUILD_INFO).is_some());
    assert!(catalog.get(NAME_START_TIME).is_some());
    assert!(catalog.get(NAME_SERIES).is_some());
}

#[test]
fn metrics_catalog_rejects_bare_prerelease_introduced_in() {
    let dir = std::env::temp_dir().join("octorsvpn-metrics-bare-label");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("metrics.json");
    std::fs::write(
        &path,
        r#"{
  "protocol": "v1.0.0-draft.25",
  "entries": [
    {
      "name": "octovpn_build_info",
      "type": "gauge",
      "unit": "info",
      "labels": ["version", "commit"],
      "introduced_in": "v1.0.0-draft"
    }
  ]
}
"#,
    )
    .unwrap();
    let err = Catalog::load_from(&path).unwrap_err();
    assert!(
        err.contains("bare pre-release"),
        "expected bare pre-release rejection, got {err}"
    );
}

#[test]
fn counter_snapshot() {
    let registry = registry();
    let counter = registry
        .counter("dedup_accepted_total", labels(&[("site", "lab")]))
        .unwrap();
    counter.inc();
    counter.add(4);

    let (_json, snap) = snapshot_json(&registry);
    let got = find_sample(&snap, "dedup_accepted_total", &labels(&[("site", "lab")]));
    assert_eq!(got["type"], "counter");
    assert_eq!(got["value"], 5.0);
}

#[test]
fn gauge_snapshot() {
    let registry = registry();
    let gauge = registry
        .gauge(
            "path_rtt_seconds",
            labels(&[("path", "wan"), ("family", "ipv4")]),
        )
        .unwrap();
    gauge.set(3.0);
    gauge.add(1.5);
    gauge.add(-0.5);

    let (_json, snap) = snapshot_json(&registry);
    let got = find_sample(
        &snap,
        "path_rtt_seconds",
        &labels(&[("path", "wan"), ("family", "ipv4")]),
    );
    assert_eq!(got["type"], "gauge");
    assert_eq!(got["value"], 4.0);
}

#[test]
fn labels_distinguish_series() {
    let registry = registry();
    let a = registry
        .counter(
            "path_tx_frames_total",
            labels(&[("path", "wan"), ("family", "ipv4")]),
        )
        .unwrap();
    let b = registry
        .counter(
            "path_tx_frames_total",
            labels(&[("family", "ipv6"), ("path", "wan")]),
        )
        .unwrap();
    let same = registry
        .counter(
            "path_tx_frames_total",
            labels(&[("path", "wan"), ("family", "ipv4")]),
        )
        .unwrap();
    a.add(2);
    same.add(3);
    b.add(7);

    let (_json, snap) = snapshot_json(&registry);
    let got_a = find_sample(
        &snap,
        "path_tx_frames_total",
        &labels(&[("path", "wan"), ("family", "ipv4")]),
    );
    let got_b = find_sample(
        &snap,
        "path_tx_frames_total",
        &labels(&[("path", "wan"), ("family", "ipv6")]),
    );
    assert_eq!(got_a["value"], 5.0);
    assert_eq!(got_b["value"], 7.0);
}

#[test]
fn concurrent_counter_updates() {
    let registry = registry();
    let counter = registry
        .counter("dedup_duplicates_total", labels(&[("site", "lab")]))
        .unwrap();

    const THREADS: usize = 8;
    const INCS: usize = 1000;
    thread::scope(|scope| {
        for _ in 0..THREADS {
            let counter = counter.clone();
            scope.spawn(move || {
                for _ in 0..INCS {
                    counter.inc();
                }
            });
        }
    });

    let (_json, snap) = snapshot_json(&registry);
    let got = find_sample(&snap, "dedup_duplicates_total", &labels(&[("site", "lab")]));
    assert_eq!(got["value"], (THREADS * INCS) as f64);
}

#[test]
fn unknown_name_is_rejected() {
    let registry = registry();
    let err = registry
        .counter("test_events_total", Labels::new())
        .unwrap_err();
    assert!(err.contains("not in registry/metrics.json"), "{err}");
}

#[test]
fn type_and_label_mismatch_are_rejected() {
    let registry = registry();
    let type_err = registry
        .counter(NAME_START_TIME, Labels::new())
        .unwrap_err();
    assert!(type_err.contains("catalog as gauge"), "{type_err}");

    let label_err = registry
        .gauge("path_rtt_seconds", Labels::new())
        .unwrap_err();
    assert!(label_err.contains("labels"), "{label_err}");
}

#[test]
fn empty_name_rejected() {
    let registry = registry();
    let err = registry.counter("", Labels::new()).unwrap_err();
    assert!(err.contains("empty series name"), "{err}");
}

#[test]
fn process_metrics_appear_in_snapshot() {
    let registry = registry();
    let start = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    register_process(&registry, "v0.0.1-dev", "abc123", start).unwrap();

    let (json, snap) = snapshot_json(&registry);
    for name in [NAME_BUILD_INFO, NAME_START_TIME, NAME_SERIES] {
        assert!(json.contains(name), "snapshot JSON missing {name}:\n{json}");
    }

    let build = find_sample(
        &snap,
        NAME_BUILD_INFO,
        &labels(&[("version", "v0.0.1-dev"), ("commit", "abc123")]),
    );
    assert_eq!(build["type"], "gauge");
    assert_eq!(build["value"], 1.0);

    let start_sample = find_sample(&snap, NAME_START_TIME, &Labels::new());
    assert_eq!(start_sample["type"], "gauge");
    assert_eq!(start_sample["value"], 1_700_000_000.0);

    let series = find_sample(&snap, NAME_SERIES, &Labels::new());
    assert_eq!(series["type"], "gauge");
    assert_eq!(series["value"], 3.0);

    registry
        .counter("dedup_too_old_total", labels(&[("site", "lab")]))
        .unwrap();
    let (_json, snap) = snapshot_json(&registry);
    let series = find_sample(&snap, NAME_SERIES, &Labels::new());
    assert_eq!(series["value"], 4.0);
}

#[test]
fn registered_names_are_a_subset_of_the_catalog() {
    let registry = registry();
    register_process(&registry, "v0.0.1-dev", "abc123", SystemTime::now()).unwrap();
    let catalog = registry.catalog();
    let snap = registry.snapshot();
    let registered: BTreeSet<_> = snap.series.iter().map(|s| s.name.as_str()).collect();
    for name in &registered {
        assert!(
            catalog.get(name).is_some(),
            "{name} is registered but missing from metrics.json"
        );
    }
    for required in [NAME_BUILD_INFO, NAME_START_TIME, NAME_SERIES] {
        assert!(
            registered.contains(required),
            "missing required series {required}"
        );
    }
}

#[test]
fn snapshot_requires_version() {
    let registry = registry();
    let err = registry.snapshot().to_pretty_json().unwrap_err();
    assert!(err.contains("version is empty"), "{err}");
}

#[test]
fn config_load_and_reload_metrics_record() {
    let registry = registry();
    register_reload_timestamp(&registry).unwrap();
    record_load(&registry, true).unwrap();
    record_load(&registry, false).unwrap();
    record_validation_error(&registry, "OVPN-E2006").unwrap();
    record_reload(&registry, true).unwrap();
    record_reload_restart_required(&registry).unwrap();
    record_reload_success(&registry, UNIX_EPOCH + Duration::from_secs(1_700_000_100)).unwrap();

    let (_json, snap) = snapshot_json(&registry);
    assert_eq!(
        find_sample(&snap, NAME_LOADS, &labels(&[("result", "ok")]))["value"],
        1.0
    );
    assert_eq!(
        find_sample(&snap, NAME_LOADS, &labels(&[("result", "error")]))["value"],
        1.0
    );
    assert_eq!(
        find_sample(
            &snap,
            "config_validation_errors_total",
            &labels(&[("code", "OVPN-E2006")])
        )["value"],
        1.0
    );
    assert_eq!(
        find_sample(&snap, "config_reloads_total", &labels(&[("result", "ok")]))["value"],
        1.0
    );
    assert_eq!(
        find_sample(
            &snap,
            "config_reload_restart_required_total",
            &Labels::new()
        )["value"],
        1.0
    );
    assert_eq!(
        find_sample(&snap, NAME_LAST_RELOAD, &Labels::new())["value"],
        1_700_000_100.0
    );
}

#[test]
fn counter_and_gauge_getters_and_type_mismatch() {
    let registry = registry();
    let mut labels = Labels::new();
    labels.insert("reason".to_string(), "truncated_frame".to_string());
    let counter = registry
        .counter("wire_decode_errors_total", labels.clone())
        .unwrap();
    counter.add(4);
    assert_eq!(counter.get(), 4);

    let gauge = registry.gauge("path_link_mtu_bytes", {
        let mut labels = Labels::new();
        labels.insert("path".to_string(), "wan".to_string());
        labels.insert("family".to_string(), "ipv4".to_string());
        labels
    });
    let gauge = gauge.unwrap();
    gauge.set(1500.0);
    gauge.add(-20.0);
    assert_eq!(gauge.get(), 1480.0);

    let mismatch = registry
        .gauge("wire_decode_errors_total", labels)
        .unwrap_err();
    assert!(
        mismatch.contains("registered in the catalog as counter"),
        "{mismatch}"
    );

    let unknown = registry
        .counter("not_in_catalog_total", Labels::new())
        .unwrap_err();
    assert!(unknown.contains("not_in_catalog_total"), "{unknown}");
}
