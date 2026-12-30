// SPDX-License-Identifier: GPL-2.0-only

//! Metrics catalog load errors and type labels.

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use octorsvpn_metrics::{Catalog, MetricType, check_protocol_pin, protocol_root};

fn temp_file(name: &str, body: &str) -> std::path::PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("octorsvpn-metrics-{stamp}"));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    path
}

#[test]
fn metric_type_labels() {
    assert_eq!(MetricType::Counter.as_str(), "counter");
    assert_eq!(MetricType::Gauge.as_str(), "gauge");
    assert_eq!(MetricType::Histogram.as_str(), "histogram");
}

#[test]
fn pinned_catalog_loads_and_is_non_empty() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    assert!(protocol_root().is_dir());
    let catalog = Catalog::load_pinned().unwrap_or_else(|err| panic!("{err}"));
    assert!(!catalog.is_empty());
    assert!(catalog.get("log_messages_total").is_some());
    assert!(catalog.names().any(|name| name == "path_tx_frames_total"));
}

#[test]
fn load_from_rejects_missing_invalid_and_wrong_protocol() {
    let missing = Catalog::load_from(std::path::Path::new("/no/such/metrics.json")).unwrap_err();
    assert!(missing.contains("read metrics catalog"), "{missing}");

    let bad = temp_file("metrics.json", "not json");
    let err = Catalog::load_from(&bad).unwrap_err();
    assert!(err.contains("parse metrics catalog"), "{err}");

    let wrong = temp_file("metrics.json", r#"{ "protocol": "v0.0.0", "entries": [] }"#);
    let err = Catalog::load_from(&wrong).unwrap_err();
    assert!(err.contains("pin is"), "{err}");
}

#[test]
fn load_from_rejects_empty_name_unknown_type_duplicate_and_empty() {
    let empty_name = temp_file(
        "metrics.json",
        r#"{
          "protocol": "v1.0.0-draft.14",
          "entries": [{
            "name": "",
            "type": "counter",
            "unit": "1",
            "labels": [],
            "introduced_in": "v1.0.0-draft.1"
          }]
        }"#,
    );
    let err = Catalog::load_from(&empty_name).unwrap_err();
    assert!(err.contains("empty name"), "{err}");

    let unknown = temp_file(
        "metrics.json",
        r#"{
          "protocol": "v1.0.0-draft.14",
          "entries": [{
            "name": "x_total",
            "type": "summary",
            "unit": "1",
            "labels": [],
            "introduced_in": "v1.0.0-draft.1"
          }]
        }"#,
    );
    let err = Catalog::load_from(&unknown).unwrap_err();
    assert!(err.contains("unknown metric type"), "{err}");

    let dup = temp_file(
        "metrics.json",
        r#"{
          "protocol": "v1.0.0-draft.14",
          "entries": [
            {
              "name": "x_total",
              "type": "counter",
              "unit": "1",
              "labels": [],
              "introduced_in": "v1.0.0-draft.1"
            },
            {
              "name": "x_total",
              "type": "counter",
              "unit": "1",
              "labels": [],
              "introduced_in": "v1.0.0-draft.1"
            }
          ]
        }"#,
    );
    let err = Catalog::load_from(&dup).unwrap_err();
    assert!(err.contains("duplicate metric name"), "{err}");

    let empty = temp_file(
        "metrics.json",
        r#"{ "protocol": "v1.0.0-draft.14", "entries": [] }"#,
    );
    let err = Catalog::load_from(&empty).unwrap_err();
    assert!(err.contains("empty"), "{err}");
}
