// SPDX-License-Identifier: GPL-2.0-only

//! Pin metrics `wire_decode_errors_total{reason}` and
//! `wire_unknown_type_total{type}` exist. The deprecated
//! `octovpn_wire_decode_errors_total` name stays in the registry.
//! The wire crate does not depend on `metrics`; a path increments the
//! series from [`octorsvpn_wire::DecodeError::reason`] once frames arrive.

use std::fs;

use octorsvpn_wire::{check_protocol_pin, protocol_root};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct MetricsFile {
    entries: Vec<Metric>,
}

#[derive(Debug, Deserialize)]
struct Metric {
    name: String,
    labels: Vec<String>,
    #[serde(default)]
    deprecated_in: String,
}

#[test]
fn pin_registers_wire_decode_errors_total() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    let path = protocol_root().join("registry/metrics.json");
    let file: MetricsFile = serde_json::from_str(
        &fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display())),
    )
    .unwrap_or_else(|err| panic!("{err}"));
    let current = file
        .entries
        .iter()
        .find(|entry| entry.name == "wire_decode_errors_total")
        .expect("wire_decode_errors_total");
    assert_eq!(current.labels, vec!["reason".to_string()]);
    assert!(current.deprecated_in.is_empty());

    let unknown = file
        .entries
        .iter()
        .find(|entry| entry.name == "wire_unknown_type_total")
        .expect("wire_unknown_type_total");
    assert_eq!(unknown.labels, vec!["type".to_string()]);

    let reserved = file
        .entries
        .iter()
        .find(|entry| entry.name == "wire_reserved_nonzero_total")
        .expect("wire_reserved_nonzero_total");
    assert_eq!(reserved.labels, vec!["field".to_string()]);

    let deprecated = file
        .entries
        .iter()
        .find(|entry| entry.name == "octovpn_wire_decode_errors_total")
        .expect("octovpn_wire_decode_errors_total");
    assert_eq!(deprecated.labels, vec!["reason".to_string()]);
    assert_eq!(deprecated.deprecated_in, "v1.0.0-draft.7");
}
