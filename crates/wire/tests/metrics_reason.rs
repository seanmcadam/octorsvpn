// SPDX-License-Identifier: GPL-2.0-only

//! Pin metric `octovpn_wire_decode_errors_total{reason}` exists.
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
}

#[test]
fn pin_registers_wire_decode_errors_total() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    let path = protocol_root().join("registry/metrics.json");
    let file: MetricsFile = serde_json::from_str(
        &fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display())),
    )
    .unwrap_or_else(|err| panic!("{err}"));
    let metric = file
        .entries
        .iter()
        .find(|entry| entry.name == "octovpn_wire_decode_errors_total")
        .expect("octovpn_wire_decode_errors_total");
    assert_eq!(metric.labels, vec!["reason".to_string()]);
}
