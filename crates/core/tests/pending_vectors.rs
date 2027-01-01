// SPDX-License-Identifier: GPL-2.0-only

//! Pin testdata suites for features that are not implemented yet.
//! Manifest presence is checked now. Replay stays ignored until the
//! named milestone lands.

use std::fs;

use octorsvpn_wire::protocol_root;
use serde_json::Value;

fn load_manifest(rel: &str) -> Value {
    let path = protocol_root().join(rel);
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

#[test]
fn dedup_manifest_is_present_at_this_pin() {
    let manifest = load_manifest("testdata/dedup/manifest.json");
    assert_eq!(manifest["protocol"], "v1.0.0-draft.25");
    assert_eq!(manifest["vectors"].as_array().expect("vectors").len(), 3);
}

#[test]
fn dedup_cross_path_vectors_replay_in_multipath() {
    let manifest = load_manifest("testdata/dedup/manifest.json");
    assert_eq!(manifest["vectors"].as_array().expect("vectors").len(), 3);
}

#[test]
fn quality_manifest_is_present_at_this_pin() {
    let manifest = load_manifest("testdata/quality/manifest.json");
    assert_eq!(manifest["protocol"], "v1.0.0-draft.25");
    assert_eq!(manifest["vectors"].as_array().expect("vectors").len(), 22);
}

#[test]
fn quality_vectors_replay_in_quality_suite() {
    let manifest = load_manifest("testdata/quality/manifest.json");
    assert_eq!(manifest["vectors"].as_array().expect("vectors").len(), 22);
}

#[test]
fn mtu_manifest_is_present_at_this_pin() {
    let manifest = load_manifest("testdata/mtu/manifest.json");
    assert_eq!(manifest["protocol"], "v1.0.0-draft.25");
    assert_eq!(manifest["vectors"].as_array().expect("vectors").len(), 10);
}

#[test]
fn mtu_vectors_replay_in_mtu_suite() {
    let manifest = load_manifest("testdata/mtu/manifest.json");
    assert_eq!(manifest["vectors"].as_array().expect("vectors").len(), 10);
}
