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
fn sched_manifest_is_present_at_this_pin() {
    let manifest = load_manifest("testdata/sched/manifest.json");
    assert_eq!(manifest["protocol"], "v1.0.0-draft.20");
    assert_eq!(manifest["vectors"].as_array().expect("vectors").len(), 12);
}

#[test]
#[ignore = "pending M12: scheduler selection vectors in testdata/sched"]
fn sched_vectors_pending_m12() {
    panic!("pending M12");
}

#[test]
fn dedup_manifest_is_present_at_this_pin() {
    let manifest = load_manifest("testdata/dedup/manifest.json");
    assert_eq!(manifest["protocol"], "v1.0.0-draft.20");
    assert_eq!(manifest["vectors"].as_array().expect("vectors").len(), 3);
}

#[test]
#[ignore = "pending M13: cross-path dedup vectors in testdata/dedup"]
fn dedup_cross_path_vectors_pending_m13() {
    panic!("pending M13");
}

#[test]
fn quality_manifest_is_present_at_this_pin() {
    let manifest = load_manifest("testdata/quality/manifest.json");
    assert_eq!(manifest["protocol"], "v1.0.0-draft.20");
    assert_eq!(manifest["vectors"].as_array().expect("vectors").len(), 22);
}

#[test]
#[ignore = "pending M14: path quality vectors in testdata/quality"]
fn quality_vectors_pending_m14() {
    panic!("pending M14");
}
