// SPDX-License-Identifier: GPL-2.0-only

//! Pin faux vectors. Device replay stays ignored until the faux
//! milestones land.

use std::fs;
use std::path::PathBuf;

use serde_json::Value;

fn protocol_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../third_party/octovpn-protocol")
}

fn manifest() -> Value {
    let path = protocol_root().join("vectors/faux/manifest.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

#[test]
fn faux_manifest_is_present_at_this_pin() {
    let manifest = manifest();
    assert_eq!(manifest["protocol"], "v1.0.0-draft.20");
    assert_eq!(manifest["vectors"].as_array().expect("vectors").len(), 15);
}

#[test]
#[ignore = "pending fauxtun milestone between M12 and M13: vectors/faux fauxtun scripts"]
fn fauxtun_vectors_pending_fauxtun_milestone() {
    panic!("pending fauxtun");
}

#[test]
#[ignore = "pending fauxtap milestone before M18: vectors/faux fauxtap scripts"]
fn fauxtap_vectors_pending_fauxtap_milestone() {
    panic!("pending fauxtap");
}
