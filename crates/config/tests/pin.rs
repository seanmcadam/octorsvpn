// SPDX-License-Identifier: GPL-2.0-only

//! Protocol pin checks against missing and non-git trees.

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use octorsvpn_config::{
    check_protocol_pin, check_protocol_pin_at, config_examples_dir, config_schema_path, load_path,
    load_str, load_value, protocol_root, validate_path, validate_str, workspace_root,
};
use serde_json::json;

fn temp_dir() -> std::path::PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("octorsvpn-config-pin-{stamp}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn pin_paths_exist() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    assert!(workspace_root().join("Cargo.toml").is_file());
    assert!(protocol_root().is_dir());
    assert!(config_schema_path().is_file());
    assert!(config_examples_dir().is_dir());
}

#[test]
fn missing_submodule_path_is_an_error() {
    let missing = temp_dir().join("no-such-protocol");
    let err = check_protocol_pin_at(&missing).unwrap_err();
    assert!(err.contains("protocol submodule is missing"), "{err}");
}

#[test]
fn directory_that_is_not_a_git_checkout_fails_rev_parse() {
    let dir = temp_dir();
    let err = check_protocol_pin_at(&dir).unwrap_err();
    assert!(err.contains("git rev-parse HEAD failed"), "{err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn load_and_validate_reject_missing_file_non_object_and_bad_json() {
    let missing = load_path("/no/such/octorsvpn.json").unwrap_err();
    assert_eq!(missing.code, "OVPN-E2001");
    assert!(validate_path("/no/such/octorsvpn.json").is_err());

    let bad_json = load_str("{").unwrap_err();
    assert_eq!(bad_json.code, "OVPN-E2001");
    assert!(validate_str("{").is_err());

    let array = load_value(&json!([])).unwrap_err();
    assert!(array.reason.contains("JSON object"), "{array}");

    validate_str(r#"{"site_id":100}"#).expect("minimal");
}
