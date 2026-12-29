// SPDX-License-Identifier: GPL-2.0-only

use std::fs;

use octorsvpn_config::{
    CONFIG_SCHEMA_JSON, PROTOCOL_PIN_COMMIT, PROTOCOL_PIN_TAG, check_protocol_pin,
    config_examples_dir, config_schema_path, load_path, load_str,
};

#[test]
fn pin_matches_recorded_tag_and_commit() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(PROTOCOL_PIN_TAG, "v1.0.0-draft.3");
    assert_eq!(
        PROTOCOL_PIN_COMMIT,
        "279b30cac3677f851d6c2b69b4296db2bd688f91"
    );
}

#[test]
fn embedded_schema_matches_the_pin() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    let on_disk = fs::read_to_string(config_schema_path()).expect("read pin schema");
    assert_eq!(CONFIG_SCHEMA_JSON, on_disk);
}

#[test]
fn every_valid_pin_example_loads() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    let dir = config_examples_dir();
    let mut loaded = 0;
    for entry in fs::read_dir(&dir).expect("read examples") {
        let path = entry.expect("example entry").path();
        let name = path.file_name().unwrap().to_string_lossy();
        if !name.starts_with("valid-") || !name.ends_with(".json") {
            continue;
        }
        load_path(&path).unwrap_or_else(|err| panic!("{name} failed to load: {err}"));
        loaded += 1;
    }
    assert_eq!(loaded, 5, "expected five valid pin examples");
}

#[test]
fn every_invalid_pin_example_fails() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    let dir = config_examples_dir();
    let mut rejected = 0;
    for entry in fs::read_dir(&dir).expect("read examples") {
        let path = entry.expect("example entry").path();
        let name = path.file_name().unwrap().to_string_lossy();
        if !name.starts_with("invalid-") || !name.ends_with(".json") {
            continue;
        }
        let err = load_path(&path).expect_err(&format!("{name} MUST be rejected"));
        assert!(
            err.code.starts_with("OVPN-E200"),
            "{name} rejected with unexpected code {}: {err}",
            err.code
        );
        rejected += 1;
    }
    assert_eq!(rejected, 10, "expected ten invalid pin examples");
}

#[test]
fn empty_object_loads_with_defaults() {
    let config = load_str("{}").expect("empty object is valid");
    assert!(config.sites.is_empty());
    assert!(config.endpoints.is_empty());
    assert_eq!(config.scheduler.redundancy.as_str(), "n");
    assert_eq!(config.scheduler.m, 0);
    assert!(config.scheduler.adaptive);
    assert_eq!(config.mtu.max, 1500);
    assert_eq!(config.mtu.floor_ipv6, 1280);
    assert_eq!(config.mtu.floor_ipv4, 576);
    assert_eq!(config.frag.reassembly_max_bytes, 8_388_608);
    assert_eq!(config.log.level, "INFO");
    assert_eq!(config.log.format, "auto");
    assert_eq!(config.log.ring_size, 10_000);
    assert_eq!(config.api.listeners.len(), 1);
    assert_eq!(
        config.api.listeners[0].address.socket.to_string(),
        "127.0.0.1:9100"
    );
    assert!(!config.api.listeners[0].tls);
    assert!(config.api.allow.is_empty());
    assert_eq!(config.api.tls.state_dir, "/var/lib/octovpn");
    assert_eq!(config.api.history.max_bytes, 0);
    assert!(!config.protect.auth.enabled);
    assert!(!config.protect.crypto.enabled);
}

#[test]
fn unknown_field_uses_e2002() {
    let err = load_str(r#"{"not_a_config_key": true}"#).expect_err("unknown field");
    assert_eq!(err.code, "OVPN-E2002");
}

#[test]
fn history_window_and_cap_uses_e2003() {
    let err = load_str(r#"{"api":{"history":{"window":"1h","max_bytes":16777216}}}"#)
        .expect_err("window and cap");
    assert_eq!(err.code, "OVPN-E2003");
}

#[test]
fn tls_cert_without_key_uses_e2005() {
    let err = load_str(r#"{"api":{"tls":{"cert_file":"/etc/octovpn/api.crt","key_file":""}}}"#)
        .expect_err("cert without key");
    assert_eq!(err.code, "OVPN-E2005");
}

#[test]
fn omitted_m_follows_redundancy() {
    let n_plus_1 = load_str(r#"{"scheduler":{"redundancy":"n+1"}}"#).expect("n+1");
    assert_eq!(n_plus_1.scheduler.m, 1);
    let n = load_str(r#"{"scheduler":{"redundancy":"n"}}"#).expect("n");
    assert_eq!(n.scheduler.m, 0);
}
