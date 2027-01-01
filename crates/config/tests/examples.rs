// SPDX-License-Identifier: GPL-2.0-only

use std::fs;
use std::time::Duration;

use octorsvpn_config::{
    CONFIG_SCHEMA_JSON, PROTOCOL_PIN_COMMIT, PROTOCOL_PIN_TAG, check_protocol_pin,
    config_examples_dir, config_schema_path, load_path, load_str, protocol_root,
};
use serde_json::Value;

#[test]
fn pin_matches_recorded_tag_and_commit() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(PROTOCOL_PIN_TAG, "v1.0.0-draft.24");
    assert_eq!(
        PROTOCOL_PIN_COMMIT,
        "b0c6538c0b5d738be61c431851c0554f23bbc95e"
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
    let mut names = Vec::new();
    for entry in fs::read_dir(&dir).expect("read examples") {
        let path = entry.expect("example entry").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !name.starts_with("valid-") || !name.ends_with(".json") {
            continue;
        }
        load_path(&path).unwrap_or_else(|err| panic!("{name} failed to load: {err}"));
        names.push(name);
        loaded += 1;
    }
    names.sort();
    assert_eq!(
        loaded, 21,
        "expected twenty-one valid pin examples: {names:?}"
    );
}

#[test]
fn every_invalid_pin_example_fails_with_named_code() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    let dir = config_examples_dir();
    let codes_path = protocol_root().join("schema/config-invalid-codes.json");
    let codes_text = fs::read_to_string(&codes_path).expect("read config-invalid-codes.json");
    let codes: Value = serde_json::from_str(&codes_text).expect("parse config-invalid-codes.json");
    let codes = codes.as_object().expect("catalog-code map");
    let mut rejected = 0;
    let mut names = Vec::new();
    for entry in fs::read_dir(&dir).expect("read examples") {
        let path = entry.expect("example entry").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !name.starts_with("invalid-") || !name.ends_with(".json") {
            continue;
        }
        let expected = codes
            .get(&name)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{name} missing from config-invalid-codes.json"));
        let err = load_path(&path).expect_err(&format!("{name} MUST be rejected"));
        assert_eq!(
            err.code, expected,
            "{name} rejected with {} ({err}), expected {expected}",
            err.code
        );
        names.push(name);
        rejected += 1;
    }
    names.sort();
    assert_eq!(
        rejected, 47,
        "expected forty-seven invalid pin examples: {names:?}"
    );
    assert_eq!(
        codes.len(),
        47,
        "config-invalid-codes.json MUST name every invalid fixture"
    );
}

#[test]
fn empty_object_is_rejected() {
    let err = load_str("{}").expect_err("empty object is missing site_id");
    assert_eq!(err.code, "OVPN-E2001");
}

#[test]
fn minimal_site_id_loads_with_defaults() {
    let config = load_str(r#"{"site_id":100}"#).expect("site_id-only document is valid");
    assert_eq!(config.site_id, 100);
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
    assert_eq!(config.api.listeners.len(), 2);
    assert_eq!(
        config.api.listeners[0].address.socket.to_string(),
        "127.0.0.1:9100"
    );
    assert_eq!(
        config.api.listeners[1].address.socket.to_string(),
        "[::1]:9100"
    );
    assert!(!config.api.listeners[0].tls);
    assert!(!config.api.listeners[1].tls);
    assert!(config.api.allow.is_empty());
    assert_eq!(config.api.tls.state_dir, "/var/lib/octorsvpn");
    assert_eq!(config.api.history.window, Some(Duration::from_secs(3600)));
    assert_eq!(config.api.history.max_bytes, None);
    assert!(!config.protect.auth.enabled);
    assert!(!config.protect.crypto.enabled);
    assert!(config.compat.deny.is_empty());
}

#[test]
fn unknown_field_uses_e2002() {
    let err = load_str(r#"{"site_id":100,"not_a_config_key": true}"#).expect_err("unknown field");
    assert_eq!(err.code, "OVPN-E2002");
    let text = err.to_string();
    assert!(text.contains("unknown config field"), "{text}");
}

#[test]
fn history_window_and_cap_uses_e2003() {
    let err = load_str(r#"{"site_id":100,"api":{"history":{"window":"1h","max_bytes":16777216}}}"#)
        .expect_err("window and cap");
    assert_eq!(err.code, "OVPN-E2003");
    let text = err.to_string();
    assert!(
        text.contains("history window and memory cap both set"),
        "{text}"
    );
    assert!(text.contains("value="), "{text}");
}

#[test]
fn tls_cert_without_key_uses_e2005() {
    let err = load_str(
        r#"{"site_id":100,"api":{"tls":{"cert_file":"/etc/octovpn/api.crt","key_file":""}}}"#,
    )
    .expect_err("cert without key");
    assert_eq!(err.code, "OVPN-E2005");
    let text = err.to_string();
    assert!(
        text.contains("TLS cert and key must both be set or both empty"),
        "{text}"
    );
}

#[test]
fn omitted_m_follows_redundancy() {
    let n_plus_1 = load_str(r#"{"site_id":100,"scheduler":{"redundancy":"n+1"}}"#).expect("n+1");
    assert_eq!(n_plus_1.scheduler.m, 1);
    let n = load_str(r#"{"site_id":100,"scheduler":{"redundancy":"n"}}"#).expect("n");
    assert_eq!(n.scheduler.m, 0);
}

#[test]
fn history_max_bytes_does_not_keep_default_window() {
    let config = load_str(r#"{"site_id":100,"api":{"history":{"max_bytes":16777216}}}"#)
        .expect("memory cap");
    assert_eq!(config.api.history.max_bytes, Some(16_777_216));
    assert_eq!(config.api.history.window, None);
}

#[test]
fn history_window_does_not_set_max_bytes() {
    let config = load_str(r#"{"site_id":100,"api":{"history":{"window":"30m"}}}"#).expect("window");
    assert_eq!(config.api.history.window, Some(Duration::from_secs(1800)));
    assert_eq!(config.api.history.max_bytes, None);
}
