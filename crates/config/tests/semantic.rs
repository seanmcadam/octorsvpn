// SPDX-License-Identifier: GPL-2.0-only

use octorsvpn_config::load_str;

#[test]
fn duplicate_site_names_rejected() {
    let err = load_str(r#"{"sites":[{"name":"lab"},{"name":"lab"}]}"#).expect_err("dup site");
    assert_eq!(err.code, "OVPN-E2001");
}

#[test]
fn duplicate_path_names_in_one_site_rejected() {
    let err = load_str(
        r#"{
          "sites": [{
            "name": "lab",
            "paths": [
              {"name": "wan", "remote": "192.0.2.10:4500"},
              {"name": "wan", "remote": "192.0.2.11:4500"}
            ]
          }]
        }"#,
    )
    .expect_err("dup path");
    assert_eq!(err.code, "OVPN-E2001");
}

#[test]
fn same_path_name_on_two_sites_accepted() {
    load_str(
        r#"{
          "sites": [
            {"name": "a", "paths": [{"name": "wan", "remote": "192.0.2.10:4500"}]},
            {"name": "b", "paths": [{"name": "wan", "remote": "192.0.2.11:4500"}]}
          ]
        }"#,
    )
    .expect("path names unique per site");
}

#[test]
fn duplicate_endpoint_names_in_one_site_rejected() {
    let err = load_str(
        r#"{
          "sites": [{
            "name": "lab",
            "endpoints": [
              {"name": "octo0", "type": "tun"},
              {"name": "octo0", "type": "loop"}
            ]
          }]
        }"#,
    )
    .expect_err("dup site endpoint");
    assert_eq!(err.code, "OVPN-E2001");
}

#[test]
fn duplicate_top_level_endpoint_names_rejected() {
    let err = load_str(
        r#"{
          "endpoints": [
            {"name": "loop0", "type": "loop"},
            {"name": "loop0", "type": "sink"}
          ]
        }"#,
    )
    .expect_err("dup top-level endpoint");
    assert_eq!(err.code, "OVPN-E2001");
}

#[test]
fn tcp_underlay_with_tcp_fallback_rejected() {
    let err = load_str(
        r#"{
          "sites": [{
            "name": "lab",
            "paths": [{
              "name": "wan",
              "underlay": "tcp",
              "fallback": "tcp",
              "remote": "192.0.2.10:4500"
            }]
          }]
        }"#,
    )
    .expect_err("tcp fallback on tcp");
    assert_eq!(err.code, "OVPN-E2001");
}

#[test]
fn precreated_tun_without_device_rejected() {
    let err = load_str(r#"{"endpoints":[{"name":"octo0","type":"tun","precreated":true}]}"#)
        .expect_err("precreated without device");
    assert!(err.code.starts_with("OVPN-E200"), "{err}");
}

#[test]
fn precreated_tap_empty_device_rejected() {
    let err =
        load_str(r#"{"endpoints":[{"name":"tap0","type":"tap","device":"","precreated":true}]}"#)
            .expect_err("precreated empty device");
    assert!(err.code.starts_with("OVPN-E200"), "{err}");
}

#[test]
fn precreated_named_device_accepted() {
    load_str(r#"{"endpoints":[{"name":"octo0","type":"tun","device":"octo0","precreated":true}]}"#)
        .expect("named precreated device");
}

#[test]
fn redundancy_n_with_m_rejected() {
    let err = load_str(r#"{"scheduler":{"redundancy":"n","m":1}}"#).expect_err("n with m");
    assert!(err.code.starts_with("OVPN-E200"), "{err}");
}

#[test]
fn redundancy_n1_with_m_rejected() {
    let err = load_str(r#"{"scheduler":{"redundancy":"n+1","m":1}}"#).expect_err("n+1 with m");
    assert!(err.code.starts_with("OVPN-E200"), "{err}");
}

#[test]
fn per_site_scheduler_replaces_global_whole() {
    let config = load_str(
        r#"{
          "scheduler": {"redundancy": "n+m", "m": 2, "adaptive": false},
          "sites": [{
            "name": "lab",
            "scheduler": {"redundancy": "n+1"},
            "paths": [{"name": "wan", "remote": "192.0.2.10:4500"}]
          }]
        }"#,
    )
    .expect("per-site replace");
    assert_eq!(config.scheduler.redundancy.as_str(), "n+m");
    assert_eq!(config.scheduler.m, 2);
    assert!(!config.scheduler.adaptive);
    let site = &config.sites[0];
    let effective = config.scheduler_for_site(site);
    assert_eq!(effective.redundancy.as_str(), "n+1");
    assert_eq!(effective.m, 1);
    assert!(
        effective.adaptive,
        "omitted per-site adaptive takes the schema default, not the global value"
    );
}

#[test]
fn hangup_reload_exposes_log_allow_and_tls() {
    let config = load_str(
        r#"{
          "log": {"level": "DEBUG", "format": "json", "ring_size": 32},
          "api": {
            "allow": ["192.0.2.0/24", "2001:db8::/32"],
            "tls": {"cert_file": "/etc/octovpn/api.crt", "key_file": "/etc/octovpn/api.key"}
          }
        }"#,
    )
    .expect("reload source");
    let reload = config.hangup_reload();
    assert_eq!(reload.log.level, "DEBUG");
    assert_eq!(reload.log.format, "json");
    assert_eq!(reload.log.ring_size, 32);
    assert_eq!(reload.allow.len(), 2);
    assert_eq!(reload.tls_cert_file, "/etc/octovpn/api.crt");
    assert_eq!(reload.tls_key_file, "/etc/octovpn/api.key");
}
