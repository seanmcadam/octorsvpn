// SPDX-License-Identifier: GPL-2.0-only

//! Dual-stack listener preflight. TESTING.md: address tests run as ipv4 and ipv6.

use octorsvpn_config::load_str;
use octorsvpn_priv::{CapSet, Capability, StaticCaps, required_from_config, run_preflight};

fn empty_caps() -> StaticCaps {
    StaticCaps::new(CapSet::empty())
}

#[test]
fn ipv4_path_listen_below_1024_requires_bind_service() {
    let config = load_str(
        r#"{
          "site_id": 100,
          "sites": [{
            "name": "lab",
            "id": 1,
            "paths": [{
              "name": "wan-v4",
              "role": "server",
              "listen": "0.0.0.0:443"
            }]
          }],
          "api": {"listeners": [{"address": "127.0.0.1:9100"}]}
        }"#,
    )
    .expect("ipv4 path");
    let required = required_from_config(&config);
    assert_eq!(required.caps(), vec![Capability::NetBindService]);
    assert_eq!(
        required.requirements[0]
            .family
            .map(|family| family.as_str()),
        Some("ipv4")
    );
    let report = run_preflight(&config, &empty_caps()).expect("preflight");
    assert!(!report.ok);
}

#[test]
fn ipv6_path_listen_below_1024_requires_bind_service() {
    let config = load_str(
        r#"{
          "site_id": 100,
          "sites": [{
            "name": "lab",
            "id": 1,
            "paths": [{
              "name": "wan-v6",
              "role": "server",
              "listen": "[::]:443"
            }]
          }],
          "api": {"listeners": [{"address": "[::1]:9100"}]}
        }"#,
    )
    .expect("ipv6 path");
    let required = required_from_config(&config);
    assert_eq!(required.caps(), vec![Capability::NetBindService]);
    assert_eq!(
        required.requirements[0]
            .family
            .map(|family| family.as_str()),
        Some("ipv6")
    );
    let report = run_preflight(&config, &empty_caps()).expect("preflight");
    assert!(!report.ok);
}

#[test]
fn ipv4_api_listener_below_1024_requires_bind_service() {
    let config = load_str(r#"{"site_id":100,"api": {"listeners": [{"address": "127.0.0.1:80"}]}}"#)
        .expect("ipv4");
    let report = run_preflight(&config, &empty_caps()).expect("preflight");
    assert!(!report.ok);
    assert!(report.missing.contains(&Capability::NetBindService));
}

#[test]
fn ipv6_api_listener_below_1024_requires_bind_service() {
    let config = load_str(r#"{"site_id":100,"api": {"listeners": [{"address": "[::1]:80"}]}}"#)
        .expect("ipv6");
    let report = run_preflight(&config, &empty_caps()).expect("preflight");
    assert!(!report.ok);
    assert!(report.missing.contains(&Capability::NetBindService));
}

#[test]
fn ipv4_proxy_listen_below_1024_requires_bind_service() {
    let config = load_str(
        r#"{
          "site_id": 100,
          "endpoints": [{
            "name": "proxy0",
            "type": "proxy",
            "listen": "127.0.0.1:443"
          }],
          "api": {"listeners": [{"address": "127.0.0.1:9100"}]}
        }"#,
    )
    .expect("ipv4 proxy");
    let report = run_preflight(&config, &empty_caps()).expect("preflight");
    assert!(!report.ok);
}

#[test]
fn ipv6_proxy_listen_below_1024_requires_bind_service() {
    let config = load_str(
        r#"{
          "site_id": 100,
          "endpoints": [{
            "name": "proxy0",
            "type": "proxy",
            "listen": "[::1]:443"
          }],
          "api": {"listeners": [{"address": "[::1]:9100"}]}
        }"#,
    )
    .expect("ipv6 proxy");
    let report = run_preflight(&config, &empty_caps()).expect("preflight");
    assert!(!report.ok);
}

#[test]
fn ipv4_connect_only_path_needs_no_bind_service() {
    let config = load_str(
        r#"{
          "site_id": 100,
          "sites": [{
            "name": "lab",
            "id": 1,
            "paths": [{
              "name": "wan-v4",
              "role": "client",
              "remote": "192.0.2.10:443"
            }]
          }],
          "api": {"listeners": [{"address": "127.0.0.1:9100"}]}
        }"#,
    )
    .expect("ipv4 connect-only");
    assert!(required_from_config(&config).caps().is_empty());
}

#[test]
fn ipv6_connect_only_path_needs_no_bind_service() {
    let config = load_str(
        r#"{
          "site_id": 100,
          "sites": [{
            "name": "lab",
            "id": 1,
            "paths": [{
              "name": "wan-v6",
              "role": "client",
              "remote": "[2001:db8::10]:443"
            }]
          }],
          "api": {"listeners": [{"address": "[::1]:9100"}]}
        }"#,
    )
    .expect("ipv6 connect-only");
    assert!(required_from_config(&config).caps().is_empty());
}
