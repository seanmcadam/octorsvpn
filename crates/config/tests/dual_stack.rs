// SPDX-License-Identifier: GPL-2.0-only

//! Dual-stack config fixtures. TESTING.md: address tests run as ipv4 and ipv6.

use octorsvpn_config::{Family, load_str};

#[test]
fn ipv4_default_api_listener_is_loopback() {
    let config = load_str(r#"{"site_id":100}"#).expect("defaults");
    assert_eq!(
        config.api.listeners[0].address.socket.to_string(),
        "127.0.0.1:9100"
    );
    assert_eq!(config.api.listeners[0].address.family, Family::Ipv4);
}

#[test]
fn ipv6_default_api_listener_is_loopback() {
    let config = load_str(r#"{"site_id":100}"#).expect("defaults");
    assert_eq!(
        config.api.listeners[1].address.socket.to_string(),
        "[::1]:9100"
    );
    assert_eq!(config.api.listeners[1].address.family, Family::Ipv6);
}

#[test]
fn ipv4_addresses_prefixes_and_listeners_accepted() {
    let config = load_str(
        r#"{
          "site_id": 100,
          "sites": [{
            "name": "lab",
            "id": 1,
            "prefixes": ["10.77.1.0/24"],
            "paths": [{
              "name": "wan-v4",
              "role": "server",
              "listen": "0.0.0.0:4500"
            }],
            "endpoints": [{
              "name": "octo0",
              "type": "tun",
              "addresses": ["10.77.0.1/24"]
            }]
          }],
          "api": {
            "listeners": [{"address": "127.0.0.1:9100"}],
            "allow": ["192.0.2.0/24"]
          }
        }"#,
    )
    .expect("ipv4 config");
    assert_eq!(config.sites[0].prefixes[0].family, Family::Ipv4);
    assert_eq!(
        config.sites[0].paths[0]
            .listen
            .as_ref()
            .expect("server listen")
            .family,
        Family::Ipv4
    );
    assert_eq!(config.api.listeners[0].address.family, Family::Ipv4);
    assert_eq!(config.api.allow[0].family, Family::Ipv4);
}

#[test]
fn ipv6_addresses_prefixes_and_listeners_accepted() {
    let config = load_str(
        r#"{
          "site_id": 100,
          "sites": [{
            "name": "lab",
            "id": 1,
            "prefixes": ["fd77:1::/64"],
            "paths": [{
              "name": "wan-v6",
              "role": "client",
              "remote": "[2001:db8::10]:4500"
            }],
            "endpoints": [{
              "name": "octo0",
              "type": "tun",
              "addresses": ["fd77::1/64"]
            }]
          }],
          "api": {
            "listeners": [{"address": "[::1]:9100"}],
            "allow": ["2001:db8::/32"]
          }
        }"#,
    )
    .expect("ipv6 config");
    assert_eq!(config.sites[0].prefixes[0].family, Family::Ipv6);
    assert_eq!(
        config.sites[0].paths[0]
            .remote
            .as_ref()
            .expect("client remote")
            .family,
        Family::Ipv6
    );
    assert_eq!(config.api.listeners[0].address.family, Family::Ipv6);
    assert_eq!(config.api.allow[0].family, Family::Ipv6);
}

#[test]
fn ipv4_invalid_prefix_and_listen_rejected() {
    let prefix =
        load_str(r#"{"site_id":100,"sites":[{"name":"lab","id":1,"prefixes":["10.77.1.0/33"]}]}"#)
            .expect_err("ipv4 prefix /33");
    assert!(prefix.code.starts_with("OVPN-E200"), "{prefix}");

    let listen = load_str(r#"{"site_id":100,"api":{"listeners":[{"address": "999.0.0.1:9100"}]}}"#)
        .expect_err("ipv4 listen");
    assert!(listen.code.starts_with("OVPN-E200"), "{listen}");
}

#[test]
fn ipv6_invalid_prefix_and_unbracketed_listen_rejected() {
    let prefix =
        load_str(r#"{"site_id":100,"sites":[{"name":"lab","id":1,"prefixes":["fd77::1/129"]}]}"#)
            .expect_err("ipv6 prefix /129");
    assert!(prefix.code.starts_with("OVPN-E200"), "{prefix}");

    let listen = load_str(r#"{"site_id":100,"api":{"listeners":[{"address": "::1:9100"}]}}"#)
        .expect_err("unbracketed ipv6");
    assert!(listen.code.starts_with("OVPN-E200"), "{listen}");
}

#[test]
fn ipv4_valid_prefix_still_runs_semantic_parse() {
    let config =
        load_str(r#"{"site_id":100,"sites":[{"name":"lab","id":1,"prefixes":["10.77.1.0/24"]}]}"#)
            .expect("valid ipv4 prefix");
    assert_eq!(config.sites[0].prefixes[0].prefix_len, 24);
    assert_eq!(config.sites[0].prefixes[0].family, Family::Ipv4);
}

#[test]
fn ipv6_schema_regex_accepts_colon_text_that_is_not_an_address() {
    // `$defs/ipv6` is `^[0-9A-Fa-f:]+$`, which accepts `::::`.
    let err = load_str(r#"{"site_id":100,"sites":[{"name":"lab","id":1,"prefixes":["::::/64"]}]}"#)
        .expect_err(":::: is not IPv6");
    assert_eq!(err.code, "OVPN-E2004");
    assert_eq!(err.family.as_deref(), Some("ipv6"));
}

#[test]
fn mixed_family_site_loads() {
    let path = octorsvpn_config::config_examples_dir().join("valid-dual-stack.json");
    let config = octorsvpn_config::load_path(&path).expect("valid-dual-stack");
    let families: Vec<_> = config.sites[0]
        .paths
        .iter()
        .map(|path| {
            path.listen
                .as_ref()
                .or(path.remote.as_ref())
                .expect("path address")
                .family
        })
        .collect();
    assert!(families.contains(&Family::Ipv4));
    assert!(families.contains(&Family::Ipv6));
}
