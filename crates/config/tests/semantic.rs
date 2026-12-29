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
    // Uniqueness scope across sites is open. Smallest choice: per-site.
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
fn precreated_tun_without_device_accepted() {
    // CONFIG.md leaves unnamed pre-created devices open. Smallest: accept.
    load_str(r#"{"endpoints":[{"name":"octo0","type":"tun","precreated":true}]}"#)
        .expect("precreated without device");
}
