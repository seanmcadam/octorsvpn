// SPDX-License-Identifier: GPL-2.0-only

use octorsvpn_config::{
    FauxKind, FauxMatch, GeneratorFamily, PathRole, RouteTable, Scheduler, config_examples_dir,
    load_path, load_str,
};

#[test]
fn duplicate_site_names_rejected() {
    let err = load_str(r#"{"site_id":100,"sites":[{"name":"lab","id":1},{"name":"lab","id":2}]}"#)
        .expect_err("dup site");
    assert_eq!(err.code, "OVPN-E2001");
}

#[test]
fn duplicate_site_ids_rejected() {
    let err =
        load_str(r#"{"site_id":100,"sites":[{"name":"east","id":1},{"name":"west","id":1}]}"#)
            .expect_err("dup site id");
    assert_eq!(err.code, "OVPN-E2006");
}

#[test]
fn missing_site_id_rejected() {
    let err = load_str(r#"{"site_id":100,"sites":[{"name":"lab"}]}"#).expect_err("missing site id");
    assert_eq!(err.code, "OVPN-E2006");
}

#[test]
fn missing_local_site_id_rejected() {
    let err = load_str(r#"{"endpoints":[{"name":"loop0","type":"loop"}]}"#)
        .expect_err("missing local site_id");
    assert_eq!(err.code, "OVPN-E2001");
}

#[test]
fn zero_local_site_id_rejected() {
    let err = load_str(r#"{"site_id":0}"#).expect_err("local site_id 0");
    assert_eq!(err.code, "OVPN-E2001");
}

#[test]
fn local_site_id_equals_remote_rejected() {
    let err = load_str(r#"{"site_id":7,"sites":[{"name":"lab","id":7}]}"#)
        .expect_err("local site_id equals remote");
    assert_eq!(err.code, "OVPN-E2011");
}

#[test]
fn state_dir_loads_from_the_pin_schema() {
    let config =
        load_str(r#"{"site_id":100,"state_dir":"/tmp/octorsvpn-state"}"#).expect("state_dir");
    assert_eq!(config.state_dir.as_deref(), Some("/tmp/octorsvpn-state"));
    assert_eq!(config.api.tls.state_dir, "/tmp/octorsvpn-state");
}

#[test]
fn tls_state_dir_defaults_to_top_level_state_dir() {
    let omitted_tls = load_str(
        r#"{"site_id":100,"state_dir":"/var/lib/custom","api":{"tls":{"cert_file":"","key_file":""}}}"#,
    )
    .expect("tls omitted state_dir");
    assert_eq!(omitted_tls.api.tls.state_dir, "/var/lib/custom");

    let explicit = load_str(
        r#"{"site_id":100,"state_dir":"/var/lib/custom","api":{"tls":{"state_dir":"/var/lib/tls"}}}"#,
    )
    .expect("tls explicit state_dir");
    assert_eq!(explicit.api.tls.state_dir, "/var/lib/tls");
}

#[test]
fn empty_tls_state_dir_is_e2001() {
    let err = load_str(r#"{"site_id":100,"api":{"tls":{"state_dir":""}}}"#)
        .expect_err("empty tls state_dir");
    assert_eq!(err.code, "OVPN-E2001");
}

#[test]
fn load_omitting_state_dir_does_not_raise_e2012() {
    let config = load_str(r#"{"site_id":100}"#).expect("omit state_dir");
    assert!(config.state_dir.is_none());
    let err = octorsvpn_config::resolve_state_dir_for(None, false).expect_err("startup");
    assert_eq!(err.code, "OVPN-E2012");
}

#[test]
fn state_dir_root_default_and_non_root_required() {
    use octorsvpn_config::{SYSTEM_STATE_DIR, resolve_state_dir_for};
    assert_eq!(
        resolve_state_dir_for(None, true).expect("root default"),
        SYSTEM_STATE_DIR
    );
    let err = resolve_state_dir_for(None, false).expect_err("non-root missing");
    assert_eq!(err.code, "OVPN-E2012");
    assert!(err.reason.contains("state_dir MUST be set"), "{err:?}");
    assert_eq!(
        resolve_state_dir_for(Some("/var/lib/custom"), false).expect("explicit"),
        "/var/lib/custom"
    );
}

#[test]
fn local_site_id_loads() {
    let config = load_str(r#"{"site_id":100,"sites":[{"name":"lab","id":1}]}"#)
        .expect("distinct local and remote site ids");
    assert_eq!(config.site_id, 100);
    assert_eq!(config.sites[0].id, 1);
}

#[test]
fn zero_site_id_rejected() {
    let err =
        load_str(r#"{"site_id":100,"sites":[{"name":"lab","id":0}]}"#).expect_err("site id 0");
    assert_eq!(err.code, "OVPN-E2006");
}

#[test]
fn duplicate_path_names_in_one_site_rejected() {
    let err = load_str(
        r#"{
          "site_id": 100,
          "sites": [{
            "name": "lab",
            "id": 1,
            "paths": [
              {"name": "wan", "role": "client", "remote": "192.0.2.10:4500"},
              {"name": "wan", "role": "client", "remote": "192.0.2.11:4500"}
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
          "site_id": 100,
          "sites": [
            {"name": "a", "id": 1, "paths": [{"name": "wan", "role": "client", "remote": "192.0.2.10:4500"}]},
            {"name": "b", "id": 2, "paths": [{"name": "wan", "role": "client", "remote": "192.0.2.11:4500"}]}
          ]
        }"#,
    )
    .expect("path names unique per site");
}

#[test]
fn duplicate_endpoint_names_in_one_site_rejected() {
    let err = load_str(
        r#"{
          "site_id": 100,
          "sites": [{
            "name": "lab",
            "id": 1,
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
          "site_id": 100,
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
          "site_id": 100,
          "sites": [{
            "name": "lab",
            "id": 1,
            "paths": [{
              "name": "wan",
              "role": "client",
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
    let err = load_str(
        r#"{"site_id":100,"endpoints":[{"name":"octo0","type":"tun","precreated":true}]}"#,
    )
    .expect_err("precreated without device");
    assert!(err.code.starts_with("OVPN-E200"), "{err}");
}

#[test]
fn precreated_tap_empty_device_rejected() {
    let err =
        load_str(r#"{"site_id":100,"endpoints":[{"name":"tap0","type":"tap","device":"","precreated":true}]}"#)
            .expect_err("precreated empty device");
    assert!(err.code.starts_with("OVPN-E200"), "{err}");
}

#[test]
fn precreated_named_device_accepted() {
    load_str(r#"{"site_id":100,"endpoints":[{"name":"octo0","type":"tun","device":"octo0","precreated":true}]}"#)
        .expect("named precreated device");
}

#[test]
fn redundancy_n_with_m_rejected() {
    let err =
        load_str(r#"{"site_id":100,"scheduler":{"redundancy":"n","m":1}}"#).expect_err("n with m");
    assert!(err.code.starts_with("OVPN-E200"), "{err}");
}

#[test]
fn redundancy_n1_with_m_rejected() {
    let err = load_str(r#"{"site_id":100,"scheduler":{"redundancy":"n+1","m":1}}"#)
        .expect_err("n+1 with m");
    assert!(err.code.starts_with("OVPN-E200"), "{err}");
}

#[test]
fn reserved_adaptive_keys_rejected() {
    let err =
        load_str(r#"{"site_id":100,"scheduler":{"adapt_hold":"30s"}}"#).expect_err("reserved key");
    assert_eq!(err.code, "OVPN-E2007");
    let text = err.to_string();
    assert!(text.contains("reserved config key"), "{text}");
}

#[test]
fn path_role_required() {
    let err = load_str(
        r#"{"site_id":100,"sites":[{"name":"lab","id":1,"paths":[{"name":"wan","remote":"192.0.2.10:4500"}]}]}"#,
    )
    .expect_err("missing role");
    assert_eq!(err.code, "OVPN-E2008");
    let text = err.to_string();
    assert!(text.contains("invalid path role"), "{text}");
}

#[test]
fn server_path_loads_listen_only() {
    let config = load_str(
        r#"{"site_id":100,"sites":[{"name":"lab","id":1,"paths":[{"name":"wan","role":"server","listen":"0.0.0.0:4500"}]}]}"#,
    )
    .expect("server path");
    let path = &config.sites[0].paths[0];
    assert_eq!(path.role, PathRole::Server);
    assert!(path.listen.is_some());
    assert!(path.remote.is_none());
}

#[test]
fn tun_route_table_defaults_to_main() {
    let config = load_str(r#"{"site_id":100,"endpoints":[{"name":"octo0","type":"tun"}]}"#)
        .expect("tun default table");
    assert_eq!(
        config.endpoints[0].route_table,
        Some(RouteTable::Name("main".to_string()))
    );
}

#[test]
fn tap_route_table_rejected() {
    let err = load_str(
        r#"{"site_id":100,"endpoints":[{"name":"tap0","type":"tap","route_table":"main"}]}"#,
    )
    .expect_err("tap route_table");
    assert_eq!(err.code, "OVPN-E2009");
}

#[test]
fn invalid_route_table_name_rejected() {
    let err = load_str(
        r#"{"site_id":100,"endpoints":[{"name":"octo0","type":"tun","route_table":"1table"}]}"#,
    )
    .expect_err("route_table name");
    assert_eq!(err.code, "OVPN-E2009");
}

#[test]
fn numeric_route_table_bounds() {
    let zero =
        load_str(r#"{"site_id":100,"endpoints":[{"name":"octo0","type":"tun","route_table":0}]}"#)
            .expect("table 0");
    assert_eq!(zero.endpoints[0].route_table, Some(RouteTable::Id(0)));
    let max = load_str(
        r#"{"site_id":100,"endpoints":[{"name":"octo0","type":"tun","route_table":4294967295}]}"#,
    )
    .expect("table u32 max");
    assert_eq!(
        max.endpoints[0].route_table,
        Some(RouteTable::Id(4_294_967_295))
    );
    let over = load_str(
        r#"{"site_id":100,"endpoints":[{"name":"octo0","type":"tun","route_table":4294967296}]}"#,
    )
    .expect_err("table over u32");
    assert_eq!(over.code, "OVPN-E2009");
}

#[test]
fn adaptive_defaults_are_normative() {
    assert_eq!(Scheduler::DEMOTE_LOSS_RATIO, 0.05);
    assert_eq!(Scheduler::RECOVER_LOSS_RATIO, 0.02);
    assert_eq!(Scheduler::ADAPT_HOLD.as_secs(), 30);
    assert_eq!(Scheduler::RANK_HYSTERESIS.as_millis(), 5);
    assert_eq!(Scheduler::TARGET_LOSS_RATIO, 0.01);
}

#[test]
fn per_site_scheduler_replaces_global_whole() {
    let config = load_str(
        r#"{
          "site_id": 100,
          "scheduler": {"redundancy": "n+m", "m": 2, "adaptive": false},
          "sites": [{
            "name": "lab",
            "id": 1,
            "scheduler": {"redundancy": "n+1"},
            "paths": [{"name": "wan", "role": "client", "remote": "192.0.2.10:4500"}]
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
fn generator_defaults_are_typed() {
    let config = load_str(r#"{"site_id":100,"endpoints":[{"name":"gen0","type":"generator"}]}"#)
        .expect("generator");
    let settings = config.endpoints[0]
        .generator
        .as_ref()
        .expect("generator settings");
    assert_eq!(settings.packet_size, 128);
    assert_eq!(settings.rate_pps, 100);
    assert_eq!(settings.family, GeneratorFamily::Both);
    assert_eq!(settings.count, 0);
    assert!(config.endpoints[0].route_table.is_none());
}

#[test]
fn valid_generator_example_exposes_settings() {
    let config = load_str(
        r#"{
          "site_id": 100,
          "endpoints": [{
            "name": "gen0",
            "type": "generator",
            "packet_size": 128,
            "rate_pps": 100,
            "family": "both",
            "count": 0
          }]
        }"#,
    )
    .expect("valid generator keys");
    let settings = config.endpoints[0]
        .generator
        .as_ref()
        .expect("generator settings");
    assert_eq!(settings.packet_size, 128);
    assert_eq!(settings.family, GeneratorFamily::Both);
}

#[test]
fn generator_keys_on_loop_are_e2010() {
    let err = load_str(
        r#"{"site_id":100,"endpoints":[{"name":"loop0","type":"loop","packet_size":128,"rate_pps":100}]}"#,
    )
    .expect_err("generator keys on loop");
    assert_eq!(err.code, "OVPN-E2010");
}

#[test]
fn generator_packet_size_family_minimum() {
    load_str(
        r#"{"site_id":100,"endpoints":[{"name":"gen0","type":"generator","family":"ipv4","packet_size":40}]}"#,
    )
    .expect("ipv4 minimum");
    let err = load_str(
        r#"{"site_id":100,"endpoints":[{"name":"gen0","type":"generator","family":"both","packet_size":40}]}"#,
    )
    .expect_err("both requires 60");
    assert_eq!(err.code, "OVPN-E2010");
}

#[test]
fn valid_compat_deny_is_typed() {
    let config = load_str(
        r#"{
          "site_id": 100,
          "compat": {
            "deny": [
              {"implementation": "octovpn", "software_version": "v0.0.1"}
            ]
          }
        }"#,
    )
    .expect("compat deny");
    assert_eq!(config.compat.deny.len(), 1);
    assert_eq!(config.compat.deny[0].implementation, "octovpn");
    assert_eq!(config.compat.deny[0].software_version, "v0.0.1");
}

#[test]
fn compat_deny_missing_version_is_e2001() {
    let err = load_str(r#"{"site_id":100,"compat":{"deny":[{"implementation":"octovpn"}]}}"#)
        .expect_err("missing software_version");
    assert_eq!(err.code, "OVPN-E2001");
    let empty_impl = load_str(
        r#"{"site_id":100,"compat":{"deny":[{"implementation":"","software_version":"1.0.0"}]}}"#,
    )
    .expect_err("empty implementation");
    assert_eq!(empty_impl.code, "OVPN-E2001");
    let empty_version = load_str(
        r#"{"site_id":100,"compat":{"deny":[{"implementation":"octovpn","software_version":""}]}}"#,
    )
    .expect_err("empty software_version");
    assert_eq!(empty_version.code, "OVPN-E2001");
}

#[test]
fn valid_fauxtun_and_fauxtap_load() {
    let tun = load_path(config_examples_dir().join("valid-fauxtun.json")).expect("fauxtun");
    let faux = tun.endpoints[0].faux.as_ref().expect("faux");
    assert_eq!(faux.kind, FauxKind::Tun);
    assert_eq!(faux.mtu, 1500);
    assert_eq!(faux.match_mode, FauxMatch::Ordered);
    assert!(
        faux.inject
            .ends_with("vectors/faux/fauxtun-ipv4-roundtrip.jsonl"),
        "{}",
        faux.inject
    );
    assert!(
        std::path::Path::new(&faux.inject).is_file(),
        "{}",
        faux.inject
    );
    assert!(faux.capture.ends_with("capture.jsonl"), "{}", faux.capture);
    assert!(tun.endpoints[0].device.is_empty());

    let tap = load_path(config_examples_dir().join("valid-fauxtap.json")).expect("fauxtap");
    let faux = tap.endpoints[0].faux.as_ref().expect("faux");
    assert_eq!(faux.kind, FauxKind::Tap);
    assert_eq!(faux.match_mode, FauxMatch::Ordered);
    assert_eq!(faux.mac.as_deref(), Some("02:11:22:33:44:55"));
    assert!(
        faux.inject
            .ends_with("vectors/faux/fauxtap-arp-request.jsonl"),
        "{}",
        faux.inject
    );
    assert!(
        std::path::Path::new(&faux.inject).is_file(),
        "{}",
        faux.inject
    );
}

#[test]
fn fauxtun_on_tap_is_e2001() {
    let err = load_str(
        r#"{"site_id":100,"endpoints":[{"name":"bad0","type":"tap","device":{"type":"fauxtun","inject":"inject.jsonl","capture":"capture.jsonl"}}]}"#,
    )
    .expect_err("fauxtun on tap");
    assert_eq!(err.code, "OVPN-E2001");
}

#[test]
fn faux_precreated_and_fauxtun_mac_are_e2001() {
    let precreated = load_str(
        r#"{"site_id":100,"endpoints":[{"name":"ft0","type":"tun","precreated":true,"device":{"type":"fauxtun","inject":"in.jsonl","capture":"out.jsonl"}}]}"#,
    )
    .expect_err("precreated faux");
    assert_eq!(precreated.code, "OVPN-E2001");
    let mac = load_str(
        r#"{"site_id":100,"endpoints":[{"name":"ft0","type":"tun","device":{"type":"fauxtun","inject":"in.jsonl","capture":"out.jsonl","mac":"02:11:22:33:44:55"}}]}"#,
    )
    .expect_err("fauxtun mac");
    assert_eq!(mac.code, "OVPN-E2001");
}

#[test]
fn faux_kind_and_match_labels() {
    assert_eq!(FauxKind::Tun.as_str(), "fauxtun");
    assert_eq!(FauxKind::Tap.as_str(), "fauxtap");
    assert_eq!(FauxMatch::Ordered.as_str(), "ordered");
    assert_eq!(FauxMatch::Set.as_str(), "set");
}

#[test]
fn fauxtap_on_tun_and_multicast_mac_are_e2001() {
    let tap_on_tun = load_str(
        r#"{"site_id":100,"endpoints":[{"name":"ft0","type":"tun","device":{"type":"fauxtap","inject":"in.jsonl","capture":"out.jsonl"}}]}"#,
    )
    .expect_err("fauxtap on tun");
    assert_eq!(tap_on_tun.code, "OVPN-E2001");
    let multicast = load_str(
        r#"{"site_id":100,"endpoints":[{"name":"fp0","type":"tap","device":{"type":"fauxtap","inject":"in.jsonl","capture":"out.jsonl","mac":"01:11:22:33:44:55"}}]}"#,
    )
    .expect_err("multicast mac");
    assert_eq!(multicast.code, "OVPN-E2001");
}

#[test]
fn faux_on_site_endpoint_and_unknown_device_key() {
    let dir = std::env::temp_dir().join(format!(
        "octorsvpn-site-faux-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("inject.jsonl"), "{\"t_us\": 0, \"hex\": \"00\"}\n").unwrap();
    let config_path = dir.join("config.json");
    std::fs::write(
        &config_path,
        r#"{"site_id":100,"sites":[{"name":"east","id":1,"endpoints":[{"name":"ft0","type":"tun","device":{"type":"fauxtun","inject":"inject.jsonl","capture":"out.jsonl"}}]}]}"#,
    )
    .unwrap();
    let config = load_path(&config_path).expect("site fauxtun");
    assert_eq!(
        config.sites[0].endpoints[0]
            .faux
            .as_ref()
            .expect("faux")
            .kind,
        FauxKind::Tun
    );
    let unknown = load_str(
        r#"{"site_id":100,"endpoints":[{"name":"ft0","type":"tun","device":{"type":"fauxtun","inject":"in.jsonl","capture":"out.jsonl","extra":true}}]}"#,
    )
    .expect_err("unknown faux key");
    assert_eq!(unknown.code, "OVPN-E2002");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_faux_inject_is_e2001() {
    let missing = load_str(
        r#"{"site_id":100,"endpoints":[{"name":"ft0","type":"tun","device":{"type":"fauxtun","inject":"missing.jsonl","capture":"out.jsonl"}}]}"#,
    )
    .expect_err("missing inject");
    assert_eq!(missing.code, "OVPN-E2001");

    let dir = std::env::temp_dir().join(format!(
        "octorsvpn-missing-inject-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join("config.json");
    std::fs::write(
        &config_path,
        r#"{"site_id":100,"endpoints":[{"name":"ft0","type":"tun","device":{"type":"fauxtun","inject":"missing.jsonl","capture":"out.jsonl"}}]}"#,
    )
    .unwrap();
    let err = load_path(&config_path).expect_err("missing inject from config dir");
    assert_eq!(err.code, "OVPN-E2001");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn faux_inject_does_not_resolve_from_cwd_or_protocol_root() {
    let dir = std::env::temp_dir().join(format!(
        "octorsvpn-faux-cwd-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join("config.json");
    std::fs::write(
        &config_path,
        r#"{"site_id":100,"endpoints":[{"name":"ft0","type":"tun","device":{"type":"fauxtun","inject":"vectors/faux/fauxtun-ipv4-roundtrip.jsonl","capture":"capture.jsonl"}}]}"#,
    )
    .unwrap();
    let err = load_path(&config_path).expect_err("protocol-root relative inject");
    assert_eq!(err.code, "OVPN-E2001");

    std::fs::write(
        &config_path,
        r#"{"site_id":100,"endpoints":[{"name":"ft0","type":"tun","device":{"type":"fauxtun","inject":"/no/such/octorsvpn-inject.jsonl","capture":"capture.jsonl"}}]}"#,
    )
    .unwrap();
    let missing_abs = load_path(&config_path).expect_err("missing absolute inject");
    assert_eq!(missing_abs.code, "OVPN-E2001");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn faux_inject_relative_to_config_and_script_errors() {
    let dir = std::env::temp_dir().join(format!(
        "octorsvpn-faux-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("ok.jsonl"),
        "\n{\"t_us\": 1, \"hex\": \"00\"}\n{\"t_us\": 1, \"hex\": \"00\"}\n",
    )
    .unwrap();
    let config = dir.join("config.json");
    std::fs::write(
        &config,
        r#"{"site_id":100,"endpoints":[{"name":"ft0","type":"tun","device":{"type":"fauxtun","inject":"ok.jsonl","capture":"capture.jsonl","match":"ordered"}}]}"#,
    )
    .unwrap();
    let loaded = load_path(&config).expect("ordered inject");
    let faux = loaded.endpoints[0].faux.as_ref().expect("faux");
    assert_eq!(
        std::path::Path::new(&faux.inject),
        dir.join("ok.jsonl").as_path()
    );
    assert_eq!(
        std::path::Path::new(&faux.capture),
        dir.join("capture.jsonl").as_path()
    );

    std::fs::write(dir.join("bad.jsonl"), "not-json\n").unwrap();
    std::fs::write(
        &config,
        r#"{"site_id":100,"endpoints":[{"name":"fp0","type":"tap","device":{"type":"fauxtap","inject":"bad.jsonl","capture":"capture.jsonl","match":"set"}}]}"#,
    )
    .unwrap();
    let bad = load_path(&config).expect_err("bad jsonl");
    assert_eq!(bad.code, "OVPN-E2001");

    std::fs::write(dir.join("notime.jsonl"), "{\"hex\":\"00\"}\n").unwrap();
    std::fs::write(
        &config,
        r#"{"site_id":100,"endpoints":[{"name":"ft0","type":"tun","device":{"type":"fauxtun","inject":"notime.jsonl","capture":"capture.jsonl"}}]}"#,
    )
    .unwrap();
    let missing_t = load_path(&config).expect_err("missing t_us");
    assert_eq!(missing_t.code, "OVPN-E2001");

    std::fs::write(dir.join("badutf.jsonl"), [0xff, 0xfe, 0xfd]).unwrap();
    std::fs::write(
        &config,
        r#"{"site_id":100,"endpoints":[{"name":"ft0","type":"tun","device":{"type":"fauxtun","inject":"badutf.jsonl","capture":"capture.jsonl"}}]}"#,
    )
    .unwrap();
    let unread = load_path(&config).expect_err("inject is not utf-8");
    assert_eq!(unread.code, "OVPN-E2001");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn decreasing_faux_inject_t_us_is_e2013() {
    let dir = std::env::temp_dir().join(format!(
        "octorsvpn-e2013-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let inject = dir.join("inject.jsonl");
    std::fs::write(
        &inject,
        "{\"t_us\": 20, \"hex\": \"00\"}\n{\"t_us\": 10, \"hex\": \"00\"}\n",
    )
    .unwrap();
    let config = dir.join("config.json");
    std::fs::write(
        &config,
        format!(
            r#"{{"site_id":100,"endpoints":[{{"name":"ft0","type":"tun","device":{{"type":"fauxtun","inject":"{}","capture":"capture.jsonl"}}}}]}}"#,
            inject.display()
        ),
    )
    .unwrap();
    let err = load_path(&config).expect_err("decreasing t_us");
    assert_eq!(err.code, "OVPN-E2013");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hangup_reload_exposes_log_allow_and_tls() {
    let config = load_str(
        r#"{
          "site_id": 100,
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
