// SPDX-License-Identifier: GPL-2.0-only

//! Unprivileged preflight tests. Capability state is injected.

use octorsvpn_config::{config_examples_dir, load_path, load_str};
use octorsvpn_metrics::Registry;
use octorsvpn_priv::{
    CapSet, Capability, EffectiveCaps, LinuxCaps, NAME_EFFECTIVE_CAPS, NAME_MISSING_CAPS, NAME_OK,
    NAME_REQUIRED_CAPS, StaticCaps, apply_metrics, required_from_config, run_preflight, setcap_fix,
};
use std::path::Path;

fn empty_caps() -> StaticCaps {
    StaticCaps::new(CapSet::empty())
}

fn admin_caps() -> StaticCaps {
    StaticCaps::new(CapSet::from_caps([Capability::NetAdmin]))
}

fn bind_caps() -> StaticCaps {
    StaticCaps::new(CapSet::from_caps([Capability::NetBindService]))
}

fn all_caps() -> StaticCaps {
    StaticCaps::new(CapSet::all_tracked())
}

#[test]
fn loop_sink_generator_need_no_caps() {
    let config = load_path(config_examples_dir().join("valid-minimal.json")).expect("minimal");
    let required = required_from_config(&config);
    assert!(required.caps().is_empty(), "{required:?}");

    let endpoints = load_str(
        r#"{
          "site_id": 100,
          "endpoints": [
            {"name": "loop0", "type": "loop"},
            {"name": "sink0", "type": "sink"},
            {"name": "gen0", "type": "generator"}
          ]
        }"#,
    )
    .expect("loop sink generator");
    assert!(required_from_config(&endpoints).caps().is_empty());

    let report = run_preflight(&endpoints, &empty_caps()).expect("preflight");
    assert!(report.ok);
    assert!(report.missing.is_empty());
}

#[test]
fn fauxtun_needs_no_caps() {
    let config = load_path(config_examples_dir().join("valid-fauxtun.json")).expect("fauxtun");
    let required = required_from_config(&config);
    assert!(required.caps().is_empty(), "{required:?}");
    let report = run_preflight(&config, &empty_caps()).expect("preflight");
    assert!(report.ok, "{report:?}");
}

#[test]
fn tun_without_precreated_needs_net_admin() {
    let config =
        load_path(config_examples_dir().join("valid-dual-stack.json")).expect("dual-stack");
    let required = required_from_config(&config);
    assert_eq!(required.caps(), vec![Capability::NetAdmin]);

    let missing = run_preflight(&config, &empty_caps()).expect("preflight");
    assert!(!missing.ok);
    assert!(missing.missing.contains(&Capability::NetAdmin));

    let held = run_preflight(&config, &admin_caps()).expect("preflight");
    assert!(held.ok);
}

#[test]
fn tap_without_precreated_needs_net_admin() {
    let config = load_str(
        r#"{
          "site_id": 100,
          "endpoints": [{
            "name": "tap0",
            "type": "tap",
            "addresses": ["10.77.2.1/24"]
          }]
        }"#,
    )
    .expect("tap");
    let report = run_preflight(&config, &empty_caps()).expect("preflight");
    assert!(!report.ok);
    assert!(report.missing.contains(&Capability::NetAdmin));
}

#[test]
fn precreated_tun_may_start_without_net_admin() {
    let config =
        load_path(config_examples_dir().join("valid-precreated-named-device.json")).expect("pre");
    let required = required_from_config(&config);
    assert!(required.caps().is_empty(), "{required:?}");
    assert_eq!(required.degraded_candidates.len(), 1);

    let report = run_preflight(&config, &empty_caps()).expect("preflight");
    assert!(report.ok);
    assert_eq!(report.degraded.len(), 1);
    assert_eq!(report.degraded[0].name, "octo0");

    let with_admin = run_preflight(&config, &admin_caps()).expect("preflight");
    assert!(with_admin.ok);
    assert!(with_admin.degraded.is_empty());
}

#[test]
fn precreated_tap_in_pin_example_needs_no_admin() {
    let config = load_path(config_examples_dir().join("valid-endpoints.json")).expect("endpoints");
    let report = run_preflight(&config, &empty_caps()).expect("preflight");
    assert!(report.ok, "{report:?}");
    assert!(report.required.is_empty());
    assert_eq!(report.degraded[0].name, "tap0");
}

#[test]
fn high_port_listeners_need_no_bind_service() {
    let config =
        load_path(config_examples_dir().join("valid-dual-stack.json")).expect("dual-stack");
    let required = required_from_config(&config);
    assert!(
        !required
            .requirements
            .iter()
            .any(|item| item.cap == Capability::NetBindService)
    );
}

#[test]
fn injected_bind_service_satisfies_privileged_listener() {
    let config = load_str(
        r#"{
          "site_id": 100,
          "api": {
            "listeners": [{"address": "127.0.0.1:443"}]
          }
        }"#,
    )
    .expect("privileged api");
    let missing = run_preflight(&config, &empty_caps()).expect("preflight");
    assert!(!missing.ok);
    let held = run_preflight(&config, &bind_caps()).expect("preflight");
    assert!(held.ok);
}

#[test]
fn metrics_record_required_effective_and_missing() {
    let config =
        load_path(config_examples_dir().join("valid-dual-stack.json")).expect("dual-stack");
    let report = run_preflight(&config, &empty_caps()).expect("preflight");
    let registry = Registry::from_pinned_catalog().expect("catalog");
    apply_metrics(&registry, &report).expect("metrics");

    let snap = registry.snapshot();
    let ok = snap
        .series
        .iter()
        .find(|sample| sample.name == NAME_OK)
        .expect("preflight_ok");
    assert_eq!(ok.value, 0.0);

    let missing = snap
        .series
        .iter()
        .find(|sample| sample.name == NAME_MISSING_CAPS)
        .expect("preflight_missing_caps");
    assert_eq!(missing.value, 1.0);

    let required_admin = snap.series.iter().find(|sample| {
        sample.name == NAME_REQUIRED_CAPS
            && sample.labels.get("cap").map(String::as_str) == Some("CAP_NET_ADMIN")
    });
    assert_eq!(required_admin.expect("required admin").value, 1.0);

    let effective_admin = snap.series.iter().find(|sample| {
        sample.name == NAME_EFFECTIVE_CAPS
            && sample.labels.get("cap").map(String::as_str) == Some("CAP_NET_ADMIN")
    });
    assert_eq!(effective_admin.expect("effective admin").value, 0.0);
}

#[test]
fn metrics_ok_when_caps_are_held() {
    let config =
        load_path(config_examples_dir().join("valid-dual-stack.json")).expect("dual-stack");
    let report = run_preflight(&config, &all_caps()).expect("preflight");
    let registry = Registry::from_pinned_catalog().expect("catalog");
    apply_metrics(&registry, &report).expect("metrics");
    let snap = registry.snapshot();
    let ok = snap
        .series
        .iter()
        .find(|sample| sample.name == NAME_OK)
        .expect("preflight_ok");
    assert_eq!(ok.value, 1.0);
}

#[test]
fn setcap_fix_lists_missing_caps() {
    let fix = setcap_fix(
        Path::new("/usr/bin/octorsvpn"),
        [Capability::NetAdmin, Capability::NetBindService],
    );
    assert_eq!(
        fix,
        "sudo setcap 'cap_net_admin,cap_net_bind_service+ep' /usr/bin/octorsvpn"
    );
}

#[test]
fn linux_capget_reads_effective_set() {
    LinuxCaps
        .effective_caps()
        .unwrap_or_else(|err| panic!("capget: {err}"));
}

#[test]
#[ignore = "requires real privileges (CAP_NET_ADMIN); skipped in unprivileged CI"]
fn privileged_tun_preflight_with_real_caps() {
    let caps = LinuxCaps.effective_caps().expect("capget");
    if !caps.contains(Capability::NetAdmin) {
        eprintln!("skip: process lacks CAP_NET_ADMIN");
        return;
    }
    let config =
        load_path(config_examples_dir().join("valid-dual-stack.json")).expect("dual-stack");
    let report = run_preflight(&config, &LinuxCaps).expect("preflight");
    assert!(report.ok, "{report:?}");
}
