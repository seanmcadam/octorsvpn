// SPDX-License-Identifier: GPL-2.0-only

//! Daemon preflight seam: injected capability reports and read errors.

use octorsvpn::daemon::{LivePreflight, Preflight, enforce_preflight};
use octorsvpn_config::load_str;
use octorsvpn_log::{Catalog, Format, Level, LoggerBuilder};
use octorsvpn_metrics::Registry;
use octorsvpn_priv::{CapSet, Capability, PreflightReport, StaticCaps, run_preflight};

struct FakePreflight {
    result: Result<PreflightReport, String>,
}

impl Preflight for FakePreflight {
    fn run(&self, _config: &octorsvpn_config::Config) -> Result<PreflightReport, String> {
        self.result.clone()
    }
}

fn logger() -> octorsvpn_log::Logger {
    LoggerBuilder::new(Catalog::load_pinned().expect("catalog"), "v0.16.0-dev")
        .format(Format::Json)
        .level(Level::Debug)
        .buffer_sink()
        .build()
        .expect("logger")
}

fn registry() -> Registry {
    Registry::from_pinned_catalog().expect("registry")
}

fn tun_config() -> octorsvpn_config::Config {
    load_str(
        r#"{
          "site_id": 100,
          "endpoints": [{"name": "octo0", "type": "tun"}]
        }"#,
    )
    .expect("tun")
}

fn loop_config() -> octorsvpn_config::Config {
    load_str(
        r#"{
          "site_id": 100,
          "endpoints": [{"name": "loop0", "type": "loop"}]
        }"#,
    )
    .expect("loop")
}

fn precreated_config() -> octorsvpn_config::Config {
    load_str(
        r#"{
          "site_id": 100,
          "endpoints": [{"name": "octo0", "type": "tun", "device": "octo0", "precreated": true}]
        }"#,
    )
    .expect("precreated")
}

#[test]
fn injected_cap_read_error_aborts_startup() {
    let logger = logger();
    let registry = registry();
    let fake = FakePreflight {
        result: Err("capget failed: injected".to_string()),
    };
    let err = enforce_preflight(&logger, &registry, &tun_config(), &fake).unwrap_err();
    assert!(err.contains("capget failed"), "{err}");
    assert!(err.contains("injected"), "{err}");
}

#[test]
fn injected_missing_tun_admin_aborts_with_setcap_fix() {
    let logger = logger();
    let registry = registry();
    let report = run_preflight(&tun_config(), &StaticCaps::new(CapSet::empty())).expect("report");
    assert!(!report.ok);
    let fake = FakePreflight { result: Ok(report) };
    let err = enforce_preflight(&logger, &registry, &tun_config(), &fake).unwrap_err();
    assert!(err.contains("capability preflight failed"), "{err}");
    assert!(err.contains("CAP_NET_ADMIN"), "{err}");
    assert!(err.contains("setcap"), "{err}");
    let text = String::from_utf8(logger.captured()).expect("utf-8");
    assert!(text.contains("OVPN-E6001"), "{text}");
    assert!(text.contains("OVPN-E6002"), "{text}");
}

#[test]
fn injected_held_admin_lets_tun_preflight_pass() {
    let logger = logger();
    let registry = registry();
    let report = run_preflight(
        &tun_config(),
        &StaticCaps::new(CapSet::from_caps([Capability::NetAdmin])),
    )
    .expect("report");
    assert!(report.ok);
    let fake = FakePreflight { result: Ok(report) };
    enforce_preflight(&logger, &registry, &tun_config(), &fake).expect("held admin");
}

#[test]
fn injected_precreated_tun_logs_degraded_warning() {
    let logger = logger();
    let registry = registry();
    let report =
        run_preflight(&precreated_config(), &StaticCaps::new(CapSet::empty())).expect("report");
    assert!(report.ok);
    assert_eq!(report.degraded[0].name, "octo0");
    let fake = FakePreflight { result: Ok(report) };
    enforce_preflight(&logger, &registry, &precreated_config(), &fake).expect("degraded ok");
    let text = String::from_utf8(logger.captured()).expect("utf-8");
    assert!(text.contains("OVPN-W6003"), "{text}");
    assert!(text.contains("octo0"), "{text}");
}

#[test]
fn live_preflight_accepts_loop_config() {
    let logger = logger();
    let registry = registry();
    enforce_preflight(&logger, &registry, &loop_config(), &LivePreflight).expect("live loop");
}

#[test]
fn missing_requirement_without_subject_uses_dash() {
    let logger = logger();
    let registry = registry();
    let mut report =
        run_preflight(&tun_config(), &StaticCaps::new(CapSet::empty())).expect("report");
    report.requirements.clear();
    let fake = FakePreflight { result: Ok(report) };
    let err = enforce_preflight(&logger, &registry, &tun_config(), &fake).unwrap_err();
    assert!(err.contains("CAP_NET_ADMIN"), "{err}");
    let text = String::from_utf8(logger.captured()).expect("utf-8");
    assert!(text.contains("OVPN-E6001"), "{text}");
}
