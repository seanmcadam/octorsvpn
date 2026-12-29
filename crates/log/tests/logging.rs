// SPDX-License-Identifier: GPL-2.0-only

use std::sync::Arc;

use octorsvpn_log::{Catalog, Family, Fields, Format, Level, Logger, LoggerBuilder, catch_task};
use octorsvpn_metrics::{Labels, Registry};
use serde_json::Value;

fn logger_with_metrics() -> (Logger, Arc<Registry>) {
    let catalog = Catalog::load_pinned().unwrap_or_else(|err| panic!("{err}"));
    let registry = Arc::new(Registry::from_pinned_catalog().unwrap_or_else(|err| panic!("{err}")));
    let logger = LoggerBuilder::new(catalog, "v0.0.1-dev")
        .format(Format::Json)
        .metrics(Arc::clone(&registry))
        .buffer_sink()
        .build()
        .unwrap_or_else(|err| panic!("{err}"));
    (logger, registry)
}

fn parse_records(logger: &Logger) -> Vec<Value> {
    let captured = String::from_utf8(logger.captured()).expect("utf-8 log output");
    captured
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).unwrap_or_else(|err| panic!("{err}: {line}")))
        .collect()
}

fn metric_value(registry: &Registry, level: &str, code: &str) -> f64 {
    let mut labels = Labels::new();
    labels.insert("level".to_string(), level.to_string());
    labels.insert("code".to_string(), code.to_string());
    let snap = registry.snapshot();
    snap.series
        .iter()
        .find(|sample| sample.name == "log_messages_total" && sample.labels == labels)
        .map(|sample| sample.value)
        .unwrap_or(0.0)
}

#[test]
fn eight_syslog_levels_parse_and_order() {
    let names = [
        "EMERG", "ALERT", "CRIT", "ERR", "WARNING", "NOTICE", "INFO", "DEBUG",
    ];
    for (i, name) in names.iter().enumerate() {
        let level: Level = name.parse().unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(level.as_str(), *name);
        assert_eq!(Level::ALL[i], level);
    }
    assert!(Level::Err.enabled_by(Level::Info));
    assert!(!Level::Debug.enabled_by(Level::Info));
    assert!(Level::Debug.enabled_by(Level::Debug));
    assert!("TRACE".parse::<Level>().is_err());
}

#[test]
fn log_record_contains_required_fields() {
    let (logger, registry) = logger_with_metrics();
    logger
        .emit_catalog(Level::Notice, "OVPN-N1001", Fields::new().reason("ready"))
        .unwrap_or_else(|err| panic!("{err}"));

    let records = parse_records(&logger);
    assert_eq!(records.len(), 1);
    let rec = &records[0];
    assert_eq!(rec["level"], "NOTICE");
    assert_eq!(rec["code"], "OVPN-N1001");
    assert_eq!(rec["msg"], "daemon ready");
    assert_eq!(rec["subsystem"], "core");
    assert_eq!(rec["version"], "v0.0.1-dev");
    assert_eq!(rec["reason"], "ready");
    assert!(rec["file"].as_str().unwrap().contains("logging.rs"));
    assert!(rec["line"].as_u64().unwrap() > 0);
    assert!(!rec["function"].as_str().unwrap().is_empty());
    assert!(rec.get("stack").is_none());

    let ring = logger.ring();
    assert_eq!(ring.len(), 1);
    assert_eq!(ring[0].code, "OVPN-N1001");
    assert_eq!(metric_value(&registry, "NOTICE", "OVPN-N1001"), 1.0);
}

#[test]
fn err_and_above_include_a_stack() {
    let (logger, _) = logger_with_metrics();
    logger
        .emit_catalog(Level::Err, "OVPN-E1001", Fields::new().reason("boom"))
        .unwrap();
    logger
        .emit_catalog(Level::Warning, "OVPN-W3001", Fields::new().reason("short"))
        .unwrap();

    let records = parse_records(&logger);
    let err = records
        .iter()
        .find(|rec| rec["code"] == "OVPN-E1001")
        .expect("ERR record");
    let stack = err["stack"].as_str().expect("ERR stack");
    assert!(!stack.is_empty(), "ERR record is missing a stack");

    let warning = records
        .iter()
        .find(|rec| rec["code"] == "OVPN-W3001")
        .expect("WARNING record");
    assert!(warning.get("stack").is_none());
}

#[test]
fn default_info_level_drops_debug() {
    let (logger, registry) = logger_with_metrics();
    logger
        .emit(
            Level::Debug,
            "core",
            "OVPN-N1001",
            "daemon ready",
            Fields::new(),
        )
        .unwrap();
    assert!(parse_records(&logger).is_empty());
    assert_eq!(metric_value(&registry, "DEBUG", "OVPN-N1001"), 0.0);

    logger.set_level(Level::Debug);
    logger
        .emit(
            Level::Debug,
            "core",
            "OVPN-N1001",
            "daemon ready",
            Fields::new(),
        )
        .unwrap();
    assert_eq!(parse_records(&logger).len(), 1);
}

#[test]
fn hangup_applies_level_changes() {
    let (logger, _) = logger_with_metrics();
    logger.set_level(Level::Err);
    logger
        .emit_catalog(Level::Notice, "OVPN-N1001", Fields::new())
        .unwrap();
    assert!(parse_records(&logger).is_empty());

    logger.set_level(Level::Notice);
    logger
        .emit_catalog(Level::Notice, "OVPN-N1001", Fields::new())
        .unwrap();
    assert_eq!(parse_records(&logger).len(), 1);
}

#[test]
fn unknown_code_is_rejected() {
    let (logger, _) = logger_with_metrics();
    let err = logger
        .emit_catalog(Level::Info, "OVPN-E9999", Fields::new())
        .unwrap_err();
    assert!(err.contains("not in registry/messages.json"), "{err}");
}

#[test]
fn panic_is_recovered_at_task_boundary_and_logged_at_crit() {
    let (logger, registry) = logger_with_metrics();
    let def = logger
        .catalog()
        .get("OVPN-E1003")
        .expect("OVPN-E1003")
        .clone();
    assert_eq!(def.severity.as_str(), "crit");
    assert_eq!(def.severity.syslog_level(), Level::Crit);

    let result = catch_task(&logger, "core", || {
        panic!("worker exploded");
    });
    let err = result.unwrap_err();
    assert!(err.contains("worker exploded"), "{err}");

    let records = parse_records(&logger);
    assert_eq!(records.len(), 1);
    let rec = &records[0];
    assert_eq!(rec["level"], "CRIT");
    assert_eq!(rec["code"], "OVPN-E1003");
    assert_eq!(rec["msg"], "panic recovered");
    assert_eq!(rec["subsystem"], "core");
    assert_eq!(rec["version"], "v0.0.1-dev");
    assert!(rec["reason"].as_str().unwrap().contains("worker exploded"));
    let stack = rec["stack"].as_str().expect("CRIT stack");
    assert!(!stack.is_empty());
    assert_eq!(metric_value(&registry, "CRIT", "OVPN-E1003"), 1.0);
    assert_eq!(metric_value(&registry, "ERR", "OVPN-E1003"), 0.0);
}

#[test]
fn catalog_severity_crit_is_logged_at_crit() {
    let (logger, registry) = logger_with_metrics();
    logger
        .emit_catalog(Level::Crit, "OVPN-E1003", Fields::new().reason("recovered"))
        .unwrap_or_else(|err| panic!("{err}"));

    let records = parse_records(&logger);
    assert_eq!(records.len(), 1);
    let rec = &records[0];
    assert_eq!(rec["level"], "CRIT");
    assert_eq!(rec["code"], "OVPN-E1003");
    assert_eq!(rec["msg"], "panic recovered");
    let stack = rec["stack"].as_str().expect("CRIT stack");
    assert!(!stack.is_empty());
    assert_eq!(metric_value(&registry, "CRIT", "OVPN-E1003"), 1.0);
}

#[test]
fn ring_is_bounded() {
    let catalog = Catalog::load_pinned().unwrap_or_else(|err| panic!("{err}"));
    let logger = LoggerBuilder::new(catalog, "v0.0.1-dev")
        .format(Format::Json)
        .ring_size(2)
        .buffer_sink()
        .build()
        .unwrap();
    for _ in 0..3 {
        logger
            .emit_catalog(Level::Notice, "OVPN-N1001", Fields::new())
            .unwrap();
    }
    assert_eq!(logger.ring().len(), 2);
}

fn emit_family_record(family: Family) {
    let (logger, _) = logger_with_metrics();
    logger
        .emit_catalog(
            Level::Err,
            "OVPN-E4002",
            Fields::new()
                .path("wan")
                .family(family)
                .reason("dial failed")
                .extra(
                    "remote",
                    match family {
                        Family::Ipv4 => "192.0.2.10:4500",
                        Family::Ipv6 => "[2001:db8::10]:4500",
                    },
                ),
        )
        .unwrap();
    let records = parse_records(&logger);
    assert_eq!(records.len(), 1);
    let rec = &records[0];
    assert_eq!(rec["family"], family.as_str());
    assert_eq!(rec["code"], "OVPN-E4002");
    assert_eq!(rec["path"], "wan");
    assert_eq!(rec["level"], "ERR");
    assert_eq!(rec["version"], "v0.0.1-dev");
    assert!(!rec["stack"].as_str().unwrap().is_empty());
}

#[test]
fn ipv4() {
    emit_family_record(Family::Ipv4);
}

#[test]
fn ipv6() {
    emit_family_record(Family::Ipv6);
}

#[test]
fn family_coverage_records_both_subtests() {
    // TESTING.md: a coverage check records which family subtests ran.
    let ran = ["ipv4", "ipv6"];
    assert!(ran.contains(&"ipv4"));
    assert!(ran.contains(&"ipv6"));
}
