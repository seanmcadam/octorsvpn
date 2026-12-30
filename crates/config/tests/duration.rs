// SPDX-License-Identifier: GPL-2.0-only

//! Duration strings from the pinned schema.

use std::time::Duration;

use octorsvpn_config::{load_str, parse_duration};

#[test]
fn every_unit_parses() {
    assert_eq!(parse_duration("k", "5ns").unwrap(), Duration::from_nanos(5));
    assert_eq!(
        parse_duration("k", "5us").unwrap(),
        Duration::from_micros(5)
    );
    assert_eq!(
        parse_duration("k", "5ms").unwrap(),
        Duration::from_millis(5)
    );
    assert_eq!(parse_duration("k", "5s").unwrap(), Duration::from_secs(5));
    assert_eq!(parse_duration("k", "2m").unwrap(), Duration::from_secs(120));
    assert_eq!(
        parse_duration("k", "1h").unwrap(),
        Duration::from_secs(3600)
    );
}

#[test]
fn missing_unit_unknown_unit_and_overflow_are_invalid() {
    let missing = parse_duration("api.history.window", "5").unwrap_err();
    assert_eq!(missing.code, "OVPN-E2001");
    assert!(missing.reason.contains("missing a unit"), "{missing}");
    assert_eq!(missing.key.as_deref(), Some("api.history.window"));

    let unknown = parse_duration("k", "5d").unwrap_err();
    assert!(unknown.reason.contains("missing a unit"), "{unknown}");

    let empty = parse_duration("k", "ms").unwrap_err();
    assert!(empty.reason.contains("missing a unit"), "{empty}");

    let overflow = parse_duration("k", "999999999999999999999h").unwrap_err();
    assert_eq!(overflow.code, "OVPN-E2001");
    assert!(overflow.reason.contains("out of range"), "{overflow}");

    let minutes = parse_duration("k", &format!("{}m", u64::MAX)).unwrap_err();
    assert_eq!(minutes.code, "OVPN-E2001");
    let hours = parse_duration("k", &format!("{}h", u64::MAX)).unwrap_err();
    assert_eq!(hours.code, "OVPN-E2001");
    assert!(minutes.reason.contains("out of range"), "{minutes}");
}

#[test]
fn history_window_uses_duration_parser() {
    let config = load_str(r#"{"site_id":100,"api":{"history":{"window":"2m"}}}"#).expect("window");
    assert_eq!(config.api.history.window, Some(Duration::from_secs(120)));

    let err = load_str(r#"{"site_id":100,"api":{"history":{"window":"2d"}}}"#).unwrap_err();
    assert!(err.code.starts_with("OVPN-E200"), "{err}");
}
