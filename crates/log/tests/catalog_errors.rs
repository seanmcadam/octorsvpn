// SPDX-License-Identifier: GPL-2.0-only

//! Message catalog load errors and helpers.

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use octorsvpn_log::{Catalog, CatalogSeverity, check_append_only};

fn temp_file(body: &str) -> std::path::PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("octorsvpn-log-catalog-{stamp}"));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("messages.json");
    fs::write(&path, body).unwrap();
    path
}

#[test]
fn catalog_helpers_and_severity_labels() {
    let catalog = Catalog::load_pinned().unwrap_or_else(|err| panic!("{err}"));
    assert!(!catalog.is_empty());
    assert_eq!(catalog.entries().count(), catalog.len());
    assert_eq!(CatalogSeverity::Error.as_str(), "error");
    assert_eq!(CatalogSeverity::Warning.as_str(), "warning");
    assert_eq!(CatalogSeverity::Notice.as_str(), "notice");
    check_append_only(&catalog, &catalog).unwrap();
}

#[test]
fn load_from_rejects_missing_invalid_protocol_and_append_only() {
    let missing = Catalog::load_from(std::path::Path::new("/no/such/messages.json")).unwrap_err();
    assert!(missing.contains("read message catalog"), "{missing}");

    let bad = temp_file("not json");
    let err = Catalog::load_from(&bad).unwrap_err();
    assert!(err.contains("parse message catalog"), "{err}");

    let wrong = temp_file(
        r#"{
          "protocol": "v0.0.0",
          "append_only": true,
          "error_codes_mapping": { "codes": [] },
          "entries": []
        }"#,
    );
    let err = Catalog::load_from(&wrong).unwrap_err();
    assert!(err.contains("pin is"), "{err}");

    let not_append = temp_file(
        r#"{
          "protocol": "v1.0.0-draft.25",
          "append_only": false,
          "error_codes_mapping": { "codes": [] },
          "entries": []
        }"#,
    );
    let err = Catalog::load_from(&not_append).unwrap_err();
    assert!(err.contains("append_only"), "{err}");
}

#[test]
fn load_from_rejects_empty_name_unknown_severity_duplicates_and_empty() {
    let empty_name = temp_file(
        r#"{
          "protocol": "v1.0.0-draft.25",
          "append_only": true,
          "error_codes_mapping": { "codes": [] },
          "entries": [{
            "code": "OVPN-N1001",
            "name": "",
            "severity": "notice",
            "subsystem": "core",
            "message": "daemon ready",
            "context": [],
            "introduced_in": "v1.0.0-draft.1",
            "deprecated_in": "",
            "description": "x"
          }]
        }"#,
    );
    let err = Catalog::load_from(&empty_name).unwrap_err();
    assert!(err.contains("empty name"), "{err}");

    let severity = temp_file(
        r#"{
          "protocol": "v1.0.0-draft.25",
          "append_only": true,
          "error_codes_mapping": { "codes": [] },
          "entries": [{
            "code": "OVPN-N1001",
            "name": "daemon-ready",
            "severity": "debug",
            "subsystem": "core",
            "message": "daemon ready",
            "context": [],
            "introduced_in": "v1.0.0-draft.1",
            "deprecated_in": "",
            "description": "x"
          }]
        }"#,
    );
    let err = Catalog::load_from(&severity).unwrap_err();
    assert!(err.contains("unknown catalog severity"), "{err}");

    let dup_name = temp_file(
        r#"{
          "protocol": "v1.0.0-draft.25",
          "append_only": true,
          "error_codes_mapping": { "codes": [] },
          "entries": [
            {
              "code": "OVPN-N1001",
              "name": "daemon-ready",
              "severity": "notice",
              "subsystem": "core",
              "message": "daemon ready",
              "context": [],
              "introduced_in": "v1.0.0-draft.1",
              "deprecated_in": "",
              "description": "x"
            },
            {
              "code": "OVPN-N1002",
              "name": "daemon-ready",
              "severity": "notice",
              "subsystem": "core",
              "message": "other",
              "context": [],
              "introduced_in": "v1.0.0-draft.1",
              "deprecated_in": "",
              "description": "x"
            }
          ]
        }"#,
    );
    let err = Catalog::load_from(&dup_name).unwrap_err();
    assert!(err.contains("duplicate catalog name"), "{err}");

    let empty = temp_file(
        r#"{
          "protocol": "v1.0.0-draft.25",
          "append_only": true,
          "error_codes_mapping": { "codes": [] },
          "entries": []
        }"#,
    );
    let err = Catalog::load_from(&empty).unwrap_err();
    assert!(err.contains("empty"), "{err}");
}

#[test]
fn append_only_detects_removed_or_renamed_codes() {
    let current = Catalog::load_pinned().unwrap();
    let previous = Catalog::load_from(&temp_file(
        r#"{
          "protocol": "v1.0.0-draft.25",
          "append_only": true,
          "error_codes_mapping": { "codes": [] },
          "entries": [{
            "code": "OVPN-N1999",
            "name": "gone",
            "severity": "notice",
            "subsystem": "core",
            "message": "gone",
            "context": [],
            "introduced_in": "v1.0.0-draft.1",
            "deprecated_in": "",
            "description": "x"
          }]
        }"#,
    ))
    .unwrap();
    let err = check_append_only(&previous, &current).unwrap_err();
    assert!(err.contains("was removed"), "{err}");
}
