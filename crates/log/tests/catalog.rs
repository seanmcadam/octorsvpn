// SPDX-License-Identifier: GPL-2.0-only

use octorsvpn_log::{
    Catalog, CatalogSeverity, Level, PROTOCOL_PIN_COMMIT, PROTOCOL_PIN_TAG,
    catalog_at_software_tag, check_append_only, check_protocol_pin, previous_software_tag,
    protocol_root,
};
use octorsvpn_wire::{check_release_label, protocol_tags};

const WIRE_CODES: &[(&str, &str)] = &[
    ("OVPN-E7001", "incompatible-peer-version"),
    ("OVPN-E7002", "unknown-required-feature-bit"),
    ("OVPN-E7003", "wire-version-unsupported"),
    ("OVPN-E7004", "hello-timeout"),
    ("OVPN-W3001", "malformed-frame-dropped"),
    ("OVPN-W3002", "unknown-frame-type-dropped"),
    ("OVPN-W3003", "data-received-before-hello"),
    ("OVPN-E3004", "unknown-critical-extension"),
    ("OVPN-E7005", "known-bad-build"),
    ("OVPN-E7006", "incompatible-protocol-release"),
    ("OVPN-E7007", "verdict-unadvertised-feature"),
    ("OVPN-W3005", "unsupported-auth-ext-scheme"),
    ("OVPN-E7008", "site-id-loop"),
];

#[test]
fn pin_matches_recorded_tag_and_commit() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(PROTOCOL_PIN_TAG, "v1.0.0-draft.25");
    assert_eq!(
        PROTOCOL_PIN_COMMIT,
        "929813d5052e095f20992f889aae2457574abd06"
    );
}

#[test]
fn catalog_loads_every_pin_code() {
    let catalog = Catalog::load_pinned().unwrap_or_else(|err| panic!("{err}"));
    let tags = protocol_tags(&protocol_root()).unwrap_or_else(|err| panic!("{err}"));
    for def in catalog.entries() {
        check_release_label(
            &format!("{} introduced_in", def.code),
            &def.introduced_in,
            Some(PROTOCOL_PIN_TAG),
            Some(&tags),
        )
        .unwrap_or_else(|err| panic!("{err}"));
        if !def.deprecated_in.is_empty() {
            check_release_label(
                &format!("{} deprecated_in", def.code),
                &def.deprecated_in,
                Some(PROTOCOL_PIN_TAG),
                Some(&tags),
            )
            .unwrap_or_else(|err| panic!("{err}"));
        }
    }
    assert_eq!(catalog.len(), 63);
    for code in catalog.codes() {
        assert!(
            code.starts_with("OVPN-"),
            "catalog code {code} is missing the OVPN- prefix"
        );
        let def = catalog.get(code).expect("code exists");
        assert_eq!(def.code, code);
        assert!(!def.name.is_empty());
        assert!(!def.message.is_empty());
        assert!(!def.subsystem.is_empty());
    }
    assert!(catalog.get("OVPN-N1001").is_some());
    assert!(catalog.get("OVPN-E1003").is_some());
    assert!(catalog.get("OVPN-E2006").is_some());
    assert!(catalog.get("OVPN-E2007").is_some());
    assert!(catalog.get("OVPN-E2008").is_some());
    assert!(catalog.get("OVPN-E2009").is_some());
    assert!(catalog.get("OVPN-E2010").is_some());
    assert!(catalog.get("OVPN-E2011").is_some());
    assert_eq!(
        catalog.get("OVPN-E2011").expect("OVPN-E2011").introduced_in,
        "v1.0.0-draft.9"
    );
    assert_eq!(
        catalog.get("OVPN-E2011").expect("OVPN-E2011").name,
        "local-site-id-conflict"
    );
    assert!(catalog.get("OVPN-E2012").is_some());
    assert_eq!(
        catalog.get("OVPN-E2012").expect("OVPN-E2012").introduced_in,
        "v1.0.0-draft.10"
    );
    assert_eq!(
        catalog.get("OVPN-E2012").expect("OVPN-E2012").name,
        "state-dir-required"
    );
    assert!(catalog.get("OVPN-E2013").is_some());
    assert_eq!(
        catalog.get("OVPN-E2013").expect("OVPN-E2013").introduced_in,
        "v1.0.0-draft.11"
    );
    assert_eq!(
        catalog.get("OVPN-E2013").expect("OVPN-E2013").name,
        "faux-script-order"
    );
    assert!(catalog.get("OVPN-W9004").is_some());
    assert_eq!(
        catalog.get("OVPN-W9004").expect("OVPN-W9004").name,
        "fauxtun-invalid-frame"
    );
    assert!(catalog.get("OVPN-W9005").is_some());
    assert_eq!(
        catalog.get("OVPN-W9005").expect("OVPN-W9005").name,
        "fauxtap-invalid-frame"
    );
    assert!(catalog.get("OVPN-W5006").is_some());
    assert_eq!(
        catalog.get("OVPN-W5006").expect("OVPN-W5006").introduced_in,
        "v1.0.0-draft.19"
    );
    assert_eq!(
        catalog.get("OVPN-W5006").expect("OVPN-W5006").name,
        "site-state-change"
    );
    assert!(catalog.get("OVPN-N5007").is_some());
    assert_eq!(
        catalog.get("OVPN-N5007").expect("OVPN-N5007").introduced_in,
        "v1.0.0-draft.21"
    );
    assert_eq!(
        catalog.get("OVPN-N5007").expect("OVPN-N5007").name,
        "path-mtu-changed"
    );
    assert!(catalog.get("OVPN-W5008").is_some());
    assert_eq!(
        catalog.get("OVPN-W5008").expect("OVPN-W5008").introduced_in,
        "v1.0.0-draft.21"
    );
    assert_eq!(
        catalog.get("OVPN-W5008").expect("OVPN-W5008").name,
        "path-mtu-probe-failed"
    );
    assert!(catalog.get("OVPN-W4003").is_some());
    assert_eq!(
        catalog.get("OVPN-W4003").expect("OVPN-W4003").name,
        "tcp-fallback"
    );
    assert!(catalog.get("OVPN-E4005").is_some());
    assert_eq!(
        catalog.get("OVPN-E4005").expect("OVPN-E4005").introduced_in,
        "v1.0.0-draft.24"
    );
    assert_eq!(
        catalog.get("OVPN-E4005").expect("OVPN-E4005").name,
        "tcp-frame-invalid"
    );
    assert!(catalog.get("OVPN-N4006").is_some());
    assert_eq!(
        catalog.get("OVPN-N4006").expect("OVPN-N4006").introduced_in,
        "v1.0.0-draft.24"
    );
    assert_eq!(
        catalog.get("OVPN-N4006").expect("OVPN-N4006").name,
        "udp-return"
    );
    assert!(catalog.get("OVPN-W3005").is_some());
    assert!(catalog.get("OVPN-E7008").is_some());
    assert_eq!(
        catalog.get("OVPN-E7008").expect("OVPN-E7008").introduced_in,
        "v1.0.0-draft.8"
    );
    // Historical four-digit collisions published through draft.7 stay.
    assert!(catalog.get("OVPN-E4001").is_some());
    assert!(catalog.get("OVPN-W4001").is_some());
    assert!(catalog.get("OVPN-E8002").is_some());
    assert!(catalog.get("OVPN-W8002").is_some());
    assert!(catalog.get("OVPN-E9999").is_none());
}

#[test]
fn panic_catalog_severity_is_crit_and_maps_to_syslog_crit() {
    let catalog = Catalog::load_pinned().unwrap_or_else(|err| panic!("{err}"));
    let def = catalog.get("OVPN-E1003").expect("OVPN-E1003");
    assert_eq!(def.severity, CatalogSeverity::Crit);
    assert_eq!(def.severity.as_str(), "crit");
    assert_eq!(def.severity.syslog_level(), Level::Crit);
    assert_eq!(
        catalog
            .get("OVPN-E1001")
            .expect("OVPN-E1001")
            .severity
            .syslog_level(),
        Level::Err
    );
    assert_eq!(
        catalog
            .get("OVPN-W3001")
            .expect("OVPN-W3001")
            .severity
            .syslog_level(),
        Level::Warning
    );
    assert_eq!(
        catalog
            .get("OVPN-N1001")
            .expect("OVPN-N1001")
            .severity
            .syslog_level(),
        Level::Notice
    );
}

#[test]
fn catalog_rejects_bare_prerelease_introduced_in() {
    let dir = std::env::temp_dir().join("octorsvpn-catalog-bare-label");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("messages.json");
    std::fs::write(
        &path,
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
      "introduced_in": "v1.0.0-draft",
      "deprecated_in": "",
      "description": "bare label"
    }
  ]
}
"#,
    )
    .unwrap();
    let err = Catalog::load_from(&path).unwrap_err();
    assert!(
        err.contains("bare pre-release"),
        "expected bare pre-release rejection, got {err}"
    );
}

#[test]
fn wire_codes_keep_the_same_code_and_name() {
    let catalog = Catalog::load_pinned().unwrap_or_else(|err| panic!("{err}"));
    for (code, name) in WIRE_CODES {
        let def = catalog
            .get(code)
            .unwrap_or_else(|| panic!("missing wire code {code}"));
        assert_eq!(def.name, *name, "{code}");
    }
}

#[test]
fn catalog_is_append_only_against_the_previous_software_tag() {
    let current = Catalog::load_pinned().unwrap_or_else(|err| panic!("{err}"));
    let previous = previous_software_tag().unwrap_or_else(|err| panic!("{err}"));
    let Some(tag) = previous else {
        eprintln!("immutability: no previous software tag exists yet; skip append-only comparison");
        return;
    };
    match catalog_at_software_tag(&tag).unwrap_or_else(|err| panic!("{err}")) {
        Some(previous_catalog) => {
            check_append_only(&previous_catalog, &current).unwrap_or_else(|err| panic!("{err}"));
        }
        None => {
            eprintln!(
                "immutability: software tag {tag} has no protocol messages.json gitlink; skip"
            );
        }
    }
}
