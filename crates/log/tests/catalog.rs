// SPDX-License-Identifier: GPL-2.0-only

use octorsvpn_log::{
    Catalog, PROTOCOL_PIN_COMMIT, PROTOCOL_PIN_TAG, catalog_at_software_tag, check_append_only,
    check_protocol_pin, previous_software_tag,
};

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
];

#[test]
fn pin_matches_recorded_tag_and_commit() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(PROTOCOL_PIN_TAG, "v1.0.0-draft.2");
    assert_eq!(
        PROTOCOL_PIN_COMMIT,
        "7caf80aab26a87f0065397616cad6ebbd9621b39"
    );
}

#[test]
fn catalog_loads_every_pin_code() {
    let catalog = Catalog::load_pinned().unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(catalog.len(), 46);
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
    assert!(catalog.get("OVPN-E9999").is_none());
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
