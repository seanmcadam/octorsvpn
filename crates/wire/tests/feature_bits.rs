// SPDX-License-Identifier: GPL-2.0-only

//! Pin `registry/feature-bits.json`: `introduced_in` is a release label,
//! `planned_for` is plain SemVer and MAY exceed the manifest protocol.

use std::fs;

use octorsvpn_wire::semver::compare_labels;
use octorsvpn_wire::{
    PROTOCOL_PIN_TAG, check_protocol_pin, check_release_label, parse_planned_for, protocol_root,
    protocol_tags,
};
use serde::Deserialize;
use std::cmp::Ordering;

#[derive(Debug, Deserialize)]
struct FeatureBitsFile {
    protocol: String,
    entries: Vec<FeatureBit>,
}

#[derive(Debug, Deserialize)]
struct FeatureBit {
    code: u8,
    name: String,
    introduced_in: String,
    planned_for: String,
}

#[test]
fn feature_bits_parse_planned_for_apart_from_release_labels() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    let path = protocol_root().join("registry/feature-bits.json");
    let file: FeatureBitsFile = serde_json::from_str(
        &fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display())),
    )
    .unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(file.protocol, PROTOCOL_PIN_TAG);

    let tags = protocol_tags(&protocol_root()).unwrap_or_else(|err| panic!("{err}"));
    check_release_label(
        "feature-bits protocol",
        &file.protocol,
        Some(PROTOCOL_PIN_TAG),
        Some(&tags),
    )
    .unwrap_or_else(|err| panic!("{err}"));

    assert!(!file.entries.is_empty());
    let mut saw_future_plan = false;
    for entry in &file.entries {
        check_release_label(
            &format!("{} introduced_in", entry.name),
            &entry.introduced_in,
            Some(&file.protocol),
            Some(&tags),
        )
        .unwrap_or_else(|err| panic!("{err}"));
        parse_planned_for(&entry.planned_for, &entry.introduced_in)
            .unwrap_or_else(|err| panic!("{} planned_for: {err}", entry.name));
        // `planned_for` is not a release label and is not bound by the
        // manifest `<=` rule. A later MINOR such as `v1.1.0` is valid.
        if compare_labels(&entry.planned_for, &file.protocol).unwrap_or_else(|err| panic!("{err}"))
            == Ordering::Greater
        {
            saw_future_plan = true;
        }
        assert!(entry.code >= 8, "{} is not an optional bit", entry.name);
    }
    assert!(
        saw_future_plan,
        "expected at least one planned_for beyond the manifest protocol"
    );

    let bare = check_release_label(
        "feature-bits introduced_in",
        "v1.0.0-draft",
        Some(PROTOCOL_PIN_TAG),
        Some(&tags),
    )
    .unwrap_err();
    assert!(bare.contains("bare pre-release"), "{bare}");

    let planned_as_label = parse_planned_for("v1.1.0-draft", "v1.0.0-draft.1").unwrap_err();
    assert!(
        planned_as_label.contains("no pre-release"),
        "{planned_as_label}"
    );
}
