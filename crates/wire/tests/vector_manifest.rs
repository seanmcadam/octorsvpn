// SPDX-License-Identifier: GPL-2.0-only

//! Pin-vector harness: select by claim, then decode, reject, and re-encode.

use std::path::Path;

use octorsvpn_wire::{
    CLAIMED_RELEASE, PROTOCOL_PIN_COMMIT, PROTOCOL_PIN_TAG, REQUIRED_VECTORS, check_protocol_pin,
    check_protocol_pin_at, run_decode_harness, run_harness,
};

#[test]
fn pin_matches_recorded_tag_and_commit() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(PROTOCOL_PIN_TAG, "v1.0.0-draft.7");
    assert_eq!(
        PROTOCOL_PIN_COMMIT,
        "5b68ed13bd8dc1c30c471e9d7b833d32f4911ddd"
    );
}

#[test]
fn pin_check_fails_when_submodule_is_absent() {
    let err = check_protocol_pin_at(Path::new("/no/such/octovpn-protocol")).unwrap_err();
    assert!(err.contains("missing"), "{err}");
}

#[test]
fn vector_manifest_selects_claimed_release() {
    let report = run_harness(CLAIMED_RELEASE).unwrap_or_else(|err| panic!("{err}"));
    eprintln!(
        "vector harness: claim {}, manifest {}, loaded {}, selected {}, skipped {}",
        report.claim, report.manifest_protocol, report.loaded, report.selected, report.skipped
    );
    assert_eq!(report.claim, "v1.0.0-draft.7");
    assert_eq!(report.manifest_protocol, "v1.0.0-draft.7");
    assert_eq!(report.selected, report.loaded);
    assert_eq!(report.skipped, 0);
    assert_eq!(report.selected, 36);
    for name in REQUIRED_VECTORS {
        assert!(
            report
                .selected_names
                .iter()
                .any(|selected| selected == name),
            "required vector {name} was not selected"
        );
    }
}

#[test]
fn claim_draft1_selects_original_vectors() {
    let report = run_harness("v1.0.0-draft.1").unwrap_or_else(|err| panic!("{err}"));
    eprintln!(
        "vector harness: claim {}, selected {}, skipped {}",
        report.claim, report.selected, report.skipped
    );
    assert_eq!(report.selected, 7);
    assert_eq!(report.skipped, 29);
}

#[test]
fn claim_draft5_skips_draft6_vectors() {
    let report = run_harness("v1.0.0-draft.5").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 7);
    assert_eq!(report.skipped, 29);
}

#[test]
fn claim_draft6_skips_draft7_vectors() {
    let report = run_harness("v1.0.0-draft.6").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 33);
    assert_eq!(report.skipped, 3);
}

#[test]
fn claim_stable_v1_selects_current_corpus() {
    let report = run_harness("v1.0.0").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 36);
}

#[test]
fn pin_vectors_decode_reject_and_round_trip() {
    let report = run_decode_harness(CLAIMED_RELEASE).unwrap_or_else(|err| panic!("{err}"));
    eprintln!(
        "decode harness: claim {}, decoded {}, rejected {}, skipped {}, passed {:?}",
        report.claim, report.decoded, report.rejected, report.skipped, report.passed
    );
    assert_eq!(report.decoded, 22);
    assert_eq!(report.rejected, 14);
    assert_eq!(report.skipped, 0);
    assert_eq!(report.passed.len(), 36);
    for name in REQUIRED_VECTORS {
        assert!(
            report.passed.iter().any(|passed| passed == name),
            "required vector {name} did not pass"
        );
    }
}

#[test]
fn family_independent_codec() {
    // Pure codec tests have no address family (`docs/TESTING.md`).
    let report = run_decode_harness(CLAIMED_RELEASE).unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.passed.len(), 36);
}
