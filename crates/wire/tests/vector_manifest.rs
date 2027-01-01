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
    assert_eq!(PROTOCOL_PIN_TAG, "v1.0.0-draft.25");
    assert_eq!(
        PROTOCOL_PIN_COMMIT,
        "929813d5052e095f20992f889aae2457574abd06"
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
    assert_eq!(report.claim, "v1.0.0-draft.25");
    assert_eq!(report.manifest_protocol, "v1.0.0-draft.25");
    assert_eq!(report.selected, report.loaded);
    assert_eq!(report.skipped, 0);
    assert_eq!(report.selected, 45);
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
    assert_eq!(report.selected, 4);
    assert_eq!(report.skipped, 41);
}

#[test]
fn claim_draft5_skips_later_vectors() {
    let report = run_harness("v1.0.0-draft.5").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 4);
    assert_eq!(report.skipped, 41);
}

#[test]
fn claim_draft6_skips_draft7_and_draft8_vectors() {
    let report = run_harness("v1.0.0-draft.6").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 20);
    assert_eq!(report.skipped, 25);
}

#[test]
fn claim_draft7_skips_draft8_vectors() {
    let report = run_harness("v1.0.0-draft.7").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 23);
    assert_eq!(report.skipped, 22);
}

#[test]
fn claim_draft8_skips_later_vectors() {
    let report = run_harness("v1.0.0-draft.8").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 42);
    assert_eq!(report.skipped, 3);
}

#[test]
fn claim_draft9_skips_later_vectors() {
    let report = run_harness("v1.0.0-draft.9").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 42);
    assert_eq!(report.skipped, 3);
}

#[test]
fn claim_draft10_skips_draft11_vectors() {
    let report = run_harness("v1.0.0-draft.10").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 43);
    assert_eq!(report.skipped, 2);
}

#[test]
fn claim_draft11_selects_current_corpus() {
    let report = run_harness("v1.0.0-draft.11").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 45);
    assert_eq!(report.skipped, 0);
}

#[test]
fn claim_draft12_selects_current_corpus() {
    let report = run_harness("v1.0.0-draft.12").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 45);
    assert_eq!(report.skipped, 0);
}

#[test]
fn claim_draft13_selects_current_corpus() {
    let report = run_harness("v1.0.0-draft.13").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 45);
    assert_eq!(report.skipped, 0);
}

#[test]
fn claim_draft14_selects_current_corpus() {
    let report = run_harness("v1.0.0-draft.14").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 45);
    assert_eq!(report.skipped, 0);
}

#[test]
fn claim_draft15_selects_current_corpus() {
    let report = run_harness("v1.0.0-draft.15").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 45);
    assert_eq!(report.skipped, 0);
}

#[test]
fn claim_draft16_selects_current_corpus() {
    let report = run_harness("v1.0.0-draft.16").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 45);
    assert_eq!(report.skipped, 0);
}

#[test]
fn claim_draft17_selects_current_corpus() {
    let report = run_harness("v1.0.0-draft.17").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 45);
    assert_eq!(report.skipped, 0);
}

#[test]
fn claim_draft18_selects_current_corpus() {
    let report = run_harness("v1.0.0-draft.18").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 45);
    assert_eq!(report.skipped, 0);
}

#[test]
fn claim_draft19_selects_current_corpus() {
    let report = run_harness("v1.0.0-draft.19").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 45);
    assert_eq!(report.skipped, 0);
}

#[test]
fn claim_draft20_selects_current_corpus() {
    let report = run_harness("v1.0.0-draft.20").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 45);
    assert_eq!(report.skipped, 0);
}

#[test]
fn claim_draft21_selects_current_corpus() {
    let report = run_harness("v1.0.0-draft.21").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 45);
    assert_eq!(report.skipped, 0);
}

#[test]
fn claim_draft22_selects_current_corpus() {
    let report = run_harness("v1.0.0-draft.22").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 45);
    assert_eq!(report.skipped, 0);
}

#[test]
fn claim_draft23_selects_current_corpus() {
    let report = run_harness("v1.0.0-draft.23").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 45);
    assert_eq!(report.skipped, 0);
}

#[test]
fn claim_draft24_selects_current_corpus() {
    let report = run_harness("v1.0.0-draft.25").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 45);
    assert_eq!(report.skipped, 0);
}

#[test]
fn claim_stable_v1_selects_current_corpus() {
    let report = run_harness("v1.0.0").unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(report.selected, 45);
}

#[test]
fn pin_vectors_decode_reject_and_round_trip() {
    let report = run_decode_harness(CLAIMED_RELEASE).unwrap_or_else(|err| panic!("{err}"));
    eprintln!(
        "decode harness: claim {}, decoded {}, rejected {}, skipped {}, passed {:?}",
        report.claim, report.decoded, report.rejected, report.skipped, report.passed
    );
    assert_eq!(report.decoded, 25);
    assert_eq!(report.rejected, 20);
    assert_eq!(report.skipped, 0);
    assert_eq!(report.passed.len(), 45);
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
    assert_eq!(report.passed.len(), 45);
}

#[test]
fn data_packet_id_zero_is_w3001() {
    let report = run_decode_harness(CLAIMED_RELEASE).unwrap_or_else(|err| panic!("{err}"));
    assert!(
        report
            .passed
            .iter()
            .any(|name| name == "data-packet-id-zero"),
        "data-packet-id-zero must reject at the codec"
    );
}

#[test]
fn close_code_0_and_close_during_hello_decode() {
    let report = run_decode_harness(CLAIMED_RELEASE).unwrap_or_else(|err| panic!("{err}"));
    for name in ["close-code-0", "close-during-hello"] {
        assert!(
            report.passed.iter().any(|passed| passed == name),
            "{name} must decode at the codec"
        );
    }
}

#[test]
fn helloack_site_id_loop_is_codec_accept_loop_check_is_m8() {
    // Pin vector helloack-site-id-loop expects a successful HelloAck decode
    // with reject code 7008. Peer site id == local site id is a handshake
    // rule (OVPN-E7008) checked after the wire-version check and before the
    // deny list. The codec does not implement that handshake check.
    let report = run_decode_harness(CLAIMED_RELEASE).unwrap_or_else(|err| panic!("{err}"));
    assert!(
        report
            .passed
            .iter()
            .any(|name| name == "helloack-site-id-loop"),
        "helloack-site-id-loop must decode at the codec"
    );
}
