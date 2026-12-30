// SPDX-License-Identifier: GPL-2.0-only

//! Compatibility verdict fixtures. Family-independent.

use octorsvpn_compat::{
    DenyRow, Identity, LOCAL_FEATURES, LOCAL_RELEASE, Table, Verdict, adopt, decide,
    embedded_table, local_decides, parse_table,
};
use octorsvpn_wire::{HelloAck, ProtocolRelease};

fn table() -> Table {
    embedded_table().unwrap_or_else(|err| panic!("{err}"))
}

fn ident(nonce: u64, node: u8, site: u32) -> Identity {
    Identity {
        wire_version: 1,
        min_wire_version: 1,
        protocol: LOCAL_RELEASE,
        site_id: site,
        features: LOCAL_FEATURES,
        node_id: [node; 16],
        nonce,
        implementation_id: "octorsvpn".to_string(),
        software_version: "v0.6.0-dev".to_string(),
    }
}

#[test]
fn pin_table_records_draft1_and_v1_0_0() {
    let table = table();
    assert_eq!(table.recorded_in, "v1.0.0-draft.1");
    assert_eq!(table.protocol_releases.len(), 1);
    assert_eq!(table.protocol_releases[0].protocol, LOCAL_RELEASE);
    assert_eq!(table.protocol_releases[0].wire_version, 1);
    assert!(table.implementations.is_empty());
    assert!(table.deny_list.is_empty());
}

#[test]
fn compatible_v1_accepts_with_agreed_features_zero() {
    let local = ident(2, 2, 1);
    let peer = ident(1, 1, 2);
    let verdict = decide(&local, &peer, &table(), &[]);
    assert!(verdict.accept, "{verdict:?}");
    assert_eq!(verdict.agreed, LOCAL_RELEASE);
    assert_eq!(verdict.agreed_features, 0);
}

#[test]
fn wire_version_unsupported_is_e7003() {
    let local = ident(2, 2, 1);
    let mut peer = ident(1, 1, 2);
    peer.wire_version = 2;
    let verdict = decide(&local, &peer, &table(), &[]);
    assert_eq!(verdict.code, Some("OVPN-E7003"));
    assert_eq!(verdict.number, 7003);
}

#[test]
fn wire_minima_fail_is_e7001() {
    let local = ident(2, 2, 1);
    let mut peer = ident(1, 1, 2);
    peer.min_wire_version = 2;
    let verdict = decide(&local, &peer, &table(), &[]);
    assert_eq!(verdict.code, Some("OVPN-E7001"));
}

#[test]
fn site_id_loop_is_e7008_after_wire_check() {
    let local = ident(2, 2, 7);
    let mut peer = ident(1, 1, 7);
    let verdict = decide(&local, &peer, &table(), &[]);
    assert_eq!(verdict.code, Some("OVPN-E7008"));
    assert_eq!(verdict.reason, "site id loop");

    peer.wire_version = 2;
    let wire_first = decide(&local, &peer, &table(), &[]);
    assert_eq!(wire_first.code, Some("OVPN-E7003"));
}

#[test]
fn deny_list_checks_peer_then_local() {
    let mut local = ident(2, 2, 1);
    let mut peer = ident(1, 1, 2);
    peer.software_version = "v-peer-bad".to_string();
    let peer_deny = [DenyRow {
        implementation: "octorsvpn".to_string(),
        software_version: "v-peer-bad".to_string(),
    }];
    let peer_hit = decide(&local, &peer, &table(), &peer_deny);
    assert_eq!(peer_hit.code, Some("OVPN-E7005"));

    peer.software_version = "v0.6.0-dev".to_string();
    local.software_version = "v-local-bad".to_string();
    let local_deny = [DenyRow {
        implementation: "octorsvpn".to_string(),
        software_version: "v-local-bad".to_string(),
    }];
    let local_hit = decide(&local, &peer, &table(), &local_deny);
    assert_eq!(local_hit.code, Some("OVPN-E7005"));
}

#[test]
fn implementation_row_checks_peer_then_local() {
    let json = r#"{
      "current": {
        "recorded_in": "v1.0.0-draft.1",
        "protocol_releases": [{
          "protocol": "v1.0.0",
          "wire_version": 1,
          "min_compatible_protocol": "v1.0.0",
          "status": "draft"
        }],
        "implementations": [
          {
            "implementation": "octovpn",
            "software_version": "v0.1.0",
            "implements_protocol": "v1.0.0"
          },
          {
            "implementation": "octorsvpn",
            "software_version": "v0.7.0",
            "implements_protocol": "v1.0.0"
          }
        ],
        "deny_list": []
      }
    }"#;
    let synthetic = parse_table(json, r#"{"entries":[]}"#).expect("synthetic table");
    let mut local = ident(2, 2, 1);
    let mut peer = ident(1, 1, 2);
    peer.implementation_id = "octovpn".to_string();
    peer.software_version = "v0.1.0".to_string();
    peer.protocol = ProtocolRelease {
        major: 1,
        minor: 0,
        patch: 1,
    };
    let peer_hit = decide(&local, &peer, &synthetic, &[]);
    assert_eq!(peer_hit.code, Some("OVPN-E7001"));

    peer.protocol = LOCAL_RELEASE;
    local.software_version = "v0.7.0".to_string();
    local.protocol = ProtocolRelease {
        major: 1,
        minor: 0,
        patch: 1,
    };
    let local_hit = decide(&local, &peer, &synthetic, &[]);
    assert_eq!(local_hit.code, Some("OVPN-E7001"));
}

#[test]
fn full_tie_both_decide_from_the_table() {
    let local = ident(5, 7, 1);
    let peer = ident(5, 7, 2);
    assert!(octorsvpn_compat::local_decides(&local, &peer));
    assert!(octorsvpn_compat::local_decides(&peer, &local));
    let verdict = decide(&local, &peer, &table(), &[]);
    assert!(verdict.accept, "{verdict:?}");
}

#[test]
fn deny_list_local_row_is_e7005_and_cannot_remove_table() {
    let local = ident(2, 2, 1);
    let mut peer = ident(1, 1, 2);
    peer.implementation_id = "octovpn".to_string();
    peer.software_version = "v0.0.1".to_string();
    let deny = [DenyRow {
        implementation: "octovpn".to_string(),
        software_version: "v0.0.1".to_string(),
    }];
    let verdict = decide(&local, &peer, &table(), &deny);
    assert_eq!(verdict.code, Some("OVPN-E7005"));

    let json = r#"{
      "current": {
        "recorded_in": "v1.0.0-draft.1",
        "protocol_releases": [{
          "protocol": "v1.0.0",
          "wire_version": 1,
          "min_compatible_protocol": "v1.0.0",
          "status": "draft"
        }],
        "implementations": [],
        "deny_list": [{
          "implementation": "octovpn",
          "software_version": "v0.0.1"
        }]
      }
    }"#;
    let features = r#"{"entries":[]}"#;
    let synthetic = parse_table(json, features).expect("synthetic table");
    let still = decide(&local, &peer, &synthetic, &[]);
    assert_eq!(still.code, Some("OVPN-E7005"));
}

#[test]
fn missing_release_is_e7006() {
    let local = ident(2, 2, 1);
    let mut peer = ident(1, 1, 2);
    peer.protocol = ProtocolRelease {
        major: 2,
        minor: 0,
        patch: 0,
    };
    let verdict = decide(&local, &peer, &table(), &[]);
    assert_eq!(verdict.code, Some("OVPN-E7006"));
}

#[test]
fn listed_build_protocol_mismatch_is_e7001() {
    let json = r#"{
      "current": {
        "recorded_in": "v1.0.0-draft.1",
        "protocol_releases": [{
          "protocol": "v1.0.0",
          "wire_version": 1,
          "min_compatible_protocol": "v1.0.0",
          "status": "draft"
        }],
        "implementations": [{
          "implementation": "octovpn",
          "software_version": "v0.1.0",
          "implements_protocol": "v1.0.0"
        }],
        "deny_list": []
      }
    }"#;
    let features = r#"{"entries":[]}"#;
    let synthetic = parse_table(json, features).expect("synthetic table");
    let local = ident(2, 2, 1);
    let mut peer = ident(1, 1, 2);
    peer.implementation_id = "octovpn".to_string();
    peer.software_version = "v0.1.0".to_string();
    peer.protocol = ProtocolRelease {
        major: 1,
        minor: 0,
        patch: 1,
    };
    let verdict = decide(&local, &peer, &synthetic, &[]);
    assert_eq!(verdict.code, Some("OVPN-E7001"));
}

#[test]
fn unknown_required_feature_is_e7002() {
    let local = ident(2, 2, 1);
    let mut peer = ident(1, 1, 2);
    peer.features = 1;
    let verdict = decide(&local, &peer, &table(), &[]);
    assert_eq!(verdict.code, Some("OVPN-E7002"));
}

#[test]
fn unknown_optional_feature_is_not_selected() {
    let local = ident(2, 2, 1);
    let mut peer = ident(1, 1, 2);
    peer.features = 1 << 8;
    let verdict = decide(&local, &peer, &table(), &[]);
    assert!(verdict.accept, "{verdict:?}");
    assert_eq!(verdict.agreed_features, 0);
}

#[test]
fn tie_break_nonce_then_node_id() {
    let mut a = ident(9, 1, 1);
    let mut b = ident(8, 9, 2);
    assert!(local_decides(&a, &b));
    a.nonce = 5;
    b.nonce = 5;
    a.node_id = [2; 16];
    b.node_id = [1; 16];
    assert!(local_decides(&a, &b));
    a.protocol = ProtocolRelease {
        major: 1,
        minor: 1,
        patch: 0,
    };
    b.protocol = LOCAL_RELEASE;
    assert!(local_decides(&a, &b));
    assert!(!local_decides(&b, &a));
}

#[test]
fn lower_end_adopts_accept_and_reject() {
    let local = ident(1, 1, 1);
    let accept = HelloAck {
        wire_version: 1,
        min_wire_version: 1,
        flags: 0x02,
        protocol: LOCAL_RELEASE,
        agreed: LOCAL_RELEASE,
        reject_code: 0,
        site_id: 2,
        features: 0,
        agreed_features: 0,
        node_id: [2; 16],
        nonce: 1,
        implementation_id: "octorsvpn".to_string(),
        software_version: "v0.6.0-dev".to_string(),
        reason: String::new(),
    };
    let adopted = adopt(&local, &accept);
    assert!(adopted.accept);
    assert_eq!(adopted.agreed_features, 0);

    let mut reject = accept.clone();
    reject.flags = 0x03;
    reject.agreed = ProtocolRelease {
        major: 0,
        minor: 0,
        patch: 0,
    };
    reject.reject_code = 7008;
    reject.reason = "site id loop".to_string();
    let refused = adopt(&local, &reject);
    assert!(!refused.accept);
    assert_eq!(refused.number, 7008);
}

#[test]
fn unadvertised_feature_is_e7007() {
    let local = ident(1, 1, 1);
    let ack = HelloAck {
        wire_version: 1,
        min_wire_version: 1,
        flags: 0x02,
        protocol: LOCAL_RELEASE,
        agreed: LOCAL_RELEASE,
        reject_code: 0,
        site_id: 2,
        features: 0,
        agreed_features: 1,
        node_id: [2; 16],
        nonce: 1,
        implementation_id: "octorsvpn".to_string(),
        software_version: "v0.6.0-dev".to_string(),
        reason: String::new(),
    };
    let verdict = adopt(&local, &ack);
    assert_eq!(verdict.code, Some("OVPN-E7007"));
}

#[test]
fn equal_release_local_reject_stands() {
    let local = ident(1, 1, 1);
    let mut peer = ident(2, 2, 2);
    peer.software_version = "v0.0.1".to_string();
    let deny = [DenyRow {
        implementation: "octorsvpn".to_string(),
        software_version: "v0.0.1".to_string(),
    }];
    let verdict = decide(&local, &peer, &table(), &deny);
    assert!(!verdict.accept);
    assert_eq!(verdict.code, Some("OVPN-E7005"));
}

#[test]
fn verdict_reject_helper_sets_number() {
    let verdict = Verdict::reject("OVPN-E7008", "site id loop");
    assert_eq!(verdict.number, 7008);
}
