// SPDX-License-Identifier: GPL-2.0-only

//! Compat helpers: identity copy, version strip, table parse, adopt defer.

use octorsvpn_compat::{
    Identity, LOCAL_RELEASE, Verdict, adopt, catalog_number, parse_table, strip_software_version,
    table::parse_release,
};
use octorsvpn_wire::{Hello, HelloAck, ProtocolRelease};

fn hello() -> Hello {
    Hello {
        wire_version: 1,
        min_wire_version: 1,
        flags: 0,
        reserved: 0,
        protocol: LOCAL_RELEASE,
        site_id: 3,
        features: 0,
        node_id: [4; 16],
        nonce: 9,
        implementation_id: "octorsvpn".to_string(),
        software_version: "v0.7.0-dev".to_string(),
    }
}

fn ack() -> HelloAck {
    HelloAck {
        wire_version: 1,
        min_wire_version: 1,
        flags: 0x04,
        protocol: LOCAL_RELEASE,
        agreed: ProtocolRelease {
            major: 0,
            minor: 0,
            patch: 0,
        },
        reject_code: 0,
        site_id: 4,
        features: 0,
        agreed_features: 0,
        node_id: [5; 16],
        nonce: 9,
        implementation_id: "octorsvpn".to_string(),
        software_version: "v0.7.0-dev".to_string(),
        reason: String::new(),
    }
}

#[test]
fn identity_copies_hello_and_helloack_fields() {
    let from_hello = Identity::from_hello(&hello());
    assert_eq!(from_hello.site_id, 3);
    assert_eq!(from_hello.nonce, 9);
    let from_ack = Identity::from_helloack(&ack());
    assert_eq!(from_ack.site_id, 4);
    assert_eq!(from_ack.node_id, [5; 16]);
}

#[test]
fn strip_catalog_and_release_parse() {
    assert_eq!(strip_software_version("v0.7.0-dev+meta"), "v0.7.0-dev");
    assert_eq!(strip_software_version("v0.7.0-dev"), "v0.7.0-dev");
    assert_eq!(catalog_number("OVPN-E7008"), 7008);
    assert_eq!(catalog_number("nope"), 0);
    assert_eq!(parse_release("1.0.0").unwrap(), LOCAL_RELEASE);
    assert!(parse_release("1.0").is_err());
    assert!(parse_release("1.0.0.1").is_err());
    assert!(parse_release("1.x.0").is_err());
}

#[test]
fn parse_table_rejects_invalid_json() {
    let err = parse_table("not json", r#"{"entries":[]}"#).unwrap_err();
    assert!(err.contains("compatibility.json"), "{err}");
    let err = parse_table(
        r#"{"current":{"recorded_in":"v1","protocol_releases":[],"implementations":[],"deny_list":[]}}"#,
        "not json",
    )
    .unwrap_err();
    assert!(err.contains("feature-bits.json"), "{err}");
}

#[test]
fn adopt_defer_and_unknown_reject_code() {
    let local = Identity::from_hello(&hello());
    let deferred = adopt(&local, &ack());
    assert!(deferred.defer);
    assert!(!deferred.accept);

    let mut reject = ack();
    reject.flags = 0x03;
    reject.reject_code = 7999;
    reject.reason = "other".to_string();
    let refused = adopt(&local, &reject);
    assert!(!refused.accept);
    assert_eq!(refused.number, 7999);
    assert!(refused.code.is_none());

    let helper = Verdict::defer();
    assert!(helper.defer);
}
