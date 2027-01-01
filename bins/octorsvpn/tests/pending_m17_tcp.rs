// SPDX-License-Identifier: GPL-2.0-only

//! Draft.24 TCP underlay scenarios. Replay stays pending M17.
//!
//! The protocol repository has no M-numbered milestone list.
//! `docs/VERSIONING.md` places MTU discovery in draft.21 and TCP
//! underlay in draft.24. The octorsvpn plan maps those to M16 and M17.

use std::fs;
use std::path::PathBuf;

use serde_json::Value;

fn protocol_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../third_party/octovpn-protocol")
}

fn load_scenarios() -> Value {
    let path = protocol_root().join("conformance/scenarios.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

const TCP_SCENARIOS: &[&str] = &[
    "tcp-handshake-ipv4",
    "tcp-handshake-ipv6",
    "tcp-single-path-data-ipv4",
    "tcp-single-path-data-ipv6",
    "udp-blocked-fallback-ipv4",
    "udp-blocked-fallback-ipv6",
];

#[test]
fn tcp_scenarios_are_present_at_this_pin() {
    let manifest = load_scenarios();
    assert_eq!(manifest["protocol"], "v1.0.0-draft.28");
    let scenarios = manifest["scenarios"].as_array().expect("scenarios");
    for name in TCP_SCENARIOS {
        let found = scenarios
            .iter()
            .find(|scenario| scenario["name"] == *name)
            .unwrap_or_else(|| panic!("missing scenario {name}"));
        assert_eq!(found["min_draft"], "v1.0.0-draft.24", "{name}");
        let families = found["families"].as_array().expect("families");
        assert_eq!(families.len(), 1, "{name}");
    }
}

#[test]
#[ignore = "pending M17: TCP handshake scenarios"]
fn tcp_handshake_pending_m17() {
    panic!("pending M17");
}

#[test]
#[ignore = "pending M17: TCP single-path data scenarios"]
fn tcp_single_path_data_pending_m17() {
    panic!("pending M17");
}

#[test]
#[ignore = "pending M17: UDP-blocked fallback scenarios"]
fn udp_blocked_fallback_pending_m17() {
    panic!("pending M17");
}
