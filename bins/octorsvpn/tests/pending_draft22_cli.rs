// SPDX-License-Identifier: GPL-2.0-only

//! Draft.22 daemon CLI rules. Adoption waits for Sean.

use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_octorsvpn"))
}

const PENDING: &str = "draft.22 CLI adoption (pending Sean approval)";

#[test]
#[ignore = "draft.22 CLI adoption (pending Sean approval)"]
fn draft22_config_flag_pending_sean_approval() {
    let output = bin()
        .args([
            "check-config",
            "--config",
            "../../third_party/octovpn-protocol/schema/examples/valid-minimal.json",
        ])
        .output()
        .expect("check-config --config");
    assert!(
        output.status.success(),
        "{PENDING}: check-config --config FILE must succeed: {output:?}"
    );
    let positional = bin()
        .args([
            "run",
            "../../third_party/octovpn-protocol/schema/examples/valid-minimal.json",
        ])
        .output()
        .expect("positional run path");
    assert_eq!(
        positional.status.code(),
        Some(2),
        "{PENDING}: run must reject a positional config path"
    );
}

#[test]
#[ignore = "draft.22 CLI adoption (pending Sean approval)"]
fn draft22_version_json_pending_sean_approval() {
    let output = bin()
        .args(["version", "--json"])
        .output()
        .expect("version --json");
    assert!(output.status.success(), "{PENDING}: {output:?}");
    let stdout = String::from_utf8(output.stdout).expect("utf-8");
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|err| {
        panic!("{PENDING}: version --json is not JSON ({err}): {stdout}");
    });
    assert_eq!(value["implementation"], "octorsvpn", "{PENDING}");
    assert!(
        value["version"]
            .as_str()
            .is_some_and(|text| text.starts_with('v')),
        "{PENDING}: {value}"
    );
    assert_eq!(value["protocol"], "v1.0.0-draft.23", "{PENDING}");
    assert!(value["commit"].as_str().is_some(), "{PENDING}: {value}");
}

#[test]
#[ignore = "draft.22 CLI adoption (pending Sean approval)"]
fn draft22_exit_codes_pending_sean_approval() {
    let missing = "/no/such/octorsvpn-draft22-config.json";
    let output = bin()
        .args(["check-config", "--config", missing])
        .output()
        .expect("missing config");
    assert_eq!(
        output.status.code(),
        Some(1),
        "{PENDING}: missing config must exit 1: {output:?}"
    );
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(
        stderr.contains("OVPN-E2001") && stderr.contains(missing),
        "{PENDING}: missing config must name the path: {stderr}"
    );
    let usage = bin()
        .args(["check-config", "--nope"])
        .output()
        .expect("usage");
    assert_eq!(
        usage.status.code(),
        Some(2),
        "{PENDING}: usage error must exit 2: {usage:?}"
    );
}
