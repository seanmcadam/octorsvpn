// SPDX-License-Identifier: GPL-2.0-only

//! Draft.22 peer CLI rules.

use std::process::Command;

const PENDING: &str = "draft.22 CLI adoption";

#[test]
fn draft22_peer_metrics() {
    let output = Command::new(env!("CARGO_BIN_EXE_octorsvpn-peer"))
        .args(["help"])
        .output()
        .expect("peer help");
    assert!(output.status.success(), "{PENDING}: {output:?}");
    let stdout = String::from_utf8(output.stdout).expect("utf-8");
    assert!(
        stdout.contains("--metrics"),
        "{PENDING}: peer help must list --metrics FILE:\n{stdout}"
    );
}
