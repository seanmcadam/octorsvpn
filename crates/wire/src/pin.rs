// SPDX-License-Identifier: GPL-2.0-only

//! Protocol submodule pin recorded by this crate.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Annotated protocol tag this workspace pins.
pub const PROTOCOL_PIN_TAG: &str = "v1.0.0-draft.25";

/// Commit of [`PROTOCOL_PIN_TAG`].
pub const PROTOCOL_PIN_COMMIT: &str = "929813d5052e095f20992f889aae2457574abd06";

/// Submodule path relative to the workspace root.
pub const PROTOCOL_SUBMODULE: &str = "third_party/octovpn-protocol";

/// Workspace root, two levels above this crate.
pub fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Absolute path of the pinned protocol submodule.
pub fn protocol_root() -> PathBuf {
    workspace_root().join(PROTOCOL_SUBMODULE)
}

/// Fail if the submodule is missing or is not at the recorded pin.
pub fn check_protocol_pin() -> Result<(), String> {
    check_protocol_pin_at(&protocol_root())
}

/// Same check against an explicit submodule path.
pub fn check_protocol_pin_at(root: &Path) -> Result<(), String> {
    if !root.is_dir() {
        return Err(format!(
            "protocol submodule is missing at {}",
            root.display()
        ));
    }

    let commit = git_output(root, &["rev-parse", "HEAD"])?;
    if commit != PROTOCOL_PIN_COMMIT {
        return Err(format!(
            "protocol submodule commit is {commit}, pin is {PROTOCOL_PIN_COMMIT}"
        ));
    }

    match git_output(root, &["describe", "--tags", "--exact-match"]) {
        Ok(described) if described == PROTOCOL_PIN_TAG => Ok(()),
        Ok(described) => Err(format!(
            "protocol submodule tag is {described}, pin is {PROTOCOL_PIN_TAG}"
        )),
        // A shallow submodule checkout keeps the pinned commit and omits
        // tags. The commit check above is the pin in that case.
        Err(_) => Ok(()),
    }
}

/// Tags present in the protocol submodule.
pub fn protocol_tags(root: &Path) -> Result<BTreeSet<String>, String> {
    let listed = git_output(root, &["tag", "-l"])?;
    Ok(listed
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect())
}

fn git_output(root: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|err| format!("git {}: {err}", args.join(" ")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git {} failed: {}", args.join(" "), stderr.trim()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}
