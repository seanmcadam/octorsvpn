// SPDX-License-Identifier: GPL-2.0-only

//! Protocol submodule pin used to embed `schema/config.schema.json`.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Annotated protocol tag this workspace pins.
pub const PROTOCOL_PIN_TAG: &str = "v1.0.0-draft.24";

/// Commit of [`PROTOCOL_PIN_TAG`].
pub const PROTOCOL_PIN_COMMIT: &str = "b0c6538c0b5d738be61c431851c0554f23bbc95e";

const PROTOCOL_SUBMODULE: &str = "third_party/octovpn-protocol";

/// Workspace root, two levels above this crate.
pub fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Absolute path of the pinned protocol submodule.
pub fn protocol_root() -> PathBuf {
    workspace_root().join(PROTOCOL_SUBMODULE)
}

/// Path of the pinned config schema.
pub fn config_schema_path() -> PathBuf {
    protocol_root().join("schema/config.schema.json")
}

/// Directory of the pinned config examples.
pub fn config_examples_dir() -> PathBuf {
    protocol_root().join("schema/examples")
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

    let described = git_output(root, &["describe", "--tags", "--exact-match"]).map_err(|err| {
        format!(
            "protocol pin tag check failed ({err}); fetch tags in {PROTOCOL_SUBMODULE} and retry"
        )
    })?;
    if described != PROTOCOL_PIN_TAG {
        return Err(format!(
            "protocol submodule tag is {described}, pin is {PROTOCOL_PIN_TAG}"
        ));
    }

    Ok(())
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
