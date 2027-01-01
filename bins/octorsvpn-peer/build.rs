// SPDX-License-Identifier: GPL-2.0-only

//! Embed the software version from `git describe --tags --dirty`.

use std::env;
use std::path::PathBuf;
use std::process::Command;

const FALLBACK_VERSION: &str = "v0.17.0-dev";

fn main() {
    check_protocol_pin();
    let workspace = workspace_root();
    println!(
        "cargo:rerun-if-changed={}",
        workspace.join(".git/HEAD").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        workspace.join(".git/refs/tags").display()
    );
    println!("cargo:rerun-if-env-changed=OCTORSVPN_VERSION");

    let version = env::var("OCTORSVPN_VERSION")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(git_describe)
        .unwrap_or_else(|| FALLBACK_VERSION.to_string());
    println!("cargo:rustc-env=OCTORSVPN_VERSION={version}");

    let commit = git_commit().unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=OCTORSVPN_COMMIT={commit}");
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR")).join("../..")
}

/// Fail the build when the submodule commit is not the committed pin.
///
/// The pin tag and commit are the constants in `crates/wire/src/pin.rs`.
/// The daemon reads those constants and does not inspect git at runtime.
fn check_protocol_pin() {
    let workspace = workspace_root();
    let pin_src = workspace.join("crates/wire/src/pin.rs");
    let submodule = workspace.join("third_party/octovpn-protocol");
    println!(
        "cargo:rerun-if-changed={}",
        pin_src.canonicalize().unwrap_or(pin_src.clone()).display()
    );
    let head = Command::new("git")
        .args(["rev-parse", "--git-path", "HEAD"])
        .current_dir(&submodule)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| submodule.join(String::from_utf8_lossy(&output.stdout).trim()));
    if let Some(head) = head {
        println!(
            "cargo:rerun-if-changed={}",
            head.canonicalize().unwrap_or(head).display()
        );
    }
    let text = std::fs::read_to_string(&pin_src).unwrap_or_else(|err| {
        panic!("read protocol pin {}: {err}", pin_src.display());
    });
    let pin = pin_const(&text, "PROTOCOL_PIN_COMMIT");
    let output = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&submodule)
        .output()
        .unwrap_or_else(|err| panic!("git rev-parse in {}: {err}", submodule.display()));
    if !output.status.success() {
        panic!(
            "protocol submodule commit check failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let commit = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if commit != pin {
        panic!("protocol submodule commit is {commit}, pin is {pin}");
    }
}

fn pin_const(text: &str, name: &str) -> String {
    let needle = format!("pub const {name}: &str = \"");
    let start = text
        .find(&needle)
        .unwrap_or_else(|| panic!("{name} is missing from the protocol pin record"))
        + needle.len();
    let end = text[start..]
        .find('"')
        .unwrap_or_else(|| panic!("{name} is unterminated in the protocol pin record"));
    text[start..start + end].to_string()
}

fn git_describe() -> Option<String> {
    git_output(&["describe", "--tags", "--dirty"])
}

fn git_commit() -> Option<String> {
    git_output(&["rev-parse", "HEAD"])
}

fn git_output(args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(workspace_root())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}
