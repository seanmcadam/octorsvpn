// SPDX-License-Identifier: GPL-2.0-only

//! Embed the software version from `git describe --tags --dirty`.

use std::env;
use std::path::PathBuf;
use std::process::Command;

const FALLBACK_VERSION: &str = "v0.17.0-dev";

fn main() {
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
