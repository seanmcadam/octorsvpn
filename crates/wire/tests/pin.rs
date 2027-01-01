// SPDX-License-Identifier: GPL-2.0-only

//! Protocol pin and tag listing.

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use octorsvpn_wire::{
    check_protocol_pin, check_protocol_pin_at, protocol_root, protocol_tags, workspace_root,
};

fn temp_dir() -> std::path::PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("octorsvpn-wire-pin-{stamp}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn pin_and_tags_match_the_submodule() {
    check_protocol_pin().unwrap_or_else(|err| panic!("{err}"));
    assert!(workspace_root().join("Cargo.toml").is_file());
    let tags = protocol_tags(&protocol_root()).unwrap_or_else(|err| panic!("{err}"));
    assert!(tags.contains("v1.0.0-draft.28"), "{tags:?}");
}

#[test]
fn missing_and_non_git_roots_fail() {
    let missing = temp_dir().join("absent");
    let err = check_protocol_pin_at(&missing).unwrap_err();
    assert!(err.contains("protocol submodule is missing"), "{err}");

    let dir = temp_dir();
    let err = check_protocol_pin_at(&dir).unwrap_err();
    assert!(err.contains("git rev-parse HEAD failed"), "{err}");
    let tags = protocol_tags(&dir).unwrap_err();
    assert!(tags.contains("git tag -l failed"), "{tags}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pinned_commit_without_tags_is_accepted() {
    let parent = temp_dir();
    let dir = parent.join("protocol");
    let status = std::process::Command::new("git")
        .args(["clone", "--quiet", "--no-tags"])
        .arg(protocol_root())
        .arg(&dir)
        .status()
        .expect("clone protocol");
    assert!(status.success());
    let describe = std::process::Command::new("git")
        .args(["describe", "--tags", "--exact-match"])
        .current_dir(&dir)
        .output()
        .expect("describe");
    assert!(!describe.status.success(), "clone should omit tags");
    assert!(protocol_tags(&dir).unwrap().is_empty());
    check_protocol_pin_at(&dir).unwrap_or_else(|err| panic!("{err}"));
    let _ = fs::remove_dir_all(&parent);
}
