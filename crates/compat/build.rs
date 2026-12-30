// SPDX-License-Identifier: GPL-2.0-only

//! Embed `registry/compatibility.json` and `registry/feature-bits.json`
//! from the pinned protocol submodule.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let workspace =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR")).join("../..");
    let compat = workspace.join("third_party/octovpn-protocol/registry/compatibility.json");
    let features = workspace.join("third_party/octovpn-protocol/registry/feature-bits.json");
    println!("cargo:rerun-if-changed={}", compat.display());
    println!("cargo:rerun-if-changed={}", features.display());

    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    fs::copy(&compat, out.join("compatibility.json")).unwrap_or_else(|err| {
        panic!("compat: copy {}: {err}", compat.display());
    });
    fs::copy(&features, out.join("feature-bits.json")).unwrap_or_else(|err| {
        panic!("compat: copy {}: {err}", features.display());
    });
}
