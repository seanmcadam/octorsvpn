// SPDX-License-Identifier: GPL-2.0-only

//! Load, select, decode, and re-encode pin wire vectors.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use crate::codec::{decode, encode};
use crate::header::FLAG_RESERVED_MASK;
use crate::json::{compare_decode_json, frame_to_decode_json};
use crate::pin::{check_protocol_pin_at, protocol_root, protocol_tags};
use crate::semver::{check_release_label, compare_labels, has_bare_prerelease, parse};

/// Protocol release this build claims for vector selection.
pub const CLAIMED_RELEASE: &str = "v1.0.0-draft.12";

/// Vector names the pin requires.
pub const REQUIRED_VECTORS: &[&str] = &[
    "hello-valid",
    "helloack-accept",
    "helloack-reject",
    "ping-valid",
    "header-reserved-flag-bit",
    "truncated-frame",
    "unknown-frame-type",
];

/// Result of a harness run that selected vectors by claim.
#[derive(Debug)]
pub struct HarnessReport {
    pub claim: String,
    pub manifest_protocol: String,
    pub loaded: usize,
    pub selected: usize,
    pub skipped: usize,
    pub selected_names: Vec<String>,
}

/// Result of decoding every selected pin vector.
#[derive(Debug)]
pub struct DecodeHarnessReport {
    pub claim: String,
    pub decoded: usize,
    pub rejected: usize,
    pub skipped: usize,
    pub passed: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    protocol: String,
    vectors: Vec<ManifestVector>,
}

#[derive(Debug, Deserialize)]
struct ManifestVector {
    name: String,
    protocol: String,
    hex: Option<String>,
    file: Option<String>,
    expect: Value,
}

/// Check the pin, load the corpus, validate labels, and select by `claim`.
pub fn run_harness(claim: &str) -> Result<HarnessReport, String> {
    run_harness_at(&protocol_root(), claim)
}

/// Same harness against an explicit protocol tree.
pub fn run_harness_at(protocol_root: &Path, claim: &str) -> Result<HarnessReport, String> {
    check_protocol_pin_at(protocol_root)?;

    let wire_dir = protocol_root.join("testdata/wire");
    let manifest_path = wire_dir.join("manifest.json");
    if !manifest_path.is_file() {
        return Err(format!(
            "manifest is missing at {}",
            manifest_path.display()
        ));
    }

    let manifest: Manifest = serde_json::from_str(
        &fs::read_to_string(&manifest_path)
            .map_err(|err| format!("read {}: {err}", manifest_path.display()))?,
    )
    .map_err(|err| format!("parse {}: {err}", manifest_path.display()))?;

    validate_release_label("manifest protocol", &manifest.protocol, None, None)?;
    let tags = protocol_tags(protocol_root)?;

    let claim_parsed = parse(claim).map_err(|err| format!("claimed release {claim:?}: {err}"))?;
    if has_bare_prerelease(&claim_parsed) {
        return Err(format!(
            "claimed release {claim:?} uses a bare pre-release without a numeric part"
        ));
    }

    let mut names = BTreeSet::new();
    let mut selected_names = Vec::new();
    let mut skipped = 0usize;

    for vector in &manifest.vectors {
        if !names.insert(vector.name.clone()) {
            return Err(format!("duplicate vector name {}", vector.name));
        }
        validate_vector_label(vector, &manifest.protocol, &tags)?;
        let bytes = resolve_bytes(&wire_dir, vector)?;
        if bytes.is_empty() {
            return Err(format!("{}: resolved vector bytes are empty", vector.name));
        }
        validate_expect(vector)?;

        match compare_labels(&vector.protocol, claim)? {
            Ordering::Greater => skipped += 1,
            Ordering::Less | Ordering::Equal => selected_names.push(vector.name.clone()),
        }
    }

    for required in REQUIRED_VECTORS {
        if !names.contains(*required) {
            return Err(format!("missing required vector {required}"));
        }
        let vector = manifest
            .vectors
            .iter()
            .find(|vector| vector.name == *required)
            .expect("required vector name is present");
        // A required vector MUST be selected when its label is <= the claim.
        // Hello and HelloAck bytes changed in draft.8, so those labels moved.
        if compare_labels(&vector.protocol, claim)? != Ordering::Greater
            && !selected_names.iter().any(|name| name == required)
        {
            return Err(format!(
                "required vector {required} is not selected by claim {claim}"
            ));
        }
    }

    Ok(HarnessReport {
        claim: claim.to_string(),
        manifest_protocol: manifest.protocol,
        loaded: manifest.vectors.len(),
        selected: selected_names.len(),
        skipped,
        selected_names,
    })
}

/// Decode every vector selected by `claim` and check encode round-trip.
pub fn run_decode_harness(claim: &str) -> Result<DecodeHarnessReport, String> {
    run_decode_harness_at(&protocol_root(), claim)
}

/// Same decode harness against an explicit protocol tree.
pub fn run_decode_harness_at(
    protocol_root: &Path,
    claim: &str,
) -> Result<DecodeHarnessReport, String> {
    let selected = load_selected(protocol_root, claim)?;
    let mut decoded = 0usize;
    let mut rejected = 0usize;
    let mut passed = Vec::new();

    for vector in &selected.vectors {
        if let Some(expect) = vector.expect.get("decode") {
            let frame = decode(&vector.bytes).map_err(|err| {
                format!(
                    "{}: decode failed: {err} ({})",
                    vector.name,
                    err.code().unwrap_or("none")
                )
            })?;
            let got = frame_to_decode_json(&frame);
            compare_decode_json(&vector.name, expect, &got)?;
            let encoded =
                encode(&frame).map_err(|err| format!("{}: encode: {err}", vector.name))?;
            let expected_bytes = clear_reserved_flag_bits(&vector.bytes);
            // Unique encoding zeros reserved sender fields. When the input
            // already has those fields zero, re-encode MUST match the bytes
            // with reserved header Flag bits cleared.
            if !frame.reserved_payload_nonzero && encoded != expected_bytes {
                return Err(format!(
                    "{}: re-encode mismatch (reserved flag bits cleared on encode)",
                    vector.name
                ));
            }
            let again = decode(&encoded)
                .map_err(|err| format!("{}: decode(encode) failed: {err}", vector.name))?;
            if again.header.reserved_flags_nonzero() {
                return Err(format!(
                    "{}: re-encoded frame still has reserved flag bits",
                    vector.name
                ));
            }
            decoded += 1;
            passed.push(vector.name.clone());
        } else if let Some(reject) = vector.expect.get("reject") {
            let want = reject
                .get("error_code")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{}: reject.error_code missing", vector.name))?;
            match decode(&vector.bytes) {
                Ok(_) => {
                    return Err(format!(
                        "{}: expected reject {want}, decode succeeded",
                        vector.name
                    ));
                }
                Err(err) => {
                    let got = err.code().unwrap_or("");
                    if got != want {
                        return Err(format!(
                            "{}: expected reject {want}, got {got} ({err})",
                            vector.name
                        ));
                    }
                }
            }
            rejected += 1;
            passed.push(vector.name.clone());
        }
    }

    Ok(DecodeHarnessReport {
        claim: claim.to_string(),
        decoded,
        rejected,
        skipped: selected.skipped,
        passed,
    })
}

struct SelectedCorpus {
    skipped: usize,
    vectors: Vec<LoadedVector>,
}

struct LoadedVector {
    name: String,
    bytes: Vec<u8>,
    expect: Value,
}

fn load_selected(protocol_root: &Path, claim: &str) -> Result<SelectedCorpus, String> {
    let report = run_harness_at(protocol_root, claim)?;
    let wire_dir = protocol_root.join("testdata/wire");
    let manifest_path = wire_dir.join("manifest.json");
    let manifest: Manifest = serde_json::from_str(
        &fs::read_to_string(&manifest_path)
            .map_err(|err| format!("read {}: {err}", manifest_path.display()))?,
    )
    .map_err(|err| format!("parse {}: {err}", manifest_path.display()))?;

    let mut vectors = Vec::new();
    for vector in &manifest.vectors {
        if report
            .selected_names
            .iter()
            .any(|name| name == &vector.name)
        {
            vectors.push(LoadedVector {
                name: vector.name.clone(),
                bytes: resolve_bytes(&wire_dir, vector)?,
                expect: vector.expect.clone(),
            });
        }
    }
    Ok(SelectedCorpus {
        skipped: report.skipped,
        vectors,
    })
}

fn clear_reserved_flag_bits(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if out.len() >= 4 {
        let flags = u16::from_be_bytes([out[2], out[3]]) & !FLAG_RESERVED_MASK;
        out[2..4].copy_from_slice(&flags.to_be_bytes());
    }
    out
}

fn validate_vector_label(
    vector: &ManifestVector,
    manifest_protocol: &str,
    tags: &BTreeSet<String>,
) -> Result<(), String> {
    validate_release_label(
        &vector.name,
        &vector.protocol,
        Some(manifest_protocol),
        Some(tags),
    )
}

fn validate_release_label(
    name: &str,
    label: &str,
    manifest_protocol: Option<&str>,
    tags: Option<&BTreeSet<String>>,
) -> Result<(), String> {
    check_release_label(name, label, manifest_protocol, tags)
}

fn validate_expect(vector: &ManifestVector) -> Result<(), String> {
    let Some(expect) = vector.expect.as_object() else {
        return Err(format!("{}: expect must be an object", vector.name));
    };
    let has_decode = expect.contains_key("decode");
    let has_reject = expect.contains_key("reject");
    if has_decode == has_reject {
        return Err(format!(
            "{}: expect must have exactly one of decode or reject",
            vector.name
        ));
    }
    Ok(())
}

fn resolve_bytes(wire_dir: &Path, vector: &ManifestVector) -> Result<Vec<u8>, String> {
    match (&vector.hex, &vector.file) {
        (None, None) => Err(format!("{}: need hex or file", vector.name)),
        (Some(hex), None) => decode_hex(&vector.name, hex),
        (None, Some(file)) => {
            let file_hex = read_hex_file(wire_dir, file)?;
            decode_hex(&vector.name, &file_hex)
        }
        (Some(hex), Some(file)) => {
            let inline = decode_hex(&vector.name, hex)?;
            let file_hex = read_hex_file(wire_dir, file)?;
            let from_file = decode_hex(&vector.name, &file_hex)?;
            if inline != from_file {
                return Err(format!(
                    "{}: hex field does not match file {file}",
                    vector.name
                ));
            }
            Ok(inline)
        }
    }
}

fn read_hex_file(wire_dir: &Path, file: &str) -> Result<String, String> {
    let path = wire_dir.join(file);
    fs::read_to_string(&path).map_err(|err| format!("read {}: {err}", path.display()))
}

fn decode_hex(name: &str, hex: &str) -> Result<Vec<u8>, String> {
    let compact: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if !compact.len().is_multiple_of(2) {
        return Err(format!("{name}: odd hex length"));
    }
    let mut out = Vec::with_capacity(compact.len() / 2);
    let bytes = compact.as_bytes();
    for chunk in bytes.chunks(2) {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| format!("{name}: invalid hex"))?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| format!("{name}: invalid hex"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
