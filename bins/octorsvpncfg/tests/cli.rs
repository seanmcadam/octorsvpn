// SPDX-License-Identifier: GPL-2.0-only

use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_octorsvpncfg"))
}

fn example(name: &str) -> String {
    format!("../../third_party/octovpn-protocol/schema/examples/{name}")
}

fn temp_dir() -> std::path::PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("octorsvpncfg-{stamp}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn validate_accepts_valid_minimal() {
    let output = bin()
        .args(["validate", &example("valid-minimal.json")])
        .output()
        .expect("validate");
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn validate_rejects_unknown_field() {
    let output = bin()
        .args(["validate", &example("invalid-unknown-field.json")])
        .output()
        .expect("validate");
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("OVPN-E2002"), "{stderr}");
}

#[test]
fn validate_rejects_missing_site_id() {
    let output = bin()
        .args(["validate", &example("invalid-site-id-missing.json")])
        .output()
        .expect("validate");
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("OVPN-E2006"), "{stderr}");
}

#[test]
fn validate_rejects_invalid_route_table_name() {
    let output = bin()
        .args(["validate", &example("invalid-route-table-name.json")])
        .output()
        .expect("validate");
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("OVPN-E2009"), "{stderr}");
}

#[test]
fn validate_rejects_local_site_id_conflict() {
    let output = bin()
        .args([
            "validate",
            &example("invalid-local-site-id-equals-remote.json"),
        ])
        .output()
        .expect("validate");
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("OVPN-E2011"), "{stderr}");
}

#[test]
fn validate_rejects_invalid_generator_keys() {
    let output = bin()
        .args(["validate", &example("invalid-generator-keys-on-loop.json")])
        .output()
        .expect("validate");
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("OVPN-E2010"), "{stderr}");
}

#[test]
fn init_then_validate() {
    let dir = temp_dir();
    let path = dir.join("c.json");
    let init = bin()
        .args(["init", path.to_str().unwrap()])
        .output()
        .expect("init");
    assert!(init.status.success(), "{init:?}");
    let text = fs::read_to_string(&path).unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).expect("json");
    let site_id = value["site_id"].as_u64().expect("site_id");
    assert_ne!(site_id, 0);
    let validate = bin()
        .args(["validate", path.to_str().unwrap()])
        .output()
        .expect("validate");
    assert!(validate.status.success(), "{validate:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_site_id_round_trips() {
    let dir = temp_dir();
    let path = dir.join("explicit.json");
    let init = bin()
        .args(["init", "--site-id", "4242", path.to_str().unwrap()])
        .output()
        .expect("init");
    assert!(init.status.success(), "{init:?}");
    let text = fs::read_to_string(&path).unwrap();
    assert_eq!(text, "{\n  \"site_id\": 4242\n}\n");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_omitted_site_id_is_nonzero_and_differs() {
    let first = bin().args(["init"]).output().expect("init 1");
    let second = bin().args(["init"]).output().expect("init 2");
    assert!(first.status.success(), "{first:?}");
    assert!(second.status.success(), "{second:?}");
    let a: serde_json::Value = serde_json::from_slice(&first.stdout).expect("json 1");
    let b: serde_json::Value = serde_json::from_slice(&second.stdout).expect("json 2");
    let id_a = a["site_id"].as_u64().expect("site_id a");
    let id_b = b["site_id"].as_u64().expect("site_id b");
    assert_ne!(id_a, 0);
    assert_ne!(id_b, 0);
    assert_ne!(id_a, id_b);
}

#[test]
fn init_site_id_zero_is_usage_error() {
    let output = bin()
        .args(["init", "--site-id", "0"])
        .output()
        .expect("init");
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn fmt_is_idempotent() {
    let path = example("valid-minimal.json");
    let first = bin().args(["fmt", &path]).output().expect("fmt");
    assert!(first.status.success(), "{first:?}");
    let once = String::from_utf8(first.stdout).unwrap();
    let dir = temp_dir();
    let tmp = dir.join("fmt.json");
    fs::write(&tmp, &once).unwrap();
    let second = bin()
        .args(["fmt", tmp.to_str().unwrap()])
        .output()
        .expect("fmt again");
    assert!(second.status.success(), "{second:?}");
    let twice = String::from_utf8(second.stdout).unwrap();
    assert_eq!(once, twice);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cert_writes_pair() {
    let dir = temp_dir();
    let cert = dir.join("api.crt");
    let key = dir.join("api.key");
    let output = bin()
        .args([
            "cert",
            "--cert",
            cert.to_str().unwrap(),
            "--key",
            key.to_str().unwrap(),
            "--host",
            "localhost",
            "--host",
            "127.0.0.1",
            "--host",
            "::1",
        ])
        .output()
        .expect("cert");
    assert!(output.status.success(), "{output:?}");
    let cert_pem = fs::read_to_string(&cert).unwrap();
    assert!(cert_pem.contains("BEGIN CERTIFICATE"));
    let _ = fs::remove_dir_all(&dir);
}
