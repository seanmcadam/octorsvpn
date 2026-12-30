// SPDX-License-Identifier: GPL-2.0-only

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use octorsvpn_config::generate_self_signed;

#[test]
fn cert_writes_pem_pair_and_refuses_overwrite() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("octorsvpn-cert-{stamp}"));
    fs::create_dir_all(&dir).unwrap();
    let cert = dir.join("api.crt");
    let key = dir.join("api.key");
    generate_self_signed(
        &cert,
        &key,
        &["localhost".into(), "127.0.0.1".into(), "::1".into()],
    )
    .expect("generate");

    let cert_pem = fs::read_to_string(&cert).unwrap();
    let key_pem = fs::read_to_string(&key).unwrap();
    assert!(cert_pem.contains("BEGIN CERTIFICATE"), "{cert_pem}");
    assert!(
        key_pem.contains("BEGIN PRIVATE KEY") || key_pem.contains("BEGIN EC PRIVATE KEY"),
        "{key_pem}"
    );

    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let err = generate_self_signed(&cert, &key, &["localhost".into()]).expect_err("overwrite");
    assert_eq!(err.code, "OVPN-E2001");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cert_refuses_existing_key_and_creates_parent_dirs() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("octorsvpn-cert-key-{stamp}"));
    fs::create_dir_all(&dir).unwrap();
    let existing_key = dir.join("taken.key");
    fs::write(&existing_key, b"already").unwrap();
    let err = generate_self_signed(&dir.join("fresh.crt"), &existing_key, &[]).expect_err("key");
    assert_eq!(err.code, "OVPN-E2001");
    assert!(err.reason.contains("private key already exists"), "{err}");

    let nested_cert = dir.join("nested").join("api.crt");
    let nested_key = dir.join("nested").join("api.key");
    generate_self_signed(&nested_cert, &nested_key, &[]).expect("default localhost SAN");

    let blocker = dir.join("not-dir");
    fs::write(&blocker, b"x").unwrap();
    let err = generate_self_signed(&blocker.join("api.crt"), &dir.join("other.key"), &[])
        .expect_err("parent is a file");
    assert_eq!(err.code, "OVPN-E2001");
    let pem = fs::read_to_string(&nested_cert).unwrap();
    assert!(pem.contains("BEGIN CERTIFICATE"), "{pem}");
    let _ = fs::remove_dir_all(&dir);
}
