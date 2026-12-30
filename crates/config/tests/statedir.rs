// SPDX-License-Identifier: GPL-2.0-only

//! state_dir resolution, empty path, live system_level, and init helpers.

use octorsvpn_config::{
    OsSystemLevel, SYSTEM_STATE_DIR, SystemLevel, format_json, init_document,
    init_document_with_site_id, load_str, resolve_state_dir, resolve_state_dir_for,
    resolve_state_dir_with, system_level,
};

struct Probe {
    uid: u32,
    systemd: bool,
}

impl SystemLevel for Probe {
    fn effective_uid(&self) -> u32 {
        self.uid
    }

    fn running_under_systemd(&self) -> bool {
        self.systemd
    }
}

#[test]
fn empty_state_dir_is_invalid() {
    let err = resolve_state_dir_for(Some(""), false).unwrap_err();
    assert_eq!(err.code, "OVPN-E2001");
    assert!(err.reason.contains("non-empty"), "{err}");

    let load = load_str(r#"{"site_id":100,"state_dir":""}"#).unwrap_err();
    assert_eq!(load.code, "OVPN-E2001");
}

#[test]
fn state_dir_required_error_displays_e2012() {
    let err = resolve_state_dir_for(None, false).unwrap_err();
    assert_eq!(err.code, "OVPN-E2012");
    let text = err.to_string();
    assert!(text.contains("OVPN-E2012"), "{text}");
    assert!(text.contains("state_dir required"), "{text}");
    assert!(text.contains("key=state_dir"), "{text}");
}

#[test]
fn resolve_state_dir_matches_injected_system_level() {
    let live = resolve_state_dir(None);
    if system_level() {
        assert_eq!(live.expect("system default"), SYSTEM_STATE_DIR);
    } else {
        let err = live.expect_err("non-root missing");
        assert_eq!(err.code, "OVPN-E2012");
        assert!(err.reason.contains("state_dir MUST be set"), "{err}");
    }
    assert_eq!(
        resolve_state_dir(Some("/tmp/octorsvpn-state")).unwrap(),
        "/tmp/octorsvpn-state"
    );
}

#[test]
fn probe_root_and_systemd_default_to_system_dir() {
    let root = Probe {
        uid: 0,
        systemd: false,
    };
    assert_eq!(
        resolve_state_dir_with(None, &root).expect("root default"),
        SYSTEM_STATE_DIR
    );

    let systemd = Probe {
        uid: 1000,
        systemd: true,
    };
    assert_eq!(
        resolve_state_dir_with(None, &systemd).expect("systemd default"),
        SYSTEM_STATE_DIR
    );

    let both = Probe {
        uid: 0,
        systemd: true,
    };
    assert_eq!(
        resolve_state_dir_with(None, &both).expect("root under systemd"),
        SYSTEM_STATE_DIR
    );
}

#[test]
fn probe_non_root_missing_state_dir_is_e2012() {
    let user = Probe {
        uid: 1000,
        systemd: false,
    };
    let err = resolve_state_dir_with(None, &user).unwrap_err();
    assert_eq!(err.code, "OVPN-E2012");
    assert!(err.reason.contains("state_dir MUST be set"), "{err}");
}

#[test]
fn probe_honors_explicit_dir_for_root_and_non_root() {
    let user = Probe {
        uid: 1000,
        systemd: false,
    };
    assert_eq!(
        resolve_state_dir_with(Some("/tmp/octorsvpn-explicit"), &user).unwrap(),
        "/tmp/octorsvpn-explicit"
    );
    let root = Probe {
        uid: 0,
        systemd: false,
    };
    assert_eq!(
        resolve_state_dir_with(Some("/var/lib/custom"), &root).unwrap(),
        "/var/lib/custom"
    );
    let err = resolve_state_dir_with(Some(""), &user).unwrap_err();
    assert_eq!(err.code, "OVPN-E2001");
}

#[test]
fn live_os_probe_matches_system_level() {
    let live = OsSystemLevel;
    let expected = live.effective_uid() == 0 || live.running_under_systemd();
    assert_eq!(system_level(), expected);
    let resolved = resolve_state_dir_with(None, &live);
    if expected {
        assert_eq!(resolved.expect("system default"), SYSTEM_STATE_DIR);
    } else {
        assert_eq!(resolved.unwrap_err().code, "OVPN-E2012");
    }
}

#[test]
fn init_document_generates_nonzero_site_id_and_rejects_zero() {
    let text = init_document().expect("generated");
    let config = load_str(&text).expect("loads");
    assert_ne!(config.site_id, 0);
    let err = init_document_with_site_id(0).unwrap_err();
    assert!(err.contains("reserved"), "{err}");
}

#[test]
fn format_json_rejects_invalid_input() {
    let err = format_json("{").unwrap_err();
    assert_eq!(err.code, "OVPN-E2001");
}
