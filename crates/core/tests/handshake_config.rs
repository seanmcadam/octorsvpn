// SPDX-License-Identifier: GPL-2.0-only

//! Handshake config validation, timers, Node ID helpers, and backoff.

use std::fs;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use octorsvpn_core::{
    Clock, FakeClock, HELLO_TIMEOUT, Handshake, HandshakeConfig, HandshakeEvent, HandshakeState,
    OsUrandom, RngSource, generate, generate_from, load_or_create, load_or_create_from,
    next_backoff, random_session, random_u64,
};
use octorsvpn_metrics::Registry;

struct ScriptedRng {
    draws: Vec<Result<[u8; 16], String>>,
}

impl RngSource for ScriptedRng {
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), String> {
        let next = if self.draws.is_empty() {
            Err("nodeid: urandom read: injected empty".to_string())
        } else {
            self.draws.remove(0)
        }?;
        if buf.len() != next.len() {
            return Err(format!("nodeid: urandom read: length {}", buf.len()));
        }
        buf.copy_from_slice(&next);
        Ok(())
    }
}

struct FailRng {
    message: &'static str,
}

impl RngSource for FailRng {
    fn fill_random(&mut self, _buf: &mut [u8]) -> Result<(), String> {
        Err(self.message.to_string())
    }
}

fn temp_dir() -> std::path::PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("octorsvpn-nodeid-{stamp}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn handshake_config_rejects_reserved_ids_and_strips_build_metadata() {
    let site = HandshakeConfig::new(0, [1; 16], 1, 1, 1, "v0.7.0-dev").unwrap_err();
    assert!(site.contains("site id 0"), "{site}");
    let node = HandshakeConfig::new(1, [0; 16], 1, 1, 1, "v0.7.0-dev").unwrap_err();
    assert!(node.contains("Node ID"), "{node}");
    let empty = HandshakeConfig::new(1, [1; 16], 1, 1, 1, "+meta").unwrap_err();
    assert!(empty.contains("software version"), "{empty}");
    let long = HandshakeConfig::new(1, [1; 16], 1, 1, 1, "v".repeat(65)).unwrap_err();
    assert!(long.contains("software version"), "{long}");

    let cfg = HandshakeConfig::new(9, [2; 16], 3, 4, 5, "v0.7.0-dev+build").expect("config");
    assert_eq!(cfg.software_version, "v0.7.0-dev");
    assert_eq!(cfg.hello_timeout, HELLO_TIMEOUT);
}

#[test]
fn handshake_getters_and_idle_events() {
    let clock = FakeClock::new();
    let mut hs = Handshake::with_embedded_table(
        HandshakeConfig::new(1, [1; 16], 10, 7, 3, "v0.7.0-dev").unwrap(),
    )
    .expect("hs");
    assert_eq!(hs.state(), HandshakeState::Idle);
    assert_eq!(hs.local().site_id, 1);
    assert!(hs.peer().is_none());
    assert!(hs.agreed().is_none());
    assert_eq!(hs.timeout(), HELLO_TIMEOUT);
    assert!(hs.deadline_us().is_none());
    assert!(!hs.timed_out(clock.now_us()));
    assert!(!hs.has_held_helloack());

    let ignored = hs.step(HandshakeEvent::Timeout, clock.now_us());
    assert!(ignored.is_empty());
    let started = hs.step(HandshakeEvent::Start, clock.now_us());
    assert_eq!(started.len(), 1);
    assert_eq!(hs.state(), HandshakeState::AwaitHello);
    assert!(hs.deadline_us().is_some());
    assert!(!hs.timed_out(clock.now_us()));
    clock.advance(HELLO_TIMEOUT);
    assert!(hs.timed_out(clock.now_us()));

    let again = hs.step(HandshakeEvent::Start, clock.now_us());
    assert!(again.is_empty(), "Start while awaiting Hello is a no-op");
}

#[test]
fn node_id_rejects_empty_state_dir_and_random_helpers_are_nonzero() {
    let err = load_or_create("").unwrap_err();
    assert!(err.contains("empty"), "{err}");
    let session = random_session().expect("session");
    assert_ne!(session, 0);
    let _nonce = random_u64().expect("nonce");

    let dir = temp_dir();
    let nested = dir.join("nested");
    let id = load_or_create(&nested).expect("create nested");
    assert_ne!(id, [0; 16]);
    let blocked = dir.join("blocked");
    fs::write(&blocked, b"file").unwrap();
    let err = load_or_create(&blocked).expect_err("state dir is a file");
    assert!(err.contains("nodeid"), "{err}");

    let as_dir = dir.join("as-dir");
    fs::create_dir_all(as_dir.join("node.id")).unwrap();
    let err = load_or_create(&as_dir).expect_err("node.id is a directory");
    assert!(err.contains("nodeid"), "{err}");

    let locked = dir.join("locked");
    fs::create_dir_all(&locked).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
        let err = load_or_create(&locked).expect_err("unwritable state dir");
        assert!(err.contains("nodeid"), "{err}");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn generate_from_redraws_all_zero_and_surfaces_rng_errors() {
    let mut redraw = ScriptedRng {
        draws: vec![Ok([0u8; 16]), Ok([7u8; 16])],
    };
    let id = generate_from(&mut redraw).expect("redraw");
    assert_eq!(id, [7u8; 16]);
    assert_ne!(id, [0u8; 16]);

    let mut zeros_only = ScriptedRng {
        draws: vec![Ok([0u8; 16]), Ok([0u8; 16]), Ok([9u8; 16])],
    };
    assert_eq!(
        generate_from(&mut zeros_only).expect("later draw"),
        [9u8; 16]
    );

    let mut open_fail = FailRng {
        message: "nodeid: urandom: injected open",
    };
    let err = generate_from(&mut open_fail).unwrap_err();
    assert!(err.contains("urandom"), "{err}");
    assert!(err.contains("injected open"), "{err}");

    let mut read_fail = FailRng {
        message: "nodeid: urandom read: injected read",
    };
    let err = generate_from(&mut read_fail).unwrap_err();
    assert!(err.contains("urandom read"), "{err}");

    let live = generate().expect("live urandom");
    assert_ne!(live, [0u8; 16]);
    let mut os = OsUrandom;
    let mut buf = [0u8; 16];
    os.fill_random(&mut buf).expect("os fill");
}

#[test]
fn load_or_create_from_uses_injected_rng_and_keeps_existing_file() {
    let dir = temp_dir();
    let mut fail = FailRng {
        message: "nodeid: urandom: injected",
    };
    let err = load_or_create_from(&dir, &mut fail).unwrap_err();
    assert!(err.contains("injected"), "{err}");
    assert!(!dir.join("node.id").exists());

    let mut rng = ScriptedRng {
        draws: vec![Ok([0u8; 16]), Ok([3u8; 16])],
    };
    let id = load_or_create_from(&dir, &mut rng).expect("create");
    assert_eq!(id, [3u8; 16]);
    assert_eq!(fs::read(dir.join("node.id")).unwrap(), [3u8; 16]);

    let mut unused = FailRng {
        message: "should not be called",
    };
    let again = load_or_create_from(&dir, &mut unused).expect("reload");
    assert_eq!(again, [3u8; 16]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn connect_backoff_starts_at_one_second() {
    assert_eq!(
        next_backoff(Duration::from_millis(100)),
        Duration::from_secs(1)
    );
}

#[test]
fn handshake_path_poll_timeout_before_deadline_is_idle() {
    let registry = Registry::from_pinned_catalog().expect("catalog");
    let clock = FakeClock::new();
    let path =
        octorsvpn_core::Path::new(&registry, 1, "wan", 7, octorsvpn_core::Family::Ipv4, 1500)
            .expect("path");
    let hs = Handshake::with_embedded_table(
        HandshakeConfig::new(1, [1; 16], 10, 7, 1, "v0.7.0-dev").unwrap(),
    )
    .expect("hs");
    let mut gated = octorsvpn_core::HandshakePath::new(&registry, path, hs).expect("gate");
    assert!(gated.poll_timeout(&registry, &clock).is_empty());
    let _ = gated.start(&clock);
    assert!(gated.poll_timeout(&registry, &clock).is_empty());
    clock.advance(HELLO_TIMEOUT);
    let retry = gated.poll_timeout(&registry, &clock);
    assert!(!retry.is_empty());
}
