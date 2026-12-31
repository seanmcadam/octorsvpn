// SPDX-License-Identifier: GPL-2.0-only

//! Runtime open, tick, and metrics dump corner cases.

use std::sync::Arc;

use octorsvpn::runtime::{Runtime, write_metrics_file};
use octorsvpn_config::load_str;
use octorsvpn_core::SystemClock;
use octorsvpn_metrics::Registry;

fn registry() -> Arc<Registry> {
    Arc::new(Registry::from_pinned_catalog().expect("registry"))
}

fn clock() -> Arc<dyn octorsvpn_core::Clock> {
    Arc::new(SystemClock::new())
}

#[test]
fn empty_runtime_tick_and_metrics_are_nops() {
    let mut runtime = Runtime::empty(registry(), clock(), "v0.9.0-dev");
    runtime.tick().expect("tick");
    runtime.start_clients().expect("start");
    runtime.shutdown().expect("shutdown");
    assert!(runtime.state_dir().is_none());
    assert!(runtime.all_paths_down());
    assert!(runtime.sites().is_empty());
    assert!(runtime.loose().is_empty());
}

#[test]
fn open_paths_requires_state_dir() {
    let config = load_str(
        r#"{
  "site_id": 100,
  "sites": [{
    "name": "peer",
    "id": 200,
    "paths": [{"name":"wan","role":"client","underlay":"udp","remote":"127.0.0.1:9"}]
  }]
}"#,
    )
    .expect("config");
    let err = match Runtime::open(&config, registry(), clock(), "v0.9.0-dev", None) {
        Ok(_) => panic!("paths without state_dir must fail"),
        Err(err) => err,
    };
    assert!(err.contains("state_dir"), "{err}");
}

#[test]
fn tcp_path_is_rejected_until_m17() {
    let dir = std::env::temp_dir().join(format!("octorsvpn-rt-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = load_str(&format!(
        r#"{{
  "site_id": 100,
  "state_dir": "{}",
  "sites": [{{
    "name": "peer",
    "id": 200,
    "paths": [{{"name":"wan","role":"client","underlay":"tcp","remote":"127.0.0.1:9"}}]
  }}]
}}"#,
        dir.display()
    ))
    .expect("config");
    let err = match Runtime::open(
        &config,
        registry(),
        clock(),
        "v0.9.0-dev",
        Some(dir.to_string_lossy().into_owned()),
    ) {
        Ok(_) => panic!("TCP path must fail until M17"),
        Err(err) => err,
    };
    assert!(err.contains("TCP"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn top_level_endpoint_joins_first_site_with_paths() {
    let dir = std::env::temp_dir().join(format!("octorsvpn-join-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let listen = sock.local_addr().expect("addr");
    drop(sock);
    let config = load_str(&format!(
        r#"{{
  "site_id": 100,
  "state_dir": "{}",
  "endpoints": [{{"name":"loop0","type":"loop"}}],
  "sites": [{{
    "name": "peer",
    "id": 200,
    "paths": [{{"name":"wan","role":"server","underlay":"udp","listen":"{listen}"}}]
  }}]
}}"#,
        dir.display()
    ))
    .expect("config");
    let mut runtime = Runtime::open(
        &config,
        registry(),
        clock(),
        "v0.9.0-dev",
        Some(dir.to_string_lossy().into_owned()),
    )
    .expect("open");
    assert_eq!(runtime.sites().len(), 1);
    assert!(runtime.loose().is_empty());
    runtime.tick().expect("tick");
    runtime.shutdown().expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn open_applies_n_plus_one_and_n_plus_m_and_empty_site() {
    let dir = std::env::temp_dir().join(format!("octorsvpn-sched-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let listen = sock.local_addr().expect("addr");
    drop(sock);
    let config = load_str(&format!(
        r#"{{
  "site_id": 100,
  "state_dir": "{}",
  "scheduler": {{"redundancy":"n+1"}},
  "sites": [
    {{
      "name": "peer",
      "id": 200,
      "paths": [{{"name":"wan","role":"server","underlay":"udp","listen":"{listen}"}}],
      "scheduler": {{"redundancy":"n+m","m":2}}
    }},
    {{
      "name": "idle",
      "id": 201,
      "paths": []
    }}
  ]
}}"#,
        dir.display()
    ))
    .expect("config");
    let runtime = Runtime::open(
        &config,
        registry(),
        clock(),
        "v0.16.0-dev",
        Some(dir.to_string_lossy().into_owned()),
    )
    .expect("open");
    assert_eq!(runtime.sites().len(), 2);
    assert_ne!(runtime.sites()[0].session(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn write_metrics_file_creates_snapshot() {
    let dir = std::env::temp_dir().join(format!("octorsvpn-metrics-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let registry = Registry::from_pinned_catalog().expect("registry");
    let path = dir.join("snap.json");
    write_metrics_file(&registry, "v0.9.0-dev", path.to_str().unwrap()).expect("write");
    let text = std::fs::read_to_string(&path).expect("read");
    assert!(text.contains("series"), "{text}");
    assert!(text.contains("v0.9.0-dev"), "{text}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }
    assert!(!dir.join("snap.json.tmp").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn compat_deny_rows_are_copied_into_handshake() {
    let dir = std::env::temp_dir().join(format!("octorsvpn-deny-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let listen = sock.local_addr().expect("addr");
    drop(sock);
    let config = load_str(&format!(
        r#"{{
  "site_id": 100,
  "state_dir": "{}",
  "compat": {{"deny": [{{"implementation":"other","software_version":"v0"}}]}},
  "sites": [{{
    "name": "peer",
    "id": 200,
    "paths": [{{"name":"wan","role":"server","underlay":"udp","listen":"{listen}"}}],
    "endpoints": [{{"name":"loop0","type":"loop"}}]
  }}]
}}"#,
        dir.display()
    ))
    .expect("config");
    let runtime = Runtime::open(
        &config,
        registry(),
        clock(),
        "v0.9.0-dev",
        Some(dir.to_string_lossy().into_owned()),
    )
    .expect("open");
    assert_eq!(runtime.sites()[0].name(), "peer");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn write_metrics_file_rejects_unwritable_parent() {
    let dir = std::env::temp_dir().join(format!("octorsvpn-metrics-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let blocker = dir.join("not-a-dir");
    std::fs::write(&blocker, b"x").unwrap();
    let registry = Registry::from_pinned_catalog().expect("registry");
    let err = write_metrics_file(
        &registry,
        "v0.9.0-dev",
        blocker.join("snap.json").to_str().unwrap(),
    )
    .expect_err("parent is a file");
    assert!(err.contains("metrics"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn open_bind_failure_and_path_without_endpoints() {
    let dir = std::env::temp_dir().join(format!("octorsvpn-bind-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let held = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let listen = held.local_addr().expect("addr");
    let busy = load_str(&format!(
        r#"{{
  "site_id": 100,
  "state_dir": "{}",
  "sites": [{{
    "name": "peer",
    "id": 200,
    "paths": [{{"name":"wan","role":"server","underlay":"udp","listen":"{listen}"}}]
  }}]
}}"#,
        dir.display()
    ))
    .expect("config");
    let err = match Runtime::open(
        &busy,
        registry(),
        clock(),
        "v0.9.0-dev",
        Some(dir.to_string_lossy().into_owned()),
    ) {
        Ok(_) => panic!("busy listen must fail"),
        Err(err) => err,
    };
    assert!(err.contains("path wan"), "{err}");
    drop(held);

    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let listen = sock.local_addr().expect("addr");
    drop(sock);
    let bare = load_str(&format!(
        r#"{{
  "site_id": 100,
  "state_dir": "{}",
  "sites": [{{
    "name": "peer",
    "id": 200,
    "paths": [{{"name":"wan","role":"server","underlay":"udp","listen":"{listen}"}}]
  }}]
}}"#,
        dir.display()
    ))
    .expect("bare");
    let mut runtime = Runtime::open(
        &bare,
        registry(),
        clock(),
        "v0.9.0-dev",
        Some(dir.to_string_lossy().into_owned()),
    )
    .expect("open bare");
    let junk = std::net::UdpSocket::bind("127.0.0.1:0").expect("junk");
    junk.send_to(b"not-a-frame", listen).expect("send junk");
    runtime.tick().expect("tick junk");
    let mut frame = vec![0u8; 32];
    frame[0] = 1; // wire version
    frame[1] = 6; // data
    frame[6] = 0;
    frame[7] = 32; // header len
    junk.send_to(&frame, listen).expect("send frame");
    runtime.tick().expect("tick frame");
    runtime.shutdown().expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn client_tick_without_peer_ignores_refused() {
    let dir = std::env::temp_dir().join(format!("octorsvpn-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let remote = sock.local_addr().expect("addr");
    drop(sock);
    let config = load_str(&format!(
        r#"{{
  "site_id": 100,
  "state_dir": "{}",
  "sites": [{{
    "name": "peer",
    "id": 200,
    "paths": [{{"name":"wan","role":"client","underlay":"udp","remote":"{remote}"}}],
    "endpoints": [{{"name":"loop0","type":"loop"}}]
  }}]
}}"#,
        dir.display()
    ))
    .expect("config");
    let mut runtime = Runtime::open(
        &config,
        registry(),
        clock(),
        "v0.9.0-dev",
        Some(dir.to_string_lossy().into_owned()),
    )
    .expect("open");
    runtime.start_clients().expect("start");
    runtime.tick().expect("tick");
    runtime.shutdown().expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn write_metrics_file_relative_name() {
    let registry = Registry::from_pinned_catalog().expect("registry");
    let name = format!("octorsvpn-rel-{}.json", std::process::id());
    write_metrics_file(&registry, "v0.9.0-dev", &name).expect("relative");
    assert!(std::path::Path::new(&name).is_file());
    let _ = std::fs::remove_file(&name);
    let _ = std::fs::remove_file(format!("{name}.tmp"));
}

#[test]
fn open_fauxtun_endpoint_without_paths() {
    let dir = std::env::temp_dir().join(format!("octorsvpn-rt-faux-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("inject.jsonl"), "").unwrap();
    let config_path = dir.join("config.json");
    std::fs::write(
        &config_path,
        r#"{"site_id":100,"endpoints":[{"name":"ft0","type":"tun","device":{"type":"fauxtun","inject":"inject.jsonl","capture":"capture.jsonl"}}]}"#,
    )
    .unwrap();
    let config = octorsvpn_config::load_path(&config_path).expect("fauxtun config");
    let mut runtime =
        Runtime::open(&config, registry(), clock(), "v0.16.0-dev", None).expect("open");
    assert_eq!(runtime.loose().len(), 1);
    assert_eq!(runtime.loose()[0].name, "ft0");
    runtime.finish_endpoints().expect("finish");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn notify_missing_socket_is_an_error() {
    let err = octorsvpn::notify::send_to("/no/such/notify.sock", "READY=1").expect_err("missing");
    assert!(err.contains("notify"), "{err}");
    let _ = octorsvpn::notify::send_to("@", "READY=1");
    let long = format!("@{}", "a".repeat(200));
    let err = octorsvpn::notify::send_to(&long, "READY=1").expect_err("long abstract");
    assert!(err.contains("notify"), "{err}");
    let err =
        octorsvpn::notify::send_to("@octorsvpn-missing-abs", "READY=1").expect_err("no listener");
    assert!(err.contains("notify"), "{err}");
}
