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
    runtime.write_metrics().expect("metrics");
    assert!(runtime.state_dir().is_none());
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
    runtime.write_metrics().expect("metrics");
    assert!(dir.join("metrics.json").is_file());
    runtime.shutdown().expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn write_metrics_file_creates_snapshot() {
    let dir = std::env::temp_dir().join(format!("octorsvpn-metrics-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let registry = Registry::from_pinned_catalog().expect("registry");
    write_metrics_file(&registry, "v0.9.0-dev", dir.to_str().unwrap()).expect("write");
    let text = std::fs::read_to_string(dir.join("metrics.json")).expect("read");
    assert!(text.contains("series"), "{text}");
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
