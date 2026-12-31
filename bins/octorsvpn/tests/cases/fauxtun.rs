// SPDX-License-Identifier: GPL-2.0-only

//! Single-path fauxtun site loopback: inject -> site -> path -> peer ->
//! back -> capture. IPv4 and IPv6. Wait on capture metrics, not sleeps.

use std::fs;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use octorsvpn::runtime::Runtime;
use octorsvpn_config::load_path;
use octorsvpn_core::{Family, FamilyCoverage, SystemClock};
use octorsvpn_endpoint::{decode_hex, encode_hex, swap_addresses};
use octorsvpn_metrics::Registry;

const WAIT: Duration = Duration::from_secs(15);

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "octorsvpn-fauxtun-lb-{label}-{}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn free_listen(family: Family) -> String {
    let bind = match family {
        Family::Ipv4 => "127.0.0.1:0",
        Family::Ipv6 => "[::1]:0",
    };
    let sock = UdpSocket::bind(bind).unwrap_or_else(|err| panic!("bind {bind}: {err}"));
    sock.local_addr().expect("local").to_string()
}

fn frame_hex(inner: Family) -> &'static str {
    match inner {
        Family::Ipv4 => "4500001c0000000040fdf5e1c0000201c00002020000000000000000",
        Family::Ipv6 => {
            "600000000008fd4020010db800000000000000000000000120010db80000000000000000000000020000000000000000"
        }
    }
}

fn write_config(path: &Path, text: &str) {
    fs::write(path, text).expect("write config");
}

fn site_config(
    local: u32,
    remote: u32,
    role: &str,
    listen: &str,
    remote_addr: &str,
    endpoint: &str,
    state_dir: &Path,
) -> String {
    let mut path = format!(r#"{{"name":"wan","role":"{role}","underlay":"udp""#);
    if !listen.is_empty() {
        path.push_str(&format!(r#","listen":"{listen}""#));
    }
    if !remote_addr.is_empty() {
        path.push_str(&format!(r#","remote":"{remote_addr}""#));
    }
    path.push('}');
    format!(
        r#"{{
  "site_id": {local},
  "state_dir": "{}",
  "sites": [{{
    "name": "peer",
    "id": {remote},
    "paths": [{path}],
    "endpoints": [{endpoint}]
  }}]
}}
"#,
        state_dir.display()
    )
}

fn captured(registry: &Registry) -> f64 {
    registry
        .snapshot()
        .series
        .iter()
        .find(|sample| sample.name == "fauxtun_captured_total")
        .map(|sample| sample.value)
        .unwrap_or(0.0)
}

fn run_loopback(underlay: Family, inner: Family) {
    let _guard = super::loopback::loopback_guard();
    let dir = temp_dir(&format!("{}-{}", underlay.as_str(), inner.as_str()));
    let listen = free_listen(underlay);
    let server_state = dir.join("server-state");
    let client_state = dir.join("client-state");
    fs::create_dir_all(&server_state).unwrap();
    fs::create_dir_all(&client_state).unwrap();
    let inject = dir.join("inject.jsonl");
    let capture = dir.join("capture.jsonl");
    fs::write(
        &inject,
        format!("{{\"t_us\":0,\"hex\":\"{}\"}}\n", frame_hex(inner)),
    )
    .unwrap();
    let server_cfg_path = dir.join("server.json");
    let client_cfg_path = dir.join("client.json");
    write_config(
        &server_cfg_path,
        &site_config(
            200,
            100,
            "server",
            &listen,
            "",
            r#"{"name":"loop0","type":"loop"}"#,
            &server_state,
        ),
    );
    let client_endpoint = format!(
        r#"{{"name":"ft0","type":"tun","device":{{"type":"fauxtun","inject":"{}","capture":"{}"}}}}"#,
        inject.display(),
        capture.display()
    );
    write_config(
        &client_cfg_path,
        &site_config(
            100,
            200,
            "client",
            "",
            &listen,
            &client_endpoint,
            &client_state,
        ),
    );
    let server_cfg = load_path(&server_cfg_path).expect("server config");
    let client_cfg = load_path(&client_cfg_path).expect("client config");
    let server_reg = Arc::new(Registry::from_pinned_catalog().expect("reg"));
    let client_reg = Arc::new(Registry::from_pinned_catalog().expect("reg"));
    let clock: Arc<dyn octorsvpn_core::Clock> = Arc::new(SystemClock::new());
    let mut server = Runtime::open(
        &server_cfg,
        Arc::clone(&server_reg),
        Arc::clone(&clock),
        "v0.15.0-dev",
        Some(server_state.to_string_lossy().into_owned()),
    )
    .expect("server open");
    let mut client = Runtime::open(
        &client_cfg,
        Arc::clone(&client_reg),
        clock,
        "v0.15.0-dev",
        Some(client_state.to_string_lossy().into_owned()),
    )
    .expect("client open");
    client.start_clients().expect("client start");
    let deadline = Instant::now() + WAIT;
    loop {
        server.tick().expect("server tick");
        client.tick().expect("client tick");
        server.tick().expect("server drain");
        client.tick().expect("client drain");
        if captured(&client_reg) >= 1.0 {
            break;
        }
        if Instant::now() > deadline {
            panic!(
                "fauxtun loopback timeout underlay={} inner={} captured={}",
                underlay.as_str(),
                inner.as_str(),
                captured(&client_reg)
            );
        }
        thread::yield_now();
    }
    client.finish_endpoints().expect("client finish");
    server.shutdown().expect("server close");
    let body = fs::read_to_string(&capture).expect("capture file");
    let line = body.lines().next().expect("capture line");
    let value: serde_json::Value = serde_json::from_str(line).expect("capture json");
    assert_eq!(
        value["t_us"], 0,
        "loopback capture t_us is the inject offset"
    );
    let mut bounced = decode_hex(frame_hex(inner)).expect("frame");
    swap_addresses(&mut bounced).expect("loop bounce");
    assert_eq!(value["hex"], encode_hex(&bounced));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fauxtun_site_loopback_ipv4_and_ipv6() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("fauxtun-site-loopback", |underlay| {
        for inner in [Family::Ipv4, Family::Ipv6] {
            run_loopback(underlay, inner);
        }
    });
    coverage.check().expect("ipv4 and ipv6");
}
