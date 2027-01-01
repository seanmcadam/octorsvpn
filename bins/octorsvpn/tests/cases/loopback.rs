// SPDX-License-Identifier: GPL-2.0-only

//! M10 loopback end to end. In-process Runtime harness plus a two-process
//! gate on 127.0.0.1 and ::1. Bounded timeouts; no silent retries.

use std::fs;
use std::io::{BufRead, BufReader};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use octorsvpn::runtime::Runtime;
use octorsvpn_config::load_str;
use octorsvpn_core::{Family, FamilyCoverage, SystemClock};
use octorsvpn_metrics::Registry;
use serde_json::Value;

const COUNT: u64 = 10_000;
const RATE: u64 = 2_000;
const RTT_LIMIT: f64 = 0.050;
const WAIT: Duration = Duration::from_secs(45);
static LOOPBACK_LOCK: Mutex<()> = Mutex::new(());

pub(super) fn loopback_guard() -> MutexGuard<'static, ()> {
    LOOPBACK_LOCK
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

fn daemon_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_octorsvpn"))
}

fn peer_bin() -> PathBuf {
    daemon_bin()
        .parent()
        .expect("bin dir")
        .join("octorsvpn-peer")
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "octorsvpn-m10-{label}-{}-{}",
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

struct DaemonSpec<'a> {
    local: u32,
    remote: u32,
    role: &'a str,
    listen: &'a str,
    remote_addr: &'a str,
    endpoint_type: &'a str,
    endpoint_name: &'a str,
    family: &'a str,
    state_dir: &'a Path,
}

fn daemon_config(spec: DaemonSpec<'_>) -> String {
    let DaemonSpec {
        local,
        remote,
        role,
        listen,
        remote_addr,
        endpoint_type,
        endpoint_name,
        family,
        state_dir,
    } = spec;
    let mut path = format!(r#"{{"name":"wan","role":"{role}","underlay":"udp""#);
    if !listen.is_empty() {
        path.push_str(&format!(r#","listen":"{listen}""#));
    }
    if !remote_addr.is_empty() {
        path.push_str(&format!(r#","remote":"{remote_addr}""#));
    }
    path.push('}');
    let mut endpoint = format!(r#"{{"name":"{endpoint_name}","type":"{endpoint_type}""#);
    if endpoint_type == "generator" {
        endpoint.push_str(&format!(
            r#","packet_size":128,"rate_pps":{RATE},"count":{COUNT},"family":"{family}""#
        ));
    }
    endpoint.push('}');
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

fn write_config(path: &Path, text: &str) {
    fs::write(path, text).expect("write config");
}

struct Snap {
    series: Vec<Value>,
}

impl Snap {
    fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path).map_err(|err| err.to_string())?;
        let value: Value = serde_json::from_str(&raw).map_err(|err| err.to_string())?;
        let series = value["series"]
            .as_array()
            .cloned()
            .ok_or_else(|| "series missing".to_string())?;
        Ok(Self { series })
    }

    fn sum(&self, name: &str, label: &str, value: &str) -> f64 {
        self.series
            .iter()
            .filter(|sample| sample["name"] == name && sample["labels"][label] == value)
            .map(|sample| sample["value"].as_f64().unwrap_or(0.0))
            .sum()
    }

    fn value(&self, name: &str, endpoint: &str) -> f64 {
        self.series
            .iter()
            .find(|sample| sample["name"] == name && sample["labels"]["endpoint"] == endpoint)
            .and_then(|sample| sample["value"].as_f64())
            .unwrap_or(0.0)
    }
}

struct Proc {
    child: Child,
}

impl Proc {
    fn start(bin: &Path, args: &[&str]) -> Self {
        let child = Command::new(bin)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|err| panic!("spawn {}: {err}", bin.display()));
        Self { child }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn signal(&self, sig: &str) {
        let status = Command::new("kill")
            .args([sig, &self.pid().to_string()])
            .status()
            .expect("kill");
        assert!(status.success(), "kill {sig} {}", self.pid());
    }

    fn wait_ready(&mut self, marker: &str) {
        let stderr = self.child.stderr.take().expect("stderr");
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut reader = BufReader::new(stderr);
        let mut seen = String::new();
        while Instant::now() < deadline {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    seen.push_str(&line);
                    if seen.contains(marker) {
                        thread::spawn(move || {
                            let mut rest = String::new();
                            let _ = reader.read_to_string(&mut rest);
                        });
                        return;
                    }
                }
                Err(_) => break,
            }
        }
        panic!("process did not become ready ({marker}):\n{seen}");
    }

    fn stop(&mut self) {
        if self.child.try_wait().ok().flatten().is_some() {
            return;
        }
        self.signal("-TERM");
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                assert!(status.success(), "process exited {status}");
                return;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                panic!("process did not exit after SIGTERM");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn wait_received(metrics: &Path, proc: &Proc, want: f64) -> Snap {
    let deadline = Instant::now() + WAIT;
    let mut last = None;
    while Instant::now() < deadline {
        let mut sample = Vec::new();
        sample_rtts(metrics, proc, &mut sample);
        if let Ok(snap) = Snap::load(metrics) {
            if snap.sum("gen_received_total", "endpoint", "gen0") >= want {
                return snap;
            }
            last = Some(snap);
        }
        thread::sleep(Duration::from_millis(50));
    }
    if let Some(snap) = last {
        panic!(
            "timeout waiting for {want} replies in {}: sent={} recv={} rtt={}",
            metrics.display(),
            snap.sum("gen_sent_total", "endpoint", "gen0"),
            snap.sum("gen_received_total", "endpoint", "gen0"),
            snap.value("gen_rtt_seconds", "gen0")
        );
    }
    panic!("timeout waiting for metrics in {}", metrics.display());
}

fn assert_pass_bar(snap: &Snap) {
    let sent = snap.sum("gen_sent_total", "endpoint", "gen0");
    let recv = snap.sum("gen_received_total", "endpoint", "gen0");
    assert_eq!(sent, COUNT as f64, "sent {sent}");
    assert_eq!(recv, COUNT as f64, "recv {recv}");
    let rtt = snap.value("gen_rtt_seconds", "gen0");
    assert!(rtt > 0.0 && rtt < RTT_LIMIT, "rtt {rtt}");
    let routed = snap
        .series
        .iter()
        .find(|sample| sample["name"] == "site_packets_routed_total")
        .and_then(|sample| sample["value"].as_f64())
        .unwrap_or(0.0);
    assert!(routed >= COUNT as f64, "routed {routed}");
}

fn wait_snapshot(metrics: &Path) -> String {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Ok(body) = fs::read_to_string(metrics)
            && body.contains("\"version\"")
        {
            return body;
        }
        if Instant::now() > deadline {
            panic!("snapshot missing at {}", metrics.display());
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn sample_rtts(metrics: &Path, proc: &Proc, samples: &mut Vec<f64>) {
    let before = fs::read_to_string(metrics).unwrap_or_default();
    proc.signal("-USR1");
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        if let Ok(body) = fs::read_to_string(metrics)
            && body != before
            && body.contains("\"version\"")
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    if let Ok(snap) = Snap::load(metrics) {
        let rtt = snap.value("gen_rtt_seconds", "gen0");
        if rtt > 0.0 {
            samples.push(rtt);
        }
    }
}

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn report_rtt(label: &str, mut samples: Vec<f64>) {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = percentile(&samples, 0.50);
    let p99 = percentile(&samples, 0.99);
    let max = samples.last().copied().unwrap_or(0.0);
    eprintln!(
        "{label}: rtt_samples={} p50={p50:.6} p99={p99:.6} max={max:.6}",
        samples.len()
    );
    assert!(p99 < RTT_LIMIT, "{label} p99 rtt {p99}");
    let _ = max;
}

fn run_in_process(underlay: Family, inner: &str) {
    let _guard = loopback_guard();
    let dir = temp_dir("inproc");
    let listen = free_listen(underlay);
    let server_state = dir.join("server-state");
    let client_state = dir.join("client-state");
    fs::create_dir_all(&server_state).unwrap();
    fs::create_dir_all(&client_state).unwrap();
    let server_cfg = load_str(&daemon_config(DaemonSpec {
        local: 200,
        remote: 100,
        role: "server",
        listen: &listen,
        remote_addr: "",
        endpoint_type: "loop",
        endpoint_name: "loop0",
        family: "",
        state_dir: &server_state,
    }))
    .expect("server config");
    let client_cfg = load_str(&daemon_config(DaemonSpec {
        local: 100,
        remote: 200,
        role: "client",
        listen: "",
        remote_addr: &listen,
        endpoint_type: "generator",
        endpoint_name: "gen0",
        family: inner,
        state_dir: &client_state,
    }))
    .expect("client config");
    let server_reg = Arc::new(Registry::from_pinned_catalog().expect("reg"));
    let client_reg = Arc::new(Registry::from_pinned_catalog().expect("reg"));
    let clock: Arc<dyn octorsvpn_core::Clock> = Arc::new(SystemClock::new());
    let mut server = Runtime::open(
        &server_cfg,
        Arc::clone(&server_reg),
        Arc::clone(&clock),
        "v0.9.0-dev",
        Some(server_state.to_string_lossy().into_owned()),
    )
    .expect("server open");
    let mut client = Runtime::open(
        &client_cfg,
        Arc::clone(&client_reg),
        clock,
        "v0.9.0-dev",
        Some(client_state.to_string_lossy().into_owned()),
    )
    .expect("client open");
    client.start_clients().expect("client start");
    let deadline = Instant::now() + WAIT;
    let mut rtts = Vec::new();
    loop {
        server.tick().expect("server tick");
        client.tick().expect("client tick");
        // A second tick drains replies that arrived during the first.
        server.tick().expect("server drain");
        client.tick().expect("client drain");
        let snap = client_reg.snapshot();
        let sent: f64 = snap
            .series
            .iter()
            .filter(|sample| sample.name == "gen_sent_total")
            .map(|sample| sample.value)
            .sum();
        let recv: f64 = snap
            .series
            .iter()
            .filter(|sample| sample.name == "gen_received_total")
            .map(|sample| sample.value)
            .sum();
        if let Some(sample) = snap
            .series
            .iter()
            .find(|sample| sample.name == "gen_rtt_seconds")
            && sample.value > 0.0
        {
            rtts.push(sample.value);
        }
        if sent >= COUNT as f64 && recv >= COUNT as f64 {
            break;
        }
        if Instant::now() > deadline {
            panic!("in-process timeout sent={sent} recv={recv}");
        }
        if recv + 32.0 < sent {
            thread::yield_now();
        } else {
            thread::sleep(Duration::from_millis(1));
        }
    }
    let snap = client_reg.snapshot();
    let sent: f64 = snap
        .series
        .iter()
        .filter(|sample| sample.name == "gen_sent_total")
        .map(|sample| sample.value)
        .sum();
    let recv: f64 = snap
        .series
        .iter()
        .filter(|sample| sample.name == "gen_received_total")
        .map(|sample| sample.value)
        .sum();
    assert_eq!(sent, COUNT as f64);
    assert_eq!(recv, COUNT as f64);
    let last = snap
        .series
        .iter()
        .find(|sample| sample.name == "gen_rtt_seconds")
        .map(|sample| sample.value)
        .unwrap_or(0.0);
    assert!(last > 0.0 && last < RTT_LIMIT, "last rtt {last}");
    report_rtt(
        &format!("in-process underlay={} inner={inner}", underlay.as_str()),
        rtts,
    );
    client.shutdown().expect("client close");
    server.shutdown().expect("server close");
}

fn run_two_process(underlay: Family, inner: &str) {
    let _guard = loopback_guard();
    let dir = temp_dir("twoproc");
    let listen = free_listen(underlay);
    let server_state = dir.join("server-state");
    let client_state = dir.join("client-state");
    fs::create_dir_all(&server_state).unwrap();
    fs::create_dir_all(&client_state).unwrap();
    let server_cfg = dir.join("server.json");
    let client_cfg = dir.join("client.json");
    write_config(
        &server_cfg,
        &daemon_config(DaemonSpec {
            local: 200,
            remote: 100,
            role: "server",
            listen: &listen,
            remote_addr: "",
            endpoint_type: "loop",
            endpoint_name: "loop0",
            family: "",
            state_dir: &server_state,
        }),
    );
    write_config(
        &client_cfg,
        &daemon_config(DaemonSpec {
            local: 100,
            remote: 200,
            role: "client",
            listen: "",
            remote_addr: &listen,
            endpoint_type: "generator",
            endpoint_name: "gen0",
            family: inner,
            state_dir: &client_state,
        }),
    );
    let server_metrics = dir.join("server-metrics.json");
    let client_metrics = dir.join("client-metrics.json");
    let mut server = Proc::start(
        &daemon_bin(),
        &[
            "run",
            "--metrics",
            server_metrics.to_str().expect("utf8"),
            "--config",
            server_cfg.to_str().expect("utf8"),
        ],
    );
    server.wait_ready("OVPN-N1001");
    let mut client = Proc::start(
        &daemon_bin(),
        &[
            "run",
            "--metrics",
            client_metrics.to_str().expect("utf8"),
            "--config",
            client_cfg.to_str().expect("utf8"),
        ],
    );
    client.wait_ready("OVPN-N1001");
    let metrics = client_metrics;
    let mut rtts = Vec::new();
    let deadline = Instant::now() + WAIT;
    loop {
        sample_rtts(&metrics, &client, &mut rtts);
        if let Ok(snap) = Snap::load(&metrics)
            && snap.sum("gen_received_total", "endpoint", "gen0") >= COUNT as f64
        {
            break;
        }
        if Instant::now() > deadline {
            panic!(
                "two-process timeout underlay={} inner={inner}",
                underlay.as_str()
            );
        }
        thread::sleep(Duration::from_millis(80));
    }
    client.signal("-USR1");
    thread::sleep(Duration::from_millis(80));
    let snap = Snap::load(&metrics).expect("client metrics");
    assert_pass_bar(&snap);
    report_rtt(
        &format!("two-process underlay={} inner={inner}", underlay.as_str()),
        rtts,
    );
    client.stop();
    server.stop();
    let shutdown = Snap::load(&metrics).expect("shutdown metrics");
    assert_eq!(
        shutdown.sum("gen_received_total", "endpoint", "gen0"),
        COUNT as f64
    );
}

#[test]
fn in_process_loopback_pass_bar() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("in_process_loopback", |underlay| {
        for inner in ["ipv4", "ipv6"] {
            run_in_process(underlay, inner);
        }
    });
    coverage.check().expect("family coverage");
}

#[test]
fn two_process_loopback_pass_bar() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("two_process_loopback", |underlay| {
        for inner in ["ipv4", "ipv6"] {
            run_two_process(underlay, inner);
        }
    });
    coverage.check().expect("family coverage");
}

#[test]
fn two_process_daemon_to_peer() {
    let mut coverage = FamilyCoverage::new();
    coverage.run_dual_stack("daemon_to_peer", |underlay| {
        let _guard = loopback_guard();
        let dir = temp_dir("peer");
        let listen = free_listen(underlay);
        let client_state = dir.join("client-state");
        fs::create_dir_all(&client_state).unwrap();
        let client_cfg = dir.join("client.json");
        write_config(
            &client_cfg,
            &daemon_config(DaemonSpec {
                local: 100,
                remote: 200,
                role: "client",
                listen: "",
                remote_addr: &listen,
                endpoint_type: "generator",
                endpoint_name: "gen0",
                family: underlay.as_str(),
                state_dir: &client_state,
            }),
        );
        let peer_bin = peer_bin();
        assert!(peer_bin.is_file(), "missing {}", peer_bin.display());
        let mut peer = Proc::start(
            &peer_bin,
            &[
                "--mode",
                "loop",
                "--listen",
                &listen,
                "--site-id",
                "200",
                "--peer-site-id",
                "100",
                "--path",
                "wan",
                "--state-dir",
                client_state.to_str().expect("utf8"),
            ],
        );
        peer.wait_ready("OVPN-N9001");
        let metrics = dir.join("client-metrics.json");
        let mut client = Proc::start(
            &daemon_bin(),
            &[
                "run",
                "--metrics",
                metrics.to_str().expect("utf8"),
                "--config",
                client_cfg.to_str().expect("utf8"),
            ],
        );
        client.wait_ready("OVPN-N1001");
        let snap = wait_received(&metrics, &client, COUNT as f64);
        assert_pass_bar(&snap);
        client.stop();
        peer.stop();
    });
    coverage.check().expect("family coverage");
}

#[test]
fn run_without_config_uses_the_default_path() {
    let output = std::process::Command::new(daemon_bin())
        .arg("run")
        .output()
        .expect("run default config");
    if std::path::Path::new("/etc/octorsvpn/config.json").is_file() {
        return;
    }
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(stderr.contains("/etc/octorsvpn/config.json"), "{stderr}");
    assert!(
        stderr.contains("OVPN-E2001") || stderr.contains("OVPN-E1001"),
        "{stderr}"
    );
}

#[test]
fn sigusr1_twice_rewrites_metrics() {
    let dir = temp_dir("usr1");
    let state = dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let cfg = dir.join("cfg.json");
    write_config(
        &cfg,
        &format!(
            "{{\n  \"site_id\": 100,\n  \"state_dir\": \"{}\"\n}}\n",
            state.display()
        ),
    );
    let metrics = dir.join("snap.json");
    let mut child = Proc::start(
        &daemon_bin(),
        &[
            "run",
            "--metrics",
            metrics.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
        ],
    );
    child.wait_ready("OVPN-N1001");
    let ready = fs::read_to_string(&metrics).expect("READY dump");
    assert!(ready.contains("\"version\""), "{ready}");
    child.signal("-USR1");
    let first = wait_snapshot(&metrics);
    thread::sleep(Duration::from_millis(50));
    child.signal("-USR1");
    let second = wait_snapshot(&metrics);
    assert!(first.contains("octovpn_build_info"), "{first}");
    assert!(second.contains("octovpn_build_info"), "{second}");
    child.stop();
    assert!(metrics.is_file(), "shutdown writes metrics");
}

#[test]
fn shutdown_during_handshake_exits_cleanly() {
    let dir = temp_dir("hs-stop");
    let state = dir.join("state");
    fs::create_dir_all(&state).unwrap();
    let listen = free_listen(Family::Ipv4);
    let cfg = dir.join("client.json");
    write_config(
        &cfg,
        &daemon_config(DaemonSpec {
            local: 100,
            remote: 200,
            role: "client",
            listen: "",
            remote_addr: &listen,
            endpoint_type: "generator",
            endpoint_name: "gen0",
            family: "ipv4",
            state_dir: &state,
        }),
    );
    let mut child = Proc::start(&daemon_bin(), &["run", "--config", cfg.to_str().unwrap()]);
    child.wait_ready("OVPN-N1001");
    child.stop();
}

#[test]
fn endpoint_without_site_stays_loose() {
    let dir = temp_dir("loose");
    let cfg_path = dir.join("cfg.json");
    write_config(
        &cfg_path,
        "{\n  \"site_id\": 100,\n  \"endpoints\": [{\"name\": \"loop0\", \"type\": \"loop\"}]\n}\n",
    );
    let mut child = Proc::start(
        &daemon_bin(),
        &["run", "--config", cfg_path.to_str().unwrap()],
    );
    child.wait_ready("OVPN-N1001");
    child.stop();
}

trait ReadToString {
    fn read_to_string(&mut self, buf: &mut String) -> std::io::Result<usize>;
}

impl<R: std::io::Read> ReadToString for BufReader<R> {
    fn read_to_string(&mut self, buf: &mut String) -> std::io::Result<usize> {
        std::io::Read::read_to_string(self, buf)
    }
}
