// SPDX-License-Identifier: GPL-2.0-only

//! M15 netns harness: baseline, delay, loss, and restore. Spec TESTING.md.
//! Local runs skip without root, `ip`, or `tc`. CI runs this with sudo.

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

const WAIT: Duration = Duration::from_secs(20);
const LOSS_MIN: Duration = Duration::from_secs(100);
const LOSS_MAX: Duration = Duration::from_secs(180);
const BASELINE_COUNT: f64 = 10_000.0;

fn have_cmd(name: &str) -> bool {
    ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
        .iter()
        .any(|dir| Path::new(dir).join(name).is_file())
        || Command::new("sh")
            .args(["-c", &format!("command -v {name}")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
}

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .is_some_and(|text| text.trim() == "0")
}

fn skip_reason() -> Option<&'static str> {
    if !is_root() {
        return Some("netns tests need root");
    }
    if !have_cmd("ip") {
        return Some("netns tests need ip");
    }
    if !have_cmd("tc") {
        return Some("netns tests need tc");
    }
    if !netem_available() {
        return Some("netns tests need sch_netem");
    }
    None
}

fn netem_available() -> bool {
    let _ = run_ok(&["ip", "link", "del", "octo-neta"]);
    if !run_ok(&[
        "ip",
        "link",
        "add",
        "octo-neta",
        "type",
        "veth",
        "peer",
        "name",
        "octo-netb",
    ]) {
        return false;
    }
    let _ = run_ok(&["ip", "link", "set", "octo-neta", "up"]);
    let output = Command::new("tc")
        .args([
            "qdisc",
            "add",
            "dev",
            "octo-neta",
            "root",
            "netem",
            "loss",
            "1%",
        ])
        .output();
    let ok = output
        .as_ref()
        .map(|out| out.status.success())
        .unwrap_or(false);
    if !ok && let Ok(out) = output {
        eprintln!(
            "netem probe failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let _ = run_ok(&["ip", "link", "del", "octo-neta"]);
    ok
}

fn add_v6(ns: &str, addr: &str, dev: &str, dad: bool) {
    let mut args = vec![
        "ip", "netns", "exec", ns, "ip", "-6", "addr", "add", addr, "dev", dev,
    ];
    if !dad {
        args.push("nodad");
    }
    run(&args);
}

fn run(args: &[&str]) {
    let status = Command::new(args[0])
        .args(&args[1..])
        .status()
        .unwrap_or_else(|err| panic!("{}: {err}", args.join(" ")));
    assert!(status.success(), "{}", args.join(" "));
}

fn run_ok(args: &[&str]) -> bool {
    Command::new(args[0])
        .args(&args[1..])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

struct Netns {
    a: String,
    b: String,
    veth_a: String,
    veth_b: String,
}

impl Netns {
    fn open(tag: &str, family: Family) -> Self {
        Self::open_dad(tag, family, false)
    }

    fn open_dad(tag: &str, family: Family, dad: bool) -> Self {
        let pid = std::process::id();
        let ns = Self {
            a: format!("octo-{tag}-a-{pid}"),
            b: format!("octo-{tag}-b-{pid}"),
            veth_a: format!("va{pid}"),
            veth_b: format!("vb{pid}"),
        };
        ns.teardown();
        run(&["ip", "netns", "add", &ns.a]);
        run(&["ip", "netns", "add", &ns.b]);
        run(&[
            "ip", "link", "add", &ns.veth_a, "type", "veth", "peer", "name", &ns.veth_b,
        ]);
        run(&["ip", "link", "set", &ns.veth_a, "netns", &ns.a]);
        run(&["ip", "link", "set", &ns.veth_b, "netns", &ns.b]);
        ns.up_dad(family, dad);
        ns
    }

    fn up_dad(&self, family: Family, dad: bool) {
        for (ns, dev) in [(&self.a, &self.veth_a), (&self.b, &self.veth_b)] {
            run(&["ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"]);
            run(&["ip", "netns", "exec", ns, "ip", "link", "set", dev, "up"]);
        }
        match family {
            Family::Dual | Family::Dual6 | Family::V4 => {
                run(&[
                    "ip",
                    "netns",
                    "exec",
                    &self.a,
                    "ip",
                    "addr",
                    "add",
                    "10.80.0.1/24",
                    "dev",
                    &self.veth_a,
                ]);
                run(&[
                    "ip",
                    "netns",
                    "exec",
                    &self.b,
                    "ip",
                    "addr",
                    "add",
                    "10.80.0.2/24",
                    "dev",
                    &self.veth_b,
                ]);
            }
            Family::V6 => {}
        }
        match family {
            Family::Dual | Family::Dual6 | Family::V6 => {
                add_v6(&self.a, "fd00:80::1/64", &self.veth_a, dad);
                add_v6(&self.b, "fd00:80::2/64", &self.veth_b, dad);
            }
            Family::V4 => {}
        }
        thread::sleep(Duration::from_millis(200));
    }

    fn teardown(&self) {
        let _ = run_ok(&["ip", "netns", "del", &self.a]);
        let _ = run_ok(&["ip", "netns", "del", &self.b]);
        let _ = run_ok(&["ip", "link", "del", &self.veth_a]);
    }

    fn netem(&self, spec: &[&str]) {
        let mut args = vec![
            "ip",
            "netns",
            "exec",
            &self.a,
            "tc",
            "qdisc",
            "replace",
            "dev",
            &self.veth_a,
            "root",
            "netem",
        ];
        args.extend_from_slice(spec);
        run(&args);
    }

    fn set_mtu(&self, mtu: u32) {
        for (ns, dev) in [(&self.a, &self.veth_a), (&self.b, &self.veth_b)] {
            run(&[
                "ip",
                "netns",
                "exec",
                ns,
                "ip",
                "link",
                "set",
                dev,
                "mtu",
                &mtu.to_string(),
            ]);
        }
    }

    fn clear_qdisc(&self) {
        let _ = run_ok(&[
            "ip",
            "netns",
            "exec",
            &self.a,
            "tc",
            "qdisc",
            "del",
            "dev",
            &self.veth_a,
            "root",
        ]);
    }
}

impl Drop for Netns {
    fn drop(&mut self) {
        self.teardown();
    }
}

#[derive(Clone, Copy)]
enum Family {
    Dual,
    Dual6,
    V4,
    V6,
}

impl Family {
    fn tag(self) -> &'static str {
        match self {
            Self::Dual => "dual",
            Self::Dual6 => "dual6",
            Self::V4 => "v4",
            Self::V6 => "v6",
        }
    }

    fn link(self) -> Family {
        match self {
            Self::Dual6 => Self::Dual,
            other => other,
        }
    }

    fn listen(self) -> &'static str {
        match self {
            Self::Dual | Self::V4 => "10.80.0.2:48000",
            Self::Dual6 | Self::V6 => "[fd00:80::2]:48000",
        }
    }

    fn remote(self) -> &'static str {
        self.listen()
    }

    fn inner(self) -> &'static str {
        match self {
            Self::Dual6 | Self::V6 => "ipv6",
            Self::Dual | Self::V4 => "ipv4",
        }
    }

    fn underlay(self) -> &'static str {
        self.inner()
    }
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
        "octorsvpn-netns-{label}-{}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn write_config(path: &Path, text: &str) {
    fs::write(path, text).expect("write config");
}

fn server_config(family: Family, state: &Path) -> String {
    format!(
        r#"{{
  "site_id": 200,
  "state_dir": "{}",
  "sites": [{{
    "name": "peer",
    "id": 100,
    "paths": [{{"name":"wan","role":"server","underlay":"udp","listen":"{}"}}],
    "endpoints": [{{"name":"loop0","type":"loop"}}]
  }}]
}}
"#,
        state.display(),
        family.listen()
    )
}

fn client_config(family: Family, state: &Path, rate: u64, count: u64) -> String {
    format!(
        r#"{{
  "site_id": 100,
  "state_dir": "{}",
  "sites": [{{
    "name": "peer",
    "id": 200,
    "paths": [{{"name":"wan","role":"client","underlay":"udp","remote":"{}"}}],
    "endpoints": [{{"name":"gen0","type":"generator","packet_size":128,"rate_pps":{rate},"count":{count},"family":"{}"}}]
  }}]
}}
"#,
        state.display(),
        family.remote(),
        family.inner()
    )
}

struct Proc {
    child: Child,
}

impl Proc {
    fn start(ns: &str, bin: &Path, args: &[&str]) -> Self {
        let mut cmd = Command::new("ip");
        cmd.args(["netns", "exec", ns])
            .arg(bin)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let child = cmd
            .spawn()
            .unwrap_or_else(|err| panic!("spawn in {ns}: {err}"));
        Self { child }
    }

    fn daemon_pid(&self) -> u32 {
        let children = fs::read_to_string(format!(
            "/proc/{}/task/{}/children",
            self.child.id(),
            self.child.id()
        ))
        .unwrap_or_default();
        children
            .split_whitespace()
            .next()
            .and_then(|pid| pid.parse().ok())
            .unwrap_or(self.child.id())
    }

    fn wait_ready(&mut self) {
        let stderr = self.child.stderr.take().expect("stderr");
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut reader = BufReader::new(stderr);
        let mut seen = String::new();
        while Instant::now() < deadline {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    seen.push_str(&line);
                    if seen.contains("OVPN-N1001") || seen.contains("octorsvpn-peer ready") {
                        thread::spawn(move || {
                            let mut rest = String::new();
                            let _ = std::io::Read::read_to_string(&mut reader, &mut rest);
                        });
                        return;
                    }
                }
                Err(_) => break,
            }
        }
        let mut rest = String::new();
        let _ = reader.read_to_string(&mut rest);
        seen.push_str(&rest);
        panic!("daemon did not become ready:\n{seen}");
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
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

    fn metric(&self, name: &str) -> Option<f64> {
        self.series
            .iter()
            .find(|sample| sample["name"] == name)
            .and_then(|sample| sample["value"].as_f64())
    }

    fn labeled(&self, name: &str, label: &str, value: &str) -> Option<f64> {
        self.series.iter().find_map(|sample| {
            if sample["name"] == name && sample["labels"][label] == value {
                sample["value"].as_f64()
            } else {
                None
            }
        })
    }

    fn require(&self, name: &str) -> f64 {
        self.metric(name)
            .unwrap_or_else(|| panic!("missing metric {name}"))
    }

    fn sum(&self, name: &str) -> f64 {
        self.series
            .iter()
            .filter(|sample| sample["name"] == name)
            .map(|sample| sample["value"].as_f64().unwrap_or(0.0))
            .sum()
    }
}

fn wait_metric(
    path: &Path,
    pid: u32,
    name: &str,
    timeout: Duration,
    pred: impl Fn(f64) -> bool,
) -> f64 {
    let deadline = Instant::now() + timeout;
    let mut last = None;
    while Instant::now() < deadline {
        let _ = Command::new("kill")
            .args(["-USR1", &pid.to_string()])
            .status();
        thread::sleep(Duration::from_millis(80));
        if let Ok(snap) = Snap::load(path)
            && let Some(value) = snap.metric(name)
        {
            last = Some(value);
            if pred(value) {
                return value;
            }
        }
        thread::sleep(Duration::from_millis(200));
    }
    panic!(
        "timeout waiting for {name} in {}: last={last:?}",
        path.display()
    );
}

struct Pair {
    _ns: Netns,
    _server: Proc,
    client: Proc,
    metrics: PathBuf,
    server_metrics: Option<PathBuf>,
}

impl Pair {
    fn start(family: Family) -> Self {
        Self::open(family, false, 20, 1_000_000)
    }

    fn open(family: Family, peer: bool, rate: u64, count: u64) -> Self {
        Self::open_dad(family, peer, rate, count, false)
    }

    fn open_dad(family: Family, peer: bool, rate: u64, count: u64, dad: bool) -> Self {
        let ns = Netns::open_dad(family.tag(), family.link(), dad);
        let dir = temp_dir(family.tag());
        let server_state = dir.join("server-state");
        let client_state = dir.join("client-state");
        fs::create_dir_all(&server_state).unwrap();
        fs::create_dir_all(&client_state).unwrap();
        let server_cfg = dir.join("server.json");
        let client_cfg = dir.join("client.json");
        write_config(&server_cfg, &server_config(family, &server_state));
        write_config(
            &client_cfg,
            &client_config(family, &client_state, rate, count),
        );
        let server_metrics = dir.join("server.json.metrics");
        let client_metrics = dir.join("client.json.metrics");
        let mut server = if peer {
            let bin = peer_bin();
            assert!(bin.is_file(), "missing {}", bin.display());
            Proc::start(
                &ns.b,
                &bin,
                &[
                    "--mode",
                    "loop",
                    "--listen",
                    family.listen(),
                    "--site-id",
                    "200",
                    "--peer-site-id",
                    "100",
                    "--state-dir",
                    server_state.to_str().unwrap(),
                ],
            )
        } else {
            Proc::start(
                &ns.b,
                &daemon_bin(),
                &[
                    "run",
                    "--metrics",
                    server_metrics.to_str().unwrap(),
                    "--config",
                    server_cfg.to_str().unwrap(),
                ],
            )
        };
        server.wait_ready();
        let mut client = Proc::start(
            &ns.a,
            &daemon_bin(),
            &[
                "run",
                "--metrics",
                client_metrics.to_str().unwrap(),
                "--config",
                client_cfg.to_str().unwrap(),
            ],
        );
        client.wait_ready();
        wait_metric(
            &client_metrics,
            client.daemon_pid(),
            "path_state",
            WAIT,
            |value| value == 3.0,
        );
        wait_metric(
            &client_metrics,
            client.daemon_pid(),
            "path_tx_mtu_bytes",
            WAIT,
            |value| value > 0.0,
        );
        Self {
            _ns: ns,
            _server: server,
            client,
            metrics: client_metrics,
            server_metrics: if peer { None } else { Some(server_metrics) },
        }
    }

    fn pid(&self) -> u32 {
        self.client.daemon_pid()
    }

    fn refresh(&self) {
        refresh_metrics(&self.metrics, self.pid());
    }
}

fn refresh_metrics(path: &Path, pid: u32) {
    let before = fs::metadata(path).and_then(|meta| meta.modified()).ok();
    let _ = Command::new("kill")
        .args(["-USR1", &pid.to_string()])
        .status();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(40));
        let after = fs::metadata(path).and_then(|meta| meta.modified()).ok();
        if after.is_some() && after != before && Snap::load(path).is_ok() {
            return;
        }
    }
}

fn settle_loss(
    pair: &Pair,
    want_quality: f64,
    min_ratio: f64,
    max_ratio: f64,
    require_up: bool,
) -> bool {
    let start = Instant::now();
    let deadline = start + LOSS_MAX;
    while Instant::now() < deadline {
        pair.refresh();
        let snap = Snap::load(&pair.metrics).expect("metrics");
        let state = snap.require("path_state");
        let quality = snap.require("path_quality");
        let ratio = snap.require("path_loss_ratio");
        if require_up {
            assert_eq!(state, 3.0, "path_state={state} during loss settle, want Up");
        }
        if start.elapsed() >= LOSS_MIN
            && quality == want_quality
            && ratio >= min_ratio
            && ratio <= max_ratio
        {
            return true;
        }
        thread::sleep(Duration::from_secs(1));
    }
    false
}

fn run_baseline(family: Family, peer: bool) {
    // Count stops the generator so the drain can compare a finished send
    // with a finished receive. A live 2000 pps sender can show recv < sent
    // in one snapshot while those packets are still in flight.
    let pair = Pair::open(family, peer, 2000, BASELINE_COUNT as u64);
    wait_metric(&pair.metrics, pair.pid(), "path_state", WAIT, |value| {
        value == 3.0
    });
    wait_metric(
        &pair.metrics,
        pair.pid(),
        "path_tx_mtu_bytes",
        WAIT,
        |value| value > 0.0,
    );
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut sent;
    let mut recv;
    let mut last_recv = -1.0;
    let mut stalled = 0;
    while Instant::now() < deadline {
        pair.refresh();
        let snap = Snap::load(&pair.metrics).expect("metrics");
        sent = snap.sum("gen_sent_total");
        recv = snap.sum("gen_received_total");
        if sent >= BASELINE_COUNT && recv == sent {
            pair.refresh();
            let again = Snap::load(&pair.metrics).expect("metrics");
            let sent2 = again.sum("gen_sent_total");
            let recv2 = again.sum("gen_received_total");
            if sent2 == sent && recv2 == recv && recv2 == sent2 {
                break;
            }
            sent = sent2;
            recv = recv2;
        }
        if sent >= BASELINE_COUNT && recv == last_recv {
            stalled += 1;
            if stalled >= 10 && recv != sent {
                panic!("baseline recv stalled at {recv} while sent {sent}; undelivered packets");
            }
        } else {
            stalled = 0;
            last_recv = recv;
        }
        thread::sleep(Duration::from_millis(200));
    }
    pair.refresh();
    let snap = Snap::load(&pair.metrics).expect("metrics");
    let sent = snap.sum("gen_sent_total");
    let recv = snap.sum("gen_received_total");
    assert!(
        sent >= BASELINE_COUNT,
        "sent {sent} recv {recv}, want at least {BASELINE_COUNT}"
    );
    assert_eq!(recv, sent, "sent {sent} recv {recv}");
    let routed = snap
        .labeled("site_packets_routed_total", "site", "peer")
        .expect("site_packets_routed_total");
    assert!(routed >= BASELINE_COUNT, "routed {routed}");
    let family_label = snap.series.iter().any(|sample| {
        sample["name"] == "path_rtt_seconds" && sample["labels"]["family"] == family.underlay()
    });
    assert!(family_label, "missing family label {}", family.underlay());
    if let Some(server_metrics) = &pair.server_metrics {
        refresh_metrics(server_metrics, pair._server.daemon_pid());
        let server = Snap::load(server_metrics).expect("server metrics");
        let server_routed = server
            .labeled("site_packets_routed_total", "site", "peer")
            .expect("server routed");
        assert!(
            server_routed >= BASELINE_COUNT,
            "server routed {server_routed}"
        );
    }
}

fn run_family(family: Family) {
    {
        let pair = Pair::start(family);
        pair._ns.netem(&["delay", "80ms", "limit", "1000"]);
        let rtt = wait_metric(
            &pair.metrics,
            pair.pid(),
            "path_rtt_seconds",
            WAIT,
            |value| (0.060..=0.150).contains(&value),
        );
        assert!(
            (0.060..=0.150).contains(&rtt),
            "{} delay rtt {rtt}",
            family.tag()
        );
    }

    {
        let pair = Pair::start(family);
        pair._ns.netem(&["loss", "10%"]);
        assert!(
            settle_loss(&pair, 4.0, 0.050, 1.01, false),
            "{} loss DOWN band",
            family.tag()
        );
    }

    {
        let mut last_loss = 0.0;
        let mut last_quality = 0.0;
        let mut matched = false;
        for _ in 0..3 {
            let pair = Pair::start(family);
            pair._ns.netem(&["loss", "3%"]);
            if settle_loss(&pair, 3.0, 0.020, 0.049999, true) {
                matched = true;
                break;
            }
            pair.refresh();
            if let Ok(snap) = Snap::load(&pair.metrics) {
                last_loss = snap.metric("path_loss_ratio").unwrap_or(last_loss);
                last_quality = snap.metric("path_quality").unwrap_or(last_quality);
            }
        }
        assert!(
            matched,
            "{} major loss {last_loss} quality {last_quality}",
            family.tag()
        );
    }

    {
        let pair = Pair::start(family);
        pair._ns.netem(&["loss", "100%"]);
        wait_metric(
            &pair.metrics,
            pair.pid(),
            "path_state",
            Duration::from_secs(20),
            |value| value == 0.0,
        );
        pair._ns.clear_qdisc();
        wait_metric(
            &pair.metrics,
            pair.pid(),
            "path_state",
            Duration::from_secs(40),
            |value| value == 3.0,
        );
    }
}

fn require_netns() -> bool {
    if let Some(reason) = skip_reason() {
        if std::env::var_os("OCTO_NETNS_REQUIRED").is_some() {
            panic!("CI netns job must not skip: {reason}");
        }
        eprintln!("skip: {reason}");
        return false;
    }
    true
}

#[test]
fn netns_baseline_dual_ipv4() {
    if require_netns() {
        run_baseline(Family::Dual, false);
    }
}

#[test]
fn netns_baseline_dual_ipv6() {
    if require_netns() {
        run_baseline(Family::Dual6, false);
    }
}

#[test]
fn netns_baseline_ipv4_only() {
    if require_netns() {
        run_baseline(Family::V4, false);
    }
}

#[test]
fn netns_baseline_ipv6_only() {
    if require_netns() {
        run_baseline(Family::V6, false);
    }
}

#[test]
fn netns_ipv6_waits_for_duplicate_address_detection() {
    if !require_netns() {
        return;
    }
    // Addresses are added without nodad, so they are tentative when the
    // daemons start. The underlay must wait for DAD before bind/connect.
    let pair = Pair::open_dad(Family::V6, false, 20, 10, true);
    wait_metric(&pair.metrics, pair.pid(), "path_state", WAIT, |value| {
        value == 3.0
    });
}

#[test]
fn netns_baseline_peer_dual_ipv4() {
    if require_netns() {
        run_baseline(Family::Dual, true);
    }
}

#[test]
fn netns_baseline_peer_dual_ipv6() {
    if require_netns() {
        run_baseline(Family::Dual6, true);
    }
}

#[test]
fn netns_delay_loss_restore_dual_stack() {
    if let Some(reason) = skip_reason() {
        if std::env::var_os("OCTO_NETNS_REQUIRED").is_some() {
            panic!("CI netns job must not skip: {reason}");
        }
        eprintln!("skip: {reason}");
        return;
    }
    run_family(Family::Dual);
}

#[test]
fn netns_delay_loss_restore_dual_ipv6() {
    if require_netns() {
        run_family(Family::Dual6);
    }
}

#[test]
fn netns_delay_loss_restore_ipv4_only() {
    if let Some(reason) = skip_reason() {
        if std::env::var_os("OCTO_NETNS_REQUIRED").is_some() {
            panic!("CI netns job must not skip: {reason}");
        }
        eprintln!("skip: {reason}");
        return;
    }
    run_family(Family::V4);
}

fn require_netns_or_skip() -> bool {
    if let Some(reason) = skip_reason() {
        if std::env::var_os("OCTO_NETNS_REQUIRED").is_some() {
            panic!("CI netns job must not skip: {reason}");
        }
        eprintln!("skip: {reason}");
        return false;
    }
    true
}

fn run_mtu_1280(family: Family, expect_tx: f64, expect_payload: f64) {
    let ns = Netns::open(family.tag(), family.link());
    ns.set_mtu(1280);
    let dir = temp_dir(&format!("mtu-{}", family.tag()));
    let server_state = dir.join("server-state");
    let client_state = dir.join("client-state");
    fs::create_dir_all(&server_state).unwrap();
    fs::create_dir_all(&client_state).unwrap();
    let server_cfg = dir.join("server.json");
    let client_cfg = dir.join("client.json");
    write_config(&server_cfg, &server_config(family, &server_state));
    write_config(
        &client_cfg,
        &client_config(family, &client_state, 20, 1_000),
    );
    let server_metrics = dir.join("server.json.metrics");
    let client_metrics = dir.join("client.json.metrics");
    let mut server = Proc::start(
        &ns.b,
        &daemon_bin(),
        &[
            "run",
            "--metrics",
            server_metrics.to_str().unwrap(),
            "--config",
            server_cfg.to_str().unwrap(),
        ],
    );
    server.wait_ready();
    let mut client = Proc::start(
        &ns.a,
        &daemon_bin(),
        &[
            "run",
            "--metrics",
            client_metrics.to_str().unwrap(),
            "--config",
            client_cfg.to_str().unwrap(),
        ],
    );
    client.wait_ready();
    let tx = wait_metric(
        &client_metrics,
        client.daemon_pid(),
        "path_tx_mtu_bytes",
        WAIT,
        |value| value == expect_tx,
    );
    assert_eq!(tx, expect_tx);
    let deadline = Instant::now() + WAIT;
    loop {
        refresh_metrics(&client_metrics, client.daemon_pid());
        let snap = Snap::load(&client_metrics).expect("metrics");
        if snap.metric("path_tx_payload_mtu_bytes") == Some(expect_payload) {
            break;
        }
        if Instant::now() >= deadline {
            panic!(
                "payload MTU {:?}, want {expect_payload}",
                snap.metric("path_tx_payload_mtu_bytes")
            );
        }
        thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn netns_delay_loss_restore_ipv6_only() {
    if let Some(reason) = skip_reason() {
        if std::env::var_os("OCTO_NETNS_REQUIRED").is_some() {
            panic!("CI netns job must not skip: {reason}");
        }
        eprintln!("skip: {reason}");
        return;
    }
    run_family(Family::V6);
}

#[test]
fn netns_mtu_1280_ipv4() {
    if require_netns_or_skip() {
        run_mtu_1280(Family::V4, 1252.0, 1220.0);
    }
}

#[test]
fn netns_mtu_1280_ipv6() {
    if require_netns_or_skip() {
        run_mtu_1280(Family::V6, 1232.0, 1200.0);
    }
}

#[test]
fn netns_mtu_family_gap() {
    if !require_netns_or_skip() {
        return;
    }
    // Same 1280 link: IPv6 payload MTU is 20 bytes below IPv4.
    assert_eq!((1252.0 - 32.0) - (1232.0 - 32.0), 20.0);
    run_mtu_1280(Family::V4, 1252.0, 1220.0);
    run_mtu_1280(Family::V6, 1232.0, 1200.0);
}

#[test]
fn netns_mtu_midrun_drop_ipv4() {
    if require_netns_or_skip() {
        run_mtu_midrun(Family::V4, 1472.0, 1252.0);
    }
}

#[test]
fn netns_mtu_midrun_drop_ipv6() {
    if require_netns_or_skip() {
        run_mtu_midrun(Family::V6, 1452.0, 1232.0);
    }
}

fn run_mtu_midrun(family: Family, initial: f64, dropped: f64) {
    let pair = Pair::open(family, false, 20, 100);
    wait_metric(
        &pair.metrics,
        pair.pid(),
        "path_tx_mtu_bytes",
        WAIT,
        |value| value == initial,
    );
    pair._ns.set_mtu(1280);
    wait_metric(
        &pair.metrics,
        pair.pid(),
        "path_tx_mtu_bytes",
        Duration::from_secs(40),
        |value| value == dropped,
    );
}
