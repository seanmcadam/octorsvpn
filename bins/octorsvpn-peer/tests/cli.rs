// SPDX-License-Identifier: GPL-2.0-only

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_octorsvpn-peer"))
}

struct PeerProc {
    child: Child,
    reader: Option<thread::JoinHandle<String>>,
    lines: std::sync::Arc<std::sync::Mutex<String>>,
}

impl PeerProc {
    fn start(args: &[&str]) -> Self {
        let mut owned: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
        let path_mode = owned
            .iter()
            .any(|arg| arg == "--listen" || arg == "--remote");
        let has_state = owned.iter().any(|arg| arg == "--state-dir");
        if path_mode && !has_state {
            let dir = std::env::temp_dir().join(format!(
                "octorsvpn-peer-test-{}-{}",
                std::process::id(),
                owned.join("-")
            ));
            std::fs::create_dir_all(&dir).expect("peer state dir");
            owned.push("--state-dir".to_string());
            owned.push(dir.to_string_lossy().into_owned());
        }
        let mut child = bin()
            .args(&owned)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn peer");
        let stderr = child.stderr.take().expect("stderr");
        let lines = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let lines_clone = std::sync::Arc::clone(&lines);
        let reader = thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut collected = String::new();
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        collected.push_str(&line);
                        *lines_clone.lock().expect("stderr lock") = collected.clone();
                    }
                    Err(_) => break,
                }
            }
            collected
        });
        let mut proc = Self {
            child,
            reader: Some(reader),
            lines,
        };
        proc.wait_ready();
        proc
    }

    fn wait_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let seen = self.lines.lock().expect("stderr lock").clone();
            if seen.contains("octorsvpn-peer ready") {
                return;
            }
            if let Some(status) = self.child.try_wait().expect("wait") {
                panic!("peer exited before ready ({status}):\n{seen}");
            }
            if Instant::now() > deadline {
                let seen = self.lines.lock().expect("stderr lock").clone();
                let _ = self.child.kill();
                panic!("peer did not become ready:\n{seen}");
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn signal(&self, sig: &str) {
        let pid = self.child.id();
        let _ = Command::new("kill").args([sig, &pid.to_string()]).status();
    }

    fn stop(mut self, sig: &str) -> String {
        self.signal(sig);
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                break status;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                let seen = self.lines.lock().expect("stderr lock").clone();
                panic!("peer did not exit after {sig}:\n{seen}");
            }
            thread::sleep(Duration::from_millis(10));
        };
        let lines = self
            .reader
            .take()
            .expect("reader")
            .join()
            .expect("stderr reader");
        assert!(status.success(), "peer exited {status}:\n{lines}");
        lines
    }
}

impl Drop for PeerProc {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[test]
fn version_prints_the_embedded_string() {
    let output = bin().arg("version").output().expect("run version");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("utf-8");
    assert!(stdout.trim().starts_with('v'), "{stdout}");
}

#[test]
fn help_lists_mode() {
    let output = bin().arg("help").output().expect("run help");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("utf-8");
    assert!(stdout.contains("--mode"), "{stdout}");
    assert!(stdout.contains("--listen"), "{stdout}");
    assert!(stdout.contains("--site-id"), "{stdout}");
    assert!(stdout.contains("--path"), "{stdout}");
}

#[test]
fn loop_mode_starts_and_logs_endpoint() {
    let lines = PeerProc::start(&["--mode", "loop"]).stop("-TERM");
    assert!(
        lines.contains("OVPN-N9001"),
        "peer did not start the loop endpoint:\n{lines}"
    );
    assert!(lines.contains("loop0"), "{lines}");
}

#[test]
fn missing_mode_exits_nonzero() {
    let output = bin().output().expect("run peer");
    assert!(!output.status.success());
}

#[test]
fn help_aliases_and_version_aliases() {
    for arg in ["-h", "--help"] {
        let output = bin().arg(arg).output().expect("help alias");
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).expect("utf-8");
        assert!(stdout.contains("--mode"), "{stdout}");
    }
    for arg in ["-V", "--version"] {
        let output = bin().arg(arg).output().expect("version alias");
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).expect("utf-8");
        assert!(stdout.trim().starts_with('v'), "{stdout}");
    }
}

#[test]
fn parse_errors_exit_two() {
    let cases: &[&[&str]] = &[
        &["--mode"],
        &["--mode", "tun"],
        &["--config", "peer.json"],
        &["--mode", "loop", "--unknown"],
        &["loop"],
    ];
    for args in cases {
        let output = bin().args(*args).output().expect("parse");
        assert_eq!(output.status.code(), Some(2), "{args:?} {output:?}");
        let stderr = String::from_utf8(output.stderr).expect("utf-8");
        assert!(
            stderr.contains("Usage:") || stderr.contains("--mode") || stderr.contains("unknown"),
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn sink_mode_starts_and_logs_endpoint() {
    let lines = PeerProc::start(&["--mode", "sink"]).stop("-TERM");
    assert!(
        lines.contains("OVPN-N9001"),
        "peer did not start the sink endpoint:\n{lines}"
    );
    assert!(lines.contains("sink0"), "{lines}");
}

#[test]
fn generator_mode_starts_and_logs_endpoint() {
    let lines = PeerProc::start(&["--mode", "generator"]).stop("-TERM");
    assert!(
        lines.contains("OVPN-N9001"),
        "peer did not start the generator endpoint:\n{lines}"
    );
    assert!(lines.contains("gen0"), "{lines}");
}

#[test]
fn config_without_matching_endpoint_falls_back_to_defaults() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("octorsvpn-peer-{stamp}"));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("peer.json");
    std::fs::write(&path, r#"{"site_id":100}"#).unwrap();
    let lines =
        PeerProc::start(&["--mode", "loop", "--config", path.to_str().unwrap()]).stop("-TERM");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(lines.contains("loop0"), "{lines}");
}

#[test]
fn path_flags_require_values_and_site_ids() {
    for args in [
        vec!["--mode", "loop", "--listen"],
        vec!["--mode", "loop", "--remote"],
        vec!["--mode", "loop", "--site-id"],
        vec!["--mode", "loop", "--peer-site-id"],
        vec!["--mode", "loop", "--path"],
        vec!["--mode", "loop", "--path-role"],
        vec!["--mode", "loop", "--listen", "127.0.0.1:9"],
        vec![
            "--mode",
            "loop",
            "--listen",
            "127.0.0.1:9",
            "--site-id",
            "0",
            "--peer-site-id",
            "2",
        ],
        vec![
            "--mode",
            "loop",
            "--listen",
            "127.0.0.1:9",
            "--site-id",
            "1",
            "--peer-site-id",
            "1",
        ],
        vec![
            "--mode",
            "loop",
            "--remote",
            "127.0.0.1:9",
            "--site-id",
            "1",
            "--peer-site-id",
            "2",
            "--path-role",
            "nope",
        ],
    ] {
        let output = bin().args(&args).output().expect("peer args");
        assert!(!output.status.success(), "{args:?} {output:?}");
    }
}

#[test]
fn path_role_server_without_listen_fails() {
    let output = bin()
        .args([
            "--mode",
            "loop",
            "--remote",
            "127.0.0.1:9",
            "--site-id",
            "1",
            "--peer-site-id",
            "2",
            "--path-role",
            "server",
        ])
        .output()
        .expect("server without listen");
    assert!(!output.status.success(), "{output:?}");
}

#[test]
fn path_mode_server_starts_and_stops() {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let listen = sock.local_addr().expect("addr").to_string();
    drop(sock);
    let lines = PeerProc::start(&[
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
        "--path-role",
        "server",
    ])
    .stop("-INT");
    assert!(lines.contains("OVPN-N9001"), "{lines}");
}

#[test]
fn config_with_matching_loop_endpoint_uses_that_name() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("octorsvpn-peer-match-{stamp}"));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("peer.json");
    std::fs::write(
        &path,
        r#"{"site_id":100,"endpoints":[{"name":"loopA","type":"loop"}]}"#,
    )
    .unwrap();
    let lines =
        PeerProc::start(&["--mode", "loop", "--config", path.to_str().unwrap()]).stop("-INT");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(lines.contains("loopA"), "{lines}");
}

#[test]
fn path_mode_client_and_parse_edges() {
    let missing_config = bin()
        .args(["--mode", "loop", "--config"])
        .output()
        .expect("config");
    assert_eq!(missing_config.status.code(), Some(2));
    let bad_id = bin()
        .args([
            "--mode",
            "loop",
            "--listen",
            "127.0.0.1:9",
            "--site-id",
            "abc",
            "--peer-site-id",
            "2",
        ])
        .output()
        .expect("site id");
    assert!(!bad_id.status.success());
    let client_needs_remote = bin()
        .args([
            "--mode",
            "loop",
            "--listen",
            "127.0.0.1:9",
            "--site-id",
            "1",
            "--peer-site-id",
            "2",
            "--path-role",
            "client",
        ])
        .output()
        .expect("client role");
    assert!(!client_needs_remote.status.success());

    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let remote = sock.local_addr().expect("addr").to_string();
    drop(sock);
    let proc = PeerProc::start(&[
        "--mode",
        "sink",
        "--remote",
        &remote,
        "--site-id",
        "100",
        "--peer-site-id",
        "200",
        "--path-role",
        "client",
        "--path",
        "wan",
    ]);
    proc.signal("-USR1");
    thread::sleep(Duration::from_millis(40));
    let lines = proc.stop("-TERM");
    assert!(lines.contains("sink0"), "{lines}");
}

#[test]
fn path_mode_generator_and_missing_peer_site() {
    let missing = bin()
        .args([
            "--mode",
            "loop",
            "--listen",
            "127.0.0.1:9",
            "--site-id",
            "1",
        ])
        .output()
        .expect("peer site");
    assert!(!missing.status.success());

    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let listen = sock.local_addr().expect("addr").to_string();
    drop(sock);
    let lines = PeerProc::start(&[
        "--mode",
        "generator",
        "--listen",
        &listen,
        "--site-id",
        "200",
        "--peer-site-id",
        "100",
    ])
    .stop("-TERM");
    assert!(lines.contains("gen0"), "{lines}");
}

#[test]
fn invalid_config_path_fails_startup() {
    let output = bin()
        .args(["--mode", "loop", "--config", "/no/such/peer.json"])
        .output()
        .expect("bad config");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(stderr.contains("OVPN-E1001"), "{stderr}");
}

#[test]
fn path_mode_rejects_bad_addresses() {
    let cases: &[&[&str]] = &[
        &[
            "--mode",
            "loop",
            "--listen",
            "not-an-address",
            "--site-id",
            "1",
            "--peer-site-id",
            "2",
        ],
        &[
            "--mode",
            "loop",
            "--remote",
            "not-an-address",
            "--site-id",
            "1",
            "--peer-site-id",
            "2",
        ],
        &[
            "--mode",
            "sink",
            "--listen",
            "127.0.0.1:9",
            "--site-id",
            "1",
            "--peer-site-id",
            "2",
            "--path-role",
            "client",
        ],
    ];
    for args in cases {
        let output = bin().args(*args).output().expect("bad path addr");
        assert!(!output.status.success(), "{args:?} {output:?}");
    }
}

#[test]
fn version_json_metrics_and_log_level() {
    let output = bin()
        .args(["version", "--json"])
        .output()
        .expect("version json");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("utf-8");
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).expect("json");
    assert_eq!(value["implementation"], "octorsvpn");
    assert_eq!(value["protocol"], "v1.0.0-draft.25");
    let bad = bin()
        .args(["version", "--json=maybe"])
        .output()
        .expect("bad json");
    assert_eq!(bad.status.code(), Some(2), "{bad:?}");
    let extra = bin().args(["version", "now"]).output().expect("extra");
    assert_eq!(extra.status.code(), Some(2), "{extra:?}");

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("octorsvpn-peer-metrics-{stamp}"));
    std::fs::create_dir_all(&dir).unwrap();
    let metrics = dir.join("peer.json");
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let listen = sock.local_addr().expect("addr").to_string();
    drop(sock);
    let proc = PeerProc::start(&[
        "--mode=loop",
        "--listen",
        &listen,
        "--site-id=200",
        "--peer-site-id=100",
        "--log-level=ERR",
        "--family=ipv4",
        "--metrics",
        metrics.to_str().unwrap(),
        "--state-dir",
        dir.to_str().unwrap(),
    ]);
    proc.signal("-USR1");
    thread::sleep(Duration::from_millis(80));
    let lines = proc.stop("-TERM");
    assert!(lines.contains("octorsvpn-peer ready"), "{lines}");
    let snap = std::fs::read_to_string(&metrics).expect("metrics snapshot");
    assert!(snap.contains("\"labels\""), "{snap}");
    let bad_level = bin()
        .args(["--mode", "loop", "--log-level", "LOUD"])
        .output()
        .expect("bad level");
    assert_eq!(bad_level.status.code(), Some(1), "{bad_level:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn path_mode_without_state_dir_uses_the_default() {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let listen = sock.local_addr().expect("addr").to_string();
    drop(sock);
    let mut child = bin()
        .args([
            "--mode",
            "loop",
            "--listen",
            &listen,
            "--site-id",
            "200",
            "--peer-site-id",
            "100",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("default state dir");
    let deadline = Instant::now() + Duration::from_secs(2);
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(20));
    };
    if octorsvpn_config::system_level() {
        // System-level processes resolve /var/lib/octorsvpn. The call is
        // what this case covers; the directory may or may not be writable.
        return;
    }
    let status = status.expect("unprivileged peer should exit");
    assert_eq!(status.code(), Some(1), "{status:?}");
}

#[test]
fn path_mode_sink_starts_and_stops() {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let listen = sock.local_addr().expect("addr").to_string();
    drop(sock);
    let lines = PeerProc::start(&[
        "--mode",
        "sink",
        "--listen",
        &listen,
        "--site-id",
        "200",
        "--peer-site-id",
        "100",
    ])
    .stop("-TERM");
    assert!(lines.contains("sink0"), "{lines}");
}
