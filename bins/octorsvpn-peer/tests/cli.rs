// SPDX-License-Identifier: GPL-2.0-only

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_octorsvpn-peer"))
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
    let mut child = bin()
        .args(["--mode", "loop"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn peer");
    let stderr = child.stderr.take().expect("stderr");
    let reader_thread = thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut lines = String::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let found = line.contains("OVPN-N9001");
                    lines.push_str(&line);
                    if found {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        lines
    });
    let lines = reader_thread.join().expect("stderr reader");
    let pid = child.id();
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
    let _ = child.wait();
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

fn start_and_stop(mode: &str, needle: &str) {
    let mut child = bin()
        .args(["--mode", mode])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn peer");
    let stderr = child.stderr.take().expect("stderr");
    let reader_thread = thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut lines = String::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let found = line.contains("OVPN-N9001");
                    lines.push_str(&line);
                    if found {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        lines
    });
    let lines = reader_thread.join().expect("stderr reader");
    let pid = child.id();
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
    let _ = child.wait();
    assert!(
        lines.contains("OVPN-N9001"),
        "peer did not start the {mode} endpoint:\n{lines}"
    );
    assert!(lines.contains(needle), "{lines}");
}

#[test]
fn sink_mode_starts_and_logs_endpoint() {
    start_and_stop("sink", "sink0");
}

#[test]
fn generator_mode_starts_and_logs_endpoint() {
    start_and_stop("generator", "gen0");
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
    let mut child = bin()
        .args(["--mode", "loop", "--config", path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn peer");
    let stderr = child.stderr.take().expect("stderr");
    let reader_thread = thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut lines = String::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let found = line.contains("OVPN-N9001");
                    lines.push_str(&line);
                    if found {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        lines
    });
    let lines = reader_thread.join().expect("stderr reader");
    let pid = child.id();
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
    let _ = child.wait();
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
            "--path",
            "wan",
            "--path-role",
            "server",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn peer path");
    let stderr = child.stderr.take().expect("stderr");
    let reader_thread = thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut lines = String::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    lines.push_str(&line);
                    if lines.contains("OVPN-N9001") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        lines
    });
    let lines = reader_thread.join().expect("stderr reader");
    thread::sleep(Duration::from_millis(100));
    let pid = child.id();
    let _ = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status();
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("peer path mode did not exit after SIGINT: {lines}");
        }
        thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "{status} {lines}");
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
    let mut child = bin()
        .args(["--mode", "loop", "--config", path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn peer");
    let stderr = child.stderr.take().expect("stderr");
    let reader_thread = thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut lines = String::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    lines.push_str(&line);
                    if lines.contains("OVPN-N9001") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        lines
    });
    let lines = reader_thread.join().expect("stderr reader");
    let pid = child.id();
    let _ = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status();
    let _ = child.wait();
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
    let mut child = bin()
        .args([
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
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn client peer");
    let stderr = child.stderr.take().expect("stderr");
    let reader_thread = thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut lines = String::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    lines.push_str(&line);
                    if lines.contains("OVPN-N9001") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        lines
    });
    let lines = reader_thread.join().expect("stderr reader");
    thread::sleep(Duration::from_millis(80));
    let pid = child.id();
    let _ = Command::new("kill")
        .args(["-USR1", &pid.to_string()])
        .status();
    thread::sleep(Duration::from_millis(40));
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
    let _ = child.wait();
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
    let mut child = bin()
        .args([
            "--mode",
            "generator",
            "--listen",
            &listen,
            "--site-id",
            "200",
            "--peer-site-id",
            "100",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn generator path");
    let stderr = child.stderr.take().expect("stderr");
    let reader_thread = thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut lines = String::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    lines.push_str(&line);
                    if lines.contains("OVPN-N9001") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        lines
    });
    let lines = reader_thread.join().expect("stderr reader");
    let pid = child.id();
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
    let _ = child.wait();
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
fn path_mode_sink_starts_and_stops() {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let listen = sock.local_addr().expect("addr").to_string();
    drop(sock);
    let mut child = bin()
        .args([
            "--mode",
            "sink",
            "--listen",
            &listen,
            "--site-id",
            "200",
            "--peer-site-id",
            "100",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sink path");
    let stderr = child.stderr.take().expect("stderr");
    let reader_thread = thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut lines = String::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    lines.push_str(&line);
                    if lines.contains("OVPN-N9001") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        lines
    });
    let lines = reader_thread.join().expect("stderr reader");
    let pid = child.id();
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
    let _ = child.wait();
    assert!(lines.contains("sink0"), "{lines}");
}
