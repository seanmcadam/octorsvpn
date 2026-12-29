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
