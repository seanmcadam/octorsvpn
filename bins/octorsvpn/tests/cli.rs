// SPDX-License-Identifier: GPL-2.0-only

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_octorsvpn"))
}

#[test]
fn version_prints_the_embedded_string() {
    let output = bin().arg("version").output().expect("run version");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("utf-8");
    let version = stdout.trim();
    assert!(!version.is_empty(), "version output is empty");
    assert!(
        version.starts_with('v'),
        "version {version:?} does not look like a software tag"
    );
    // When git describe is unavailable the fallback is v0.17.0-dev. After
    // a tag, git describe supplies the string. Either form is accepted
    // here.
    assert!(
        version == "v0.17.0-dev" || version.starts_with("v0."),
        "unexpected version {version:?}"
    );
}

#[test]
fn help_lists_m1_commands() {
    let output = bin().arg("help").output().expect("run help");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("utf-8");
    for cmd in ["run", "check-config", "check-privileges", "version", "help"] {
        assert!(stdout.contains(cmd), "help missing {cmd}:\n{stdout}");
    }
    assert!(stdout.contains("--metrics"), "{stdout}");
}

#[test]
fn check_config_accepts_valid_minimal() {
    let output = bin()
        .args([
            "check-config",
            "--config",
            "../../third_party/octovpn-protocol/schema/examples/valid-minimal.json",
        ])
        .output()
        .expect("run check-config");
    assert!(output.status.success(), "{output:?}");
    let text = std::fs::read_to_string(
        "../../third_party/octovpn-protocol/schema/examples/valid-minimal.json",
    )
    .expect("valid-minimal");
    assert!(
        !text.contains("state_dir"),
        "draft.12 valid fixtures MAY omit state_dir"
    );
}

#[test]
fn check_config_rejects_unknown_field() {
    let output = bin()
        .args([
            "check-config",
            "--config",
            "../../third_party/octovpn-protocol/schema/examples/invalid-unknown-field.json",
        ])
        .output()
        .expect("run check-config");
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(stderr.contains("OVPN-E2002"), "{stderr}");
}

#[test]
fn check_config_requires_path() {
    let output = bin()
        .arg("check-config")
        .output()
        .expect("run check-config");
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(stderr.contains("OVPN-E2001"), "{stderr}");
}

#[test]
fn check_privileges_loop_config_succeeds_unprivileged() {
    let output = bin()
        .args([
            "check-privileges",
            "--config",
            "../../third_party/octovpn-protocol/schema/examples/valid-minimal.json",
        ])
        .output()
        .expect("run check-privileges");
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn check_privileges_tun_without_admin_fails_with_setcap() {
    let output = bin()
        .args([
            "check-privileges",
            "--config",
            "../../third_party/octovpn-protocol/schema/examples/valid-dual-stack.json",
        ])
        .output()
        .expect("run check-privileges");
    if output.status.success() {
        eprintln!("skip: process holds CAP_NET_ADMIN; unprivileged CI expects OVPN-E6001");
        return;
    }
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(stderr.contains("OVPN-E6001"), "{stderr}");
    assert!(stderr.contains("CAP_NET_ADMIN"), "{stderr}");
    assert!(stderr.contains("setcap"), "{stderr}");
    assert!(stderr.contains("cap_net_admin"), "{stderr}");
}

#[test]
fn check_privileges_precreated_tun_succeeds_without_admin() {
    let output = bin()
        .args([
            "check-privileges",
            "--config",
            "../../third_party/octovpn-protocol/schema/examples/valid-precreated-named-device.json",
        ])
        .output()
        .expect("run check-privileges");
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn check_privileges_requires_valid_config() {
    let output = bin()
        .args([
            "check-privileges",
            "--config",
            "../../third_party/octovpn-protocol/schema/examples/invalid-unknown-field.json",
        ])
        .output()
        .expect("run check-privileges");
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(stderr.contains("OVPN-E2002"), "{stderr}");
}

#[test]
fn run_rejects_unknown_flag_and_extra_path() {
    let unknown = bin().args(["run", "--nope"]).output().expect("unknown");
    assert_eq!(unknown.status.code(), Some(2), "{unknown:?}");
    let extra = bin()
        .args(["run", "a.json", "b.json"])
        .output()
        .expect("extra path");
    assert_eq!(extra.status.code(), Some(2), "{extra:?}");
}

#[test]
fn unknown_command_exits_nonzero() {
    let output = bin().arg("no-such-command").output().expect("run unknown");
    assert!(!output.status.success());
}

#[test]
fn no_args_prints_usage_and_exits_two() {
    let output = bin().output().expect("no args");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(stderr.contains("Usage:"), "{stderr}");
}

#[test]
fn help_and_version_aliases() {
    for arg in ["-h", "--help"] {
        let output = bin().arg(arg).output().expect("help alias");
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).expect("utf-8");
        assert!(stdout.contains("check-config"), "{stdout}");
    }
    for arg in ["-V", "--version"] {
        let output = bin().arg(arg).output().expect("version alias");
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).expect("utf-8");
        assert!(stdout.trim().starts_with('v'), "{stdout}");
    }
}

#[test]
fn check_privileges_without_path_uses_default_config() {
    let output = bin().arg("check-privileges").output().expect("preflight");
    if std::path::Path::new("/etc/octorsvpn/config.json").is_file() {
        assert!(
            output.status.success() || output.status.code() == Some(1),
            "{output:?}"
        );
        return;
    }
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(stderr.contains("OVPN-E2001"), "{stderr}");
    assert!(stderr.contains("/etc/octorsvpn/config.json"), "{stderr}");
}

#[test]
fn check_privileges_rejects_extra_argument() {
    let output = bin()
        .args(["check-privileges", "a.json", "b.json"])
        .output()
        .expect("extra");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(
        stderr.contains("positional") || stderr.contains("OVPN-E6002"),
        "{stderr}"
    );
}

#[test]
fn run_logs_daemon_ready_with_required_fields() {
    let mut child = bin()
        .args([
            "run",
            "--config",
            "../../third_party/octovpn-protocol/schema/examples/valid-minimal.json",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn run");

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
                    let found = line.contains("OVPN-N1001");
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
    let _ = child.kill();
    let _ = child.wait();
    let ready = lines
        .lines()
        .find(|line| line.contains("OVPN-N1001"))
        .map(ToOwned::to_owned);

    let line = ready.expect("daemon ready log line");
    let rec: serde_json::Value = serde_json::from_str(line.trim()).unwrap_or_else(|err| {
        panic!("run log is not JSON ({err}): {line}");
    });
    assert_eq!(rec["level"], "NOTICE");
    assert_eq!(rec["code"], "OVPN-N1001");
    assert_eq!(rec["msg"], "daemon ready");
    assert_eq!(rec["subsystem"], "core");
    assert!(rec["version"].as_str().unwrap().starts_with('v'));
}

#[test]
fn run_starts_loop_endpoint_from_config() {
    let mut child = bin()
        .args([
            "run",
            "--config",
            "../../third_party/octovpn-protocol/schema/examples/valid-minimal.json",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn run");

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
                    if lines.contains("OVPN-N9001") && lines.contains("OVPN-N1001") {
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
        "daemon did not start the loop endpoint:\n{lines}"
    );
    assert!(lines.contains("loop0"), "{lines}");
}

#[test]
fn run_starts_fauxtun_endpoint_from_config() {
    let mut child = bin()
        .args([
            "run",
            "--config",
            "../../third_party/octovpn-protocol/schema/examples/valid-fauxtun.json",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn run");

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
                    if lines.contains("OVPN-N9001") && lines.contains("OVPN-N1001") {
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
        "daemon did not start the fauxtun endpoint:\n{lines}"
    );
    assert!(lines.contains("ft0"), "{lines}");
}

#[test]
fn run_loads_config_and_survives_sighup() {
    let mut child = bin()
        .args([
            "run",
            "--config",
            "../../third_party/octovpn-protocol/schema/examples/valid-minimal.json",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn run");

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
                    let found = line.contains("OVPN-N1001");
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
    assert!(
        lines.contains("OVPN-N1001"),
        "daemon did not become ready:\n{lines}"
    );

    let pid = child.id();
    let hangup = Command::new("kill")
        .args(["-HUP", &pid.to_string()])
        .status()
        .expect("kill HUP");
    assert!(hangup.success());
    thread::sleep(Duration::from_millis(200));
    assert!(
        child.try_wait().expect("wait").is_none(),
        "run exited after SIGHUP"
    );

    let term = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .expect("kill TERM");
    assert!(term.success());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            assert!(status.success(), "run exited {status}");
            return;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("run did not exit after SIGTERM");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn run_rejects_invalid_config() {
    let output = bin()
        .args([
            "run",
            "--config",
            "../../third_party/octovpn-protocol/schema/examples/invalid-unknown-field.json",
        ])
        .output()
        .expect("run invalid config");
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(
        stderr.contains("OVPN-E2002") || stderr.contains("OVPN-E1001"),
        "{stderr}"
    );
}

#[test]
fn run_exits_on_sigterm() {
    let mut child = bin()
        .args([
            "run",
            "--config",
            "../../third_party/octovpn-protocol/schema/examples/valid-minimal.json",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn run");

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
                    let found = line.contains("OVPN-N1001");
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
    assert!(
        lines.contains("OVPN-N1001"),
        "daemon did not become ready:\n{lines}"
    );

    let pid = child.id();
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .expect("kill");
    assert!(status.success());

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            assert!(status.success(), "run exited {status}");
            return;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("run did not exit after SIGTERM");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn version_json_and_equals_forms() {
    let output = bin()
        .args(["version", "--json=true"])
        .output()
        .expect("version json");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("utf-8");
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).expect("json");
    assert_eq!(value["implementation"], "octorsvpn");
    assert_eq!(value["protocol"], "v1.0.0-draft.28");
    let bad = bin()
        .args(["version", "--json=maybe"])
        .output()
        .expect("bad json flag");
    assert_eq!(bad.status.code(), Some(2), "{bad:?}");
    let extra = bin()
        .args(["version", "now"])
        .output()
        .expect("extra version arg");
    assert_eq!(extra.status.code(), Some(2), "{extra:?}");
}

#[test]
fn single_dash_config_alias_warns_and_loads() {
    let output = bin()
        .args([
            "check-config",
            "-config",
            "../../third_party/octovpn-protocol/schema/examples/valid-minimal.json",
        ])
        .output()
        .expect("alias");
    assert!(output.status.success(), "{output:?}");
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    assert!(
        stderr.contains("deprecated single-dash flag -config"),
        "{stderr}"
    );
    let equals = bin()
        .args([
            "check-config",
            "--config=../../third_party/octovpn-protocol/schema/examples/valid-minimal.json",
        ])
        .output()
        .expect("equals");
    assert!(equals.status.success(), "{equals:?}");
}

#[test]
fn run_accepts_log_level_and_foreground() {
    let missing = bin()
        .args(["run", "--config", "/no/such/octorsvpn-run.json"])
        .output()
        .expect("missing run config");
    assert_eq!(missing.status.code(), Some(1), "{missing:?}");
    let stderr = String::from_utf8(missing.stderr).expect("utf-8");
    assert!(
        stderr.contains("OVPN-E2001") || stderr.contains("OVPN-E1001"),
        "{stderr}"
    );

    let bad_level = bin()
        .args([
            "run",
            "--config",
            "../../third_party/octovpn-protocol/schema/examples/valid-minimal.json",
            "--log-level",
            "LOUD",
        ])
        .output()
        .expect("bad level");
    assert_eq!(bad_level.status.code(), Some(1), "{bad_level:?}");

    let mut child = bin()
        .args([
            "run",
            "--config=../../third_party/octovpn-protocol/schema/examples/valid-minimal.json",
            "--log-level=ERR",
            "--foreground",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn run");
    thread::sleep(Duration::from_millis(300));
    assert!(
        child.try_wait().expect("wait").is_none(),
        "run exited early"
    );
    let pid = child.id();
    let _ = Command::new("kill")
        .args(["-HUP", &pid.to_string()])
        .status();
    thread::sleep(Duration::from_millis(150));
    assert!(
        child.try_wait().expect("wait").is_none(),
        "run exited after SIGHUP"
    );
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
    let _ = child.wait();
}

#[test]
fn check_commands_reject_missing_flag_values() {
    let missing = bin()
        .args(["check-config", "--config"])
        .output()
        .expect("missing value");
    assert_eq!(missing.status.code(), Some(2), "{missing:?}");
    let privileges = bin()
        .args(["check-privileges", "--nope"])
        .output()
        .expect("privileges flag");
    assert_eq!(privileges.status.code(), Some(2), "{privileges:?}");
}

#[path = "cases/fauxtun.rs"]
mod fauxtun;
#[path = "cases/loopback.rs"]
mod loopback;
#[path = "cases/preflight.rs"]
mod preflight;
#[path = "cases/runtime.rs"]
mod runtime;
#[path = "cases/signals.rs"]
mod signals;
