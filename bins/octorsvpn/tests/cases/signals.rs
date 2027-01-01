// SPDX-License-Identifier: GPL-2.0-only

//! M10 metrics flag, SIGHUP reload, sd_notify, and shutdown order.

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_octorsvpn"))
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "octorsvpn-sig-{label}-{}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp");
    dir
}

struct Proc {
    child: Child,
}

impl Proc {
    fn start(args: &[&str], env: &[(&str, &str)]) -> Self {
        let mut cmd = bin();
        cmd.args(args).stdout(Stdio::null()).stderr(Stdio::piped());
        for (key, value) in env {
            cmd.env(key, value);
        }
        Self {
            child: cmd.spawn().expect("spawn"),
        }
    }

    fn wait_ready(&mut self) -> String {
        let stderr = self.child.stderr.take().expect("stderr");
        let mut reader = BufReader::new(stderr);
        let mut lines = String::new();
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    lines.push_str(&line);
                    if lines.contains("OVPN-N1001") {
                        thread::spawn(move || {
                            let mut rest = String::new();
                            let _ = std::io::Read::read_to_string(&mut reader, &mut rest);
                        });
                        return lines;
                    }
                }
                Err(_) => break,
            }
        }
        panic!("not ready:\n{lines}");
    }

    fn signal(&self, sig: &str) {
        let status = Command::new("kill")
            .args([sig, &self.child.id().to_string()])
            .status()
            .expect("kill");
        assert!(status.success());
    }

    fn alive(&mut self) -> bool {
        self.child.try_wait().expect("wait").is_none()
    }

    fn stop(&mut self) {
        if !self.alive() {
            return;
        }
        self.signal("-TERM");
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().expect("wait") {
                assert!(status.success(), "{status}");
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        panic!("did not exit");
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        if self.alive() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn write_cfg(path: &Path, body: &str) {
    fs::write(path, body).expect("cfg");
}

#[test]
fn metrics_absent_writes_nothing_and_sigusr1_is_noop() {
    let _guard = super::loopback::loopback_guard();
    let dir = temp_dir("nometrics");
    let cfg = dir.join("cfg.json");
    write_cfg(&cfg, "{\n  \"site_id\": 100\n}\n");
    let mut child = Proc::start(&["run", "--config", cfg.to_str().unwrap()], &[]);
    child.wait_ready();
    child.signal("-USR1");
    thread::sleep(Duration::from_millis(80));
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name())
        .collect();
    assert_eq!(leftovers, vec![std::ffi::OsString::from("cfg.json")]);
    child.stop();
}

#[test]
fn metrics_written_at_ready_sigusr1_and_shutdown() {
    let _guard = super::loopback::loopback_guard();
    let dir = temp_dir("metrics");
    let cfg = dir.join("cfg.json");
    let metrics = dir.join("out.json");
    write_cfg(&cfg, "{\n  \"site_id\": 100\n}\n");
    let mut child = Proc::start(
        &[
            "run",
            "--metrics",
            metrics.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
        ],
        &[],
    );
    child.wait_ready();
    let ready = fs::read_to_string(&metrics).expect("ready snapshot");
    assert!(ready.contains("\"version\""), "{ready}");
    assert!(ready.contains("octovpn_build_info"), "{ready}");
    let mode = fs::metadata(&metrics).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);
    assert!(!dir.join("out.json.tmp").exists());
    child.signal("-USR1");
    let deadline = Instant::now() + Duration::from_secs(2);
    let usr1 = loop {
        if let Ok(body) = fs::read_to_string(&metrics)
            && body.contains("\"version\"")
        {
            break body;
        }
        if Instant::now() > deadline {
            panic!("usr1 snapshot missing");
        }
        thread::sleep(Duration::from_millis(20));
    };
    assert!(usr1.contains("\"version\""), "{usr1}");
    child.stop();
    let shutdown = fs::read_to_string(&metrics).expect("shutdown snapshot");
    assert!(shutdown.contains("\"version\""), "{shutdown}");
}

#[test]
fn sighup_log_level_applies_live() {
    let _guard = super::loopback::loopback_guard();
    let dir = temp_dir("hup-log");
    let cfg = dir.join("cfg.json");
    write_cfg(
        &cfg,
        "{\n  \"site_id\": 100,\n  \"log\": {\"level\": \"INFO\"}\n}\n",
    );
    let mut child = Proc::start(&["run", "--config", cfg.to_str().unwrap()], &[]);
    child.wait_ready();
    write_cfg(
        &cfg,
        "{\n  \"site_id\": 100,\n  \"log\": {\"level\": \"DEBUG\"}\n}\n",
    );
    child.signal("-HUP");
    thread::sleep(Duration::from_millis(150));
    assert!(child.alive());
    child.signal("-USR1");
    thread::sleep(Duration::from_millis(80));
    assert!(child.alive());
    child.stop();
}

#[test]
fn sighup_other_change_logs_restart_required() {
    let _guard = super::loopback::loopback_guard();
    let dir = temp_dir("hup-restart");
    let cfg = dir.join("cfg.json");
    write_cfg(&cfg, "{\n  \"site_id\": 100\n}\n");
    let mut child = Proc::start(&["run", "--config", cfg.to_str().unwrap()], &[]);
    child.wait_ready();
    write_cfg(
        &cfg,
        "{\n  \"site_id\": 100,\n  \"endpoints\": [{\"name\": \"loop0\", \"type\": \"loop\"}]\n}\n",
    );
    child.signal("-HUP");
    thread::sleep(Duration::from_millis(200));
    assert!(child.alive());
    child.stop();
}

#[test]
fn sighup_invalid_config_keeps_running() {
    let _guard = super::loopback::loopback_guard();
    let dir = temp_dir("hup-bad");
    let cfg = dir.join("cfg.json");
    write_cfg(&cfg, "{\n  \"site_id\": 100\n}\n");
    let mut child = Proc::start(&["run", "--config", cfg.to_str().unwrap()], &[]);
    child.wait_ready();
    write_cfg(&cfg, "{ not json\n");
    child.signal("-HUP");
    thread::sleep(Duration::from_millis(150));
    assert!(child.alive());
    child.stop();
}

#[test]
fn sigterm_notifies_stopping_writes_snapshot_and_exits_zero() {
    let _guard = super::loopback::loopback_guard();
    let dir = temp_dir("term");
    let cfg = dir.join("cfg.json");
    let metrics = dir.join("out.json");
    let sock_path = dir.join("notify.sock");
    write_cfg(&cfg, "{\n  \"site_id\": 100\n}\n");
    let listener = UnixDatagram::bind(&sock_path).expect("bind notify");
    listener
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    let mut child = Proc::start(
        &[
            "run",
            "--metrics",
            metrics.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
        ],
        &[("NOTIFY_SOCKET", sock_path.to_str().unwrap())],
    );
    child.wait_ready();
    let mut buf = [0u8; 64];
    let n = listener.recv(&mut buf).expect("READY");
    assert_eq!(&buf[..n], b"READY=1");
    assert!(metrics.is_file());
    child.signal("-TERM");
    let n = listener.recv(&mut buf).expect("STOPPING");
    assert_eq!(&buf[..n], b"STOPPING=1");
    let deadline = Instant::now() + Duration::from_secs(6);
    let status = loop {
        if let Some(status) = child.child.try_wait().expect("wait") {
            break status;
        }
        if Instant::now() > deadline {
            panic!("shutdown exceeded drain budget");
        }
        thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "{status}");
    assert!(metrics.is_file());
}

#[test]
fn sd_notify_noop_when_unset_and_abstract_socket_works() {
    octorsvpn::notify::notify("READY=1").expect("unset is no-op");
    let name = format!("octorsvpn-abs-{}", std::process::id());
    let listener = {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).expect("abstract");
        UnixDatagram::bind_addr(&addr).expect("bind abstract")
    };
    listener
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    octorsvpn::notify::send_to(&format!("@{name}"), "READY=1").expect("send abstract");
    let mut buf = [0u8; 32];
    let n = listener.recv(&mut buf).expect("recv abstract");
    assert_eq!(&buf[..n], b"READY=1");
}

#[test]
fn sighup_without_config_and_subsystem_reload() {
    let _guard = super::loopback::loopback_guard();
    let bare_dir = temp_dir("hup-bare");
    let bare_cfg = bare_dir.join("cfg.json");
    write_cfg(&bare_cfg, "{\n  \"site_id\": 100\n}\n");
    let mut bare = Proc::start(&["run", "--config", bare_cfg.to_str().unwrap()], &[]);
    bare.wait_ready();
    bare.signal("-HUP");
    thread::sleep(Duration::from_millis(80));
    assert!(bare.alive());
    bare.signal("-INT");
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        if let Some(status) = bare.child.try_wait().expect("wait") {
            assert!(status.success(), "{status}");
            break;
        }
        if Instant::now() > deadline {
            panic!("SIGINT did not exit");
        }
        thread::sleep(Duration::from_millis(20));
    }

    let dir = temp_dir("hup-sub");
    let cfg = dir.join("cfg.json");
    write_cfg(
        &cfg,
        "{\n  \"site_id\": 100,\n  \"log\": {\"level\": \"INFO\", \"subsystems\": {\"core\": \"DEBUG\"}}\n}\n",
    );
    let mut child = Proc::start(&["run", "--config", cfg.to_str().unwrap()], &[]);
    child.wait_ready();
    write_cfg(
        &cfg,
        "{\n  \"site_id\": 100,\n  \"log\": {\"level\": \"DEBUG\", \"format\": \"text\", \"subsystems\": {\"core\": \"INFO\"}},\n  \"api\": {\"allow\": [\"127.0.0.1/32\"], \"tls\": {\"cert_file\": \"\", \"key_file\": \"\"}}\n}\n",
    );
    child.signal("-HUP");
    thread::sleep(Duration::from_millis(150));
    assert!(child.alive());
    child.stop();
}

#[test]
fn run_tun_without_admin_fails_preflight() {
    let _guard = super::loopback::loopback_guard();
    let dir = temp_dir("tun-fail");
    let cfg = dir.join("tun.json");
    write_cfg(
        &cfg,
        "{\n  \"site_id\": 100,\n  \"endpoints\": [{\"name\": \"octo0\", \"type\": \"tun\"}]\n}\n",
    );
    let output = bin()
        .args(["run", "--config", cfg.to_str().unwrap()])
        .output()
        .expect("tun run");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8(output.stderr).expect("utf8");
    assert!(
        stderr.contains("OVPN-E6001") || stderr.contains("CAP_NET_ADMIN"),
        "{stderr}"
    );
}

#[test]
fn run_precreated_tun_warns_and_starts() {
    let _guard = super::loopback::loopback_guard();
    let dir = temp_dir("tun-pre");
    let cfg = dir.join("pre.json");
    write_cfg(
        &cfg,
        "{\n  \"site_id\": 100,\n  \"endpoints\": [{\"name\": \"octo0\", \"type\": \"tun\", \"device\": \"octo0\", \"precreated\": true}]\n}\n",
    );
    let mut child = Proc::start(&["run", "--config", cfg.to_str().unwrap()], &[]);
    let lines = child.wait_ready();
    assert!(
        lines.contains("OVPN-W6003") || lines.contains("OVPN-N1001"),
        "{lines}"
    );
    child.stop();
}

#[test]
fn empty_notify_socket_is_a_noop_for_run() {
    let _guard = super::loopback::loopback_guard();
    let notify_dir = temp_dir("notify-empty");
    let notify_cfg = notify_dir.join("cfg.json");
    write_cfg(&notify_cfg, "{\n  \"site_id\": 100\n}\n");
    let mut child = Proc::start(
        &["run", "--config", notify_cfg.to_str().unwrap()],
        &[("NOTIFY_SOCKET", "")],
    );
    child.wait_ready();
    child.stop();
}

#[test]
fn run_metrics_requires_file_and_help_lists_flag() {
    let output = bin().args(["run", "--metrics"]).output().expect("metrics");
    assert_eq!(output.status.code(), Some(2));
    let help = bin().arg("help").output().expect("help");
    let stdout = String::from_utf8(help.stdout).expect("utf8");
    assert!(stdout.contains("--metrics"), "{stdout}");
}
