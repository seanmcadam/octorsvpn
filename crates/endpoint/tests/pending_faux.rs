// SPDX-License-Identifier: GPL-2.0-only

//! Pin faux vectors. fauxtun replay runs here. fauxtap stays pending.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use octorsvpn_config::{FauxDevice, FauxKind, FauxMatch, load_path};
use octorsvpn_core::FakeClock;
use octorsvpn_endpoint::{Endpoint, FauxTun, match_capture, read_script};
use octorsvpn_metrics::Registry;
use serde_json::Value;

fn protocol_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../third_party/octovpn-protocol")
}

fn manifest() -> Value {
    let path = protocol_root().join("vectors/faux/manifest.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

#[test]
fn faux_manifest_is_present_at_this_pin() {
    let manifest = manifest();
    assert_eq!(manifest["protocol"], "v1.0.0-draft.23");
    assert_eq!(manifest["vectors"].as_array().expect("vectors").len(), 15);
}

#[test]
fn fauxtun_vectors_replay() {
    let dir = protocol_root().join("vectors/faux");
    let manifest = manifest();
    let mut ran = 0;
    for vector in manifest["vectors"].as_array().expect("vectors") {
        if vector["kind"] != "fauxtun" {
            continue;
        }
        let name = vector["name"].as_str().expect("name");
        if vector.get("expect_config_error").is_some() {
            let work = std::env::temp_dir().join(format!(
                "octorsvpn-pending-faux-{name}-{}",
                std::process::id()
            ));
            fs::create_dir_all(&work).expect("temp");
            let inject = dir.join(vector["inject"].as_str().expect("inject"));
            let config = work.join("config.json");
            fs::write(
                &config,
                format!(
                    r#"{{"site_id":100,"endpoints":[{{"name":"ft0","type":"tun","device":{{"type":"fauxtun","inject":"{}","capture":"capture.jsonl"}}}}]}}"#,
                    inject.display()
                ),
            )
            .expect("config");
            let err = load_path(&config).expect_err(name);
            assert_eq!(err.code, "OVPN-E2013");
            let _ = fs::remove_dir_all(&work);
            ran += 1;
            continue;
        }
        let work = std::env::temp_dir().join(format!(
            "octorsvpn-pending-replay-{name}-{}",
            std::process::id()
        ));
        fs::create_dir_all(&work).expect("temp");
        let capture = work.join("capture.jsonl");
        let expect = vector["expect_capture"]
            .as_str()
            .or_else(|| vector["loopback_capture"].as_str())
            .map(|file| dir.join(file));
        let mtu = vector["mtu"].as_u64().unwrap_or(1500) as u32;
        let mode = match vector["match"].as_str().unwrap_or("ordered") {
            "set" => FauxMatch::Set,
            _ => FauxMatch::Ordered,
        };
        let registry = Registry::from_pinned_catalog().expect("registry");
        let clock = Arc::new(FakeClock::new());
        let mut dev = FauxTun::open(
            name,
            &FauxDevice {
                kind: FauxKind::Tun,
                inject: dir
                    .join(vector["inject"].as_str().expect("inject"))
                    .to_string_lossy()
                    .into_owned(),
                capture: capture.to_string_lossy().into_owned(),
                expect: expect
                    .as_ref()
                    .map(|path| path.to_string_lossy().into_owned()),
                match_mode: mode,
                mtu,
                mac: None,
            },
            Arc::clone(&clock) as Arc<_>,
            &registry,
        )
        .unwrap_or_else(|err| panic!("{name}: {err}"));
        let mut guard = 0;
        while !dev.inject_done() {
            guard += 1;
            assert!(guard < 10_000, "{name} inject stalled");
            match dev.read_packet() {
                Some(packet) => dev.write_packet(&packet).expect("write"),
                None => clock.advance(Duration::from_micros(1)),
            }
        }
        if let Some(expect) = expect {
            dev.finish().unwrap_or_else(|err| panic!("{name}: {err}"));
            let got = read_script(&capture).expect("capture");
            let want = read_script(&expect).expect("expect");
            match_capture(&got, &want, mode).unwrap_or_else(|err| panic!("{name}: {err}"));
        } else {
            dev.finish().expect("finish");
        }
        let _ = fs::remove_dir_all(&work);
        ran += 1;
    }
    assert!(ran >= 8, "fauxtun vectors ran {ran}");
}

#[test]
#[ignore = "pending fauxtap milestone before M18: vectors/faux fauxtap scripts"]
fn fauxtap_vectors_pending_fauxtap_milestone() {
    panic!("pending fauxtap");
}
