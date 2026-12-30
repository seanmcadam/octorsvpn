// SPDX-License-Identifier: GPL-2.0-only

//! Inner packet vectors from the pinned `testdata/inner/manifest.json`.

use octorsvpn_endpoint::{build_generator_packet, parse_generator_packet, swap_addresses};
use serde_json::Value;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;

fn protocol_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../third_party/octovpn-protocol")
}

fn inner_dir() -> PathBuf {
    protocol_root().join("testdata/inner")
}

fn load_hex(path: &PathBuf) -> Vec<u8> {
    let text =
        fs::read_to_string(path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    let cleaned: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
    (0..cleaned.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).expect("hex"))
        .collect()
}

fn vector_bytes(vector: &Value) -> Vec<u8> {
    if let Some(hex) = vector.get("hex").and_then(Value::as_str) {
        let cleaned: String = hex.chars().filter(|ch| !ch.is_whitespace()).collect();
        let from_hex: Vec<u8> = (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).expect("hex"))
            .collect();
        if let Some(file) = vector.get("file").and_then(Value::as_str) {
            let from_file = load_hex(&inner_dir().join(file));
            assert_eq!(from_hex, from_file, "hex and file differ");
        }
        from_hex
    } else {
        let file = vector["file"].as_str().expect("file");
        load_hex(&inner_dir().join(file))
    }
}

fn bounce_bytes(bounce: &Value) -> Vec<u8> {
    if let Some(hex) = bounce.get("hex").and_then(Value::as_str) {
        let cleaned: String = hex.chars().filter(|ch| !ch.is_whitespace()).collect();
        let from_hex: Vec<u8> = (0..cleaned.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).expect("hex"))
            .collect();
        if let Some(file) = bounce.get("file").and_then(Value::as_str) {
            let from_file = load_hex(&inner_dir().join(file));
            assert_eq!(from_hex, from_file, "bounce hex and file differ");
        }
        from_hex
    } else {
        let file = bounce["file"].as_str().expect("bounce file");
        load_hex(&inner_dir().join(file))
    }
}

fn manifest() -> Value {
    let path = inner_dir().join("manifest.json");
    let text =
        fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    serde_json::from_str(&text).expect("inner manifest JSON")
}

#[test]
fn inner_vectors_all_pass() {
    let manifest = manifest();
    assert_eq!(manifest["protocol"], "v1.0.0-draft.10");
    let vectors = manifest["vectors"].as_array().expect("vectors");
    let mut seen = Vec::new();
    for vector in vectors {
        let name = vector["name"].as_str().expect("name");
        seen.push(name.to_string());
        let input = vector_bytes(vector);
        if let Some(decode) = vector["expect"].get("decode") {
            check_decode(name, &input, decode);
        }
        if let Some(bounce) = vector["expect"].get("bounce") {
            check_bounce(name, &input, bounce);
        }
    }
    for required in [
        "generator-ipv4",
        "generator-ipv6",
        "loop-bounce-ipv4",
        "loop-bounce-ipv6",
    ] {
        assert!(
            seen.iter().any(|name| name == required),
            "missing inner vector {required}"
        );
    }
}

fn check_decode(name: &str, packet: &[u8], expect: &Value) {
    let parsed = parse_generator_packet(packet).unwrap_or_else(|err| panic!("{name}: {err:?}"));
    if let Some(family) = expect.get("family").and_then(Value::as_str) {
        assert_eq!(parsed.family.as_str(), family, "{name} family");
    }
    if let Some(size) = expect.get("packet_size").and_then(Value::as_u64) {
        assert_eq!(packet.len() as u64, size, "{name} packet_size");
    }
    if let Some(seq) = expect.get("sequence").and_then(Value::as_u64) {
        assert_eq!(parsed.sequence, seq, "{name} sequence");
    }
    if let Some(ts) = expect.get("timestamp_us").and_then(Value::as_u64) {
        assert_eq!(parsed.timestamp_us, ts, "{name} timestamp_us");
    }
    if let Some(source) = expect.get("source").and_then(Value::as_str) {
        assert_eq!(
            parsed.addrs.source,
            source.parse::<IpAddr>().unwrap(),
            "{name} source"
        );
    }
    if let Some(destination) = expect.get("destination").and_then(Value::as_str) {
        assert_eq!(
            parsed.addrs.destination,
            destination.parse::<IpAddr>().unwrap(),
            "{name} destination"
        );
    }
    if expect.get("padding_zero").and_then(Value::as_bool) == Some(true) {
        let header = parsed.family.header_len();
        assert!(
            packet[header + 20..].iter().all(|byte| *byte == 0),
            "{name} padding"
        );
    }
    if let Some(magic) = expect.get("magic").and_then(Value::as_str) {
        let header = parsed.family.header_len();
        assert_eq!(
            &packet[header..header + 4],
            magic.as_bytes(),
            "{name} magic"
        );
    }
    if let Some(protocol) = expect.get("protocol").and_then(Value::as_u64) {
        let got = match parsed.family {
            octorsvpn_endpoint::Family::Ipv4 => u64::from(packet[9]),
            octorsvpn_endpoint::Family::Ipv6 => u64::from(packet[6]),
        };
        assert_eq!(got, protocol, "{name} protocol");
    }
    if let Some(ttl) = expect.get("ttl").and_then(Value::as_u64) {
        let got = match parsed.family {
            octorsvpn_endpoint::Family::Ipv4 => u64::from(packet[8]),
            octorsvpn_endpoint::Family::Ipv6 => u64::from(packet[7]),
        };
        assert_eq!(got, ttl, "{name} ttl");
    }
    if let Some(checksum) = expect.get("checksum").and_then(Value::as_u64) {
        let got = u64::from(u16::from_be_bytes([packet[10], packet[11]]));
        assert_eq!(got, checksum, "{name} checksum");
    }
    let built = build_generator_packet(
        parsed.family,
        packet.len(),
        parsed.sequence,
        parsed.timestamp_us,
        parsed.addrs.source,
        parsed.addrs.destination,
    )
    .unwrap_or_else(|err| panic!("{name} build: {err:?}"));
    assert_eq!(built, packet, "{name} generator build");
}

fn check_bounce(name: &str, input: &[u8], bounce: &Value) {
    let expected = bounce_bytes(bounce);
    let mut got = input.to_vec();
    swap_addresses(&mut got).unwrap_or_else(|err| panic!("{name}: {err:?}"));
    assert_eq!(got, expected, "{name} bounce bytes");
}
