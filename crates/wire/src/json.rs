// SPDX-License-Identifier: GPL-2.0-only

//! Decoded-frame JSON using the field names in `testdata/wire/manifest.json`.

use serde_json::{Value, json};

use crate::frame::{Frame, FrameType, Hello, HelloAck, Payload, Ping};
use crate::header::Header;

/// JSON object with the same keys as a pin `expect.decode` object.
pub fn frame_to_decode_json(frame: &Frame) -> Value {
    let header = frame.header;
    let frame_type = FrameType::from_code(header.frame_type);
    let mut obj = header_json(header, frame_type);
    if header.reserved_flags_nonzero() {
        obj["flags_reserved_nonzero"] = json!(true);
    }
    match &frame.payload {
        Payload::Hello(hello) => {
            obj["hello"] = hello_json(hello);
        }
        Payload::HelloAck(ack) => {
            obj["helloack"] = helloack_json(ack);
        }
        Payload::Ping(ping) | Payload::Pong(ping) => {
            obj["ping"] = ping_json(*ping);
        }
        _ => {}
    }
    obj
}

fn header_json(header: Header, frame_type: Option<FrameType>) -> Value {
    json!({
        "version": header.version,
        "type": header.frame_type,
        "type_name": frame_type.map(FrameType::name).unwrap_or(""),
        "flags": header.flags,
        "path_id": header.path_id,
        "header_length": header.header_len,
        "packet_id": header.packet_id,
        "timestamp_us": header.timestamp_us,
        "session": header.session,
        "payload_length": header.payload_len,
        "auth_ext": header.auth_ext,
    })
}

fn hello_json(hello: &Hello) -> Value {
    json!({
        "wire_version": hello.wire_version,
        "min_wire_version": hello.min_wire_version,
        "flags": hello.flags,
        "implementation_id_length": hello.implementation_id.len(),
        "software_version_length": hello.software_version.len(),
        "reserved": hello.reserved,
        "protocol_major": hello.protocol.major,
        "protocol_minor": hello.protocol.minor,
        "protocol_patch": hello.protocol.patch,
        "reserved2": hello.reserved2,
        "features": hello.features,
        "node_id_hex": hex_lower(&hello.node_id),
        "nonce": hello.nonce,
        "implementation_id": hello.implementation_id,
        "software_version": hello.software_version,
    })
}

fn helloack_json(ack: &HelloAck) -> Value {
    json!({
        "wire_version": ack.wire_version,
        "min_wire_version": ack.min_wire_version,
        "flags": ack.flags,
        "verdict_present": ack.verdict_present(),
        "reject": ack.reject(),
        "defer": ack.defer(),
        "implementation_id_length": ack.implementation_id.len(),
        "software_version_length": ack.software_version.len(),
        "reason_length": ack.reason.len(),
        "protocol_major": ack.protocol.major,
        "protocol_minor": ack.protocol.minor,
        "protocol_patch": ack.protocol.patch,
        "agreed_major": ack.agreed.major,
        "agreed_minor": ack.agreed.minor,
        "agreed_patch": ack.agreed.patch,
        "reject_code": ack.reject_code,
        "reserved": ack.reserved,
        "features": ack.features,
        "agreed_features": ack.agreed_features,
        "node_id_hex": hex_lower(&ack.node_id),
        "nonce": ack.nonce,
        "implementation_id": ack.implementation_id,
        "software_version": ack.software_version,
        "reason": ack.reason,
    })
}

fn ping_json(ping: Ping) -> Value {
    json!({
        "sequence": ping.sequence,
        "reserved": ping.reserved,
    })
}

/// Compare every field listed in `expected` against `got`.
pub fn compare_decode_json(name: &str, expected: &Value, got: &Value) -> Result<(), String> {
    compare_value(name, "", expected, got)
}

fn compare_value(name: &str, path: &str, expected: &Value, got: &Value) -> Result<(), String> {
    match expected {
        Value::Object(map) => {
            let Some(got_map) = got.as_object() else {
                return Err(format!("{name}: {path} expected object, got {got}"));
            };
            for (key, exp) in map {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                let Some(got_child) = got_map.get(key) else {
                    return Err(format!("{name}: missing field {child}"));
                };
                compare_value(name, &child, exp, got_child)?;
            }
            Ok(())
        }
        Value::Number(exp) => {
            let Some(got_n) = got.as_u64().or_else(|| got.as_i64().map(|v| v as u64)) else {
                return Err(format!("{name}: {path} expected integer {exp}, got {got}"));
            };
            let Some(exp_n) = exp.as_u64().or_else(|| exp.as_i64().map(|v| v as u64)) else {
                return Err(format!("{name}: {path} expected integer"));
            };
            if exp_n != got_n {
                return Err(format!("{name}: {path} expected {exp_n}, got {got_n}"));
            }
            Ok(())
        }
        _ => {
            if expected != got {
                return Err(format!("{name}: {path} expected {expected}, got {got}"));
            }
            Ok(())
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
