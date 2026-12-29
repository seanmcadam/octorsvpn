// SPDX-License-Identifier: GPL-2.0-only

//! Decoded-frame JSON using the field names in `testdata/wire/manifest.json`.

use serde_json::{Value, json};

use crate::frame::{
    Close, Fragment, Frame, FrameType, Hello, HelloAck, LoopProbe, MtuProbe, Payload, Ping,
};
use crate::header::Header;
use crate::tlv::Tlv;

/// JSON object with the same keys as a pin `expect.decode` object.
pub fn frame_to_decode_json(frame: &Frame) -> Value {
    let header = frame.header;
    let frame_type = FrameType::from_code(header.frame_type);
    let mut obj = header_json(header, frame_type);
    if header.reserved_flags_nonzero() {
        obj["flags_reserved_nonzero"] = json!(true);
    }
    if frame.reserved_payload_nonzero {
        obj["reserved_payload_nonzero"] = json!(true);
    }
    if !frame.extensions.is_empty() && frame_type != Some(FrameType::Fragment) {
        obj["extensions"] = Value::Array(frame.extensions.iter().map(tlv_json).collect());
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
        Payload::Data(bytes) => {
            obj["data"] = json!({ "bytes_hex": hex_lower(bytes) });
        }
        Payload::Close(close) => {
            obj["close"] = close_json(*close);
        }
        Payload::MtuProbe(probe) | Payload::MtuProbeAck(probe) => {
            obj["mtuprobe"] = mtu_json(probe);
        }
        Payload::LoopProbe(probe) => {
            obj["loopprobe"] = loop_json(*probe);
        }
        Payload::LoopReply(probe) => {
            obj["loopreply"] = loop_json(*probe);
        }
        Payload::Fragment(fragment) => {
            obj["fragment"] = fragment_json(fragment, &frame.extensions);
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

fn close_json(close: Close) -> Value {
    json!({
        "code": close.catalog,
        "reserved": close.reserved,
    })
}

fn mtu_json(probe: &MtuProbe) -> Value {
    json!({
        "sequence": probe.sequence,
        "direction": probe.direction,
        "reserved": probe.reserved,
        "probed_size": probe.probed_size,
        "padding_hex": hex_lower(&probe.padding),
    })
}

fn loop_json(probe: LoopProbe) -> Value {
    json!({
        "generator_sequence": probe.generator_seq,
        "send_timestamp_us": probe.send_ts,
    })
}

fn fragment_json(fragment: &Fragment, extensions: &[Tlv]) -> Value {
    let tlv = extensions.iter().find(|tlv| tlv.ext_type == 1);
    json!({
        "extension_type": tlv.map(|tlv| tlv.ext_type).unwrap_or(0),
        "extension_flags": tlv.map(|tlv| tlv.flags).unwrap_or(0),
        "extension_critical": tlv.map(|tlv| tlv.critical()).unwrap_or(false),
        "extension_length": tlv.map(|tlv| tlv.value.len()).unwrap_or(0),
        "offset": fragment.offset,
        "original_length": fragment.original_length,
        "fragment_flags": fragment.flags,
        "more_fragments": fragment.more_fragments(),
        "reserved": fragment.reserved,
        "reserved2": fragment.reserved2,
        "bytes_hex": hex_lower(&fragment.bytes),
    })
}

fn tlv_json(tlv: &Tlv) -> Value {
    let mut obj = json!({
        "type": tlv.ext_type,
        "flags": tlv.flags,
        "critical": tlv.critical(),
        "length": tlv.value.len(),
        "padding_length": tlv.padding_len,
    });
    if !tlv.value.is_empty() {
        obj["value_hex"] = json!(hex_lower(&tlv.value));
    }
    obj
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
        Value::Array(items) => {
            let Some(got_items) = got.as_array() else {
                return Err(format!("{name}: {path} expected array, got {got}"));
            };
            if items.len() != got_items.len() {
                return Err(format!(
                    "{name}: {path} expected {} items, got {}",
                    items.len(),
                    got_items.len()
                ));
            }
            for (index, (exp, got_item)) in items.iter().zip(got_items.iter()).enumerate() {
                compare_value(name, &format!("{path}[{index}]"), exp, got_item)?;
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
