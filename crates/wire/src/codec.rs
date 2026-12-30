// SPDX-License-Identifier: GPL-2.0-only

//! Encode and decode one frame from a byte slice. Spec §§2–6.

use crate::error::{DecodeError, EncodeError};
use crate::frame::{
    Close, Fragment, Frame, FrameType, HELLO_FIXED_LEN, HELLOACK_FIXED_LEN, Hello, HelloAck,
    LoopProbe, MAX_IMPLEMENTATION_ID, MAX_REJECT_REASON, MAX_SOFTWARE_VERSION, MtuProbe, Payload,
    Ping, ProtocolRelease, is_control_frame,
};
use crate::header::{
    FLAG_CRITICAL, FLAG_EXTENSION, FLAG_REDUNDANT, HEADER_LEN, Header, WIRE_VERSION, read_u16,
    read_u32, read_u64,
};
use crate::tlv::{EXT_FRAGMENT, TLV_FLAG_CRITICAL, Tlv, encode_tlvs, parse_tlvs};

/// Largest frame a TCP length prefix can carry (OQ-15).
pub const MAX_FRAME_LEN: usize = 65535;

/// Minimum Fragment header length: 32-byte header plus 12-byte TLV.
pub const FRAGMENT_HEADER_LEN: u16 = 44;

/// Decode one frame. The slice MUST be exactly one frame.
pub fn decode(buf: &[u8]) -> Result<Frame, DecodeError> {
    let header = Header::parse(buf)?;
    if header.header_len < HEADER_LEN {
        return Err(DecodeError::malformed("header_length"));
    }
    let header_len = header.header_len as usize;
    let payload_len = header.payload_len as usize;
    let frame_len = header_len
        .checked_add(payload_len)
        .ok_or_else(|| DecodeError::malformed("length_mismatch"))?;
    if buf.len() < header_len {
        return Err(DecodeError::malformed("truncated_frame"));
    }
    if buf.len() < frame_len {
        return Err(DecodeError::malformed("truncated_frame"));
    }
    if buf.len() != frame_len {
        return Err(DecodeError::malformed("length_mismatch"));
    }
    if header.session == 0 {
        return Err(DecodeError::malformed("session_zero"));
    }

    if header.auth_ext != 0 {
        return Err(DecodeError::AuthExt {
            scheme: header.auth_ext,
        });
    }

    let frame_type = FrameType::from_code(header.frame_type);
    if header.version != WIRE_VERSION && frame_type != Some(FrameType::Hello) {
        return Err(DecodeError::malformed("unsupported_version"));
    }
    let Some(frame_type) = frame_type else {
        return Err(DecodeError::UnknownType {
            frame_type: header.frame_type,
        });
    };
    // Types 7 and 8 are reserved. Until a later revision defines them,
    // receivers MUST treat them as unknown types (`OVPN-W3002`).
    if matches!(frame_type, FrameType::AuthHandshake | FrameType::RouteAdv) {
        return Err(DecodeError::UnknownType {
            frame_type: header.frame_type,
        });
    }

    let bit0 = header.flags & FLAG_EXTENSION != 0;
    let has_extension = header.header_len > HEADER_LEN;
    if bit0 != has_extension {
        return Err(DecodeError::malformed("extension_flag"));
    }

    let extension_bytes = buf[HEADER_LEN as usize..header_len].to_vec();
    let payload_bytes = &buf[header_len..];
    let header_critical = header.flags & FLAG_CRITICAL != 0;

    let extensions = if has_extension {
        parse_tlvs(&extension_bytes, header_critical)?
    } else {
        if header_critical {
            return Err(DecodeError::malformed("critical_without_extension"));
        }
        Vec::new()
    };

    if frame_type == FrameType::Fragment {
        check_fragment_extension(header.header_len, &extensions)?;
    }

    // Spec §8.6 (draft.10): Packet ID 0 is invalid on Data and Fragment.
    if matches!(frame_type, FrameType::Data | FrameType::Fragment) && header.packet_id == 0 {
        return Err(DecodeError::malformed("packet_id_zero"));
    }

    let (payload, mut reserved_fields) = decode_payload(frame_type, payload_bytes, &extensions)?;
    check_hello_header_version(header.version, &payload)?;
    if header.reserved_flags_nonzero() {
        reserved_fields.push("header_flags");
    }
    let reserved_payload_nonzero = reserved_fields.iter().any(|field| *field != "header_flags");

    Ok(Frame {
        header,
        extensions,
        extension_bytes,
        payload,
        reserved_payload_nonzero,
        reserved_fields,
    })
}

/// Encode one frame. Reserved header Flag bits are written as zero.
pub fn encode(frame: &Frame) -> Result<Vec<u8>, EncodeError> {
    let frame_type = FrameType::from_code(frame.header.frame_type)
        .ok_or_else(|| EncodeError::invalid("frame_type"))?;
    if frame.header.session == 0 {
        return Err(EncodeError::invalid("session_zero"));
    }
    let payload = encode_payload(frame_type, &frame.payload)?;
    let extension = encode_extension(frame_type, frame)?;
    let header_len = HEADER_LEN as usize + extension.len();
    let header_len_u16 =
        u16::try_from(header_len).map_err(|_| EncodeError::invalid("header_length"))?;
    let payload_len =
        u16::try_from(payload.len()).map_err(|_| EncodeError::invalid("payload_length"))?;
    if header_len + payload.len() > MAX_FRAME_LEN {
        return Err(EncodeError::invalid("frame_length"));
    }
    if frame_type == FrameType::Fragment && header_len_u16 < FRAGMENT_HEADER_LEN {
        return Err(EncodeError::invalid("fragment_extension"));
    }
    check_hello_header_version_encode(frame.header.version, &frame.payload)?;

    let mut header = frame.header;
    header.frame_type = frame_type.code();
    header.header_len = header_len_u16;
    header.payload_len = payload_len;
    header.auth_ext = 0;
    if is_control_frame(frame_type) {
        header.packet_id = 0;
        header.flags &= !FLAG_REDUNDANT;
    } else if header.packet_id == 0 {
        return Err(EncodeError::invalid("packet_id_zero"));
    }
    if header_len_u16 > HEADER_LEN {
        header.flags |= FLAG_EXTENSION;
    } else {
        header.flags &= !FLAG_EXTENSION;
    }
    header.check_encode()?;

    let mut out = Vec::with_capacity(header_len + payload.len());
    header.write(&mut out);
    out.extend_from_slice(&extension);
    out.extend_from_slice(&payload);
    Ok(out)
}

fn encode_extension(frame_type: FrameType, frame: &Frame) -> Result<Vec<u8>, EncodeError> {
    if frame_type == FrameType::Fragment {
        let Payload::Fragment(fragment) = &frame.payload else {
            return Err(EncodeError::invalid("payload_type"));
        };
        let value = fragment_value(fragment);
        let tlv = Tlv {
            ext_type: EXT_FRAGMENT,
            flags: TLV_FLAG_CRITICAL,
            value,
            padding_len: 0,
        };
        return Ok(encode_tlvs(&[tlv]));
    }
    if !frame.extensions.is_empty() {
        for tlv in &frame.extensions {
            if tlv.value.len() > u16::MAX as usize {
                return Err(EncodeError::invalid("tlv_length"));
            }
        }
        return Ok(encode_tlvs(&frame.extensions));
    }
    if !frame.extension_bytes.is_empty() {
        return Ok(frame.extension_bytes.clone());
    }
    Ok(Vec::new())
}

fn check_fragment_extension(header_len: u16, extensions: &[Tlv]) -> Result<(), DecodeError> {
    if header_len < FRAGMENT_HEADER_LEN {
        return Err(DecodeError::malformed("fragment_extension"));
    }
    let Some(tlv) = extensions.iter().find(|tlv| tlv.ext_type == EXT_FRAGMENT) else {
        return Err(DecodeError::malformed("fragment_extension"));
    };
    if !tlv.critical() || tlv.value.len() != 8 {
        return Err(DecodeError::malformed("fragment_extension"));
    }
    Ok(())
}

fn decode_payload(
    frame_type: FrameType,
    payload: &[u8],
    extensions: &[Tlv],
) -> Result<(Payload, Vec<&'static str>), DecodeError> {
    let mut reserved = Vec::new();
    let decoded = match frame_type {
        FrameType::Data => Payload::Data(payload.to_vec()),
        FrameType::Ping => {
            let ping = decode_ping(payload)?;
            if ping.reserved != 0 {
                reserved.push("ping");
            }
            Payload::Ping(ping)
        }
        FrameType::Pong => {
            let ping = decode_ping(payload)?;
            if ping.reserved != 0 {
                reserved.push("pong");
            }
            Payload::Pong(ping)
        }
        FrameType::LoopProbe => Payload::LoopProbe(decode_loop(payload)?),
        FrameType::LoopReply => Payload::LoopReply(decode_loop(payload)?),
        FrameType::Close => {
            let close = decode_close(payload)?;
            if close.reserved != 0 {
                reserved.push("close");
            }
            Payload::Close(close)
        }
        FrameType::AuthHandshake => Payload::AuthHandshake(payload.to_vec()),
        FrameType::RouteAdv => Payload::RouteAdv(payload.to_vec()),
        FrameType::MtuProbe => {
            let probe = decode_mtu(payload)?;
            if probe.reserved != 0 || probe.padding.iter().any(|b| *b != 0) {
                reserved.push("mtuprobe");
            }
            Payload::MtuProbe(probe)
        }
        FrameType::MtuProbeAck => {
            let probe = decode_mtu(payload)?;
            if probe.reserved != 0 || probe.padding.iter().any(|b| *b != 0) {
                reserved.push("mtuprobeack");
            }
            Payload::MtuProbeAck(probe)
        }
        FrameType::Fragment => {
            let fragment = decode_fragment(payload, extensions)?;
            if fragment.flags & !0x01 != 0 || fragment.reserved != 0 || fragment.reserved2 != 0 {
                reserved.push("fragment");
            }
            Payload::Fragment(fragment)
        }
        FrameType::Hello => {
            let hello = decode_hello(payload)?;
            if hello.flags != 0 {
                reserved.push("hello_flags");
            }
            if hello.reserved != 0 {
                reserved.push("hello");
            }
            Payload::Hello(hello)
        }
        FrameType::HelloAck => {
            let ack = decode_helloack(payload)?;
            if ack.flags & 0xF8 != 0 {
                reserved.push("helloack_flags");
            }
            Payload::HelloAck(ack)
        }
    };
    Ok((decoded, reserved))
}

fn encode_payload(frame_type: FrameType, payload: &Payload) -> Result<Vec<u8>, EncodeError> {
    match (frame_type, payload) {
        (FrameType::Data, Payload::Data(bytes)) => Ok(bytes.clone()),
        (FrameType::Ping, Payload::Ping(ping)) | (FrameType::Pong, Payload::Pong(ping)) => {
            let mut out = Vec::with_capacity(8);
            out.extend_from_slice(&ping.sequence.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            Ok(out)
        }
        (FrameType::LoopProbe, Payload::LoopProbe(probe))
        | (FrameType::LoopReply, Payload::LoopReply(probe)) => {
            let mut out = Vec::with_capacity(16);
            out.extend_from_slice(&probe.generator_seq.to_be_bytes());
            out.extend_from_slice(&probe.send_ts.to_be_bytes());
            Ok(out)
        }
        (FrameType::Close, Payload::Close(close)) => {
            let mut out = Vec::with_capacity(4);
            out.extend_from_slice(&close.catalog.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            Ok(out)
        }
        (FrameType::AuthHandshake, Payload::AuthHandshake(bytes))
        | (FrameType::RouteAdv, Payload::RouteAdv(bytes)) => Ok(bytes.clone()),
        (FrameType::Fragment, Payload::Fragment(fragment)) => Ok(fragment.bytes.clone()),
        (FrameType::MtuProbe, Payload::MtuProbe(probe))
        | (FrameType::MtuProbeAck, Payload::MtuProbeAck(probe)) => encode_mtu(probe),
        (FrameType::Hello, Payload::Hello(hello)) => encode_hello(hello),
        (FrameType::HelloAck, Payload::HelloAck(ack)) => encode_helloack(ack),
        _ => Err(EncodeError::invalid("payload_type")),
    }
}

fn decode_ping(payload: &[u8]) -> Result<Ping, DecodeError> {
    if payload.len() != 8 {
        return Err(DecodeError::malformed("ping_length"));
    }
    Ok(Ping {
        sequence: read_u32(payload, 0),
        reserved: read_u32(payload, 4),
    })
}

fn decode_loop(payload: &[u8]) -> Result<LoopProbe, DecodeError> {
    if payload.len() != 16 {
        return Err(DecodeError::malformed("loop_length"));
    }
    Ok(LoopProbe {
        generator_seq: read_u64(payload, 0),
        send_ts: read_u64(payload, 8),
    })
}

fn decode_close(payload: &[u8]) -> Result<Close, DecodeError> {
    if payload.len() != 4 {
        return Err(DecodeError::malformed("close_length"));
    }
    Ok(Close {
        catalog: read_u16(payload, 0),
        reserved: read_u16(payload, 2),
    })
}

fn decode_mtu(payload: &[u8]) -> Result<MtuProbe, DecodeError> {
    if payload.len() < 8 {
        return Err(DecodeError::malformed("mtu_length"));
    }
    Ok(MtuProbe {
        sequence: read_u32(payload, 0),
        direction: payload[4],
        reserved: payload[5],
        probed_size: read_u16(payload, 6),
        padding: payload[8..].to_vec(),
    })
}

fn encode_mtu(probe: &MtuProbe) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::with_capacity(8 + probe.padding.len());
    out.extend_from_slice(&probe.sequence.to_be_bytes());
    out.push(probe.direction);
    out.push(0);
    out.extend_from_slice(&probe.probed_size.to_be_bytes());
    out.extend(std::iter::repeat_n(0, probe.padding.len()));
    Ok(out)
}

fn decode_fragment(payload: &[u8], extensions: &[Tlv]) -> Result<Fragment, DecodeError> {
    let tlv = extensions
        .iter()
        .find(|tlv| tlv.ext_type == EXT_FRAGMENT)
        .ok_or_else(|| DecodeError::malformed("fragment_extension"))?;
    if tlv.value.len() != 8 {
        return Err(DecodeError::malformed("fragment_extension"));
    }
    Ok(Fragment {
        offset: read_u16(&tlv.value, 0),
        original_length: read_u16(&tlv.value, 2),
        flags: tlv.value[4],
        reserved: tlv.value[5],
        reserved2: read_u16(&tlv.value, 6),
        bytes: payload.to_vec(),
    })
}

fn fragment_value(fragment: &Fragment) -> Vec<u8> {
    let mut value = Vec::with_capacity(8);
    value.extend_from_slice(&fragment.offset.to_be_bytes());
    value.extend_from_slice(&fragment.original_length.to_be_bytes());
    value.push(fragment.flags & 0x01);
    value.push(0);
    value.extend_from_slice(&0u16.to_be_bytes());
    value
}

fn decode_hello(payload: &[u8]) -> Result<Hello, DecodeError> {
    if payload.len() < HELLO_FIXED_LEN {
        return Err(DecodeError::malformed("hello_length"));
    }
    let i_len = payload[3] as usize;
    let s_len = payload[4] as usize;
    if payload.len() != HELLO_FIXED_LEN + i_len + s_len {
        return Err(DecodeError::malformed("hello_length"));
    }
    if i_len == 0 || i_len > MAX_IMPLEMENTATION_ID {
        return Err(DecodeError::malformed("implementation_id_length"));
    }
    if s_len == 0 || s_len > MAX_SOFTWARE_VERSION {
        return Err(DecodeError::malformed("software_version_length"));
    }
    let id_start = HELLO_FIXED_LEN;
    let ver_start = id_start + i_len;
    let implementation_id = utf8(&payload[id_start..ver_start], "implementation_id")?;
    let software_version = utf8(&payload[ver_start..], "software_version")?;
    check_software_version(&software_version)?;
    let site_id = read_u32(payload, 12);
    if site_id == 0 {
        return Err(DecodeError::malformed("site_id_zero"));
    }
    let mut node_id = [0u8; 16];
    node_id.copy_from_slice(&payload[24..40]);
    check_node_id(&node_id)?;
    Ok(Hello {
        wire_version: payload[0],
        min_wire_version: payload[1],
        flags: payload[2],
        reserved: payload[5],
        protocol: ProtocolRelease {
            major: read_u16(payload, 6),
            minor: read_u16(payload, 8),
            patch: read_u16(payload, 10),
        },
        site_id,
        features: read_u64(payload, 16),
        node_id,
        nonce: read_u64(payload, 40),
        implementation_id,
        software_version,
    })
}

fn encode_hello(hello: &Hello) -> Result<Vec<u8>, EncodeError> {
    let i = hello.implementation_id.as_bytes();
    let s = hello.software_version.as_bytes();
    if !(1..=MAX_IMPLEMENTATION_ID).contains(&i.len()) {
        return Err(EncodeError::invalid("implementation_id_length"));
    }
    if !(1..=MAX_SOFTWARE_VERSION).contains(&s.len()) {
        return Err(EncodeError::invalid("software_version_length"));
    }
    if hello.software_version.contains('+') {
        return Err(EncodeError::invalid("software_version_plus"));
    }
    if hello.site_id == 0 {
        return Err(EncodeError::invalid("site_id_zero"));
    }
    if hello.node_id == [0u8; 16] {
        return Err(EncodeError::invalid("node_id_zero"));
    }
    let mut out = Vec::with_capacity(HELLO_FIXED_LEN + i.len() + s.len());
    out.push(hello.wire_version);
    out.push(hello.min_wire_version);
    out.push(0);
    out.push(i.len() as u8);
    out.push(s.len() as u8);
    out.push(0);
    out.extend_from_slice(&hello.protocol.major.to_be_bytes());
    out.extend_from_slice(&hello.protocol.minor.to_be_bytes());
    out.extend_from_slice(&hello.protocol.patch.to_be_bytes());
    out.extend_from_slice(&hello.site_id.to_be_bytes());
    out.extend_from_slice(&hello.features.to_be_bytes());
    out.extend_from_slice(&hello.node_id);
    out.extend_from_slice(&hello.nonce.to_be_bytes());
    out.extend_from_slice(i);
    out.extend_from_slice(s);
    Ok(out)
}

fn decode_helloack(payload: &[u8]) -> Result<HelloAck, DecodeError> {
    if payload.len() < HELLOACK_FIXED_LEN {
        return Err(DecodeError::malformed("helloack_length"));
    }
    let i_len = payload[3] as usize;
    let s_len = payload[4] as usize;
    let r_len = payload[5] as usize;
    if payload.len() != HELLOACK_FIXED_LEN + i_len + s_len + r_len {
        return Err(DecodeError::malformed("helloack_length"));
    }
    if i_len == 0 || i_len > MAX_IMPLEMENTATION_ID {
        return Err(DecodeError::malformed("implementation_id_length"));
    }
    if s_len == 0 || s_len > MAX_SOFTWARE_VERSION {
        return Err(DecodeError::malformed("software_version_length"));
    }
    let flags = payload[2];
    let reject = flags & 0x01 != 0;
    if reject {
        if r_len > MAX_REJECT_REASON {
            return Err(DecodeError::malformed("reason_length"));
        }
    } else if r_len != 0 {
        return Err(DecodeError::malformed("reason_length"));
    }
    let id_start = HELLOACK_FIXED_LEN;
    let ver_start = id_start + i_len;
    let reason_start = ver_start + s_len;
    let implementation_id = utf8(&payload[id_start..ver_start], "implementation_id")?;
    let software_version = utf8(&payload[ver_start..reason_start], "software_version")?;
    check_software_version(&software_version)?;
    let reason = utf8(&payload[reason_start..], "reason")?;
    let site_id = read_u32(payload, 20);
    if site_id == 0 {
        return Err(DecodeError::malformed("site_id_zero"));
    }
    let mut node_id = [0u8; 16];
    node_id.copy_from_slice(&payload[40..56]);
    check_node_id(&node_id)?;
    let ack = HelloAck {
        wire_version: payload[0],
        min_wire_version: payload[1],
        flags,
        protocol: ProtocolRelease {
            major: read_u16(payload, 6),
            minor: read_u16(payload, 8),
            patch: read_u16(payload, 10),
        },
        agreed: ProtocolRelease {
            major: read_u16(payload, 12),
            minor: read_u16(payload, 14),
            patch: read_u16(payload, 16),
        },
        reject_code: read_u16(payload, 18),
        site_id,
        features: read_u64(payload, 24),
        agreed_features: read_u64(payload, 32),
        node_id,
        nonce: read_u64(payload, 56),
        implementation_id,
        software_version,
        reason,
    };
    check_helloack_flags(&ack)?;
    Ok(ack)
}

fn check_helloack_flags(ack: &HelloAck) -> Result<(), DecodeError> {
    let verdict = ack.verdict_present();
    let defer = ack.defer();
    let reject = ack.reject();
    if verdict == defer {
        return Err(DecodeError::malformed("helloack_flags"));
    }
    if defer && (reject || verdict) {
        return Err(DecodeError::malformed("helloack_flags"));
    }
    if reject && !verdict {
        return Err(DecodeError::malformed("helloack_flags"));
    }
    if (defer || reject)
        && (ack.agreed.major != 0
            || ack.agreed.minor != 0
            || ack.agreed.patch != 0
            || ack.agreed_features != 0)
    {
        return Err(DecodeError::malformed("helloack_agreed"));
    }
    if defer && (ack.reject_code != 0 || !ack.reason.is_empty()) {
        return Err(DecodeError::malformed("helloack_defer"));
    }
    if !reject && ack.reject_code != 0 {
        return Err(DecodeError::malformed("helloack_reject_code"));
    }
    Ok(())
}

fn encode_helloack(ack: &HelloAck) -> Result<Vec<u8>, EncodeError> {
    let i = ack.implementation_id.as_bytes();
    let s = ack.software_version.as_bytes();
    let r = ack.reason.as_bytes();
    if !(1..=MAX_IMPLEMENTATION_ID).contains(&i.len()) {
        return Err(EncodeError::invalid("implementation_id_length"));
    }
    if !(1..=MAX_SOFTWARE_VERSION).contains(&s.len()) {
        return Err(EncodeError::invalid("software_version_length"));
    }
    if ack.software_version.contains('+') {
        return Err(EncodeError::invalid("software_version_plus"));
    }
    if ack.site_id == 0 {
        return Err(EncodeError::invalid("site_id_zero"));
    }
    if ack.node_id == [0u8; 16] {
        return Err(EncodeError::invalid("node_id_zero"));
    }
    if ack.reject() {
        if r.len() > MAX_REJECT_REASON {
            return Err(EncodeError::invalid("reason_length"));
        }
    } else if !r.is_empty() {
        return Err(EncodeError::invalid("reason_length"));
    }
    let mut out = Vec::with_capacity(HELLOACK_FIXED_LEN + i.len() + s.len() + r.len());
    out.push(ack.wire_version);
    out.push(ack.min_wire_version);
    out.push(ack.flags & 0x07);
    out.push(i.len() as u8);
    out.push(s.len() as u8);
    out.push(r.len() as u8);
    out.extend_from_slice(&ack.protocol.major.to_be_bytes());
    out.extend_from_slice(&ack.protocol.minor.to_be_bytes());
    out.extend_from_slice(&ack.protocol.patch.to_be_bytes());
    out.extend_from_slice(&ack.agreed.major.to_be_bytes());
    out.extend_from_slice(&ack.agreed.minor.to_be_bytes());
    out.extend_from_slice(&ack.agreed.patch.to_be_bytes());
    out.extend_from_slice(&ack.reject_code.to_be_bytes());
    out.extend_from_slice(&ack.site_id.to_be_bytes());
    out.extend_from_slice(&ack.features.to_be_bytes());
    out.extend_from_slice(&ack.agreed_features.to_be_bytes());
    out.extend_from_slice(&ack.node_id);
    out.extend_from_slice(&ack.nonce.to_be_bytes());
    out.extend_from_slice(i);
    out.extend_from_slice(s);
    out.extend_from_slice(r);
    Ok(out)
}

fn check_software_version(software_version: &str) -> Result<(), DecodeError> {
    if software_version.contains('+') {
        return Err(DecodeError::malformed("software_version_plus"));
    }
    Ok(())
}

fn check_node_id(node_id: &[u8; 16]) -> Result<(), DecodeError> {
    if node_id == &[0u8; 16] {
        return Err(DecodeError::malformed("node_id_zero"));
    }
    Ok(())
}

fn check_hello_header_version(header_version: u8, payload: &Payload) -> Result<(), DecodeError> {
    match payload {
        Payload::Hello(hello) if header_version != hello.wire_version => {
            Err(DecodeError::malformed("hello_version_mismatch"))
        }
        Payload::HelloAck(ack) if header_version != ack.wire_version => {
            Err(DecodeError::malformed("helloack_version_mismatch"))
        }
        _ => Ok(()),
    }
}

fn check_hello_header_version_encode(
    header_version: u8,
    payload: &Payload,
) -> Result<(), EncodeError> {
    match payload {
        Payload::Hello(hello) if header_version != hello.wire_version => {
            Err(EncodeError::invalid("hello_version_mismatch"))
        }
        Payload::HelloAck(ack) if header_version != ack.wire_version => {
            Err(EncodeError::invalid("helloack_version_mismatch"))
        }
        _ => Ok(()),
    }
}

fn utf8(bytes: &[u8], field: &'static str) -> Result<String, DecodeError> {
    std::str::from_utf8(bytes)
        .map(ToOwned::to_owned)
        .map_err(|_| DecodeError::malformed(field))
}
