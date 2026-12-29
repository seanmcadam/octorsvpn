// SPDX-License-Identifier: GPL-2.0-only

//! Plain protector at the underlay boundary. Spec §12.1 and §12.3.
//!
//! Seal and open copy the frame bytes. The only checks are length (spec
//! §2.6) and Version (spec §3.2). Inner layers never seal or open.

use octorsvpn_wire::{FrameType, HEADER_LEN, WIRE_VERSION};

/// Why the plain protector refused a datagram.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProtectError {
    /// Shorter than the 32-byte header, or shorter than Header length plus
    /// Payload length.
    Truncated,
    /// Frame length is not Header length plus Payload length, or Header
    /// length is below 32.
    Length,
    /// Version is not 1 and the frame is not Hello (spec §3.2).
    Version { version: u8 },
}

impl ProtectError {
    /// `wire_decode_errors_total{reason}` label for this refusal.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Truncated => "truncated_frame",
            Self::Length => "length_mismatch",
            Self::Version { .. } => "unsupported_version",
        }
    }
}

/// Identity protector: copy bytes, check length and version, overhead 0.
#[derive(Clone, Copy, Debug, Default)]
pub struct PlainProtector;

impl PlainProtector {
    /// Bytes the protector adds on the wire. Plain frames add none.
    pub fn overhead(self) -> u16 {
        0
    }

    /// Copy `frame` after checking length and version.
    pub fn seal(self, frame: &[u8]) -> Result<Vec<u8>, ProtectError> {
        check_frame(frame)?;
        Ok(frame.to_vec())
    }

    /// Copy `datagram` after checking length and version.
    pub fn open(self, datagram: &[u8]) -> Result<Vec<u8>, ProtectError> {
        check_frame(datagram)?;
        Ok(datagram.to_vec())
    }
}

fn check_frame(buf: &[u8]) -> Result<(), ProtectError> {
    if buf.len() < HEADER_LEN as usize {
        return Err(ProtectError::Truncated);
    }
    let version = buf[0];
    let frame_type = buf[1];
    let header_len = u16::from_be_bytes([buf[6], buf[7]]);
    let payload_len = u16::from_be_bytes([buf[28], buf[29]]);
    if header_len < HEADER_LEN {
        return Err(ProtectError::Length);
    }
    let frame_len = usize::from(header_len)
        .checked_add(usize::from(payload_len))
        .ok_or(ProtectError::Length)?;
    if buf.len() < frame_len {
        return Err(ProtectError::Truncated);
    }
    if buf.len() != frame_len {
        return Err(ProtectError::Length);
    }
    if version != WIRE_VERSION && frame_type != FrameType::Hello.code() {
        return Err(ProtectError::Version { version });
    }
    Ok(())
}
