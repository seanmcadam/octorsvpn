// SPDX-License-Identifier: GPL-2.0-only

//! Common 32-byte header. Spec §3.

use crate::error::{DecodeError, EncodeError};

/// On-wire Version for this document.
pub const WIRE_VERSION: u8 = 1;

/// Common header size in bytes.
pub const HEADER_LEN: u16 = 32;

/// Flags bit 0: extension present.
pub const FLAG_EXTENSION: u16 = 1 << 0;
/// Flags bit 1: extension critical.
pub const FLAG_CRITICAL: u16 = 1 << 1;
/// Flags bit 2: redundant copy.
pub const FLAG_REDUNDANT: u16 = 1 << 2;
/// Flags bits 3–15: reserved. Sender zeros; receiver ignores in version 1.
pub const FLAG_RESERVED_MASK: u16 = 0xFFF8;

/// Packed big-endian common header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub version: u8,
    pub frame_type: u8,
    pub flags: u16,
    pub path_id: u16,
    pub header_len: u16,
    pub packet_id: u64,
    pub timestamp_us: u64,
    pub session: u32,
    pub payload_len: u16,
    pub auth_ext: u16,
}

impl Header {
    /// True when reserved Flag bits 3–15 are nonzero.
    pub fn reserved_flags_nonzero(self) -> bool {
        self.flags & FLAG_RESERVED_MASK != 0
    }

    /// Flags with reserved bits cleared, as a version 1 sender writes them.
    pub fn flags_without_reserved(self) -> u16 {
        self.flags & !FLAG_RESERVED_MASK
    }

    pub(crate) fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        if buf.len() < HEADER_LEN as usize {
            return Err(DecodeError::malformed("truncated_frame"));
        }
        Ok(Self {
            version: buf[0],
            frame_type: buf[1],
            flags: read_u16(buf, 2),
            path_id: read_u16(buf, 4),
            header_len: read_u16(buf, 6),
            packet_id: read_u64(buf, 8),
            timestamp_us: read_u64(buf, 16),
            session: read_u32(buf, 24),
            payload_len: read_u16(buf, 28),
            auth_ext: read_u16(buf, 30),
        })
    }

    pub(crate) fn write(self, out: &mut Vec<u8>) {
        out.push(self.version);
        out.push(self.frame_type);
        out.extend_from_slice(&self.flags_without_reserved().to_be_bytes());
        out.extend_from_slice(&self.path_id.to_be_bytes());
        out.extend_from_slice(&self.header_len.to_be_bytes());
        out.extend_from_slice(&self.packet_id.to_be_bytes());
        out.extend_from_slice(&self.timestamp_us.to_be_bytes());
        out.extend_from_slice(&self.session.to_be_bytes());
        out.extend_from_slice(&self.payload_len.to_be_bytes());
        out.extend_from_slice(&self.auth_ext.to_be_bytes());
    }

    pub(crate) fn check_encode(self) -> Result<(), EncodeError> {
        if self.header_len < HEADER_LEN {
            return Err(EncodeError::invalid("header_length"));
        }
        if self.auth_ext != 0 {
            return Err(EncodeError::invalid("auth_ext"));
        }
        let extension = self.header_len > HEADER_LEN;
        let bit0 = self.flags & FLAG_EXTENSION != 0;
        if extension != bit0 {
            return Err(EncodeError::invalid("extension_flag"));
        }
        Ok(())
    }
}

pub(crate) fn read_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

pub(crate) fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

pub(crate) fn read_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}
