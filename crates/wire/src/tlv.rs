// SPDX-License-Identifier: GPL-2.0-only

//! Extension TLVs. Spec §6. Length is the unpadded value length (OQ-25).

use crate::error::DecodeError;
use crate::header::read_u16;

/// TLV Flags bit 0: critical.
pub const TLV_FLAG_CRITICAL: u8 = 1 << 0;

/// Extension type `fragment` from `registry/extension-types.json`.
pub const EXT_FRAGMENT: u8 = 1;

/// One TLV. `value` excludes padding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tlv {
    pub ext_type: u8,
    pub flags: u8,
    pub value: Vec<u8>,
    /// Zero padding bytes after the value so the TLV is a multiple of 4.
    pub padding_len: u8,
}

impl Tlv {
    /// True when Flags bit 0 is set.
    pub fn critical(&self) -> bool {
        self.flags & TLV_FLAG_CRITICAL != 0
    }

    /// True when this build knows the type.
    pub fn known(&self) -> bool {
        self.ext_type == EXT_FRAGMENT
    }
}

/// Parse a TLV extension area.
///
/// Unknown non-critical TLVs are skipped. Unknown critical TLVs fail with
/// `OVPN-E3004`. `header_critical` is common-header Flags bit 1: if the
/// area cannot be parsed and that bit is set, the frame is rejected.
pub fn parse_tlvs(area: &[u8], header_critical: bool) -> Result<Vec<Tlv>, DecodeError> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < area.len() {
        if area.len() - off < 4 {
            return Err(parse_fail(header_critical, "truncated_tlv"));
        }
        let ext_type = area[off];
        let flags = area[off + 1];
        let length = read_u16(area, off + 2) as usize;
        let value_start = off + 4;
        let value_end = value_start
            .checked_add(length)
            .ok_or_else(|| parse_fail(header_critical, "tlv_length"))?;
        if value_end > area.len() {
            return Err(parse_fail(header_critical, "truncated_tlv"));
        }
        let unpadded = 4 + length;
        let pad = (4 - (unpadded % 4)) % 4;
        let tlv_end = value_end
            .checked_add(pad)
            .ok_or_else(|| parse_fail(header_critical, "tlv_length"))?;
        if tlv_end > area.len() {
            return Err(parse_fail(header_critical, "truncated_tlv"));
        }
        let tlv = Tlv {
            ext_type,
            flags,
            value: area[value_start..value_end].to_vec(),
            padding_len: pad as u8,
        };
        if tlv.critical() && !tlv.known() {
            return Err(DecodeError::UnknownCriticalExtension { ext_type });
        }
        // Unknown non-critical TLVs are skipped for processing and kept so
        // a decode can report them. Known TLVs are kept.
        out.push(tlv);
        off = tlv_end;
    }
    Ok(out)
}

/// Encode TLVs with zero padding to a 4-byte boundary.
pub fn encode_tlvs(tlvs: &[Tlv]) -> Vec<u8> {
    let mut out = Vec::new();
    for tlv in tlvs {
        out.push(tlv.ext_type);
        out.push(tlv.flags);
        let length = u16::try_from(tlv.value.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&tlv.value);
        let unpadded = 4 + tlv.value.len();
        let pad = (4 - (unpadded % 4)) % 4;
        let pad = if tlv.padding_len == 0 {
            pad
        } else {
            tlv.padding_len as usize
        };
        out.extend(std::iter::repeat_n(0, pad));
    }
    out
}

fn parse_fail(_header_critical: bool, reason: &'static str) -> DecodeError {
    // Spec §6.1: a parse failure rejects the frame. Header Flags bit 1
    // names that reject when the area cannot be parsed.
    DecodeError::malformed(reason)
}
