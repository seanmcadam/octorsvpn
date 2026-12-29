// SPDX-License-Identifier: GPL-2.0-only

//! Inner IPv4 and IPv6 packet helpers. Spec §5.1: inner bytes are opaque
//! to the wire protocol; endpoints still classify family for metrics.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::EndpointError;
use crate::defaults::GEN_PAYLOAD_LEN;

/// Address family of an inner packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Family {
    Ipv4,
    Ipv6,
}

impl Family {
    /// Metric label: `ipv4` or `ipv6`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }

    /// Both families, IPv4 then IPv6.
    pub const ALL: [Family; 2] = [Self::Ipv4, Self::Ipv6];

    /// IP header length in bytes.
    pub fn header_len(self) -> usize {
        match self {
            Self::Ipv4 => 20,
            Self::Ipv6 => 40,
        }
    }
}

/// Classify `packet` as IPv4 or IPv6 from the version nibble and header size.
pub fn classify(packet: &[u8]) -> Option<Family> {
    let version = packet.first().map(|byte| byte >> 4)?;
    match version {
        4 if packet.len() >= 20 => Some(Family::Ipv4),
        6 if packet.len() >= 40 => Some(Family::Ipv6),
        _ => None,
    }
}

/// Swap source and destination so a loop endpoint returns the packet.
///
/// IPv4 header checksum is invariant under swapping those two addresses.
pub fn swap_addresses(packet: &mut [u8]) -> Result<Family, EndpointError> {
    let family = classify(packet).ok_or(EndpointError::NotIp)?;
    match family {
        Family::Ipv4 => {
            let mut src = [0u8; 4];
            let mut dst = [0u8; 4];
            src.copy_from_slice(&packet[12..16]);
            dst.copy_from_slice(&packet[16..20]);
            packet[12..16].copy_from_slice(&dst);
            packet[16..20].copy_from_slice(&src);
        }
        Family::Ipv6 => {
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            packet[8..24].copy_from_slice(&dst);
            packet[24..40].copy_from_slice(&src);
        }
    }
    Ok(family)
}

/// Build a generator inner packet: IP header plus sequence and send time.
pub fn build_generator_packet(
    family: Family,
    size: usize,
    seq: u64,
    send_ts_us: u64,
) -> Result<Vec<u8>, EndpointError> {
    let header = family.header_len();
    if size < header + GEN_PAYLOAD_LEN {
        return Err(EndpointError::Truncated);
    }
    let mut packet = vec![0u8; size];
    match family {
        Family::Ipv4 => write_ipv4_header(&mut packet, size),
        Family::Ipv6 => write_ipv6_header(&mut packet, size),
    }
    packet[header..header + 8].copy_from_slice(&seq.to_be_bytes());
    packet[header + 8..header + 16].copy_from_slice(&send_ts_us.to_be_bytes());
    Ok(packet)
}

/// Sequence and send timestamp from a generator packet.
pub fn parse_generator_payload(packet: &[u8]) -> Result<(Family, u64, u64), EndpointError> {
    let family = classify(packet).ok_or(EndpointError::NotIp)?;
    let header = family.header_len();
    if packet.len() < header + GEN_PAYLOAD_LEN {
        return Err(EndpointError::Truncated);
    }
    let mut seq = [0u8; 8];
    let mut ts = [0u8; 8];
    seq.copy_from_slice(&packet[header..header + 8]);
    ts.copy_from_slice(&packet[header + 8..header + 16]);
    Ok((family, u64::from_be_bytes(seq), u64::from_be_bytes(ts)))
}

fn write_ipv4_header(packet: &mut [u8], size: usize) {
    packet[0] = 0x45;
    packet[1] = 0;
    let total = u16::try_from(size).unwrap_or(u16::MAX);
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 1).octets());
    packet[16..20].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 2).octets());
    let checksum = ipv4_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
}

fn write_ipv6_header(packet: &mut [u8], size: usize) {
    packet[0] = 0x60;
    let payload = u16::try_from(size.saturating_sub(40)).unwrap_or(u16::MAX);
    packet[4..6].copy_from_slice(&payload.to_be_bytes());
    packet[6] = 17;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
    packet[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets());
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = header.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&byte) = chunks.remainder().first() {
        sum += u32::from(byte) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
