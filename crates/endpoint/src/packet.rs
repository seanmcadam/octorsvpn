// SPDX-License-Identifier: GPL-2.0-only

//! Inner IPv4 and IPv6 packets. Layout follows the pinned
//! `docs/ENDPOINTS.md`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::EndpointError;
use crate::defaults::{
    GEN_DST_IPV4, GEN_DST_IPV6, GEN_HEADER_LEN, GEN_IP_PROTOCOL, GEN_MAGIC, GEN_SRC_IPV4,
    GEN_SRC_IPV6,
};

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

/// Source and destination addresses carried by a generator packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketAddrs {
    pub source: IpAddr,
    pub destination: IpAddr,
}

/// Decoded generator measurement header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GeneratorHeader {
    pub family: Family,
    pub addrs: PacketAddrs,
    pub sequence: u64,
    pub timestamp_us: u64,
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

/// Swap source and destination and, for IPv4, recompute the header checksum.
/// Every other byte stays unchanged.
pub fn swap_addresses(packet: &mut [u8]) -> Result<Family, EndpointError> {
    let family = classify(packet).ok_or(EndpointError::NotIp)?;
    match family {
        Family::Ipv4 => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl {
                return Err(EndpointError::Truncated);
            }
            let mut src = [0u8; 4];
            let mut dst = [0u8; 4];
            src.copy_from_slice(&packet[12..16]);
            dst.copy_from_slice(&packet[16..20]);
            packet[12..16].copy_from_slice(&dst);
            packet[16..20].copy_from_slice(&src);
            packet[10] = 0;
            packet[11] = 0;
            let checksum = ipv4_checksum(&packet[..ihl]);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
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

/// Addresses on an inner packet.
pub fn packet_addrs(packet: &[u8]) -> Result<PacketAddrs, EndpointError> {
    let family = classify(packet).ok_or(EndpointError::NotIp)?;
    Ok(match family {
        Family::Ipv4 => PacketAddrs {
            source: IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            )),
            destination: IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            )),
        },
        Family::Ipv6 => {
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            PacketAddrs {
                source: IpAddr::V6(Ipv6Addr::from(src)),
                destination: IpAddr::V6(Ipv6Addr::from(dst)),
            }
        }
    })
}

/// Build a generator inner packet with the draft.7 measurement header.
pub fn build_generator_packet(
    family: Family,
    size: usize,
    seq: u64,
    send_ts_us: u64,
    source: IpAddr,
    destination: IpAddr,
) -> Result<Vec<u8>, EndpointError> {
    let header = family.header_len();
    if size < header + GEN_HEADER_LEN {
        return Err(EndpointError::Truncated);
    }
    let mut packet = vec![0u8; size];
    match family {
        Family::Ipv4 => {
            let IpAddr::V4(src) = source else {
                return Err(EndpointError::NotIp);
            };
            let IpAddr::V4(dst) = destination else {
                return Err(EndpointError::NotIp);
            };
            write_ipv4_header(&mut packet, size, src, dst);
        }
        Family::Ipv6 => {
            let IpAddr::V6(src) = source else {
                return Err(EndpointError::NotIp);
            };
            let IpAddr::V6(dst) = destination else {
                return Err(EndpointError::NotIp);
            };
            write_ipv6_header(&mut packet, size, src, dst);
        }
    }
    packet[header..header + 4].copy_from_slice(GEN_MAGIC);
    packet[header + 4..header + 12].copy_from_slice(&seq.to_be_bytes());
    packet[header + 12..header + 20].copy_from_slice(&send_ts_us.to_be_bytes());
    Ok(packet)
}

/// Parse and validate a generator packet: magic, header length, zero padding.
pub fn parse_generator_packet(packet: &[u8]) -> Result<GeneratorHeader, EndpointError> {
    let family = classify(packet).ok_or(EndpointError::NotIp)?;
    let header = ip_header_len(packet, family)?;
    if packet.len() < header + GEN_HEADER_LEN {
        return Err(EndpointError::Truncated);
    }
    if &packet[header..header + 4] != GEN_MAGIC {
        return Err(EndpointError::NotGenerator);
    }
    if packet[header + GEN_HEADER_LEN..]
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(EndpointError::BadPadding);
    }
    let mut seq = [0u8; 8];
    let mut ts = [0u8; 8];
    seq.copy_from_slice(&packet[header + 4..header + 12]);
    ts.copy_from_slice(&packet[header + 12..header + 20]);
    Ok(GeneratorHeader {
        family,
        addrs: packet_addrs(packet)?,
        sequence: u64::from_be_bytes(seq),
        timestamp_us: u64::from_be_bytes(ts),
    })
}

/// Default generator addresses when config does not supply them.
pub fn default_addrs(family: Family) -> (IpAddr, IpAddr) {
    match family {
        Family::Ipv4 => (IpAddr::V4(GEN_SRC_IPV4), IpAddr::V4(GEN_DST_IPV4)),
        Family::Ipv6 => (IpAddr::V6(GEN_SRC_IPV6), IpAddr::V6(GEN_DST_IPV6)),
    }
}

/// First and second configured address of `family`, else the draft defaults.
pub fn addrs_from_config(family: Family, addresses: &[IpAddr]) -> (IpAddr, IpAddr) {
    let matched: Vec<IpAddr> = addresses
        .iter()
        .copied()
        .filter(|addr| {
            matches!(
                (family, addr),
                (Family::Ipv4, IpAddr::V4(_)) | (Family::Ipv6, IpAddr::V6(_))
            )
        })
        .collect();
    let (default_src, default_dst) = default_addrs(family);
    let source = matched.first().copied().unwrap_or(default_src);
    let destination = matched.get(1).copied().unwrap_or(default_dst);
    (source, destination)
}

fn ip_header_len(packet: &[u8], family: Family) -> Result<usize, EndpointError> {
    match family {
        Family::Ipv4 => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl {
                Err(EndpointError::Truncated)
            } else {
                Ok(ihl)
            }
        }
        Family::Ipv6 => Ok(40),
    }
}

fn write_ipv4_header(packet: &mut [u8], size: usize, src: Ipv4Addr, dst: Ipv4Addr) {
    packet[0] = 0x45;
    packet[1] = 0;
    let total = u16::try_from(size).unwrap_or(u16::MAX);
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    packet[8] = 64;
    packet[9] = GEN_IP_PROTOCOL;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    let checksum = ipv4_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
}

fn write_ipv6_header(packet: &mut [u8], size: usize, src: Ipv6Addr, dst: Ipv6Addr) {
    packet[0] = 0x60;
    let payload = u16::try_from(size.saturating_sub(40)).unwrap_or(u16::MAX);
    packet[4..6].copy_from_slice(&payload.to_be_bytes());
    packet[6] = GEN_IP_PROTOCOL;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&src.octets());
    packet[24..40].copy_from_slice(&dst.octets());
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, remainder) = header.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&byte) = remainder.first() {
        sum += u32::from(byte) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
