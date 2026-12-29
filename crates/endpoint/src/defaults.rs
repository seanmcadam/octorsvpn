// SPDX-License-Identifier: GPL-2.0-only

//! Draft.7 defaults from the pinned `docs/ENDPOINTS.md` and `docs/CONFIG.md`.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Loop, sink, and generator MTU in this Draft.
pub const DEFAULT_MTU: u16 = 1500;

/// Default generator `packet_size`.
pub const DEFAULT_GENERATOR_PACKET_SIZE: u32 = 128;

/// Default generator `rate_pps`.
pub const DEFAULT_GENERATOR_RATE_PPS: u32 = 100;

/// Default generator `count`. `0` means unlimited.
pub const DEFAULT_GENERATOR_COUNT: u64 = 0;

/// Bandwidth gauge window. Rate is bits in the last window divided by the
/// window length in seconds.
pub const DEFAULT_BANDWIDTH_WINDOW: std::time::Duration = std::time::Duration::from_secs(1);

/// Generator IPv4 source. TEST-NET-1 (RFC 5737).
pub const GEN_SRC_IPV4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// Generator IPv4 destination. TEST-NET-1 (RFC 5737).
pub const GEN_DST_IPV4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
/// Generator IPv6 source. Documentation prefix (RFC 3849).
pub const GEN_SRC_IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
/// Generator IPv6 destination. Documentation prefix (RFC 3849).
pub const GEN_DST_IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);

/// 20-byte generator measurement header after the inner IP header.
pub const GEN_HEADER_LEN: usize = 20;

/// ASCII magic at the start of the generator header.
pub const GEN_MAGIC: &[u8; 4] = b"OVG1";

/// IANA experimental protocol / next header used by generator packets.
pub const GEN_IP_PROTOCOL: u8 = 253;

/// Minimum `packet_size` for IPv4: 20-byte header plus 20-byte generator header.
pub const MIN_PACKET_SIZE_IPV4: u32 = 40;

/// Minimum `packet_size` for IPv6 or both: 40-byte header plus 20-byte generator header.
pub const MIN_PACKET_SIZE_IPV6: u32 = 60;
