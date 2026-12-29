// SPDX-License-Identifier: GPL-2.0-only

//! Local M6 defaults. The shared schema does not name these keys.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// Default endpoint MTU. Matches config `mtu.max`.
pub const DEFAULT_MTU: u16 = 1500;

/// Default generator emit interval. Tests inject a value and use [`FakeClock`].
///
/// [`FakeClock`]: octorsvpn_core::FakeClock
pub const DEFAULT_GENERATOR_INTERVAL: Duration = Duration::from_millis(10);

/// Default generator inner-packet size in bytes. Fits IPv4 and IPv6 headers
/// plus the 16-byte sequence and timestamp payload.
pub const DEFAULT_GENERATOR_PACKET_SIZE: usize = 64;

/// Bandwidth gauge window. Rate is bits in the last window divided by the
/// window length in seconds.
pub const DEFAULT_BANDWIDTH_WINDOW: Duration = Duration::from_secs(1);

/// Generator IPv4 source. TEST-NET-1 (RFC 5737).
pub const GEN_SRC_IPV4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// Generator IPv4 destination. TEST-NET-1 (RFC 5737).
pub const GEN_DST_IPV4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
/// Generator IPv6 source. Documentation prefix (RFC 3849).
pub const GEN_SRC_IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
/// Generator IPv6 destination. Documentation prefix (RFC 3849).
pub const GEN_DST_IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);

/// Sequence and send-timestamp payload after the IP header.
pub const GEN_PAYLOAD_LEN: usize = 16;
