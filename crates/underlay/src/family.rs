// SPDX-License-Identifier: GPL-2.0-only

//! Address family and underlay overhead (`docs/TESTING.md`).

use std::net::SocketAddr;

/// IPv4 plus UDP header bytes.
pub const OVERHEAD_IPV4: u16 = 20 + 8;
/// IPv6 plus UDP header bytes.
pub const OVERHEAD_IPV6: u16 = 40 + 8;

/// Largest UDP payload the length field can carry, IPv4 (20-byte IP header).
const MAX_UDP_PAYLOAD_IPV4: usize = 65535 - 20 - 8;
/// Largest UDP payload the length field can carry, IPv6.
const MAX_UDP_PAYLOAD_IPV6: usize = 65535 - 8;

/// Underlay address family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Family {
    Ipv4,
    Ipv6,
}

impl Family {
    /// Both families, IPv4 then IPv6.
    pub const ALL: [Family; 2] = [Self::Ipv4, Self::Ipv6];

    /// Metric and subtest label: `ipv4` or `ipv6`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }

    /// Family of `addr`.
    pub fn of(addr: SocketAddr) -> Self {
        if addr.is_ipv4() {
            Self::Ipv4
        } else {
            Self::Ipv6
        }
    }

    /// IP plus UDP header bytes for this family.
    pub fn overhead(self) -> u16 {
        match self {
            Self::Ipv4 => OVERHEAD_IPV4,
            Self::Ipv6 => OVERHEAD_IPV6,
        }
    }

    /// Loopback bind or dial address with port `port`.
    pub fn loopback(self, port: u16) -> SocketAddr {
        match self {
            Self::Ipv4 => SocketAddr::from(([127, 0, 0, 1], port)),
            Self::Ipv6 => SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port)),
        }
    }
}

/// Largest UDP payload that fits `link_mtu` and the UDP length field.
pub fn max_udp_payload(link_mtu: u32, family: Family) -> usize {
    let overhead = u32::from(family.overhead());
    let after_headers = link_mtu.saturating_sub(overhead) as usize;
    let cap = match family {
        Family::Ipv4 => MAX_UDP_PAYLOAD_IPV4,
        Family::Ipv6 => MAX_UDP_PAYLOAD_IPV6,
    };
    after_headers.min(cap)
}
