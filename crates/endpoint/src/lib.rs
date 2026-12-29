// SPDX-License-Identifier: GPL-2.0-only

//! Loop, sink, and generator endpoints.
//!
//! Inner packets are opaque IP packets (spec §5.1). These endpoints make
//! the data path measurable before a TUN exists (`docs/CONFIG.md`). The
//! crate is synchronous: binaries own Tokio. LoopProbe and LoopReply stay
//! unsent on this pin (OQ-20).
//!
//! Inner packet rules are the pinned protocol `docs/ENDPOINTS.md`.
//! Generator settings use a local struct until the config crate exposes
//! the typed keys from the re-pin.

#![forbid(unsafe_code)]

mod defaults;
mod generate;
mod r#loop;
mod metrics;
mod open;
mod packet;
mod sink;
mod stats;

pub use defaults::{
    DEFAULT_BANDWIDTH_WINDOW, DEFAULT_GENERATOR_COUNT, DEFAULT_GENERATOR_PACKET_SIZE,
    DEFAULT_GENERATOR_RATE_PPS, DEFAULT_MTU, GEN_DST_IPV4, GEN_DST_IPV6, GEN_HEADER_LEN, GEN_MAGIC,
    GEN_SRC_IPV4, GEN_SRC_IPV6,
};
pub use generate::{Generator, GeneratorFamily, GeneratorParams, GeneratorSettings};
pub use r#loop::Loop;
pub use open::{OpenedEndpoint, open_config_endpoints};
pub use packet::{
    Family, GeneratorHeader, PacketAddrs, build_generator_packet, classify, parse_generator_packet,
    swap_addresses,
};
pub use sink::Sink;

use octorsvpn_config::EndpointKind;

/// Why an endpoint rejected a packet or an MTU change.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EndpointError {
    /// Packet is longer than the endpoint MTU.
    TooBig { len: usize, mtu: u16 },
    /// Bytes are not an IPv4 or IPv6 inner packet.
    NotIp,
    /// Packet is shorter than the generator payload layout.
    Truncated,
    /// Packet is not a generator measurement packet.
    NotGenerator,
    /// Generator padding is not zero.
    BadPadding,
    /// Reply addresses are not the swapped generator pair.
    NotReply,
    /// MTU is below the IPv4 floor of 576.
    MtuTooSmall { mtu: u16 },
}

/// Local packet source or sink. Packets, not frames.
pub trait Endpoint {
    /// Configured endpoint name.
    fn name(&self) -> &str;

    /// Endpoint type.
    fn kind(&self) -> EndpointKind;

    /// Current MTU in bytes.
    fn mtu(&self) -> u16;

    /// Store a new MTU. TUN applies it to the OS device in M21.
    fn set_mtu(&mut self, mtu: u16) -> Result<(), EndpointError>;

    /// Packet the endpoint wants to send toward the site, if one is ready.
    fn read_packet(&mut self) -> Option<Vec<u8>>;

    /// Packet arriving from the site.
    fn write_packet(&mut self, packet: &[u8]) -> Result<(), EndpointError>;
}
