// SPDX-License-Identifier: GPL-2.0-only

//! UDP underlay for octorsvpn.
//!
//! Spec §2.5: one frame per datagram. UDP senders set Don't Fragment so an
//! oversize datagram fails locally. The plain protector copies bytes and
//! checks length and version at this boundary (spec §12.3). The crate is
//! synchronous: binaries own Tokio. TCP length prefixes wait for M17.

mod dad;
mod error;
mod family;
mod linux;
mod protect;
mod udp;

pub use dad::{ipv6_tentative, ipv6_tentative_text, wait_ipv6_dad, wait_ipv6_dad_until};
pub use error::UnderlayError;
pub use family::{Family, OVERHEAD_IPV4, OVERHEAD_IPV6, max_udp_payload};
pub use protect::{PlainProtector, ProtectError};
pub use udp::{PathRole, UdpUnderlay};
