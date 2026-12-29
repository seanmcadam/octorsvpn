// SPDX-License-Identifier: GPL-2.0-only

//! Capability names and an injectable effective-set source.

use std::collections::BTreeSet;
use std::fmt;

/// Linux capabilities this preflight inspects.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Capability {
    /// Bind a socket to a port below 1024.
    NetBindService,
    /// Create TUN/TAP devices and change addresses, routes, and MTU.
    NetAdmin,
}

impl Capability {
    /// Capabilities M3 can require, in metric-label order.
    pub const ALL: [Self; 2] = [Self::NetBindService, Self::NetAdmin];

    /// Metric and log label, matching `capabilities(7)` and the pin docs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NetBindService => "CAP_NET_BIND_SERVICE",
            Self::NetAdmin => "CAP_NET_ADMIN",
        }
    }

    /// Name used by `setcap(8)`.
    pub fn setcap_name(self) -> &'static str {
        match self {
            Self::NetBindService => "cap_net_bind_service",
            Self::NetAdmin => "cap_net_admin",
        }
    }

    /// Bit index in the Linux capability set.
    pub fn bit(self) -> u32 {
        match self {
            Self::NetBindService => 10,
            Self::NetAdmin => 12,
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Effective capability set used by preflight.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CapSet {
    held: BTreeSet<Capability>,
}

impl CapSet {
    /// Empty set: no inspected capability is held.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Build a set from the listed capabilities.
    pub fn from_caps(caps: impl IntoIterator<Item = Capability>) -> Self {
        Self {
            held: caps.into_iter().collect(),
        }
    }

    /// Every capability M3 inspects.
    pub fn all_tracked() -> Self {
        Self::from_caps(Capability::ALL)
    }

    /// True when `cap` is in the set.
    pub fn contains(&self, cap: Capability) -> bool {
        self.held.contains(&cap)
    }

    /// Insert `cap`.
    pub fn insert(&mut self, cap: Capability) {
        self.held.insert(cap);
    }

    /// Iterate held capabilities in name order.
    pub fn iter(&self) -> impl Iterator<Item = Capability> + '_ {
        self.held.iter().copied()
    }
}

/// Source of the process effective capability set.
///
/// Production uses [`crate::LinuxCaps`]. Tests inject [`StaticCaps`].
pub trait EffectiveCaps {
    /// Read the effective set.
    fn effective_caps(&self) -> Result<CapSet, String>;
}

/// Injected capability set for unprivileged tests.
#[derive(Clone, Debug)]
pub struct StaticCaps {
    caps: CapSet,
}

impl StaticCaps {
    /// Use `caps` as the effective set.
    pub fn new(caps: CapSet) -> Self {
        Self { caps }
    }
}

impl EffectiveCaps for StaticCaps {
    fn effective_caps(&self) -> Result<CapSet, String> {
        Ok(self.caps.clone())
    }
}

impl EffectiveCaps for CapSet {
    fn effective_caps(&self) -> Result<CapSet, String> {
        Ok(self.clone())
    }
}
