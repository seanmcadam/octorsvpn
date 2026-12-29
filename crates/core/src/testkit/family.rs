// SPDX-License-Identifier: GPL-2.0-only

//! Family coverage helper for dual-stack tests.
//!
//! `docs/TESTING.md` leaves the helper interface open. This implementation
//! records `ipv4` and `ipv6` subtests and fails when either family is missing.

use std::collections::{BTreeMap, BTreeSet};

/// Address family named by `docs/TESTING.md` subtests.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Family {
    Ipv4,
    Ipv6,
}

impl Family {
    /// Both families, IPv4 then IPv6.
    pub const ALL: [Family; 2] = [Self::Ipv4, Self::Ipv6];

    /// Subtest name: `ipv4` or `ipv6`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }
}

/// Records which family subtests ran.
#[derive(Clone, Debug, Default)]
pub struct FamilyCoverage {
    dual_stack: BTreeMap<String, BTreeSet<Family>>,
    independent: BTreeSet<String>,
}

impl FamilyCoverage {
    /// Empty coverage record.
    pub fn new() -> Self {
        Self::default()
    }

    /// Run `f` once for `ipv4` and once for `ipv6`, recording both.
    pub fn run_dual_stack<F>(&mut self, name: &str, mut f: F)
    where
        F: FnMut(Family),
    {
        for family in Family::ALL {
            self.record(name, family);
            f(family);
        }
    }

    /// Record that `name` ran `family`.
    pub fn record(&mut self, name: &str, family: Family) {
        self.dual_stack
            .entry(name.to_string())
            .or_default()
            .insert(family);
    }

    /// Mark `name` as family-independent (`docs/TESTING.md`).
    pub fn mark_independent(&mut self, name: &str) {
        self.independent.insert(name.to_string());
    }

    /// Fail when a dual-stack test is missing `ipv4` or `ipv6`.
    pub fn check(&self) -> Result<(), String> {
        let mut missing = Vec::new();
        for (name, ran) in &self.dual_stack {
            if self.independent.contains(name) {
                continue;
            }
            for family in Family::ALL {
                if !ran.contains(&family) {
                    missing.push(format!("{name}: missing {}", family.as_str()));
                }
            }
        }
        if missing.is_empty() {
            Ok(())
        } else {
            Err(format!("family coverage failed: {}", missing.join("; ")))
        }
    }

    /// Families recorded for `name`.
    pub fn families_run(&self, name: &str) -> BTreeSet<Family> {
        self.dual_stack.get(name).cloned().unwrap_or_default()
    }
}
