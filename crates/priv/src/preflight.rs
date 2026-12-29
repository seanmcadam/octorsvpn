// SPDX-License-Identifier: GPL-2.0-only

//! Compare required capabilities with the effective set and record metrics.

use std::collections::BTreeSet;
use std::path::Path;

use octorsvpn_config::Config;
use octorsvpn_metrics::{Labels, Registry};

use crate::cap::{CapSet, Capability, EffectiveCaps};
use crate::required::{DegradedEndpoint, Requirement, required_from_config};

/// Gauge: 1 when the last preflight succeeded.
pub const NAME_OK: &str = "preflight_ok";
/// Gauge: 1 when the named capability is required.
pub const NAME_REQUIRED_CAPS: &str = "preflight_required_caps";
/// Gauge: 1 when the named capability is effective.
pub const NAME_EFFECTIVE_CAPS: &str = "preflight_effective_caps";
/// Gauge: count of required capabilities missing at preflight.
pub const NAME_MISSING_CAPS: &str = "preflight_missing_caps";

/// Result of one preflight.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreflightReport {
    /// True when every required capability is effective.
    pub ok: bool,
    /// Capabilities required by the config.
    pub required: BTreeSet<Capability>,
    /// Effective capabilities among those M3 inspects.
    pub effective: CapSet,
    /// Required capabilities absent from the effective set.
    pub missing: BTreeSet<Capability>,
    /// Why each required capability is needed.
    pub requirements: Vec<Requirement>,
    /// Pre-created TUN/TAP endpoints when `CAP_NET_ADMIN` is missing.
    pub degraded: Vec<DegradedEndpoint>,
}

impl PreflightReport {
    /// First requirement that needs a missing capability, if any.
    pub fn first_missing_requirement(&self) -> Option<&Requirement> {
        self.requirements
            .iter()
            .find(|item| self.missing.contains(&item.cap))
    }

    /// Comma-separated missing capability names.
    pub fn missing_list(&self) -> String {
        join_caps(self.missing.iter().copied())
    }
}

/// Run preflight for `config` against `source`.
pub fn run_preflight(
    config: &Config,
    source: &dyn EffectiveCaps,
) -> Result<PreflightReport, String> {
    let required = required_from_config(config);
    let effective = source.effective_caps()?;
    let required_caps: BTreeSet<Capability> = required.caps().into_iter().collect();
    let mut missing = BTreeSet::new();
    for cap in &required_caps {
        if !effective.contains(*cap) {
            missing.insert(*cap);
        }
    }
    let degraded = if effective.contains(Capability::NetAdmin) {
        Vec::new()
    } else {
        required.degraded_candidates
    };
    Ok(PreflightReport {
        ok: missing.is_empty(),
        required: required_caps,
        effective,
        missing,
        requirements: required.requirements,
        degraded,
    })
}

/// Write the four M3 preflight series.
pub fn apply_metrics(registry: &Registry, report: &PreflightReport) -> Result<(), String> {
    registry
        .gauge(NAME_OK, Labels::new())?
        .set(if report.ok { 1.0 } else { 0.0 });
    registry
        .gauge(NAME_MISSING_CAPS, Labels::new())?
        .set(report.missing.len() as f64);

    for cap in Capability::ALL {
        let mut labels = Labels::new();
        labels.insert("cap".to_string(), cap.as_str().to_string());
        registry.gauge(NAME_REQUIRED_CAPS, labels.clone())?.set(
            if report.required.contains(&cap) {
                1.0
            } else {
                0.0
            },
        );
        registry
            .gauge(NAME_EFFECTIVE_CAPS, labels)?
            .set(if report.effective.contains(cap) {
                1.0
            } else {
                0.0
            });
    }
    Ok(())
}

/// `setcap` command that grants `caps` on `binary`.
pub fn setcap_fix(binary: &Path, caps: impl IntoIterator<Item = Capability>) -> String {
    let mut names: Vec<&str> = caps.into_iter().map(Capability::setcap_name).collect();
    names.sort();
    names.dedup();
    if names.is_empty() {
        return String::new();
    }
    format!("sudo setcap '{}+ep' {}", names.join(","), binary.display())
}

/// [`setcap_fix`] using the current executable, or `octorsvpn`.
pub fn current_exe_fix(caps: impl IntoIterator<Item = Capability>) -> String {
    let binary = std::env::current_exe().unwrap_or_else(|_| Path::new("octorsvpn").to_path_buf());
    setcap_fix(&binary, caps)
}

fn join_caps(caps: impl IntoIterator<Item = Capability>) -> String {
    caps.into_iter()
        .map(Capability::as_str)
        .collect::<Vec<_>>()
        .join(",")
}
