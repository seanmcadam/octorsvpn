// SPDX-License-Identifier: GPL-2.0-only

//! Embedded compatibility snapshot and feature-bit registry.

use octorsvpn_wire::ProtocolRelease;
use serde::Deserialize;

/// One `protocol_releases` row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtocolReleaseRow {
    pub protocol: ProtocolRelease,
    pub wire_version: u8,
    pub min_compatible_protocol: ProtocolRelease,
    pub status: String,
}

/// One `implementations` row. Matching is exact string equality.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImplementationRow {
    pub implementation: String,
    pub software_version: String,
    pub implements_protocol: ProtocolRelease,
}

/// One deny-list row. Matching is exact string equality.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DenyListRow {
    pub implementation: String,
    pub software_version: String,
}

/// One allocated feature bit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FeatureBit {
    pub code: u8,
    pub name: String,
    pub planned_for: ProtocolRelease,
}

/// Current compatibility snapshot plus allocated feature bits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Table {
    pub recorded_in: String,
    pub protocol_releases: Vec<ProtocolReleaseRow>,
    pub implementations: Vec<ImplementationRow>,
    pub deny_list: Vec<DenyListRow>,
    pub feature_bits: Vec<FeatureBit>,
}

impl Table {
    /// Protocol-release row, if present.
    pub fn release(&self, release: ProtocolRelease) -> Option<&ProtocolReleaseRow> {
        self.protocol_releases
            .iter()
            .find(|row| row.protocol == release)
    }

    /// Implementation row for `(implementation, software_version)`.
    pub fn implementation(
        &self,
        implementation: &str,
        software_version: &str,
    ) -> Option<&ImplementationRow> {
        self.implementations.iter().find(|row| {
            row.implementation == implementation && row.software_version == software_version
        })
    }

    /// True when the table deny list matches the pair.
    pub fn table_denies(&self, implementation: &str, software_version: &str) -> bool {
        self.deny_list.iter().any(|row| {
            row.implementation == implementation && row.software_version == software_version
        })
    }

    /// Feature bits defined for `agreed`: `planned_for` is less than or
    /// equal to the agreed protocol release.
    pub fn features_for(&self, agreed: ProtocolRelease) -> u64 {
        let mut bits = 0u64;
        for bit in &self.feature_bits {
            if bit.code < 64 && release_le(bit.planned_for, agreed) {
                bits |= 1u64 << bit.code;
            }
        }
        bits
    }

    /// Required bits 0–7 that this build knows. None are allocated in this pin.
    pub fn known_required_bits(&self) -> u64 {
        let mut bits = 0u64;
        for bit in &self.feature_bits {
            if bit.code < 8 {
                bits |= 1u64 << bit.code;
            }
        }
        bits
    }
}

/// Load the snapshot embedded at build time.
pub fn embedded_table() -> Result<Table, String> {
    parse_table(
        include_str!(concat!(env!("OUT_DIR"), "/compatibility.json")),
        include_str!(concat!(env!("OUT_DIR"), "/feature-bits.json")),
    )
}

/// Parse a compatibility registry file and a feature-bits registry file.
pub fn parse_table(compatibility_json: &str, feature_bits_json: &str) -> Result<Table, String> {
    let file: RegistryFile = serde_json::from_str(compatibility_json)
        .map_err(|err| format!("compat: compatibility.json: {err}"))?;
    let features: FeatureFile = serde_json::from_str(feature_bits_json)
        .map_err(|err| format!("compat: feature-bits.json: {err}"))?;
    let current = file.current;
    let mut protocol_releases = Vec::new();
    for row in current.protocol_releases {
        protocol_releases.push(ProtocolReleaseRow {
            protocol: parse_release(&row.protocol)?,
            wire_version: row.wire_version,
            min_compatible_protocol: parse_release(&row.min_compatible_protocol)?,
            status: row.status,
        });
    }
    let mut implementations = Vec::new();
    for row in current.implementations {
        implementations.push(ImplementationRow {
            implementation: row.implementation,
            software_version: row.software_version,
            implements_protocol: parse_release(&row.implements_protocol)?,
        });
    }
    let deny_list = current
        .deny_list
        .into_iter()
        .map(|row| DenyListRow {
            implementation: row.implementation,
            software_version: row.software_version,
        })
        .collect();
    let mut feature_bits = Vec::new();
    for row in features.entries {
        feature_bits.push(FeatureBit {
            code: row.code,
            name: row.name,
            planned_for: parse_release(&row.planned_for)?,
        });
    }
    Ok(Table {
        recorded_in: current.recorded_in,
        protocol_releases,
        implementations,
        deny_list,
        feature_bits,
    })
}

/// Parse `vMAJOR.MINOR.PATCH`. A leading `v` is optional.
pub fn parse_release(text: &str) -> Result<ProtocolRelease, String> {
    let trimmed = text.strip_prefix('v').unwrap_or(text);
    let mut parts = trimmed.split('.');
    let major = parse_part(parts.next(), text)?;
    let minor = parse_part(parts.next(), text)?;
    let patch = parse_part(parts.next(), text)?;
    if parts.next().is_some() {
        return Err(format!("compat: protocol release {text:?} has extra parts"));
    }
    Ok(ProtocolRelease {
        major,
        minor,
        patch,
    })
}

/// Numeric MAJOR, then MINOR, then PATCH.
pub fn release_cmp(a: ProtocolRelease, b: ProtocolRelease) -> std::cmp::Ordering {
    a.major
        .cmp(&b.major)
        .then(a.minor.cmp(&b.minor))
        .then(a.patch.cmp(&b.patch))
}

fn release_le(a: ProtocolRelease, b: ProtocolRelease) -> bool {
    release_cmp(a, b) != std::cmp::Ordering::Greater
}

fn parse_part(part: Option<&str>, text: &str) -> Result<u16, String> {
    let part = part.ok_or_else(|| format!("compat: protocol release {text:?} is incomplete"))?;
    part.parse::<u16>()
        .map_err(|_| format!("compat: protocol release {text:?} has a non-numeric part"))
}

#[derive(Deserialize)]
struct RegistryFile {
    current: CurrentSnapshot,
}

#[derive(Deserialize)]
struct CurrentSnapshot {
    recorded_in: String,
    protocol_releases: Vec<RawRelease>,
    implementations: Vec<RawImplementation>,
    deny_list: Vec<RawDeny>,
}

#[derive(Deserialize)]
struct RawRelease {
    protocol: String,
    wire_version: u8,
    min_compatible_protocol: String,
    status: String,
}

#[derive(Deserialize)]
struct RawImplementation {
    implementation: String,
    software_version: String,
    implements_protocol: String,
}

#[derive(Deserialize)]
struct RawDeny {
    implementation: String,
    software_version: String,
}

#[derive(Deserialize)]
struct FeatureFile {
    entries: Vec<RawFeature>,
}

#[derive(Deserialize)]
struct RawFeature {
    code: u8,
    name: String,
    planned_for: String,
}
