// SPDX-License-Identifier: GPL-2.0-only

//! Spec §7 decision procedure and verdict adoption.

use octorsvpn_wire::{Hello, HelloAck, ProtocolRelease, WIRE_VERSION};

use crate::table::{Table, release_cmp};

/// Protocol release this pin declares in Hello.
pub const LOCAL_RELEASE: ProtocolRelease = ProtocolRelease {
    major: 1,
    minor: 0,
    patch: 0,
};

/// Feature bits this build advertises. Baseline `v1.0` functions have none.
pub const LOCAL_FEATURES: u64 = 0;

/// Catalog: incompatible peer version.
pub const CODE_E7001: &str = "OVPN-E7001";
/// Catalog: unknown required feature bit.
pub const CODE_E7002: &str = "OVPN-E7002";
/// Catalog: wire version unsupported.
pub const CODE_E7003: &str = "OVPN-E7003";
/// Catalog: known-bad build.
pub const CODE_E7005: &str = "OVPN-E7005";
/// Catalog: incompatible protocol release.
pub const CODE_E7006: &str = "OVPN-E7006";
/// Catalog: verdict selected unadvertised feature.
pub const CODE_E7007: &str = "OVPN-E7007";
/// Catalog: site id loop.
pub const CODE_E7008: &str = "OVPN-E7008";

/// One local `compat.deny` row. Matching is exact string equality.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DenyRow {
    pub implementation: String,
    pub software_version: String,
}

/// One side of a Hello exchange.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Identity {
    pub wire_version: u8,
    pub min_wire_version: u8,
    pub protocol: ProtocolRelease,
    pub site_id: u32,
    pub features: u64,
    pub node_id: [u8; 16],
    pub nonce: u64,
    pub implementation_id: String,
    pub software_version: String,
}

impl Identity {
    /// Copy Hello fields.
    pub fn from_hello(hello: &Hello) -> Self {
        Self {
            wire_version: hello.wire_version,
            min_wire_version: hello.min_wire_version,
            protocol: hello.protocol,
            site_id: hello.site_id,
            features: hello.features,
            node_id: hello.node_id,
            nonce: hello.nonce,
            implementation_id: hello.implementation_id.clone(),
            software_version: hello.software_version.clone(),
        }
    }

    /// Copy HelloAck identity fields. Site id, Node ID, and nonce are the
    /// HelloAck sender's, except nonce which echoes the Hello being answered.
    pub fn from_helloack(ack: &HelloAck) -> Self {
        Self {
            wire_version: ack.wire_version,
            min_wire_version: ack.min_wire_version,
            protocol: ack.protocol,
            site_id: ack.site_id,
            features: ack.features,
            node_id: ack.node_id,
            nonce: ack.nonce,
            implementation_id: ack.implementation_id.clone(),
            software_version: ack.software_version.clone(),
        }
    }
}

/// Handshake verdict.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Verdict {
    pub accept: bool,
    pub defer: bool,
    pub code: Option<&'static str>,
    pub number: u16,
    pub reason: String,
    pub agreed: ProtocolRelease,
    pub agreed_features: u64,
}

impl Verdict {
    /// Accept with agreed release and features.
    pub fn accept(agreed: ProtocolRelease, agreed_features: u64) -> Self {
        Self {
            accept: true,
            defer: false,
            code: None,
            number: 0,
            reason: String::new(),
            agreed,
            agreed_features,
        }
    }

    /// Defer to the decision maker.
    pub fn defer() -> Self {
        Self {
            accept: false,
            defer: true,
            code: None,
            number: 0,
            reason: String::new(),
            agreed: ProtocolRelease {
                major: 0,
                minor: 0,
                patch: 0,
            },
            agreed_features: 0,
        }
    }

    /// Reject with a catalog code and reason.
    pub fn reject(code: &'static str, reason: impl Into<String>) -> Self {
        Self {
            accept: false,
            defer: false,
            code: Some(code),
            number: catalog_number(code),
            reason: reason.into(),
            agreed: ProtocolRelease {
                major: 0,
                minor: 0,
                patch: 0,
            },
            agreed_features: 0,
        }
    }
}

/// Four-digit catalog number carried in HelloAck.
pub fn catalog_number(code: &str) -> u16 {
    code.get(code.len().saturating_sub(4)..)
        .and_then(|digits| digits.parse().ok())
        .unwrap_or(0)
}

/// Strip software-version build metadata from `+` onward (OQ-29).
pub fn strip_software_version(version: &str) -> String {
    match version.split_once('+') {
        Some((head, _)) => head.to_string(),
        None => version.to_string(),
    }
}

/// True when local is the decision maker against peer. Spec §7.2.
///
/// Higher protocol release decides. Equal release: larger Hello nonce,
/// then lexicographically larger Node ID. Equal Node IDs: both compute.
pub fn local_decides(local: &Identity, peer: &Identity) -> bool {
    match release_cmp(local.protocol, peer.protocol) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => {
            if local.nonce != peer.nonce {
                local.nonce > peer.nonce
            } else if local.node_id != peer.node_id {
                local.node_id > peer.node_id
            } else {
                true
            }
        }
    }
}

/// Run spec §7.3 checks in order. Local `compat.deny` adds to the table
/// deny list and cannot remove table entries.
pub fn decide(local: &Identity, peer: &Identity, table: &Table, deny: &[DenyRow]) -> Verdict {
    if let Some(verdict) = check_wire(local, peer) {
        return verdict;
    }
    if peer.site_id == local.site_id {
        return Verdict::reject(CODE_E7008, "site id loop");
    }
    // Peer first, then local. Either match rejects.
    if denied(peer, table, deny) {
        return Verdict::reject(CODE_E7005, "known-bad build");
    }
    if denied(local, table, deny) {
        return Verdict::reject(CODE_E7005, "known-bad build");
    }
    if let Some(verdict) = check_implementation(peer, table) {
        return verdict;
    }
    if let Some(verdict) = check_implementation(local, table) {
        return verdict;
    }
    if let Some(verdict) = check_releases(local, peer, table) {
        return verdict;
    }
    if unknown_required(peer.features, table) {
        return Verdict::reject(CODE_E7002, "unknown required feature bit");
    }
    let agreed = if release_cmp(peer.protocol, local.protocol) == std::cmp::Ordering::Less {
        peer.protocol
    } else {
        local.protocol
    };
    let defined = table.features_for(agreed);
    Verdict::accept(agreed, local.features & peer.features & defined)
}

/// Adopt a decision-maker HelloAck on the lower end. Spec §7.5.
pub fn adopt(local: &Identity, ack: &HelloAck) -> Verdict {
    if ack.defer() {
        return Verdict::defer();
    }
    if ack.reject() {
        return Verdict {
            accept: false,
            defer: false,
            code: code_from_number(ack.reject_code),
            number: ack.reject_code,
            reason: ack.reason.clone(),
            agreed: ProtocolRelease {
                major: 0,
                minor: 0,
                patch: 0,
            },
            agreed_features: 0,
        };
    }
    if ack.agreed_features & !local.features != 0 {
        return Verdict::reject(CODE_E7007, "verdict selected unadvertised feature");
    }
    Verdict::accept(ack.agreed, ack.agreed_features)
}

fn check_wire(local: &Identity, peer: &Identity) -> Option<Verdict> {
    if !implemented_wire(peer.wire_version) || !implemented_wire(local.wire_version) {
        return Some(Verdict::reject(CODE_E7003, "wire version unsupported"));
    }
    if local.wire_version < peer.min_wire_version || peer.wire_version < local.min_wire_version {
        return Some(Verdict::reject(
            CODE_E7001,
            "wire version below peer minimum",
        ));
    }
    None
}

fn implemented_wire(version: u8) -> bool {
    version == WIRE_VERSION
}

fn denied(id: &Identity, table: &Table, extra: &[DenyRow]) -> bool {
    if table.table_denies(&id.implementation_id, &id.software_version) {
        return true;
    }
    extra.iter().any(|row| {
        row.implementation == id.implementation_id && row.software_version == id.software_version
    })
}

fn check_implementation(id: &Identity, table: &Table) -> Option<Verdict> {
    let row = table.implementation(&id.implementation_id, &id.software_version)?;
    if row.implements_protocol != id.protocol {
        return Some(Verdict::reject(
            CODE_E7001,
            "implementation row protocol mismatch",
        ));
    }
    None
}

fn check_releases(local: &Identity, peer: &Identity, table: &Table) -> Option<Verdict> {
    let local_row = table.release(local.protocol);
    let peer_row = table.release(peer.protocol);
    let (Some(local_row), Some(peer_row)) = (local_row, peer_row) else {
        return Some(Verdict::reject(
            CODE_E7006,
            "protocol release absent from table",
        ));
    };
    if release_cmp(local.protocol, peer_row.min_compatible_protocol) == std::cmp::Ordering::Less
        || release_cmp(peer.protocol, local_row.min_compatible_protocol) == std::cmp::Ordering::Less
    {
        return Some(Verdict::reject(
            CODE_E7006,
            "protocol release below minimum",
        ));
    }
    if local_row.wire_version != peer_row.wire_version
        && (!implemented_wire(local_row.wire_version) || !implemented_wire(peer_row.wire_version))
    {
        return Some(Verdict::reject(CODE_E7001, "wire minima fail"));
    }
    None
}

fn unknown_required(peer_features: u64, table: &Table) -> bool {
    let required = peer_features & 0xff;
    required & !table.known_required_bits() != 0
}

fn code_from_number(number: u16) -> Option<&'static str> {
    match number {
        7001 => Some(CODE_E7001),
        7002 => Some(CODE_E7002),
        7003 => Some(CODE_E7003),
        7005 => Some(CODE_E7005),
        7006 => Some(CODE_E7006),
        7007 => Some(CODE_E7007),
        7008 => Some(CODE_E7008),
        _ => None,
    }
}
