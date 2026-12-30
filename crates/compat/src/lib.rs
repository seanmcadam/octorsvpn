// SPDX-License-Identifier: GPL-2.0-only

//! Compatibility table and Hello verdict for octorsvpn.
//!
//! The table is embedded at build time from the pinned
//! `registry/compatibility.json`. Decision rules follow spec §7 and
//! `docs/VERSIONING.md`. The crate has no sockets and no async runtime.

#![forbid(unsafe_code)]

pub mod decide;
pub mod table;

pub use decide::{
    CODE_E7001, CODE_E7002, CODE_E7003, CODE_E7005, CODE_E7006, CODE_E7007, CODE_E7008, DenyRow,
    Identity, LOCAL_FEATURES, LOCAL_RELEASE, Verdict, adopt, catalog_number, decide, local_decides,
    strip_software_version,
};
pub use table::{
    FeatureBit, ImplementationRow, ProtocolReleaseRow, Table, embedded_table, parse_table,
};
