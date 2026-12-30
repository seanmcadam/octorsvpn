// SPDX-License-Identifier: GPL-2.0-only

//! Load, default, validate, and format octovpn JSON configuration.
//!
//! The pinned schema is `schema/config.schema.json`. Defaults and semantic
//! checks follow `docs/CONFIG.md`. Unknown fields are rejected.

#![forbid(unsafe_code)]

mod addr;
mod cert;
mod duration;
mod error;
mod fmt;
mod load;
mod model;
mod pin;
mod schema;
mod statedir;
mod unknown;

pub use addr::{Family, IpPrefix, ListenAddr, parse_ip};
pub use cert::generate_self_signed;
pub use duration::parse_duration;
pub use error::ConfigError;
pub use fmt::{
    format_json, format_value, init_document, init_document_with_site_id, parse_site_id_arg,
    random_site_id, random_site_id_with,
};
pub use load::{load_path, load_str, load_value, validate_path, validate_str};
pub use model::{
    Api, ApiHistory, ApiListener, ApiTls, Compat, CompatDeny, Config, Endpoint, EndpointKind,
    Fallback, FauxDevice, FauxKind, FauxMatch, Frag, GeneratorFamily, GeneratorSettings,
    HangupReload, Log, Mtu, PathConfig, PathRole, PluginPlaceholder, Protect, Redundancy,
    RouteTable, Scheduler, Site, UnderlayKind,
};
pub use pin::{
    PROTOCOL_PIN_COMMIT, PROTOCOL_PIN_TAG, check_protocol_pin, check_protocol_pin_at,
    config_examples_dir, config_schema_path, protocol_root, workspace_root,
};
pub use schema::{CONFIG_SCHEMA_JSON, validate_schema, validator};
pub use statedir::{
    OsSystemLevel, SYSTEM_STATE_DIR, SystemLevel, resolve_state_dir, resolve_state_dir_for,
    resolve_state_dir_with, system_level,
};
