// SPDX-License-Identifier: GPL-2.0-only

//! Catalog codes, syslog levels, and structured logging for octorsvpn.
//!
//! Loads `registry/messages.json` from the pinned protocol submodule.
//! Record fields follow `docs/LOGGING.md`.

#![forbid(unsafe_code)]

mod catalog;
mod format;
mod level;
mod logger;
mod pin;
mod record;

pub use catalog::{
    Catalog, CatalogSeverity, MessageDef, catalog_at_software_tag, check_append_only,
    previous_software_tag,
};
pub use format::Format;
pub use level::Level;
pub use logger::{
    DEFAULT_RING_SIZE, EmitRequest, Logger, LoggerBuilder, catch_task, recover_panic,
};

/// Emit a catalog record. Captures the caller's module as `function`.
#[macro_export]
macro_rules! log_catalog {
    ($logger:expr, $level:expr, $code:expr, $fields:expr) => {{
        let logger = &$logger;
        match logger.catalog().get($code) {
            Some(def) => logger.emit_from($crate::EmitRequest {
                level: $level,
                subsystem: &def.subsystem,
                code: $code,
                msg: &def.message,
                fields: $fields,
                location: std::panic::Location::caller(),
                function: module_path!(),
            }),
            None => Err(format!("log: {} is not in registry/messages.json", $code)),
        }
    }};
}
pub use pin::{
    PROTOCOL_PIN_COMMIT, PROTOCOL_PIN_TAG, check_protocol_pin, protocol_root, workspace_root,
};
pub use record::{Family, Fields, Record};

/// Implementation id sent in Hello (M8) and used in logs.
pub const IMPLEMENTATION_ID: &str = "octorsvpn";
