// SPDX-License-Identifier: GPL-2.0-only

//! Foreground daemon skeleton. Config load is M2; sockets are later.

use std::sync::Arc;
use std::time::SystemTime;

use octorsvpn_log::{Catalog, Fields, Level, LoggerBuilder};
use octorsvpn_metrics::{Registry, register_process};
use tokio::signal::unix::{SignalKind, signal};

use crate::version::{COMMIT, VERSION};

pub fn run() -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("tokio runtime: {err}"))?;
    runtime.block_on(run_async())
}

async fn run_async() -> Result<(), String> {
    let catalog = Catalog::load_pinned()?;
    let registry = Arc::new(Registry::from_pinned_catalog()?);
    register_process(&registry, VERSION, COMMIT, SystemTime::now())?;

    let logger = LoggerBuilder::new(catalog, VERSION)
        .metrics(Arc::clone(&registry))
        .build()?;

    logger.emit_catalog(Level::Notice, "OVPN-N1001", Fields::new())?;

    let mut hangup = signal(SignalKind::hangup()).map_err(|err| format!("SIGHUP: {err}"))?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|err| format!("SIGINT: {err}"))?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|err| format!("SIGTERM: {err}"))?;

    loop {
        tokio::select! {
            _ = hangup.recv() => {
                // docs/LOGGING.md: a hangup MUST apply level changes.
                // Config reload lands in M2; M1 re-applies the default level.
                logger.set_level(Level::DEFAULT);
            }
            _ = interrupt.recv() => break,
            _ = terminate.recv() => break,
        }
    }
    Ok(())
}
