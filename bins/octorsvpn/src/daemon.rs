// SPDX-License-Identifier: GPL-2.0-only

//! Foreground daemon skeleton. Config load is M2; sockets are later.

use std::str::FromStr;
use std::sync::Arc;
use std::time::SystemTime;

use octorsvpn_config::{Config, load_path};
use octorsvpn_log::{Catalog, Fields, Format, Level, Logger, LoggerBuilder};
use octorsvpn_metrics::{Registry, register_process};
use tokio::signal::unix::{SignalKind, signal};

use crate::version::{COMMIT, VERSION};

pub fn run(config_path: Option<String>) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("tokio runtime: {err}"))?;
    runtime.block_on(run_async(config_path))
}

async fn run_async(config_path: Option<String>) -> Result<(), String> {
    let catalog = Catalog::load_pinned()?;
    let registry = Arc::new(Registry::from_pinned_catalog()?);
    register_process(&registry, VERSION, COMMIT, SystemTime::now())?;

    let config = match &config_path {
        Some(path) => Some(load_path(path).map_err(|err| err.to_string())?),
        None => None,
    };

    let mut builder = LoggerBuilder::new(catalog, VERSION).metrics(Arc::clone(&registry));
    if let Some(config) = &config {
        builder = apply_log_builder(builder, config)?;
    }
    let logger = builder.build()?;

    logger.emit_catalog(Level::Notice, "OVPN-N1001", Fields::new())?;

    let mut hangup = signal(SignalKind::hangup()).map_err(|err| format!("SIGHUP: {err}"))?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|err| format!("SIGINT: {err}"))?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|err| format!("SIGTERM: {err}"))?;

    loop {
        tokio::select! {
            _ = hangup.recv() => {
                // docs/LOGGING.md: a hangup MUST apply level changes.
                // Certificate reload waits for the API listener (O2).
                if let Err(err) = reload_on_hangup(&logger, config_path.as_deref()) {
                    let _ = logger.emit(
                        Level::Err,
                        "config",
                        "OVPN-E2001",
                        "invalid config",
                        Fields::new().reason(err),
                    );
                }
            }
            _ = interrupt.recv() => break,
            _ = terminate.recv() => break,
        }
    }
    Ok(())
}

fn apply_log_builder(builder: LoggerBuilder, config: &Config) -> Result<LoggerBuilder, String> {
    let level = Level::from_str(&config.log.level)?;
    let format = Format::parse(&config.log.format)?;
    let mut builder = builder
        .level(level)
        .format(format)
        .ring_size(config.log.ring_size as usize);
    for (subsystem, level) in &config.log.subsystems {
        builder = builder.subsystem_level(subsystem, Level::from_str(level)?);
    }
    Ok(builder)
}

fn reload_on_hangup(logger: &Logger, config_path: Option<&str>) -> Result<(), String> {
    let Some(path) = config_path else {
        logger.set_level(Level::DEFAULT);
        return Ok(());
    };
    let config = load_path(path).map_err(|err| err.to_string())?;
    logger.set_level(Level::from_str(&config.log.level)?);
    logger.set_format(Format::parse(&config.log.format)?);
    let mut subsystems = std::collections::BTreeMap::new();
    for (subsystem, level) in &config.log.subsystems {
        subsystems.insert(subsystem.clone(), Level::from_str(level)?);
    }
    logger.replace_subsystems(subsystems);
    Ok(())
}
