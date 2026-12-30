// SPDX-License-Identifier: GPL-2.0-only

//! Foreground daemon skeleton. Config load is M2; sockets are later.

use std::str::FromStr;
use std::sync::Arc;
use std::time::SystemTime;

use octorsvpn_config::{Config, ConfigError, HangupReload, init_document, load_path, load_str};
use octorsvpn_core::SystemClock;
use octorsvpn_endpoint::{OpenedEndpoint, open_config_endpoints};
use octorsvpn_log::{Catalog, Fields, Format, Level, Logger, LoggerBuilder};
use octorsvpn_metrics::{
    Registry, record_load, record_reload, record_reload_restart_required, record_reload_success,
    record_validation_error, register_process, register_reload_timestamp,
};
use octorsvpn_priv::{
    CODE_ABORTED, CODE_MISSING, CODE_PRECREATED_DEGRADED, LinuxCaps, apply_metrics,
    current_exe_fix, run_preflight,
};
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
    register_reload_timestamp(&registry)?;

    let config = match &config_path {
        Some(path) => Some(load_recorded(path, &registry)?),
        None => None,
    };
    let preflight_config = match &config {
        Some(config) => config.clone(),
        None => {
            let text = init_document().map_err(|err| err.to_string())?;
            load_str(&text).map_err(|err| err.to_string())?
        }
    };

    let mut builder = LoggerBuilder::new(catalog, VERSION).metrics(Arc::clone(&registry));
    if let Some(config) = &config {
        builder = apply_log_builder(builder, config)?;
    }
    let logger = builder.build()?;

    let report = run_preflight(&preflight_config, &LinuxCaps)?;
    apply_metrics(&registry, &report)?;
    for endpoint in &report.degraded {
        logger.emit_catalog(
            Level::Warning,
            CODE_PRECREATED_DEGRADED,
            Fields::new().endpoint(endpoint.name.clone()),
        )?;
    }
    if !report.ok {
        let subject = report
            .first_missing_requirement()
            .map(|item| item.subject.clone())
            .unwrap_or_else(|| "-".to_string());
        let missing = report.missing_list();
        let _ = logger.emit_catalog(
            Level::Err,
            CODE_MISSING,
            Fields::new()
                .endpoint(subject)
                .extra("missing", missing.clone())
                .reason(format!("missing {missing}")),
        );
        let _ = logger.emit_catalog(
            Level::Err,
            CODE_ABORTED,
            Fields::new().reason("capability preflight failed"),
        );
        let fix = current_exe_fix(report.missing.iter().copied());
        return Err(format!(
            "capability preflight failed missing={missing}; fix: {fix}"
        ));
    }

    // M6: start loop, sink, and generator. UDP underlay and Path exist
    // as libraries in M7. The daemon opens paths at M10. TUN waits for
    // M21. Generator emit is driven when a site reads the endpoint.
    let clock: Arc<dyn octorsvpn_core::Clock> = Arc::new(SystemClock::new());
    let opened = match &config {
        Some(config) => open_config_endpoints(config, clock, &registry)?,
        None => Vec::new(),
    };
    for item in &opened {
        logger.emit_catalog(
            Level::Notice,
            "OVPN-N9001",
            Fields::new()
                .endpoint(item.name.clone())
                .extra("type", item.kind.as_str()),
        )?;
    }
    let _endpoints: Vec<OpenedEndpoint> = opened;

    // API listener, TLS serving, and allowlist enforcement land in O2.
    // Keep the hangup-reloadable subset so SIGHUP can refresh it now.
    let mut hangup_state = config.as_ref().map(Config::hangup_reload);
    let running_config = config.clone();

    // Arm signals before the ready log so a hangup or terminate that
    // arrives as soon as the process is ready is handled, not fatal.
    let mut hangup = signal(SignalKind::hangup()).map_err(|err| format!("SIGHUP: {err}"))?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|err| format!("SIGINT: {err}"))?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|err| format!("SIGTERM: {err}"))?;

    logger.emit_catalog(Level::Notice, "OVPN-N1001", Fields::new())?;

    loop {
        tokio::select! {
            _ = hangup.recv() => {
                // docs/CONFIG.md Reload: SIGHUP reloads log settings, API TLS
                // cert/key, and API allowlist. Paths, sites, and endpoints
                // need a restart. Linux-only; the signal is SIGHUP.
                if let Err(err) = reload_on_hangup(
                    &logger,
                    &registry,
                    config_path.as_deref(),
                    running_config.as_ref(),
                    &mut hangup_state,
                ) {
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
    drop(hangup_state);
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

fn load_recorded(path: &str, registry: &Registry) -> Result<Config, String> {
    match load_path(path) {
        Ok(config) => {
            record_load(registry, true)?;
            Ok(config)
        }
        Err(err) => {
            record_load(registry, false)?;
            record_validation_error(registry, err.code)?;
            Err(err.to_string())
        }
    }
}

fn reload_on_hangup(
    logger: &Logger,
    registry: &Registry,
    config_path: Option<&str>,
    running: Option<&Config>,
    hangup_state: &mut Option<HangupReload>,
) -> Result<(), String> {
    let Some(path) = config_path else {
        logger.set_level(Level::DEFAULT);
        return Ok(());
    };
    let loaded = load_path(path);
    record_load(registry, loaded.is_ok())?;
    record_reload(registry, loaded.is_ok())?;
    let config = match loaded {
        Ok(config) => config,
        Err(err) => {
            record_validation_error(registry, err.code)?;
            return Err(config_error_text(&err));
        }
    };
    if restart_required(running, &config) {
        record_reload_restart_required(registry)?;
    }
    let reload = config.hangup_reload();
    apply_log_reload(logger, &reload)?;
    // TLS cert/key bytes and allowlist enforcement bind in O2. Keep the
    // reloaded paths and prefixes so that listener can pick them up.
    *hangup_state = Some(reload);
    record_reload_success(registry, SystemTime::now())?;
    Ok(())
}

fn restart_required(running: Option<&Config>, loaded: &Config) -> bool {
    let Some(running) = running else {
        return false;
    };
    running.sites != loaded.sites || running.endpoints != loaded.endpoints
}

fn config_error_text(err: &ConfigError) -> String {
    err.to_string()
}

fn apply_log_reload(logger: &Logger, reload: &HangupReload) -> Result<(), String> {
    logger.set_level(Level::from_str(&reload.log.level)?);
    logger.set_format(Format::parse(&reload.log.format)?);
    logger.set_ring_size(reload.log.ring_size as usize);
    let mut subsystems = std::collections::BTreeMap::new();
    for (subsystem, level) in &reload.log.subsystems {
        subsystems.insert(subsystem.clone(), Level::from_str(level)?);
    }
    logger.replace_subsystems(subsystems);
    Ok(())
}
