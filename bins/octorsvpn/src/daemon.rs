// SPDX-License-Identifier: GPL-2.0-only

//! Foreground daemon skeleton. Config load is M2; sockets are later.

use std::str::FromStr;
use std::sync::Arc;
use std::time::SystemTime;

use octorsvpn_config::{
    Config, ConfigError, HangupReload, init_document, load_path, load_str, resolve_state_dir,
};
use octorsvpn_core::SystemClock;
use octorsvpn_log::{Catalog, Fields, Format, Level, Logger, LoggerBuilder};
use octorsvpn_metrics::{
    Registry, record_load, record_reload, record_reload_restart_required, record_reload_success,
    record_validation_error, register_process, register_reload_timestamp,
};
use octorsvpn_priv::{
    CODE_ABORTED, CODE_MISSING, CODE_PRECREATED_DEGRADED, LinuxCaps, PreflightReport,
    apply_metrics, current_exe_fix, run_preflight,
};
use tokio::signal::unix::{SignalKind, signal};

use crate::runtime::Runtime;
use crate::version::{COMMIT, VERSION};

/// Capability preflight used at daemon startup.
///
/// Production uses [`LivePreflight`]. Tests inject a fake that can fail
/// the capability read. TUN device open waits for M21.
pub trait Preflight {
    /// Compare required capabilities with the effective set.
    fn run(&self, config: &octorsvpn_config::Config) -> Result<PreflightReport, String>;
}

/// Live `capget` preflight.
#[derive(Clone, Copy, Debug, Default)]
pub struct LivePreflight;

impl Preflight for LivePreflight {
    fn run(&self, config: &octorsvpn_config::Config) -> Result<PreflightReport, String> {
        run_preflight(config, &LinuxCaps)
    }
}

/// Run preflight, record metrics, and abort when a required capability is missing.
pub fn enforce_preflight(
    logger: &Logger,
    registry: &Registry,
    config: &octorsvpn_config::Config,
    preflight: &dyn Preflight,
) -> Result<(), String> {
    let report = preflight.run(config)?;
    apply_metrics(registry, &report)?;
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
    Ok(())
}

pub fn run(
    config_path: Option<String>,
    metrics_path: Option<String>,
    log_level: Option<String>,
) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("tokio runtime: {err}"))?;
    runtime.block_on(run_async(config_path, metrics_path, log_level))
}

async fn run_async(
    config_path: Option<String>,
    metrics_path: Option<String>,
    log_level: Option<String>,
) -> Result<(), String> {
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
    if let Some(level) = &log_level {
        builder = builder.level(octorsvpn_log::Level::from_str(level)?);
    }
    let logger = builder.build()?;

    enforce_preflight(&logger, &registry, &preflight_config, &LivePreflight)?;

    // M10: open every configured path and endpoint. `run` with no config
    // starts with no paths. TUN waits for M21.
    // Arm signals before paths open. IPv6 duplicate-address detection can
    // hold startup for seconds, and SIGUSR1 is fatal until the handler is
    // installed. The conformance harness snapshots the client during that
    // window.
    let mut hangup = signal(SignalKind::hangup()).map_err(|err| format!("SIGHUP: {err}"))?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|err| format!("SIGINT: {err}"))?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|err| format!("SIGTERM: {err}"))?;
    let mut usr1 = signal(SignalKind::user_defined1()).map_err(|err| format!("SIGUSR1: {err}"))?;

    let clock: Arc<dyn octorsvpn_core::Clock> = Arc::new(SystemClock::new());
    let mut runtime = match &config {
        Some(config) => {
            let needs_paths = config.sites.iter().any(|site| !site.paths.is_empty());
            let state_dir = if needs_paths || config.state_dir.is_some() {
                Some(
                    resolve_state_dir(config.state_dir.as_deref())
                        .map_err(|err| err.to_string())?,
                )
            } else {
                None
            };
            let mut runtime = Runtime::open_with_logger(
                config,
                Arc::clone(&registry),
                Arc::clone(&clock),
                VERSION,
                state_dir,
                Some(logger.clone()),
            )?;
            for endpoint in config_endpoints(config) {
                let faux_tun = endpoint
                    .faux
                    .as_ref()
                    .is_some_and(|faux| faux.kind == octorsvpn_config::FauxKind::Tun);
                if matches!(
                    endpoint.kind,
                    octorsvpn_config::EndpointKind::Loop
                        | octorsvpn_config::EndpointKind::Sink
                        | octorsvpn_config::EndpointKind::Generator
                ) || faux_tun
                {
                    logger.emit_catalog(
                        Level::Notice,
                        "OVPN-N9001",
                        Fields::new()
                            .endpoint(endpoint.name.clone())
                            .extra("type", endpoint.kind.as_str()),
                    )?;
                }
            }
            runtime.start_clients()?;
            runtime
        }
        None => Runtime::empty(Arc::clone(&registry), clock, VERSION),
    };

    // API listener, TLS serving, and allowlist enforcement land in O2.
    // Keep the hangup-reloadable subset so SIGHUP can refresh it now.
    let mut hangup_state = config.as_ref().map(Config::hangup_reload);
    let running_config = config.clone();

    let mut tick = tokio::time::interval(std::time::Duration::from_millis(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    crate::notify::notify("READY=1")?;
    write_snapshot(&registry, metrics_path.as_deref())?;
    logger.emit_catalog(Level::Notice, "OVPN-N1001", Fields::new())?;

    // octovpn writes the SIGUSR1 snapshot beside a site loop that keeps
    // running. Do the same so a snapshot write does not stall packet RTT.
    // Never await an in-flight write on this task: it is the same task
    // that calls runtime.tick(). The two-process loopback gate samples
    // RTT by sending SIGUSR1 about every 80 ms; waiting for the previous
    // pretty-JSON write stalls forwarding and pushes one latest-RTT
    // sample over 50 ms. With about 50 samples, p99 is that maximum.
    let mut snapshot_task: Option<tokio::task::JoinHandle<Result<(), String>>> = None;
    let mut snapshot_pending = false;

    loop {
        tokio::select! {
            _ = usr1.recv() => {
                if metrics_path.is_some() {
                    snapshot_pending = true;
                    poll_snapshot(
                        &mut snapshot_task,
                        &mut snapshot_pending,
                        &registry,
                        &metrics_path,
                    )
                    .await?;
                } else {
                    let _ = logger.emit(
                        Level::Debug,
                        "core",
                        "OVPN-N1001",
                        "metrics snapshot skipped",
                        Fields::new().reason("no --metrics file"),
                    );
                }
            }
            _ = tick.tick() => {
                runtime.tick()?;
                poll_snapshot(
                    &mut snapshot_task,
                    &mut snapshot_pending,
                    &registry,
                    &metrics_path,
                )
                .await?;
            }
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
                    log_level.as_deref(),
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
    crate::notify::notify("STOPPING=1")?;
    runtime.shutdown()?;
    let drain_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < drain_deadline {
        runtime.tick()?;
        if runtime.all_paths_down() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    finish_snapshot(&mut snapshot_task).await?;
    write_snapshot(&registry, metrics_path.as_deref())?;
    drop(hangup_state);
    Ok(())
}

async fn finish_snapshot(
    task: &mut Option<tokio::task::JoinHandle<Result<(), String>>>,
) -> Result<(), String> {
    let Some(handle) = task.take() else {
        return Ok(());
    };
    handle
        .await
        .map_err(|err| format!("metrics snapshot task: {err}"))?
}

/// Reap a finished snapshot and start a pending one. Do not wait for an
/// unfinished write: packet ticks share this task.
async fn poll_snapshot(
    task: &mut Option<tokio::task::JoinHandle<Result<(), String>>>,
    pending: &mut bool,
    registry: &Arc<Registry>,
    metrics_path: &Option<String>,
) -> Result<(), String> {
    if task.as_ref().is_some_and(|handle| handle.is_finished()) {
        finish_snapshot(task).await?;
    }
    if *pending && task.is_none() {
        *pending = false;
        if let Some(path) = metrics_path.clone() {
            let registry = Arc::clone(registry);
            *task = Some(tokio::task::spawn_blocking(move || {
                crate::runtime::write_metrics_file(&registry, VERSION, &path)
            }));
        }
    }
    Ok(())
}

fn write_snapshot(registry: &Registry, metrics_path: Option<&str>) -> Result<(), String> {
    let Some(path) = metrics_path else {
        return Ok(());
    };
    crate::runtime::write_metrics_file(registry, VERSION, path)
}

fn config_endpoints(config: &Config) -> Vec<&octorsvpn_config::Endpoint> {
    let mut endpoints: Vec<&octorsvpn_config::Endpoint> = config.endpoints.iter().collect();
    for site in &config.sites {
        endpoints.extend(site.endpoints.iter());
    }
    endpoints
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
    log_level: Option<&str>,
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
        let _ = logger.emit(
            Level::Notice,
            "config",
            "OVPN-N1001",
            "restart required",
            Fields::new().reason("sites, paths, or endpoints changed"),
        );
    }
    let reload = config.hangup_reload();
    if let Some(previous) = hangup_state.as_ref()
        && (previous.tls_cert_file != reload.tls_cert_file
            || previous.tls_key_file != reload.tls_key_file
            || previous.allow != reload.allow)
    {
        let _ = logger.emit(
            Level::Notice,
            "config",
            "OVPN-N1001",
            "tls or allowlist reload noted",
            Fields::new().reason("API listener lands in O2"),
        );
    }
    apply_log_reload(logger, &reload)?;
    if let Some(level) = log_level {
        logger.set_level(Level::from_str(level)?);
    }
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
