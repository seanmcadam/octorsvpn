// SPDX-License-Identifier: GPL-2.0-only

//! CLI: `--mode loop|sink|generator`, optional `--config PATH`.

use std::env;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::SystemTime;

use octorsvpn_config::{EndpointKind, load_path};
use octorsvpn_core::SystemClock;
use octorsvpn_endpoint::{Generator, Loop, Sink, open_config_endpoints};
use octorsvpn_log::{Catalog, Fields, Level, LoggerBuilder};
use octorsvpn_metrics::{Registry, register_process};
use tokio::signal::unix::{SignalKind, signal};

const VERSION: &str = env!("OCTORSVPN_VERSION");
const COMMIT: &str = env!("OCTORSVPN_COMMIT");

fn usage() -> &'static str {
    "\
octorsvpn-peer — standalone loop, sink, or generator peer

Usage:
  octorsvpn-peer --mode loop|sink|generator [--config PATH]
  octorsvpn-peer version
  octorsvpn-peer help

UDP and TCP underlay arrive in later milestones. This binary starts the
named endpoint, registers its metrics, and waits for SIGINT or SIGTERM.
"
}

pub fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(first) = args.next() else {
        eprint!("{}", usage());
        return ExitCode::from(2);
    };
    match first.as_str() {
        "help" | "-h" | "--help" => {
            print!("{}", usage());
            ExitCode::SUCCESS
        }
        "version" | "-V" | "--version" => {
            println!("{VERSION}");
            ExitCode::SUCCESS
        }
        _ => match parse_run(first, args) {
            Ok((mode, config)) => match run(mode, config) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("OVPN-E1001 startup failed reason={err} version={VERSION}");
                    ExitCode::from(1)
                }
            },
            Err(err) => {
                eprintln!("{err}");
                eprint!("{}", usage());
                ExitCode::from(2)
            }
        },
    }
}

fn parse_run(
    first: String,
    mut args: impl Iterator<Item = String>,
) -> Result<(EndpointKind, Option<String>), String> {
    let mut mode = None;
    let mut config = None;
    let mut tokens = vec![first];
    tokens.extend(args.by_ref());
    let mut i = 0;
    while i < tokens.len() {
        match tokens[i].as_str() {
            "--mode" => {
                let value = tokens
                    .get(i + 1)
                    .ok_or_else(|| "--mode requires loop, sink, or generator".to_string())?;
                mode = Some(parse_mode(value)?);
                i += 2;
            }
            "--config" => {
                let value = tokens
                    .get(i + 1)
                    .ok_or_else(|| "--config requires PATH".to_string())?;
                config = Some(value.clone());
                i += 2;
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    let mode = mode.ok_or_else(|| "--mode is required".to_string())?;
    Ok((mode, config))
}

fn parse_mode(value: &str) -> Result<EndpointKind, String> {
    match value {
        "loop" => Ok(EndpointKind::Loop),
        "sink" => Ok(EndpointKind::Sink),
        "generator" => Ok(EndpointKind::Generator),
        other => Err(format!("unknown mode {other:?}")),
    }
}

fn run(mode: EndpointKind, config_path: Option<String>) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("tokio runtime: {err}"))?;
    runtime.block_on(run_async(mode, config_path))
}

async fn run_async(mode: EndpointKind, config_path: Option<String>) -> Result<(), String> {
    let catalog = Catalog::load_pinned()?;
    let registry = Arc::new(Registry::from_pinned_catalog()?);
    register_process(&registry, VERSION, COMMIT, SystemTime::now())?;
    let logger = LoggerBuilder::new(catalog, VERSION)
        .metrics(Arc::clone(&registry))
        .build()?;
    let clock: Arc<dyn octorsvpn_core::Clock> = Arc::new(SystemClock::new());

    let mut opened = if let Some(path) = config_path {
        let config = load_path(&path).map_err(|err| err.to_string())?;
        open_config_endpoints(&config, Arc::clone(&clock), &registry)?
            .into_iter()
            .filter(|item| item.kind == mode)
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    if opened.is_empty() {
        let endpoint: Box<dyn octorsvpn_endpoint::Endpoint> = match mode {
            EndpointKind::Loop => Box::new(Loop::with_defaults("loop0", clock, &registry)?),
            EndpointKind::Sink => Box::new(Sink::with_defaults("sink0", clock, &registry)?),
            EndpointKind::Generator => {
                Box::new(Generator::with_defaults("gen0", clock, &registry)?)
            }
            EndpointKind::Tun | EndpointKind::Tap | EndpointKind::Proxy => {
                return Err("peer mode must be loop, sink, or generator".to_string());
            }
        };
        logger.emit_catalog(
            Level::Notice,
            "OVPN-N9001",
            Fields::new()
                .endpoint(endpoint.name().to_string())
                .extra("type", mode.as_str()),
        )?;
        let _keep = endpoint;
        wait_for_stop().await?;
        return Ok(());
    }
    for item in &opened {
        logger.emit_catalog(
            Level::Notice,
            "OVPN-N9001",
            Fields::new()
                .endpoint(item.name.clone())
                .extra("type", item.kind.as_str()),
        )?;
    }
    wait_for_stop().await?;
    opened.clear();
    Ok(())
}

async fn wait_for_stop() -> Result<(), String> {
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|err| format!("SIGINT: {err}"))?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|err| format!("SIGTERM: {err}"))?;
    tokio::select! {
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
    }
    Ok(())
}
