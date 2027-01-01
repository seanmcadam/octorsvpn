// SPDX-License-Identifier: GPL-2.0-only

//! CLI: `--mode loop|sink|generator`, optional path flags for M10.

use std::env;
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;
use std::time::SystemTime;

use octorsvpn::runtime::Runtime;
use octorsvpn_config::{EndpointKind, ListenAddr, PathRole, load_path, load_str};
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
  octorsvpn-peer --mode loop|sink|generator --listen ADDR --site-id N --peer-site-id N [--metrics FILE]
  octorsvpn-peer --mode loop|sink|generator --remote ADDR --site-id N --peer-site-id N [--metrics FILE]
  octorsvpn-peer version [--json]
  octorsvpn-peer help

Path flags:
  --listen ADDR        server listen address
  --remote ADDR        client remote address
  --site-id N          local site id sent in Hello
  --peer-site-id N     remote site id
  --metrics FILE       write the JSON snapshot to FILE
  --log-level LEVEL    syslog level
  --path NAME          path name (default wan)
  --path-role ROLE     server or client (default: server if --listen)
  --state-dir DIR      directory for node.id
"
}

pub fn main() -> ExitCode {
    let (args, warnings) = octorsvpn::flags::normalize(env::args().skip(1));
    octorsvpn::flags::warn(&warnings);
    let mut args = args.into_iter();
    let Some(first) = args.next() else {
        eprint!("{}", usage());
        return ExitCode::from(2);
    };
    match first.as_str() {
        "help" | "-h" | "--help" => {
            print!("{}", usage());
            ExitCode::SUCCESS
        }
        "version" | "-V" | "--version" => peer_version(args),
        _ => match parse_run(first, args) {
            Ok(opts) => match run(opts) {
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

fn peer_version(args: impl Iterator<Item = String>) -> ExitCode {
    let tokens: Vec<String> = args.collect();
    let mut json = false;
    for token in &tokens {
        match octorsvpn::flags::flag_bool(token, "json") {
            Ok(Some(value)) => json = value,
            Ok(None) => {
                eprintln!("usage error: unexpected version argument {token:?}");
                return ExitCode::from(2);
            }
            Err(err) => {
                eprintln!("usage error: {err}");
                return ExitCode::from(2);
            }
        }
    }
    if json {
        let body = serde_json::json!({
            "implementation": "octorsvpn",
            "version": VERSION,
            "protocol": octorsvpn_config::PROTOCOL_PIN_TAG,
            "commit": COMMIT,
        });
        println!("{body}");
    } else {
        println!("{VERSION}");
    }
    ExitCode::SUCCESS
}

struct PeerOpts {
    mode: EndpointKind,
    config: Option<String>,
    listen: Option<String>,
    remote: Option<String>,
    site_id: Option<u32>,
    peer_site_id: Option<u32>,
    path: String,
    path_role: Option<PathRole>,
    metrics: Option<String>,
    log_level: Option<String>,
    state_dir: Option<String>,
}

fn parse_run(first: String, mut args: impl Iterator<Item = String>) -> Result<PeerOpts, String> {
    let mut mode = None;
    let mut config = None;
    let mut listen = None;
    let mut remote = None;
    let mut site_id = None;
    let mut peer_site_id = None;
    let mut path = "wan".to_string();
    let mut path_role = None;
    let mut metrics = None;
    let mut log_level = None;
    let mut state_dir = None;
    let mut tokens = vec![first];
    tokens.extend(args.by_ref());
    let mut i = 0;
    while i < tokens.len() {
        if let Some((value, next)) = octorsvpn::flags::flag_value(&tokens, i, "mode")? {
            mode = Some(parse_mode(&value)?);
            i = next;
            continue;
        }
        if let Some((value, next)) = octorsvpn::flags::flag_value(&tokens, i, "config")? {
            config = Some(value);
            i = next;
            continue;
        }
        if let Some((value, next)) = octorsvpn::flags::flag_value(&tokens, i, "listen")? {
            listen = Some(value);
            i = next;
            continue;
        }
        if let Some((value, next)) = octorsvpn::flags::flag_value(&tokens, i, "remote")? {
            remote = Some(value);
            i = next;
            continue;
        }
        if let Some((value, next)) = octorsvpn::flags::flag_value(&tokens, i, "site-id")? {
            site_id = Some(parse_site_id(&value)?);
            i = next;
            continue;
        }
        if let Some((value, next)) = octorsvpn::flags::flag_value(&tokens, i, "peer-site-id")? {
            peer_site_id = Some(parse_site_id(&value)?);
            i = next;
            continue;
        }
        if let Some((value, next)) = octorsvpn::flags::flag_value(&tokens, i, "path")? {
            path = value;
            i = next;
            continue;
        }
        if let Some((value, next)) = octorsvpn::flags::flag_value(&tokens, i, "path-role")? {
            path_role = Some(parse_role(&value)?);
            i = next;
            continue;
        }
        if let Some((value, next)) = octorsvpn::flags::flag_value(&tokens, i, "metrics")? {
            metrics = Some(value);
            i = next;
            continue;
        }
        if let Some((value, next)) = octorsvpn::flags::flag_value(&tokens, i, "log-level")? {
            log_level = Some(value);
            i = next;
            continue;
        }
        if let Some((value, next)) = octorsvpn::flags::flag_value(&tokens, i, "state-dir")? {
            state_dir = Some(value);
            i = next;
            continue;
        }
        if let Some((value, next)) = octorsvpn::flags::flag_value(&tokens, i, "family")? {
            let _ = value;
            i = next;
            continue;
        }
        return Err(format!("unknown argument {:?}", tokens[i]));
    }
    let mode = mode.ok_or_else(|| "--mode is required".to_string())?;
    Ok(PeerOpts {
        mode,
        config,
        listen,
        remote,
        site_id,
        peer_site_id,
        path,
        path_role,
        metrics,
        log_level,
        state_dir,
    })
}

fn parse_mode(value: &str) -> Result<EndpointKind, String> {
    match value {
        "loop" => Ok(EndpointKind::Loop),
        "sink" => Ok(EndpointKind::Sink),
        "generator" => Ok(EndpointKind::Generator),
        other => Err(format!("unknown mode {other:?}")),
    }
}

fn parse_role(value: &str) -> Result<PathRole, String> {
    match value {
        "server" => Ok(PathRole::Server),
        "client" => Ok(PathRole::Client),
        other => Err(format!("unknown path role {other:?}")),
    }
}

fn parse_site_id(value: &str) -> Result<u32, String> {
    let id: u32 = value
        .parse()
        .map_err(|_| format!("site id {value:?} is not a u32"))?;
    if id == 0 {
        return Err("site id 0 is reserved".to_string());
    }
    Ok(id)
}

fn run(opts: PeerOpts) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("tokio runtime: {err}"))?;
    runtime.block_on(run_async(opts))
}

async fn run_async(opts: PeerOpts) -> Result<(), String> {
    let catalog = Catalog::load_pinned()?;
    let registry = Arc::new(Registry::from_pinned_catalog()?);
    register_process(&registry, VERSION, COMMIT, SystemTime::now())?;
    let mut builder = LoggerBuilder::new(catalog, VERSION).metrics(Arc::clone(&registry));
    if let Some(level) = &opts.log_level {
        builder = builder.level(Level::from_str(level)?);
    }
    let logger = builder.build()?;
    let clock: Arc<dyn octorsvpn_core::Clock> = Arc::new(SystemClock::new());

    if opts.listen.is_some() || opts.remote.is_some() {
        return run_path(opts, registry, clock, &logger).await;
    }

    let mut opened = if let Some(path) = opts.config {
        let config = load_path(&path).map_err(|err| err.to_string())?;
        open_config_endpoints(&config, Arc::clone(&clock), &registry)?
            .into_iter()
            .filter(|item| item.kind == opts.mode)
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    if opened.is_empty() {
        let endpoint: Box<dyn octorsvpn_endpoint::Endpoint> = match opts.mode {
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
                .extra("type", opts.mode.as_str()),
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

async fn run_path(
    opts: PeerOpts,
    registry: Arc<Registry>,
    clock: Arc<dyn octorsvpn_core::Clock>,
    logger: &octorsvpn_log::Logger,
) -> Result<(), String> {
    let site_id = opts
        .site_id
        .ok_or_else(|| "path mode requires --site-id".to_string())?;
    let peer_site_id = opts
        .peer_site_id
        .ok_or_else(|| "path mode requires --peer-site-id".to_string())?;
    if site_id == peer_site_id {
        return Err("peer site id must differ from local site id".to_string());
    }
    let role = opts.path_role.unwrap_or(if opts.listen.is_some() {
        PathRole::Server
    } else {
        PathRole::Client
    });
    if role == PathRole::Server {
        let listen = opts
            .listen
            .as_deref()
            .ok_or_else(|| "server path requires --listen".to_string())?;
        ListenAddr::parse("listen", listen).map_err(|err| err.to_string())?;
    } else {
        let remote = opts
            .remote
            .as_deref()
            .ok_or_else(|| "client path requires --remote".to_string())?;
        ListenAddr::parse("remote", remote).map_err(|err| err.to_string())?;
    }
    let state_dir = match &opts.state_dir {
        Some(dir) => std::path::PathBuf::from(dir),
        None => std::path::PathBuf::from(
            octorsvpn_config::resolve_state_dir(None).map_err(|err| err.to_string())?,
        ),
    };
    std::fs::create_dir_all(&state_dir).map_err(|err| format!("peer state dir: {err}"))?;
    let metrics_path = opts.metrics.clone();
    let endpoint_name = match opts.mode {
        EndpointKind::Loop => "loop0",
        EndpointKind::Sink => "sink0",
        EndpointKind::Generator => "gen0",
        _ => "ep0",
    };
    let mut path_json = format!(
        r#"{{"name":"{}","role":"{}","underlay":"udp""#,
        opts.path,
        role.as_str()
    );
    if let Some(listen) = &opts.listen {
        path_json.push_str(&format!(r#","listen":"{listen}""#));
    }
    if let Some(remote) = &opts.remote {
        path_json.push_str(&format!(r#","remote":"{remote}""#));
    }
    path_json.push('}');
    let text = format!(
        r#"{{
  "site_id": {site_id},
  "state_dir": "{}",
  "sites": [{{
    "name": "peer",
    "id": {peer_site_id},
    "paths": [{path_json}],
    "endpoints": [{{"name":"{endpoint_name}","type":"{}"}}]
  }}]
}}"#,
        state_dir.display(),
        opts.mode.as_str()
    );
    let config = load_str(&text).map_err(|err| err.to_string())?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|err| format!("SIGINT: {err}"))?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|err| format!("SIGTERM: {err}"))?;
    let mut usr1 = signal(SignalKind::user_defined1()).map_err(|err| format!("SIGUSR1: {err}"))?;
    logger.emit_catalog(
        Level::Notice,
        "OVPN-N9001",
        Fields::new()
            .endpoint(endpoint_name)
            .extra("type", opts.mode.as_str()),
    )?;
    let mut runtime = Runtime::open(
        &config,
        Arc::clone(&registry),
        clock,
        VERSION,
        Some(state_dir.to_string_lossy().into_owned()),
    )?;
    runtime.start_clients()?;
    mark_ready();
    write_peer_metrics(&registry, metrics_path.as_deref())?;

    let mut tick = tokio::time::interval(std::time::Duration::from_millis(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = usr1.recv() => {
                write_peer_metrics(&registry, metrics_path.as_deref())?;
            }
            _ = tick.tick() => {
                runtime.tick()?;
            }
            _ = interrupt.recv() => break,
            _ = terminate.recv() => break,
        }
    }
    runtime.shutdown()?;
    write_peer_metrics(&registry, metrics_path.as_deref())?;
    if opts.state_dir.is_none() && !octorsvpn_config::system_level() {
        let _ = std::fs::remove_dir_all(&state_dir);
    }
    Ok(())
}

fn write_peer_metrics(registry: &Registry, path: Option<&str>) -> Result<(), String> {
    let Some(path) = path else {
        return Ok(());
    };
    octorsvpn::runtime::write_metrics_file(registry, VERSION, path)
}

async fn wait_for_stop() -> Result<(), String> {
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|err| format!("SIGINT: {err}"))?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|err| format!("SIGTERM: {err}"))?;
    mark_ready();
    tokio::select! {
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
    }
    Ok(())
}

fn mark_ready() {
    eprintln!("octorsvpn-peer ready");
}
