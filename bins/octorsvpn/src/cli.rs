// SPDX-License-Identifier: GPL-2.0-only

//! CLI: `run`, `check-config`, `check-privileges`, `version`, `help`.

use std::env;
use std::process::ExitCode;

use octorsvpn_config::{Config, load_path};
use octorsvpn_metrics::{Registry, record_load, record_validation_error};
use octorsvpn_priv::{
    CODE_ABORTED, CODE_MISSING, CODE_PRECREATED_DEGRADED, LinuxCaps, current_exe_fix, run_preflight,
};

use crate::daemon;
use crate::flags::{self, DEFAULT_CONFIG};
use crate::version::{COMMIT, IMPLEMENTATION_ID, PROTOCOL_PIN_TAG, VERSION};

fn usage() -> String {
    format!(
        "\
{IMPLEMENTATION_ID} — multipath VPN daemon

Usage:
  octorsvpn run [--config FILE] [--metrics FILE] [--log-level LEVEL] [--foreground]
  octorsvpn check-config [--config FILE]
  octorsvpn check-privileges [--config FILE]
  octorsvpn version [--json]
  octorsvpn help

Commands:
  run                Start the daemon in the foreground
                     --config FILE overrides {DEFAULT_CONFIG}
                     --metrics FILE writes the JSON snapshot to FILE
                     --log-level LEVEL overrides log.level
  check-config       Load and validate a config file
  check-privileges   Check Linux capabilities required by config
  version            Print the software version, or --json for the version record
  help               Print this help
"
    )
}

pub fn main() -> ExitCode {
    let raw: Vec<String> = env::args().skip(1).collect();
    let (args, warnings) = flags::normalize(raw);
    flags::warn(&warnings);
    let mut args = args.into_iter();
    let Some(cmd) = args.next() else {
        eprint!("{}", usage());
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "help" | "-h" | "--help" => {
            print!("{}", usage());
            ExitCode::SUCCESS
        }
        "version" | "-V" | "--version" => version_cmd(args),
        "run" => match parse_run(args) {
            Ok(opts) => match daemon::run(Some(opts.config), opts.metrics, opts.log_level) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("OVPN-E1001 startup failed reason={err} version={VERSION}");
                    ExitCode::from(1)
                }
            },
            Err(err) => {
                eprintln!("usage error: {err}");
                ExitCode::from(2)
            }
        },
        "check-config" => match parse_config_only(args, "check-config") {
            Ok(path) => match load_and_record(&path) {
                Ok(_) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("{err} version={VERSION}");
                    ExitCode::from(1)
                }
            },
            Err(err) => {
                eprintln!("usage error: {err}");
                ExitCode::from(2)
            }
        },
        "check-privileges" => match parse_config_only(args, "check-privileges") {
            Ok(path) => check_privileges(&path),
            Err(err) => {
                eprintln!("{CODE_ABORTED} startup aborted reason=\"{err}\" version={VERSION}");
                ExitCode::from(2)
            }
        },
        other => {
            eprintln!("unknown command {other:?}");
            eprint!("{}", usage());
            ExitCode::from(2)
        }
    }
}

fn version_cmd(args: impl Iterator<Item = String>) -> ExitCode {
    let tokens: Vec<String> = args.collect();
    let mut json = false;
    let mut i = 0;
    while i < tokens.len() {
        match flags::flag_bool(&tokens[i], "json") {
            Ok(Some(value)) => {
                json = value;
                i += 1;
            }
            Ok(None) => {
                eprintln!("usage error: unexpected version argument {:?}", tokens[i]);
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
            "implementation": IMPLEMENTATION_ID,
            "version": VERSION,
            "protocol": PROTOCOL_PIN_TAG,
            "commit": COMMIT,
        });
        println!("{body}");
    } else {
        println!("{VERSION}");
    }
    ExitCode::SUCCESS
}

struct RunOpts {
    config: String,
    metrics: Option<String>,
    log_level: Option<String>,
}

fn parse_run(args: impl Iterator<Item = String>) -> Result<RunOpts, String> {
    let tokens: Vec<String> = args.collect();
    let mut config = None;
    let mut metrics = None;
    let mut log_level = None;
    let mut i = 0;
    while i < tokens.len() {
        if let Some((value, next)) = flags::flag_value(&tokens, i, "config")? {
            config = Some(value);
            i = next;
            continue;
        }
        if let Some((value, next)) = flags::flag_value(&tokens, i, "metrics")? {
            metrics = Some(value);
            i = next;
            continue;
        }
        if let Some((value, next)) = flags::flag_value(&tokens, i, "log-level")? {
            log_level = Some(value);
            i = next;
            continue;
        }
        if flags::flag_bool(&tokens[i], "foreground")?.is_some() {
            i += 1;
            continue;
        }
        if tokens[i].starts_with('-') {
            return Err(format!("unknown run argument {:?}", tokens[i]));
        }
        return Err("run takes no positional config path; use --config FILE".to_string());
    }
    Ok(RunOpts {
        config: config.unwrap_or_else(|| DEFAULT_CONFIG.to_string()),
        metrics,
        log_level,
    })
}

fn parse_config_only(args: impl Iterator<Item = String>, command: &str) -> Result<String, String> {
    let tokens: Vec<String> = args.collect();
    let mut config = None;
    let mut i = 0;
    while i < tokens.len() {
        if let Some((value, next)) = flags::flag_value(&tokens, i, "config")? {
            config = Some(value);
            i = next;
            continue;
        }
        if tokens[i].starts_with('-') {
            return Err(format!("unknown {command} argument {:?}", tokens[i]));
        }
        return Err(format!(
            "{command} takes no positional config path; use --config FILE"
        ));
    }
    Ok(config.unwrap_or_else(|| DEFAULT_CONFIG.to_string()))
}

fn check_privileges(path: &str) -> ExitCode {
    let config = match load_and_record(path) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("{err} version={VERSION}");
            return ExitCode::from(1);
        }
    };
    match run_preflight(&config, &LinuxCaps) {
        Ok(report) => {
            for endpoint in &report.degraded {
                eprintln!(
                    "{CODE_PRECREATED_DEGRADED} pre-created tun without capabilities endpoint={} version={VERSION}",
                    endpoint.name
                );
            }
            if report.ok {
                return ExitCode::SUCCESS;
            }
            let subject = report
                .first_missing_requirement()
                .map(|item| item.subject.as_str())
                .unwrap_or("-");
            eprintln!(
                "{CODE_MISSING} missing capabilities missing={} endpoint={subject} version={VERSION}",
                report.missing_list()
            );
            let fix = current_exe_fix(report.missing.iter().copied());
            if !fix.is_empty() {
                eprintln!("fix: {fix}");
            }
            ExitCode::from(1)
        }
        Err(err) => {
            eprintln!("{CODE_ABORTED} startup aborted reason=\"{err}\" version={VERSION}");
            ExitCode::from(1)
        }
    }
}

fn load_and_record(path: &str) -> Result<Config, String> {
    let registry = Registry::from_pinned_catalog().ok();
    match load_path(path) {
        Ok(config) => {
            if let Some(registry) = &registry {
                let _ = record_load(registry, true);
            }
            Ok(config)
        }
        Err(err) => {
            if let Some(registry) = &registry {
                let _ = record_load(registry, false);
                let _ = record_validation_error(registry, err.code);
            }
            Err(err.to_string())
        }
    }
}
