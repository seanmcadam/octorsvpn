// SPDX-License-Identifier: GPL-2.0-only

//! CLI: `run`, `check-config`, `check-privileges`, `version`, `help`.

use std::env;
use std::process::ExitCode;

use octorsvpn_config::{Config, init_document, load_path, load_str};
use octorsvpn_metrics::{Registry, record_load, record_validation_error};
use octorsvpn_priv::{
    CODE_ABORTED, CODE_MISSING, CODE_PRECREATED_DEGRADED, LinuxCaps, current_exe_fix, run_preflight,
};

use crate::daemon;
use crate::version::{IMPLEMENTATION_ID, VERSION};

fn usage() -> String {
    format!(
        "\
{IMPLEMENTATION_ID} — multipath VPN daemon

Usage:
  octorsvpn run [--metrics FILE] [PATH]
  octorsvpn check-config PATH
  octorsvpn check-privileges [PATH]
  octorsvpn version
  octorsvpn help

Commands:
  run                Start the daemon in the foreground
                     --metrics FILE writes the JSON snapshot to FILE
  check-config       Load and validate a config file
  check-privileges   Check Linux capabilities required by config
  version            Print the embedded software version
  help               Print this help
"
    )
}

pub fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        eprint!("{}", usage());
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "help" | "-h" | "--help" => {
            print!("{}", usage());
            ExitCode::SUCCESS
        }
        "version" | "-V" | "--version" => {
            println!("{VERSION}");
            ExitCode::SUCCESS
        }
        "run" => match parse_run(args) {
            Ok((path, metrics)) => match daemon::run(path, metrics) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("OVPN-E1001 startup failed reason={err} version={VERSION}");
                    ExitCode::from(1)
                }
            },
            Err(err) => {
                eprintln!("OVPN-E1001 startup failed reason={err} version={VERSION}");
                ExitCode::from(2)
            }
        },
        "check-config" => {
            let Some(path) = args.next() else {
                eprintln!(
                    "OVPN-E2001 invalid config reason=\"check-config requires PATH\" version={VERSION}"
                );
                return ExitCode::from(2);
            };
            match load_and_record(&path) {
                Ok(_) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("{err} version={VERSION}");
                    ExitCode::from(1)
                }
            }
        }
        "check-privileges" => check_privileges(args.next(), args.next()),
        other => {
            eprintln!("unknown command {other:?}");
            eprint!("{}", usage());
            ExitCode::from(2)
        }
    }
}

fn parse_run(
    args: impl Iterator<Item = String>,
) -> Result<(Option<String>, Option<String>), String> {
    let mut path = None;
    let mut metrics = None;
    let mut tokens: Vec<String> = args.collect();
    let mut i = 0;
    while i < tokens.len() {
        match tokens[i].as_str() {
            "--metrics" => {
                let value = tokens
                    .get(i + 1)
                    .ok_or_else(|| "--metrics requires FILE".to_string())?;
                metrics = Some(value.clone());
                i += 2;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown run argument {other:?}"));
            }
            other => {
                if path.is_some() {
                    return Err("run takes at most one PATH".to_string());
                }
                path = Some(other.to_string());
                i += 1;
            }
        }
    }
    let _ = &mut tokens;
    Ok((path, metrics))
}

fn check_privileges(path: Option<String>, extra: Option<String>) -> ExitCode {
    if extra.is_some() {
        eprintln!(
            "{CODE_ABORTED} startup aborted reason=\"check-privileges takes at most one PATH\" version={VERSION}"
        );
        return ExitCode::from(2);
    }
    let config = match load_optional_config(path.as_deref()) {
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

fn load_optional_config(path: Option<&str>) -> Result<Config, String> {
    match path {
        Some(path) => load_and_record(path),
        None => {
            let text = init_document().map_err(|err| err.to_string())?;
            load_str(&text).map_err(|err| err.to_string())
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
