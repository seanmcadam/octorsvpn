// SPDX-License-Identifier: GPL-2.0-only

//! Config tool: `init`, `validate`, `fmt`, `cert`. Depends on `config` only.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use octorsvpn_config::{
    ConfigError, format_json, generate_self_signed, init_document_with_site_id, load_path,
    parse_site_id_arg, random_site_id,
};

fn usage() -> &'static str {
    "\
octorsvpncfg — config init, validate, fmt, cert

Usage:
  octorsvpncfg init [--site-id ID] [PATH]
  octorsvpncfg validate PATH
  octorsvpncfg fmt PATH
  octorsvpncfg cert --cert PATH --key PATH [--host HOST]...
  octorsvpncfg help

Commands:
  init       Write a minimal pretty-printed config. `--site-id` must be
             a non-zero u32. If omitted, a random non-zero id is written.
  validate   Load and validate a config file
  fmt        Pretty-print a config file to stdout
  cert       Write a self-signed certificate and key
  help       Print this help
"
}

fn main() -> ExitCode {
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
        "init" => cmd_init(args),
        "validate" => match args.next() {
            Some(path) => cmd_validate(&path),
            None => {
                eprintln!("OVPN-E2001 invalid config reason=\"validate requires PATH\"");
                ExitCode::from(2)
            }
        },
        "fmt" => match args.next() {
            Some(path) => cmd_fmt(&path),
            None => {
                eprintln!("OVPN-E2001 invalid config reason=\"fmt requires PATH\"");
                ExitCode::from(2)
            }
        },
        "cert" => cmd_cert(args),
        other => {
            eprintln!("unknown command {other:?}");
            eprint!("{}", usage());
            ExitCode::from(2)
        }
    }
}

fn cmd_init(args: impl Iterator<Item = String>) -> ExitCode {
    let mut site_id = None;
    let mut path = None;
    let mut args = args.peekable();
    while let Some(arg) = args.next() {
        if arg == "--site-id" {
            let Some(value) = args.next() else {
                eprintln!("usage error: --site-id requires a value");
                return ExitCode::from(2);
            };
            match parse_site_id_arg(&value) {
                Ok(id) => site_id = Some(id),
                Err(err) => {
                    eprintln!("usage error: {err}");
                    return ExitCode::from(2);
                }
            }
        } else if arg.starts_with('-') {
            eprintln!("usage error: unknown init flag {arg:?}");
            return ExitCode::from(2);
        } else if path.is_some() {
            eprintln!("usage error: init takes at most one PATH");
            return ExitCode::from(2);
        } else {
            path = Some(arg);
        }
    }
    let site_id = match site_id {
        Some(id) => id,
        None => match random_site_id() {
            Ok(id) => id,
            Err(err) => {
                eprintln!("OVPN-E2001 invalid config reason=\"{err}\"");
                return ExitCode::from(1);
            }
        },
    };
    let text = match init_document_with_site_id(site_id) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("usage error: {err}");
            return ExitCode::from(2);
        }
    };
    match path {
        Some(path) => {
            if PathBuf::from(&path).exists() {
                eprintln!("OVPN-E2001 invalid config reason=\"{path} already exists\"");
                return ExitCode::from(1);
            }
            if let Err(err) = fs::write(&path, text) {
                eprintln!("OVPN-E2001 invalid config reason=\"write {path}: {err}\"");
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        None => {
            print!("{text}");
            ExitCode::SUCCESS
        }
    }
}

fn cmd_validate(path: &str) -> ExitCode {
    match load_path(path) {
        Ok(_) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    }
}

fn cmd_fmt(path: &str) -> ExitCode {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("OVPN-E2001 invalid config reason=\"read {path}: {err}\"");
            return ExitCode::from(1);
        }
    };
    match format_json(&text) {
        Ok(formatted) => {
            let mut stdout = io::stdout();
            if stdout.write_all(formatted.as_bytes()).is_err() {
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    }
}

fn cmd_cert(args: impl Iterator<Item = String>) -> ExitCode {
    let mut cert = None;
    let mut key = None;
    let mut hosts = Vec::new();
    let mut args = args.peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--cert" => cert = args.next(),
            "--key" => key = args.next(),
            "--host" => match args.next() {
                Some(host) => hosts.push(host),
                None => {
                    eprintln!("OVPN-E2001 invalid config reason=\"--host requires a value\"");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("OVPN-E2001 invalid config reason=\"unknown cert argument {other:?}\"");
                return ExitCode::from(2);
            }
        }
    }
    let (Some(cert), Some(key)) = (cert, key) else {
        eprintln!("OVPN-E2001 invalid config reason=\"cert requires --cert PATH and --key PATH\"");
        return ExitCode::from(2);
    };
    match generate_self_signed(
        PathBuf::from(&cert).as_path(),
        PathBuf::from(&key).as_path(),
        &hosts,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            print_error(&err);
            ExitCode::from(1)
        }
    }
}

fn print_error(err: &ConfigError) {
    eprintln!("{err}");
}
