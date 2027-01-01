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
  octorsvpncfg init [--site-id ID] [--out FILE]
  octorsvpncfg validate --config FILE
  octorsvpncfg fmt --config FILE
  octorsvpncfg cert --cert FILE --key FILE [--host HOST]...
  octorsvpncfg help

Commands:
  init       Write a minimal pretty-printed config. `--site-id` must be
             a non-zero u32. If omitted, a random non-zero id is written.
             Without --out, the document goes to stdout.
  validate   Load and validate --config FILE
  fmt        Pretty-print --config FILE to stdout
  cert       Write a self-signed certificate and key
  help       Print this help
"
}

fn main() -> ExitCode {
    let (args, warnings) = normalize(env::args().skip(1));
    for warning in warnings {
        eprintln!("{warning}");
    }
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
        "init" => cmd_init(args),
        "validate" => match required_config(args, "validate") {
            Ok(path) => cmd_validate(&path),
            Err(err) => {
                eprintln!("usage error: {err}");
                ExitCode::from(2)
            }
        },
        "fmt" => match required_config(args, "fmt") {
            Ok(path) => cmd_fmt(&path),
            Err(err) => {
                eprintln!("usage error: {err}");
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

fn normalize(args: impl IntoIterator<Item = String>) -> (Vec<String>, Vec<String>) {
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    for arg in args {
        if let Some(rest) = arg.strip_prefix('-')
            && !rest.starts_with('-')
            && rest != "h"
            && !rest.is_empty()
        {
            let name = rest.split('=').next().unwrap_or(rest);
            if name.len() > 1 {
                warnings.push(format!("deprecated single-dash flag {arg}; use --{name}"));
                out.push(format!("-{arg}"));
                continue;
            }
        }
        out.push(arg);
    }
    (out, warnings)
}

fn flag_value(
    tokens: &[String],
    index: usize,
    name: &str,
) -> Result<Option<(String, usize)>, String> {
    let token = &tokens[index];
    let flag = format!("--{name}");
    if token == &flag {
        let value = tokens
            .get(index + 1)
            .ok_or_else(|| format!("{flag} requires a value"))?;
        return Ok(Some((value.clone(), index + 2)));
    }
    let prefix = format!("{flag}=");
    if let Some(value) = token.strip_prefix(&prefix) {
        if value.is_empty() {
            return Err(format!("{flag} requires a value"));
        }
        return Ok(Some((value.to_string(), index + 1)));
    }
    Ok(None)
}

fn required_config(args: impl Iterator<Item = String>, command: &str) -> Result<String, String> {
    let tokens: Vec<String> = args.collect();
    let mut config = None;
    let mut i = 0;
    while i < tokens.len() {
        if let Some((value, next)) = flag_value(&tokens, i, "config")? {
            config = Some(value);
            i = next;
            continue;
        }
        return Err(format!("{command} requires --config FILE"));
    }
    config.ok_or_else(|| format!("{command} requires --config FILE"))
}

fn cmd_init(args: impl Iterator<Item = String>) -> ExitCode {
    let tokens: Vec<String> = args.collect();
    let mut site_id = None;
    let mut path = None;
    let mut i = 0;
    while i < tokens.len() {
        match flag_value(&tokens, i, "site-id") {
            Ok(Some((value, next))) => {
                match parse_site_id_arg(&value) {
                    Ok(id) => site_id = Some(id),
                    Err(err) => {
                        eprintln!("usage error: {err}");
                        return ExitCode::from(2);
                    }
                }
                i = next;
                continue;
            }
            Ok(None) => {}
            Err(err) => {
                eprintln!("usage error: {err}");
                return ExitCode::from(2);
            }
        }
        match flag_value(&tokens, i, "out") {
            Ok(Some((value, next))) => {
                path = Some(value);
                i = next;
                continue;
            }
            Ok(None) => {}
            Err(err) => {
                eprintln!("usage error: {err}");
                return ExitCode::from(2);
            }
        }
        eprintln!("usage error: unexpected init argument {:?}", tokens[i]);
        return ExitCode::from(2);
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
            other if other.starts_with("--cert=") => {
                cert = Some(other["--cert=".len()..].to_string());
            }
            other if other.starts_with("--key=") => {
                key = Some(other["--key=".len()..].to_string());
            }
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
