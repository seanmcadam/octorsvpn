// SPDX-License-Identifier: GPL-2.0-only

//! CLI: `run`, `check-config`, `check-privileges`, `version`, `help`.

use std::env;
use std::process::ExitCode;

use crate::daemon;
use crate::version::{IMPLEMENTATION_ID, VERSION};

fn usage() -> String {
    format!(
        "\
{IMPLEMENTATION_ID} — multipath VPN daemon

Usage:
  octorsvpn run
  octorsvpn check-config [PATH]
  octorsvpn check-privileges
  octorsvpn version
  octorsvpn help

Commands:
  run                Start the daemon in the foreground
  check-config       Validate a config file (stub until M2)
  check-privileges   Check Linux capabilities (stub until M3)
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
        "run" => match daemon::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("OVPN-E1001 startup failed reason={err} version={VERSION}");
                ExitCode::from(1)
            }
        },
        "check-config" => {
            let _path = args.next();
            eprintln!(
                "OVPN-E2001 invalid config reason=\"check-config is a stub until M2\" version={VERSION}"
            );
            ExitCode::from(2)
        }
        "check-privileges" => {
            eprintln!(
                "OVPN-E6002 startup aborted reason=\"check-privileges is a stub until M3\" version={VERSION}"
            );
            ExitCode::from(2)
        }
        other => {
            eprintln!("unknown command {other:?}");
            eprint!("{}", usage());
            ExitCode::from(2)
        }
    }
}
