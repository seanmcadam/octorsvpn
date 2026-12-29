// SPDX-License-Identifier: GPL-2.0-only

//! octorsvpn daemon and CLI.

mod cli;
mod daemon;
mod version;

fn main() -> std::process::ExitCode {
    cli::main()
}
