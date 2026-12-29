// SPDX-License-Identifier: GPL-2.0-only

//! Standalone loop, sink, or generator peer.

mod cli;

fn main() -> std::process::ExitCode {
    cli::main()
}
