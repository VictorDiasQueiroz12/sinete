//! Command line interface for the Sinete agent.

mod args;
mod cli;
mod demo;

use std::process::ExitCode;

fn main() -> ExitCode {
    cli::run()
}
