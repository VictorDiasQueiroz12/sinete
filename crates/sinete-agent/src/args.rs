//! The command line of the agent binary.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    version,
    about = "Sinete device agent",
    args_conflicts_with_subcommands = true
)]
pub(crate) struct Cli {
    /// Start the local demonstration service.
    #[arg(long, exclusive = true)]
    pub(crate) demo: bool,

    #[command(subcommand)]
    pub(crate) command: Option<Command>,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Pair this device and connect to a configured HTTPS portal.
    Portal {
        /// Local configuration with the Console, Edge, portal and device identity.
        #[arg(long)]
        config: PathBuf,
        /// Open Chromium with a temporary profile and a scoped loopback proxy.
        #[arg(long, conflicts_with = "output")]
        browser: Option<PathBuf>,
        /// Print pairing instructions without opening the system browser.
        #[arg(long)]
        manual_pairing: bool,
        /// Write the response body to a new file (GET mode).
        #[arg(long)]
        output: Option<PathBuf>,
    },
}
