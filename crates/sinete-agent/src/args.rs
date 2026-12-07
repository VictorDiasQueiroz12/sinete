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
    /// Pair this device and connect to a portal of a Sinete. A lab and CI
    /// command: people use the app.
    Portal {
        /// The address of the Sinete, such as `sinete.company.com`.
        #[arg(long = "sinete", value_name = "ADDRESS", hide = true)]
        sinete: String,
        /// The folder that holds one folder per Sinete (the device key, the
        /// device certificate and the stored settings). Defaults to the
        /// per-user data folder.
        #[arg(long, value_name = "DIR", hide = true)]
        data_dir: Option<PathBuf>,
        /// A PEM file with the only CA trusted for the Sinete's HTTPS, for a
        /// lab whose certificates no public CA signed.
        #[arg(long, value_name = "PEM", hide = true)]
        extra_ca: Option<PathBuf>,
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
