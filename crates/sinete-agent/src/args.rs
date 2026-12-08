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
    /// Pair this device with a Sinete and report the session it opened. A
    /// lab and CI command: people use the app.
    Pair {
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
        /// Print pairing instructions without opening the system browser.
        #[arg(long)]
        manual_pairing: bool,
    },
    /// Exercise native certificates without the desktop window.
    #[command(hide = true)]
    NativeLab {
        #[arg(long, value_name = "ADDRESS")]
        sinete: String,
        #[arg(long, value_name = "DIR")]
        data_dir: Option<PathBuf>,
        /// Automatically allow the broker's certificate-use confirmations.
        #[arg(long)]
        allow_uses: bool,
    },
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn native_lab_is_hidden_and_requires_opt_in_to_allow_uses() {
        assert!(
            !Cli::command()
                .render_long_help()
                .to_string()
                .contains("native-lab")
        );
        let args = ["sinete-agent", "native-lab", "--sinete", "sinete.test"];
        let default = Cli::try_parse_from(args).unwrap();
        assert!(matches!(
            default.command,
            Some(Command::NativeLab {
                allow_uses: false,
                ..
            })
        ));
        let allowed = Cli::try_parse_from(args.into_iter().chain(["--allow-uses"])).unwrap();
        assert!(matches!(
            allowed.command,
            Some(Command::NativeLab {
                allow_uses: true,
                ..
            })
        ));
    }
}
