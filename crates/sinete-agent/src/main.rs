//! Command line interface for the Sinete agent.

mod args;
mod cli;
mod demo;

use std::process::ExitCode;

use args::{Cli, Command};
use clap::Parser;

fn main() -> ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!(%error, "cannot start the async runtime");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        match cli.command {
            Some(Command::Portal {
                sinete,
                data_dir,
                extra_ca,
                browser,
                manual_pairing,
                output,
            }) => cli::portal(
                &cli::Target {
                    sinete: &sinete,
                    data_dir: data_dir.as_deref(),
                    extra_ca: extra_ca.as_deref(),
                },
                browser.as_deref(),
                output.as_deref(),
                manual_pairing,
            )
            .await
            .map_err(|error| error.to_string()),
            None if cli.demo || cfg!(target_os = "linux") => {
                demo::demo().await.map_err(|error| error.to_string())
            }
            None => Err(String::from(
                "select `portal --sinete <address>` or `--demo`",
            )),
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "agent service stopped");
            ExitCode::FAILURE
        }
    }
}
