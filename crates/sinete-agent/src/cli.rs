//! `sinete-agent pair`: the pairing in a terminal.
//!
//! A front end for [`sinete_agent::portal`], for labs and CI: it takes the
//! Sinete's address (and, hidden, the data folder and an extra CA), prints
//! the engine's events to standard error and opens the pairing page in the
//! default browser unless asked not to. It ends once the Sinete issued the
//! device session.

use std::fmt;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use sinete_agent::portal::{self, Portal, PortalEvent};
use tokio::sync::mpsc;

use crate::args::{Cli, Command};
use crate::demo;

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error(transparent)]
    Portal(#[from] portal::Error),
    #[error("no data folder: pass --data-dir")]
    DataDir,
}

/// Runs the agent.
pub(crate) fn run() -> ExitCode {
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
            Some(command) => dispatch(command).await.map_err(|error| error.to_string()),
            None if cli.demo || cfg!(target_os = "linux") => {
                demo::demo().await.map_err(|error| error.to_string())
            }
            None => Err(String::from("select `pair --sinete <address>` or `--demo`")),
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

/// Runs the command line's subcommand.
async fn dispatch(command: Command) -> Result<(), Error> {
    match command {
        Command::Pair {
            sinete,
            data_dir,
            extra_ca,
            manual_pairing,
        } => {
            let target = Target {
                sinete: &sinete,
                data_dir: data_dir.as_deref(),
                extra_ca: extra_ca.as_deref(),
            };
            pair(&target, manual_pairing).await
        }
    }
}

/// Which Sinete to talk to and where its state lives.
pub(crate) struct Target<'a> {
    pub(crate) sinete: &'a str,
    pub(crate) data_dir: Option<&'a Path>,
    pub(crate) extra_ca: Option<&'a Path>,
}

/// Pairs the device and reports the session the Sinete issued.
pub(crate) async fn pair(target: &Target<'_>, manual_pairing: bool) -> Result<(), Error> {
    let data_dir = match target.data_dir {
        Some(dir) => dir.to_path_buf(),
        None => portal::default_data_dir().ok_or(Error::DataDir)?,
    };
    let portal = Portal::open(target.sinete, &data_dir, target.extra_ca)?;
    let (events, mut received) = mpsc::unbounded_channel();
    let pairing = portal.start_pairing(&events).await?;
    show_pending(&mut received)?;
    if manual_pairing || portal::open_default_browser(pairing.code().verification_uri()).is_err() {
        terminal(format_args!(
            "Open the address above in the browser that holds your company session."
        ))?;
    }
    let session = pairing.complete(&events).await;
    show_pending(&mut received)?;
    let session = session?;
    terminal(format_args!(
        "Session opened for computer {}; it ends in {} s.",
        session.device_id(),
        session.expires_in().as_secs()
    ))
}

fn show_pending(received: &mut mpsc::UnboundedReceiver<PortalEvent>) -> Result<(), Error> {
    while let Ok(event) = received.try_recv() {
        show(&event)?;
    }
    Ok(())
}

fn show(event: &PortalEvent) -> Result<(), Error> {
    match event {
        PortalEvent::PairingCode(code) => terminal(format_args!(
            "Computer {}\nCompare this code in Sinete: {}\n{}",
            code.device_name(),
            code.user_code(),
            code.verification_uri()
        )),
        PortalEvent::DeviceNotReleased => terminal(format_args!(
            "Waiting for an administrator to release this computer."
        )),
        PortalEvent::SecurityChanged => terminal(format_args!(
            "This Sinete changed its security settings. Pair this computer again."
        )),
        PortalEvent::SessionInvalid => terminal(format_args!(
            "Sinete no longer accepts this device session. Pair this device again."
        )),
        _ => Ok(()),
    }
}

fn terminal(args: fmt::Arguments<'_>) -> Result<(), Error> {
    let mut terminal = io::stderr().lock();
    writeln!(terminal, "{args}").map_err(|_| portal::Error::Output)?;
    terminal.flush().map_err(|_| portal::Error::Output)?;
    Ok(())
}
