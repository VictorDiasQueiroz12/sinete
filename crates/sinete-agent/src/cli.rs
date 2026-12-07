//! `sinete-agent portal`: the device flow in a terminal.
//!
//! A front end for [`sinete_agent::portal`]: it prints the engine's events
//! to standard error, opens the pairing page in the default browser unless
//! asked not to. Browser mode needs no terminal: nobody types the proxy
//! password, the engine answers it.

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
}

/// Runs the agent: the Windows browser launcher when asked, else the CLI.
pub(crate) fn run() -> ExitCode {
    // The Windows browser launcher: not a command of the CLI (see
    // `sinete_agent::portal::run_browser_launcher`).
    let mut raw = std::env::args_os().skip(1);
    if raw
        .next()
        .is_some_and(|first| first == sinete_agent::portal::LAUNCHER_FLAG)
    {
        return sinete_agent::portal::run_browser_launcher(raw.collect());
    }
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
                config,
                browser,
                manual_pairing,
                output,
            }) => portal(
                &config,
                browser.as_deref(),
                output.as_deref(),
                manual_pairing,
            )
            .await
            .map_err(|error| error.to_string()),
            None if cli.demo || cfg!(target_os = "linux") => {
                demo::demo().await.map_err(|error| error.to_string())
            }
            None => Err(String::from("select `portal --config <file>` or `--demo`")),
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

/// Pairs the device, then sends one GET or runs the isolated browser.
pub(crate) async fn portal(
    config: &Path,
    browser: Option<&Path>,
    output: Option<&Path>,
    manual_pairing: bool,
) -> Result<(), Error> {
    let portal = Portal::load(config)?;
    let (events, mut received) = mpsc::unbounded_channel();
    let pairing = portal.start_pairing(&events).await?;
    show_pending(&mut received)?;
    if manual_pairing || portal::open_default_browser(pairing.code().verification_uri()).is_err() {
        terminal(format_args!(
            "Open the address above in the browser that holds your company session."
        ))?;
    }
    let session = pairing.complete(&events).await?;
    show_pending(&mut received)?;
    if let Some(executable) = browser {
        let browse = portal.browse(&session, executable, &events, async {
            tokio::signal::ctrl_c()
                .await
                .map_err(|_| portal::Error::Browser)
        });
        tokio::pin!(browse);
        loop {
            tokio::select! {
                biased;
                Some(event) = received.recv() => show(&event)?,
                result = &mut browse => {
                    show_pending(&mut received)?;
                    return result.map_err(Error::from);
                }
            }
        }
    }
    let result = portal.get(&session, output, &events).await;
    show_pending(&mut received)?;
    let status = result?;
    terminal(format_args!(
        "Portal responded with HTTP {}.",
        status.as_u16()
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
            "Device {}\nCompare this code in Sinete: {}\n{}",
            code.device_id(),
            code.user_code(),
            code.verification_uri()
        )),
        PortalEvent::AssuranceRequired { confirmation_uri } => terminal(format_args!(
            "Confirm your identity with SSO at {confirmation_uri}, then retry the portal."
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
