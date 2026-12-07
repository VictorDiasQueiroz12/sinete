//! `sinete-agent portal`: the device flow in a terminal.
//!
//! A front end for [`sinete_agent::portal`], for labs and CI: it takes the
//! Sinete's address (and, hidden, the data folder and an extra CA), prints
//! the engine's events to standard error, opens the pairing page in the
//! default browser unless asked not to, and requires a terminal in browser
//! mode because that is where the proxy password is shown.

use std::fmt;
use std::io::{self, IsTerminal, Write};
use std::path::Path;

use secrecy::ExposeSecret;
use sinete_agent::portal::{self, Portal, PortalEvent};
use tokio::sync::mpsc;

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error(transparent)]
    Portal(#[from] portal::Error),
    #[error("start browser mode in an interactive terminal for the local proxy prompt")]
    BrowserTerminal,
    #[error("no data folder: pass --data-dir")]
    DataDir,
}

/// Runs the command line's subcommand.
pub(crate) async fn run(command: crate::args::Command) -> Result<(), Error> {
    match command {
        crate::args::Command::Portal {
            sinete,
            data_dir,
            extra_ca,
            browser,
            manual_pairing,
            output,
        } => {
            let target = Target {
                sinete: &sinete,
                data_dir: data_dir.as_deref(),
                extra_ca: extra_ca.as_deref(),
            };
            portal(
                &target,
                browser.as_deref(),
                output.as_deref(),
                manual_pairing,
            )
            .await
        }
    }
}

/// Which Sinete to talk to and where its state lives.
pub(crate) struct Target<'a> {
    pub(crate) sinete: &'a str,
    pub(crate) data_dir: Option<&'a Path>,
    pub(crate) extra_ca: Option<&'a Path>,
}

/// Pairs the device, then sends one GET or runs the isolated browser.
pub(crate) async fn portal(
    target: &Target<'_>,
    browser: Option<&Path>,
    output: Option<&Path>,
    manual_pairing: bool,
) -> Result<(), Error> {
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
    let session = pairing.complete(&events).await?;
    show_pending(&mut received)?;
    // One portal opens directly; with several this lab command takes the
    // first (the app asks the person).
    let wait = portal.wait_for_portals(&session, &events);
    tokio::pin!(wait);
    let portals = loop {
        tokio::select! {
            biased;
            Some(event) = received.recv() => show(&event)?,
            result = &mut wait => break result,
        }
    };
    show_pending(&mut received)?;
    let chosen = portals?
        .into_iter()
        .next()
        .ok_or(portal::Error::PairResponse)?;
    if let Some(executable) = browser {
        if !io::stderr().is_terminal() {
            return Err(Error::BrowserTerminal);
        }
        let browse = portal.browse(&session, &chosen, executable, &events, async {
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
    let result = portal.get(&session, &chosen, output, &events).await;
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
            "Computer {}\nCompare this code in Sinete: {}\n{}",
            code.device_name(),
            code.user_code(),
            code.verification_uri()
        )),
        PortalEvent::AssuranceRequired { confirmation_uri } => terminal(format_args!(
            "Confirm your identity with SSO at {confirmation_uri}, then retry the portal."
        )),
        PortalEvent::DeviceNotReleased => terminal(format_args!(
            "Waiting for an administrator to release this computer."
        )),
        PortalEvent::NoPortals => terminal(format_args!(
            "Nothing is available for you on this computer yet. Waiting."
        )),
        PortalEvent::SecurityChanged => terminal(format_args!(
            "This Sinete changed its security settings. Pair this computer again."
        )),
        PortalEvent::SessionInvalid => terminal(format_args!(
            "Sinete no longer accepts this device session. Pair this device again."
        )),
        PortalEvent::ProxyCredentials(credentials) => terminal(format_args!(
            "In the browser proxy prompt use username {} and password {}.",
            credentials.username(),
            credentials.password().expose_secret()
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
