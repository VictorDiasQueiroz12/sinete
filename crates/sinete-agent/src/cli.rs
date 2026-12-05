//! `sinete-agent portal`: the device flow in a terminal.
//!
//! A front end for [`sinete_agent::portal`]: it prints the engine's events
//! to standard error, opens the pairing page in the default browser unless
//! asked not to, and requires a terminal in browser mode because that is
//! where the proxy password is shown.

use std::{
    fmt,
    io::{self, IsTerminal, Write},
    path::Path,
};

use secrecy::ExposeSecret;
use sinete_agent::portal::{self, Portal, PortalEvent, open_default_browser};
use tokio::sync::mpsc;

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error(transparent)]
    Portal(#[from] portal::Error),
    #[error("start browser mode in an interactive terminal for the local proxy prompt")]
    BrowserTerminal,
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
    if manual_pairing || open_default_browser(pairing.code().verification_uri()).is_err() {
        terminal(format_args!(
            "Open the address above in the browser that holds your company session."
        ))?;
    }
    let session = pairing.complete(&events).await?;
    show_pending(&mut received)?;
    if let Some(executable) = browser {
        if !io::stderr().is_terminal() {
            return Err(Error::BrowserTerminal);
        }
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
