//! Terminal front ends for pairing and the Windows native certificate lab.
//!
//! `pair` is a front end for [`sinete_agent::portal`], for labs and CI: it takes the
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
    #[cfg(not(windows))]
    #[error("native-lab is only available on Windows")]
    NativeLabUnsupported,
    #[cfg(windows)]
    #[error("{0}")]
    NativeLab(String),
}

/// Runs the agent.
pub(crate) fn run() -> ExitCode {
    let cli = Cli::parse();
    let subscriber = tracing_subscriber::fmt();
    if matches!(&cli.command, Some(Command::NativeLab { .. })) {
        subscriber
            .with_writer(io::stderr)
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .init();
    } else {
        subscriber
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .init();
    }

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
        Command::NativeLab {
            sinete,
            data_dir,
            allow_uses,
        } => {
            #[cfg(windows)]
            {
                native_lab::run(&sinete, data_dir, allow_uses).await
            }
            #[cfg(not(windows))]
            {
                let _ = (sinete, data_dir, allow_uses);
                Err(Error::NativeLabUnsupported)
            }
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
        PortalEvent::PairingCode(code) => show_code(
            code.device_name(),
            code.user_code(),
            code.verification_uri(),
        ),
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

fn show_code(name: &str, code: &str, uri: impl fmt::Display) -> Result<(), Error> {
    terminal(format_args!("Computer {name}"))?;
    terminal(format_args!("Compare this code in Sinete: {code}"))?;
    terminal(format_args!("{uri}"))
}

fn terminal(args: fmt::Arguments<'_>) -> Result<(), Error> {
    let mut terminal = io::stderr().lock();
    writeln!(terminal, "{args}").map_err(|_| portal::Error::Output)?;
    terminal.flush().map_err(|_| portal::Error::Output)?;
    Ok(())
}

#[cfg(windows)]
mod native_lab {
    use std::fmt::Write as _;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use sinete_agent::ipc::protocol::{
        ConfirmUseAnswer, Event, NativeState, Request, Response, SessionEndReason,
    };
    use sinete_agent::native::{
        Broker, Gateway, Native, PeerPolicy, WindowsBroker, WindowsInstaller,
    };
    use sinete_agent::service::{Handler, PortalHandler};
    use tokio::sync::broadcast;
    use tokio::time::{self, MissedTickBehavior};

    use super::{Error, Portal, PortalEvent, portal};

    pub(super) async fn run(
        address: &str,
        data_dir: Option<PathBuf>,
        allow_uses: bool,
    ) -> Result<(), Error> {
        let data_dir = data_dir
            .or_else(portal::default_data_dir)
            .ok_or(Error::DataDir)?;
        let portal = Portal::open(address, &data_dir, None)?;
        let (events, mut received) = broadcast::channel(32);
        let engine = Native::new(Arc::new(WindowsInstaller::new()), &data_dir, events.clone());
        // Remove certificates left behind by an interrupted run, as the app does.
        if engine.recover().is_err() {
            tracing::warn!("leftover certificates could not be removed");
        }
        serve_broker(&engine);
        let handler = PortalHandler::with_native(portal, events, engine);
        match handler.handle(Request::StartLogin).await {
            Response::LoginStarted(flow) => {
                super::show_code(
                    &portal::computer_name().await,
                    &flow.user_code,
                    &flow.verification_uri,
                )?;
            }
            Response::Error(error) => return Err(Error::NativeLab(error.message)),
            _ => return Err(Error::NativeLab("unexpected start-login response".into())),
        }

        let mut status = time::interval(Duration::from_secs(10));
        status.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut session_open = false;
        loop {
            tokio::select! {
                event = received.recv() => match event {
                    Ok(Event::LoginCompleted(session)) => {
                        super::terminal(format_args!(
                            "Session opened for computer {}; it ends in {} s.",
                            session.device_id, session.expires_in_secs
                        ))?;
                        status.reset();
                        session_open = true;
                    }
                    Ok(Event::ConfirmUse(confirm)) => {
                        super::terminal(format_args!(
                            "ConfirmUse {:?}: certificate {:?}, caller {:?}",
                            confirm.id, confirm.certificate, confirm.program
                        ))?;
                        let answer = ConfirmUseAnswer { request: confirm.id, allow: allow_uses };
                        let response = handler.handle(Request::ConfirmUse(answer)).await;
                        super::terminal(format_args!(
                            "ConfirmUse {:?}: allow={}, response={response:?}",
                            answer.request, answer.allow
                        ))?;
                    }
                    Ok(Event::SessionEnded { reason }) => {
                        if reason == SessionEndReason::Invalid {
                            super::show(&PortalEvent::SessionInvalid)?;
                        }
                        return Err(Error::NativeLab(format!("Session ended: {reason:?}")));
                    }
                    Ok(Event::NativeChanged(info)) if info.state == NativeState::NotReleased => {
                        super::show(&PortalEvent::DeviceNotReleased)?;
                    }
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(skipped, "agent events skipped");
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        return Err(Error::NativeLab("agent events closed".into()));
                    }
                },
                _ = status.tick(), if session_open => show_status(&handler).await?,
            }
        }
    }

    async fn show_status(handler: &PortalHandler) -> Result<(), Error> {
        match handler.handle(Request::NativeStatus).await {
            Response::Native(info) => {
                let mut line = format!("Native status: {:?}", info.state);
                for cert in info.certificates {
                    write!(line, " {:?} ({:?})", cert.label, cert.id.0)
                        .map_err(|_| portal::Error::Output)?;
                }
                super::terminal(format_args!("{line}"))
            }
            Response::Error(error) => Err(Error::NativeLab(error.message)),
            _ => Err(Error::NativeLab("unexpected native-status response".into())),
        }
    }

    fn serve_broker(engine: &Arc<Native>) {
        let Some(user) = WindowsBroker::session_user() else {
            tracing::warn!("cannot read the user's identifier: the certificate pipe stays closed");
            return;
        };
        let gateway: Arc<dyn Gateway> = engine.clone();
        let broker = Broker::new(gateway, PeerPolicy::windows(user));
        match WindowsBroker::bind(broker) {
            Ok(pipe) => {
                tokio::spawn(async move {
                    if let Err(error) = pipe.serve(std::future::pending()).await {
                        tracing::warn!(%error, "the certificate pipe stopped");
                    }
                });
            }
            Err(error) => tracing::warn!(%error, "cannot open the certificate pipe"),
        }
    }
}
