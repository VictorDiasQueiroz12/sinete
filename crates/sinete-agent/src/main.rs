//! `sinete-agent`: the per-user agent service.
//!
//! Today this is a skeleton: it listens on the local socket and answers the
//! app with fixed data.

use std::process::ExitCode;

fn main() -> ExitCode {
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
    match runtime.block_on(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "agent service stopped");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
async fn run() -> Result<(), sinete_agent::ipc::IpcError> {
    use sinete_agent::ipc::paths::{prepare_socket_dir, runtime_dir};
    use sinete_agent::ipc::peer::LinuxPeerVerifier;
    use sinete_agent::service::{Service, fake_handler};

    let (dir, session_uid) = prepare_socket_dir(&runtime_dir()?)?;
    let (handler, events) = fake_handler();
    let service = Service::bind(&dir, LinuxPeerVerifier::new(session_uid), handler, events)?;
    tracing::info!(socket = %service.socket_path().display(), "agent service listening");
    service
        .serve(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unused_async)] // same signature as the Linux `run`
async fn run() -> Result<(), sinete_agent::ipc::IpcError> {
    // macOS and Windows peer verification are stubs that refuse every
    // peer, so there is nothing useful to serve yet.
    Err(sinete_agent::ipc::IpcError::Io(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "the agent service only runs on Linux for now",
    )))
}
