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

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn run() -> Result<(), sinete_agent::ipc::IpcError> {
    use sinete_agent::service::{Service, fake_handler};

    #[cfg(target_os = "linux")]
    let (dir, verifier) = {
        use sinete_agent::ipc::paths::{prepare_socket_dir, runtime_dir};
        use sinete_agent::ipc::peer::LinuxPeerVerifier;

        let (dir, session_uid) = prepare_socket_dir(&runtime_dir()?)?;
        (dir, LinuxPeerVerifier::new(session_uid))
    };
    #[cfg(target_os = "macos")]
    let (dir, verifier, _instance_guard) = {
        use sinete_agent::ipc::IpcError;
        use sinete_agent::ipc::paths::{macos_demo_runtime_dir, prepare_macos_demo_socket_dir};
        use sinete_agent::ipc::peer::MacOsDemoPeerVerifier;

        let mut args = std::env::args_os().skip(1);
        if args.next().as_deref() != Some(std::ffi::OsStr::new("--demo")) || args.next().is_some() {
            return Err(IpcError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "macOS currently requires exactly one argument: --demo",
            )));
        }
        let (dir, session_uid) = prepare_macos_demo_socket_dir(&macos_demo_runtime_dir()?)?;
        // Keep the directory lock until the listener drops and removes its socket.
        let instance_guard = std::fs::File::open(&dir)?;
        match instance_guard.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(IpcError::Io(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    "the macOS demo agent is already running in this directory",
                )));
            }
            Err(std::fs::TryLockError::Error(error)) => return Err(IpcError::Io(error)),
        }
        (dir, MacOsDemoPeerVerifier::new(session_uid), instance_guard)
    };
    let (handler, events) = fake_handler();
    let service = Service::bind(&dir, verifier, handler, events)?;
    tracing::info!(socket = %service.socket_path().display(), "agent service listening");
    service
        .serve(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[allow(clippy::unused_async)] // same signature as the Unix `run`
async fn run() -> Result<(), sinete_agent::ipc::IpcError> {
    Err(sinete_agent::ipc::IpcError::Io(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "the agent service runs on Linux, with an explicit demo on macOS",
    )))
}
