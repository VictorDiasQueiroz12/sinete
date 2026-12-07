//! The local demonstration service.

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) async fn demo() -> Result<(), sinete_agent::ipc::IpcError> {
    use sinete_agent::service::{self, Service};

    #[cfg(target_os = "linux")]
    let (dir, verifier) = {
        use sinete_agent::ipc::paths;
        use sinete_agent::ipc::peer::LinuxPeerVerifier;

        let (dir, session_uid) = paths::prepare_socket_dir(&paths::runtime_dir()?)?;
        (dir, LinuxPeerVerifier::new(session_uid))
    };
    #[cfg(target_os = "macos")]
    let (dir, verifier, _instance_guard) = {
        use sinete_agent::ipc::peer::MacOsDemoPeerVerifier;
        use sinete_agent::ipc::{IpcError, paths};

        let (dir, session_uid) =
            paths::prepare_macos_demo_socket_dir(&paths::macos_demo_runtime_dir()?)?;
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
    let (handler, events) = service::fake_handler();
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
pub(crate) async fn demo() -> Result<(), sinete_agent::ipc::IpcError> {
    Err(sinete_agent::ipc::IpcError::Io(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "the agent service runs on Linux, with an explicit demo on macOS",
    )))
}
