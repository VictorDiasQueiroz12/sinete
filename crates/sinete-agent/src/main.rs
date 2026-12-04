//! Command line interface for the Sinete agent.

mod portal;

use std::{path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    version,
    about = "Sinete device agent",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    /// Start the local demonstration service.
    #[arg(long, exclusive = true)]
    demo: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Pair this device and connect to a configured HTTPS portal.
    Portal {
        /// Local configuration with the Console, Edge, portal and device identity.
        #[arg(long)]
        config: PathBuf,
        /// Open Chromium with a temporary profile and a scoped loopback proxy.
        #[arg(long, conflicts_with = "output")]
        browser: Option<PathBuf>,
        /// Print pairing instructions without opening the system browser.
        #[arg(long)]
        manual_pairing: bool,
        /// Write the response body to a new file (GET mode).
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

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
                config,
                browser,
                manual_pairing,
                output,
            }) => portal::run(
                &config,
                browser.as_deref(),
                output.as_deref(),
                manual_pairing,
            )
            .await
            .map_err(|error| error.to_string()),
            None if cli.demo || cfg!(target_os = "linux") => {
                demo().await.map_err(|error| error.to_string())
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn demo() -> Result<(), sinete_agent::ipc::IpcError> {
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
async fn demo() -> Result<(), sinete_agent::ipc::IpcError> {
    Err(sinete_agent::ipc::IpcError::Io(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "the agent service runs on Linux, with an explicit demo on macOS",
    )))
}
