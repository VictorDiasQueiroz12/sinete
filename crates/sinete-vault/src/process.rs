//! Running the configured vault servers.

use std::future::Future;
use std::io;
use std::net::SocketAddr;

use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::{Config, CustodyConfig, custody, health, server, session};

/// Runs the configured vault servers until `shutdown` resolves.
///
/// Enabling gRPC requires the production database, mTLS and sealed KEK
/// settings. The isolated custody listener may run by itself or alongside
/// gRPC, using distinct listener addresses. An unconfigured process exposes
/// just its HTTP health endpoints.
///
/// # Errors
/// Fails on invalid settings, unavailable services and listener I/O errors.
pub async fn run(
    mut config: Config,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    config.validate().map_err(io::Error::other)?;
    let grpc_is_configured = config.grpc_is_configured();
    let mut custody = config.custody.take();
    if let Some(custody) = &mut custody {
        custody.installation = config.installation.clone();
        // Moved, not copied: the combined server validates `config` again
        // without `custody`, and a leftover `agent` would then be refused.
        custody.agent = config.agent.take();
    }
    if config.custody_rpc_only && custody.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "custody_rpc_only requires vault.custody",
        ));
    }
    match (grpc_is_configured, custody) {
        (true, Some(custody)) => {
            let address = custody.listen.unwrap_or(config.listen);
            run_combined(config, address, custody, shutdown).await
        }
        (true, None) => run_grpc(config, None, shutdown).await,
        (false, Some(custody)) => {
            let address = custody.listen.unwrap_or(config.listen);
            custody::serve(address, custody, shutdown).await
        }
        (false, None) => {
            let listener = TcpListener::bind(config.listen).await?;
            tracing::info!(process = "vault", listen = %listener.local_addr()?, "listening");
            axum::serve(listener, health::router())
                .with_graceful_shutdown(shutdown)
                .await
        }
    }
}

async fn run_grpc(
    config: Config,
    custody_signer: Option<custody::agent::CustodySigner>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let deps = server::ProductionDeps::production(&config, session::UnavailableSessions)
        .await
        .map_err(io::Error::other)?;
    server::VaultServer::bind(config)
        .await
        .map_err(io::Error::other)?
        .run_with_custody(deps, custody_signer, shutdown)
        .await
        .map_err(io::Error::other)
}

async fn run_combined(
    config: Config,
    address: SocketAddr,
    custody: CustodyConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let storage = custody::Storage::open(&custody).await?;
    let signer = custody::agent::CustodySigner::new(&storage, &custody)?;
    let (stop, stopping) = watch::channel(false);
    let mut grpc = Box::pin(run_grpc(
        config,
        Some(signer),
        wait_for_stop(stopping.clone()),
    ));
    let mut intake = Box::pin(custody::serve_with_storage(
        address,
        custody,
        storage,
        wait_for_stop(stopping),
    ));
    tokio::select! {
        result = &mut grpc => {
            stop.send_replace(true);
            result.and(intake.await)
        }
        result = &mut intake => {
            stop.send_replace(true);
            result.and(grpc.await)
        }
        () = shutdown => {
            stop.send_replace(true);
            let (grpc, intake) = tokio::join!(grpc, intake);
            grpc.and(intake)
        }
    }
}

async fn wait_for_stop(mut stopping: watch::Receiver<bool>) {
    let _ = stopping.wait_for(|stop| *stop).await;
}
