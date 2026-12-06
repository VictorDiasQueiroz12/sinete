//! The Sinete vault: the only process that holds keys. It evaluates Cedar
//! policies, signs hashes, applies quorum-approved changes and records its
//! own audit events.
//!
//! - [`service`] implements the `Vault` gRPC service: policy, envelope
//!   decryption, signing, an audit commit before any signature leaves, and
//!   `ApplySignedChange` with `WebAuthn` quorum verification.
//! - [`admin`] implements `VaultAdmin` for operators: unseal, import,
//!   revoke, KEK rotation.
//! - [`policy`] holds the policies and reloads them on `NOTIFY`; the KEK
//!   slot (starts sealed) lives in `sinete_keys::kek`.
//! - [`store`], [`audit`], [`session`] and [`changes`] define what the
//!   services need, with in-memory implementations for tests; [`pg`] has
//!   the Postgres implementations over `sinete-db`.
//! - [`server`] runs everything: gRPC over mTLS ([`server::VaultServer`])
//!   plus `/livez` and `/readyz`. [`client`] connects to it.
//! - The optional custody HTTPS listener isolates local PKCS#12 intake
//!   (`sinete_keys::a1`) and stores encrypted credentials pending release.

pub mod admin;
pub mod audit;
pub mod changes;
pub mod client;
mod config;
mod custody;
// Plan 0003 adds login to the Vault in slices: the store (L1) and the OIDC
// client with its fetch guard (L2) land before any route calls them. Slice L3
// wires them in, narrows the visibility and removes this allowance.
#[allow(
    dead_code,
    unreachable_pub,
    reason = "login code lands before its callers (plan 0003, L3)"
)]
mod login;
pub mod pg;
pub mod policy;
pub mod server;
pub mod service;
pub mod session;
pub mod store;

use std::{future::Future, io, net::SocketAddr};

use axum::{Router, http::StatusCode, routing::get};
pub use config::{
    ApprovalsConfig, Config, ConfigError, DEFAULT_GRPC_PORT, DatabaseConfig, KekConfig, TlsConfig,
};
pub use custody::CustodyConfig;
use tokio::{net::TcpListener, sync::watch};

/// Default port of the `vault` process (health endpoints).
pub const DEFAULT_PORT: u16 = 7401;

/// HTTP routes for the process with no custody or gRPC configured.
/// The full server uses [`server::health_router`], whose `/readyz` reflects
/// the seal state.
pub fn router() -> Router {
    Router::new()
        .route("/livez", get(|| async { StatusCode::OK }))
        .route("/readyz", get(|| async { StatusCode::OK }))
}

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
    let custody = config.custody.take();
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
            axum::serve(listener, router())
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_endpoints_answer_ok() {
        for path in ["/livez", "/readyz"] {
            let res = router()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{path}");
        }
    }

    #[test]
    fn listens_on_loopback_by_default() {
        assert!(Config::default().listen.ip().is_loopback());
    }
}
