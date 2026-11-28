//! The Sinete vault: the only process that holds keys. It evaluates Cedar
//! policies, signs hashes, applies quorum-approved changes and records its
//! own audit events.
//!
//! - [`service`] implements the `Vault` gRPC service: policy, envelope
//!   decryption, signing, an audit commit before any signature leaves, and
//!   `ApplySignedChange` with `WebAuthn` quorum verification.
//! - [`admin`] implements `VaultAdmin` for operators: unseal, import,
//!   revoke, KEK rotation.
//! - [`kek`] is the KEK slot, which starts sealed; [`policy`] holds the
//!   policies and reloads them on `NOTIFY`.
//! - [`store`], [`audit`], [`session`] and [`changes`] define what the
//!   services need, with in-memory implementations for tests; [`pg`] has
//!   the Postgres implementations over `sinete-db`.
//! - [`server`] runs everything: gRPC over mTLS ([`server::VaultServer`])
//!   plus `/livez` and `/readyz`. [`client`] connects to it.
//! - [`run`] serves only the health endpoints (kept for the binary until it
//!   switches to [`server::VaultServer::serve`]).

pub mod admin;
pub mod audit;
pub mod changes;
pub mod client;
mod config;
pub mod kek;
pub mod pg;
pub mod policy;
pub mod server;
pub mod service;
pub mod session;
pub mod store;

use std::future::Future;

use axum::{Router, http::StatusCode, routing::get};
pub use config::{
    ApprovalsConfig, Config, ConfigError, DEFAULT_GRPC_PORT, DatabaseConfig, KekConfig, TlsConfig,
};
use tokio::net::TcpListener;

/// Default port of the `vault` process (health endpoints).
pub const DEFAULT_PORT: u16 = 7401;

/// HTTP routes of the health-only process ([`run`]). The full server uses
/// [`server::health_router`], whose `/readyz` reflects the seal state.
pub fn router() -> Router {
    Router::new()
        .route("/livez", get(|| async { StatusCode::OK }))
        .route("/readyz", get(|| async { StatusCode::OK }))
}

/// Serves only the health endpoints until `shutdown` resolves. The real
/// process is [`server::VaultServer::serve`].
///
/// # Errors
///
/// Fails if the listen address cannot be bound or the server stops with an
/// I/O error.
pub async fn run(
    config: Config,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(config.listen).await?;
    tracing::info!(process = "vault", listen = %listener.local_addr()?, "listening");
    axum::serve(listener, router())
        .with_graceful_shutdown(shutdown)
        .await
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
