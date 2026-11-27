//! The Sinete edge (Borda): the only process exposed to PCs and portals. TLS
//! proxy, token relay and the signing API. It never holds certificate keys.
//!
//! Modules:
//!
//! - [`config`]: the `[edge]` table of `sinete.toml`.
//! - [`apps`]: portal host to application resolution (exact hosts only).
//! - [`ca`]: the company CA that mints leaf certificates for portal hosts.
//! - [`signer`]: remote signing of TLS client handshakes by the vault.
//! - [`recorder`]: recording of every request before it is forwarded.
//! - [`proxy`]: the `CONNECT` proxy that ties them together.

pub mod apps;
pub mod ca;
pub mod config;
pub mod proxy;
pub mod recorder;
pub mod signer;

use std::future::Future;

use axum::{Router, http::StatusCode, routing::get};
use tokio::net::TcpListener;

pub use config::{Config, DEFAULT_PORT};

/// HTTP routes of the process.
pub fn router() -> Router {
    Router::new()
        .route("/livez", get(|| async { StatusCode::OK }))
        .route("/readyz", get(|| async { StatusCode::OK }))
}

/// Runs the process until `shutdown` resolves.
///
/// Only the health endpoints run here. The proxy needs the vault (remote
/// signer) and the ledger (recorder), which are not wired into the binary
/// yet; if `[edge.proxy]` is configured this fails rather than starting a
/// proxy that cannot sign or record. Use [`run_with_proxy`] to provide them.
///
/// # Errors
///
/// Fails if the proxy is configured, the listen address cannot be bound, or
/// the server stops with an I/O error.
pub async fn run(
    config: Config,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    if config.proxy.is_some() {
        return Err(std::io::Error::other(
            "[edge.proxy] is configured, but the vault signer and the ledger recorder \
             are not wired into this build yet; refusing to start the proxy without them",
        ));
    }
    let listener = TcpListener::bind(config.listen).await?;
    tracing::info!(process = "edge", listen = %listener.local_addr()?, "listening");
    axum::serve(listener, router())
        .with_graceful_shutdown(shutdown)
        .await
}

/// Runs the health endpoints and `proxy` until `shutdown` resolves.
///
/// The proxy listens on `config.proxy.listen`, or the default proxy address
/// if `config.proxy` is absent.
///
/// # Errors
///
/// Fails if an address cannot be bound or a server stops with an I/O error.
pub async fn run_with_proxy(
    config: Config,
    proxy: proxy::Proxy,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let proxy_addr = config.proxy.as_ref().map_or_else(
        || std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, config::DEFAULT_PROXY_PORT)),
        |p| p.listen,
    );
    let health = TcpListener::bind(config.listen).await?;
    let proxy_listener = TcpListener::bind(proxy_addr).await?;
    tracing::info!(
        process = "edge",
        listen = %health.local_addr()?,
        proxy = %proxy_listener.local_addr()?,
        "listening"
    );
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown.await;
        let _ = tx.send(true);
    });
    let stopped = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|stop| *stop).await;
    };
    let health = axum::serve(health, router()).with_graceful_shutdown(stopped(rx.clone()));
    let proxy = proxy.serve(proxy_listener, stopped(rx));
    let (a, b) = tokio::join!(health.into_future(), proxy);
    a.and(b)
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

    #[tokio::test]
    async fn refuses_to_start_a_proxy_without_vault() {
        let config: Config = toml::from_str(
            r#"
            listen = "127.0.0.1:0"
            [proxy]
            ca = { cert = "ca.pem", key = "ca.key" }
            "#,
        )
        .unwrap();
        assert!(run(config, async {}).await.is_err());
    }
}
