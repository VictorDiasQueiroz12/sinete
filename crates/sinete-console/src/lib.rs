//! The Sinete console: admin API and screens (Maud, axum, sqlx, HTMX), background tasks and the OTLP exporter. It never holds keys.
//!
//! Phase 0 skeleton: configuration, health endpoints and graceful shutdown.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};

use axum::{Router, http::StatusCode, routing::get};
use serde::Deserialize;
use tokio::net::TcpListener;

/// Default port of the `console` process.
pub const DEFAULT_PORT: u16 = 7403;

/// Configuration of the `console` process, read from the `[console]` table of
/// `sinete.toml`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Address to listen on. Loopback by default: exposing the process is an
    /// explicit decision.
    pub listen: SocketAddr,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_PORT)),
        }
    }
}

/// HTTP routes of the process.
pub fn router() -> Router {
    Router::new()
        .route("/livez", get(|| async { StatusCode::OK }))
        .route("/readyz", get(|| async { StatusCode::OK }))
}

/// Runs the process until `shutdown` resolves.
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
    tracing::info!(process = "console", listen = %listener.local_addr()?, "listening");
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
