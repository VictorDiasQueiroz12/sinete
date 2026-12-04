//! The Sinete console serves the admin API and UI and runs background tasks.
//!
//! Console authentication uses OIDC single sign-on.

mod auth;
mod custody_gateway;
mod downloads;
mod history;
mod http;
mod inventory;
mod oidc;
mod oidc_routes;
mod review;
mod store;
mod tls;
mod ui;
mod usage;

pub use auth::AuthError;
pub use custody_gateway::CustodyGatewayConfig;
pub use tls::TlsConfig;

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use axum::{Router, http::StatusCode, routing::get};
use serde::Deserialize;
use sqlx::PgPool;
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
    /// Stable public origin such as `https://console.example.com`. The hostname
    /// is the `WebAuthn` relying party ID. Without native TLS, an HTTPS origin
    /// requires a reverse proxy on the same host and a loopback listener.
    pub origin: Option<String>,
    /// Allow `http://localhost:<listen.port>` with a loopback listener for development.
    pub allow_insecure_loopback: bool,
    /// Server identity for native HTTPS, loaded at startup.
    pub tls: Option<TlsConfig>,
    /// Must be enabled to serve the console UI. Defaults to true.
    /// Retained so an older configuration that opts out of SSO fails explicitly.
    pub sso_only: bool,
    /// Public HTTPS origin for A1 uploads. With a custody gateway, defaults to the console origin.
    pub vault_origin: Option<String>,
    /// Enables a shared public origin and configures the private A1 deletion client.
    pub custody_gateway: Option<Box<CustodyGatewayConfig>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_PORT)),
            origin: None,
            allow_insecure_loopback: false,
            tls: None,
            sso_only: true,
            vault_origin: None,
            custody_gateway: None,
        }
    }
}

/// Health routes for the process when no console UI is configured.
pub fn router() -> Router {
    Router::new()
        .route("/livez", get(|| async { StatusCode::OK }))
        .route("/readyz", get(|| async { StatusCode::OK }))
}

/// Builds the OIDC authentication and admin UI with an existing database pool.
///
/// # Errors
///
/// Returns an error if SSO is disabled or if the public origin or OIDC provider
/// is missing or invalid, or the custody gateway configuration is invalid.
pub fn authenticated_router(config: &Config, pool: PgPool) -> Result<Router, AuthError> {
    if !config.sso_only {
        return Err(AuthError::LocalAuthDisabled);
    }
    http::router(pool, auth::Origin::from_config(config)?, config)
}

/// Runs the process with an existing pool for the migrated Postgres database.
///
/// # Errors
///
/// Fails on invalid authentication or TLS configuration, or a listener I/O error.
pub async fn run_with_pool(
    config: Config,
    pool: PgPool,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let app = authenticated_router(&config, pool.clone())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    validate_auth_transport(&config)?;
    let cleanup = async {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(error) = store::prune_expired(&pool).await {
                tracing::warn!(error = %error, "unable to prune expired console authentication state");
            }
        }
    };
    tokio::select! {
        result = serve(config, app, shutdown) => result,
        _ = cleanup => Ok(()),
    }
}

/// Runs the health endpoints until `shutdown` resolves.
///
/// # Errors
///
/// Fails on a listener I/O error, invalid TLS identity, or when authentication requires a pool.
pub async fn run(
    config: Config,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    if config.origin.is_some()
        || config.allow_insecure_loopback
        || config.vault_origin.is_some()
        || config.custody_gateway.is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "console authentication requires a Postgres pool",
        ));
    }
    serve(config, router(), shutdown).await
}

fn validate_auth_transport(config: &Config) -> io::Result<()> {
    if config.tls.is_some() {
        if !config
            .origin
            .as_deref()
            .is_some_and(|origin| origin.starts_with("https://"))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "native console TLS requires an HTTPS origin",
            ));
        }
    } else if !config.listen.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "console authentication without native TLS requires a loopback listener",
        ));
    }
    Ok(())
}

async fn serve(
    config: Config,
    app: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    if let Some(identity) = config.tls {
        return tls::serve(config.listen, identity, app, shutdown).await;
    }
    let listener = TcpListener::bind(config.listen).await?;
    tracing::info!(process = "console", listen = %listener.local_addr()?, "listening");
    axum::serve(listener, app)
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

    #[test]
    fn authenticated_transport_requires_loopback_for_proxy_or_https_for_tls() {
        let mut config = Config {
            origin: Some("https://console.example.test".to_owned()),
            ..Config::default()
        };
        assert!(validate_auth_transport(&config).is_ok());
        config.listen = "0.0.0.0:7403".parse().unwrap();
        assert!(validate_auth_transport(&config).is_err());
        config.tls = Some(TlsConfig {
            cert_path: "cert.pem".into(),
            key_path: "key.pem".into(),
        });
        assert!(validate_auth_transport(&config).is_ok());
        config.listen = Config::default().listen;
        config.origin = Some("http://localhost:7403".to_owned());
        config.allow_insecure_loopback = true;
        assert!(validate_auth_transport(&config).is_err());
        config.tls = None;
        assert!(validate_auth_transport(&config).is_ok());
    }
}
