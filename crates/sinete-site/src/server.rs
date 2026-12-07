use std::future::Future;
use std::io;
use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use sqlx::PgPool;
use tokio::net::TcpListener;

use crate::{AuthError, Config, auth, http, tls};

/// Health routes for the process when no console UI is configured.
pub fn router() -> Router {
    http::hardened(
        Router::new()
            .route("/livez", get(|| async { StatusCode::OK }))
            .route("/readyz", get(|| async { StatusCode::OK })),
        false,
    )
}

/// Builds the admin UI with an existing database pool.
///
/// # Errors
///
/// Returns an error if the public origin is missing or invalid, or the custody
/// gateway configuration is missing or invalid.
pub fn authenticated_router(config: &Config, pool: PgPool) -> Result<Router, AuthError> {
    http::router(pool, auth::Origin::from_config(config)?, config, None)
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
    run_with_approvals(config, pool, None, shutdown).await
}

/// Serves Custody with an authenticated Vault client for rule publication.
///
/// # Errors
///
/// Fails when rule approval is partially configured, the origin or the custody gateway is invalid or a listener fails.
pub async fn run_with_approvals(
    config: Config,
    pool: PgPool,
    vault: Option<Arc<dyn crate::vault::VaultClient>>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    if config.usage_approval_quorum.is_some() != vault.is_some()
        || config.approval_vault_endpoint.is_some() != vault.is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "configure the approval quorum and private Vault channel together",
        ));
    }
    let origin = auth::Origin::from_config(&config).map_err(io::Error::other)?;
    let app = http::router(pool, origin, &config, vault)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    validate_auth_transport(&config)?;
    serve(config, app, shutdown).await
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
    if config.origin.is_some() || config.custody_gateway.is_some() {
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

    use crate::TlsConfig;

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
        assert!(validate_auth_transport(&config).is_err());
    }
}
