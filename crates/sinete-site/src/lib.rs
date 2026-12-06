//! The Sinete console serves the admin UI and downloads.
//!
//! The console holds no login code. Sign-in, sessions, passkey registration,
//! device pairing and user disabling are served by the Vault; the console
//! renders pages from what the Vault answers.

mod approval_keys;
pub mod approvals;
mod auth;
mod custody_gateway;
mod device_pair;
mod downloads;
mod history;
mod http;
mod inventory;
mod policy_admin;
pub mod primitives;
pub mod release_catalog;
mod review;
mod session_source;
mod store;
mod tls;
mod ui;
mod usage;
pub mod user_id;
pub mod vault;
pub mod webauthn;

pub use auth::AuthError;
pub use custody_gateway::CustodyGatewayConfig;
pub use tls::TlsConfig;

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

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
    /// The installation's public origin, such as `https://console.example.com`.
    /// Not read from the `[console]` table: the `sinete` binary copies the
    /// top-level `public_origin` here. The hostname is the `WebAuthn` relying
    /// party ID. Without native TLS, an HTTPS origin requires a reverse proxy
    /// on the same host and a loopback listener.
    #[serde(skip)]
    pub origin: Option<String>,
    /// Allow `http://localhost:<listen.port>` with a loopback listener for
    /// development. Not read from the `[console]` table: the binary copies
    /// `unsafe.console_http_loopback` here.
    #[serde(skip)]
    pub allow_insecure_loopback: bool,
    /// Server identity for native HTTPS, loaded at startup.
    pub tls: Option<TlsConfig>,
    /// The private Vault client: the A1 deletion, session, devices and approval
    /// endpoints. The Vault serves the A1 upload page and the sign-in routes on
    /// the console's own origin, behind the gateway. Required to serve the
    /// console UI.
    pub custody_gateway: Option<Box<CustodyGatewayConfig>>,
    /// Absolute path of an existing directory with a populated desktop-client
    /// release catalog. Without it the downloads page lists no release.
    pub release_cache_dir: Option<std::path::PathBuf>,
    /// Required Workspace approvals when submitting an A1 usage proposal, 1 to
    /// 10. Set to the Vault's quorum (`vault.approvals.required`) to enable
    /// submission in Custody.
    pub usage_approval_quorum: Option<u8>,
    /// Private mTLS Vault origin for applying signed certificate-use proposals.
    pub approval_vault_endpoint: Option<String>,
    /// Country or operator-maintained catalog of applications shown in use rules.
    pub application_pack: Option<std::path::PathBuf>,
    /// Pack applications the console offers in use rules, normally the same
    /// list the Edge and the Vault use. Defaults to every confirmed or active
    /// application in the pack. Every id must be in the pack, and none may repeat.
    pub application_ids: Option<Vec<String>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_PORT)),
            origin: None,
            allow_insecure_loopback: false,
            tls: None,
            custody_gateway: None,
            release_cache_dir: None,
            usage_approval_quorum: None,
            approval_vault_endpoint: None,
            application_pack: None,
            application_ids: None,
        }
    }
}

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
    if config.origin.is_some() || config.allow_insecure_loopback || config.custody_gateway.is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "console authentication requires a Postgres pool",
        ));
    }
    serve(config, router(), shutdown).await
}

/// Checks `console.application_ids` against the pack the console loads:
/// each id must be in the pack and none may repeat.
pub(crate) fn validate_application_ids(config: &Config) -> Result<(), AuthError> {
    let Some(ids) = config.application_ids.as_deref() else {
        return Ok(());
    };
    let all = usage::applications(config.application_pack.as_deref(), None)?;
    let mut seen = std::collections::HashSet::new();
    if ids
        .iter()
        .all(|id| seen.insert(id.as_str()) && usage::application_name(&all, id).is_some())
    {
        Ok(())
    } else {
        Err(AuthError::ApplicationIds)
    }
}

/// Checks that `console.release_cache_dir`, when set, is an absolute path to an
/// existing directory.
pub(crate) fn validate_release_cache_dir(config: &Config) -> Result<(), AuthError> {
    match &config.release_cache_dir {
        Some(path) if !path.is_absolute() || !path.is_dir() => Err(AuthError::ReleaseCacheDir),
        _ => Ok(()),
    }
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
    fn the_removed_keys_and_a_missing_session_url_fail_at_parse_time() {
        let valid = "listen = \"127.0.0.1:7403\"";
        assert!(toml::from_str::<Config>(valid).is_ok());
        for removed in [
            "sso_only = true",
            "sso_only = false",
            "session_source = \"vault\"",
            "session_source = \"database\"",
            "origin = \"https://console.example.test\"",
            "allow_insecure_loopback = true",
            "vault_origin = \"https://vault.example.test\"",
        ] {
            let error = toml::from_str::<Config>(&format!("{valid}\n{removed}"))
                .unwrap_err()
                .to_string();
            let key = removed.split(' ').next().unwrap();
            assert!(
                error.contains("unknown field") && error.contains(key),
                "{error}"
            );
        }
        let gateway = "[custody_gateway]\ndelete_url = \"https://vault.example.test/a1/delete\"\nca_path = \"ca.pem\"\ncert_path = \"cert.pem\"\nkey_path = \"key.pem\"";
        let error = toml::from_str::<Config>(&format!("{valid}\n{gateway}"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("session_url"), "{error}");
        assert!(
            toml::from_str::<Config>(&format!(
                "{valid}\n{gateway}\nsession_url = \"https://vault.example.test/internal/login/v1/session\""
            ))
            .is_ok()
        );
    }

    #[test]
    fn listens_on_loopback_by_default() {
        assert!(Config::default().listen.ip().is_loopback());
    }

    #[test]
    fn the_release_cache_directory_must_be_absolute_and_exist() {
        let mut config = Config::default();
        assert!(validate_release_cache_dir(&config).is_ok());
        let existing = std::env::temp_dir();
        config.release_cache_dir = Some(existing.clone());
        assert!(validate_release_cache_dir(&config).is_ok());
        for bad in [
            std::path::PathBuf::from("relative/releases"),
            existing.join(format!("sinete-missing-{}", uuid::Uuid::now_v7())),
        ] {
            config.release_cache_dir = Some(bad);
            let error = validate_release_cache_dir(&config).unwrap_err();
            assert_eq!(
                error.to_string(),
                "console.release_cache_dir must be an absolute path to an existing directory"
            );
        }
        // A file is not a directory.
        let file = existing.join(format!("sinete-file-{}", uuid::Uuid::now_v7()));
        std::fs::write(&file, b"x").unwrap();
        config.release_cache_dir = Some(file.clone());
        assert!(validate_release_cache_dir(&config).is_err());
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn application_ids_must_be_a_subset_of_the_pack_without_repeats() {
        // The shipped pack is the default when no `application_pack` is set.
        let mut config = Config::default();
        assert!(validate_application_ids(&config).is_ok());
        let first = "br/ecac".to_owned();
        config.application_ids = Some(vec![first.clone()]);
        assert!(validate_application_ids(&config).is_ok());
        for bad in [
            vec![first.clone(), first],
            vec!["br/not-in-the-pack".to_owned()],
        ] {
            config.application_ids = Some(bad);
            let error = validate_application_ids(&config).unwrap_err();
            assert_eq!(
                error.to_string(),
                "console.application_ids must name each application of console.application_pack once"
            );
        }
    }

    #[test]
    fn the_approval_quorum_must_be_between_one_and_ten() {
        assert_eq!(
            AuthError::ApprovalQuorum.to_string(),
            "console.usage_approval_quorum must be between 1 and 10"
        );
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
