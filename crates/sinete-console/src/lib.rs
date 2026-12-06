//! The Sinete console: admin API and screens (Maud, axum, sqlx, HTMX), background tasks and the OTLP exporter. It never holds keys.
//!
//! The UI is server-rendered with Maud and enhanced with a vendored htmx;
//! there is no frontend build. Security properties:
//!
//! - strict CSP without `'unsafe-inline'`/`'unsafe-eval'`, HSTS and the
//!   other headers in [`security`], on every response;
//! - server-side sessions ([`session`]) in a `__Host-` cookie, with idle and
//!   absolute timeouts and id rotation on every privilege change;
//! - a synchronizer CSRF token per session plus `Origin`/`Sec-Fetch-Site`
//!   checks on every state-changing request;
//! - OIDC single sign-on with MFA attested by the identity provider ([`auth`]);
//! - every sign-in, failed sign-in, history search, content read, proposal
//!   and approval is linked into the ledger in the same transaction as the
//!   action (fail closed);
//! - sensitive changes need a quorum of administrators' passkey assertions
//!   over the change ([`approvals`], [`changes`]), which the vault verifies
//!   again when the console calls `ApplySignedChange` ([`vault`]).
//!
//! Storage is reached through traits (`SessionStore`, `UserDirectory`,
//! `PasskeyStore`, `SecondFactor`, `LoginRateLimiter`, `HistoryLog`,
//! `OverviewStats`, `CertificateCatalog`, `RuleBook`, `ApprovalQueue`,
//! `SessionArchive`). [`postgres`] implements them on `sinete-db`;
//! [`Services::in_memory`] provides empty in-memory versions and
//! [`demo::services`] the illustrative data of the screen designs.
//!
//! [`ConsoleServer::serve`] runs the production process.
//!
//! Screens follow `docs/design/screens/` in the "Tinta e lacre" palette
//! (`assets/brand/README.md`), with Geist and Geist Mono self-hosted. All UI
//! copy (Portuguese) lives in one module, ready for translation.
//!

mod actions;
mod app;
pub mod approvals;
pub mod assets;
mod audit;
pub mod auth;
pub mod certificates;
pub mod changes;
pub mod demo;
pub use sinete_custody_console::release_catalog as downloads;
pub mod history;
mod html;
pub mod http_client;
mod login;
pub mod overview;
mod pages;
pub mod postgres;
pub mod replay;
mod routes;
pub mod rules;
pub mod security;
mod server;
pub mod session;
pub mod store;
mod text;
pub use sinete_custody_console::vault;

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use tokio::net::TcpListener;

pub use app::{AppState, Services, router};
pub use html::{CSRF_FIELD, HTMX_CONFIG};
pub use server::{ConsoleDeps, ConsoleServer};

use crate::auth::oidc::OidcConfig;
use crate::session::SessionPolicy;

/// Default port of the `console` process.
pub const DEFAULT_PORT: u16 = 7403;

/// Default address of the vault's gRPC endpoint.
pub const DEFAULT_VAULT_ENDPOINT: &str = "https://127.0.0.1:7401";

/// Configuration of the `console` process, read from the `[console]` table of
/// `sinete.toml`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Address to listen on. Loopback by default: exposing the process is an
    /// explicit decision.
    pub listen: SocketAddr,
    /// Origin browsers use to reach the console (`https://host[:port]`),
    /// behind the TLS-terminating proxy. State-changing requests must carry
    /// this exact `Origin`, and passkeys are bound to it.
    pub public_origin: String,
    /// Seconds without a request after which a session expires.
    pub session_idle_timeout_secs: u64,
    /// Seconds after sign-in after which a session expires regardless of
    /// activity.
    pub session_absolute_timeout_secs: u64,
    /// File holding the Postgres URL of the `sinete_console` role (kept out
    /// of the configuration file because it carries a password).
    pub database_url_file: Option<PathBuf>,
    /// CA certificate (PEM) that signed the database's server certificate.
    /// TLS with full verification is always on unless
    /// `database_tls_disabled_for_local_dev` is set.
    pub database_ca_file: Option<PathBuf>,
    /// Turns database TLS off. Only for a local development database.
    pub database_tls_disabled_for_local_dev: bool,
    /// Database pool size.
    pub database_max_connections: u32,
    /// `WebAuthn` relying party id. Default: the host of `public_origin`.
    /// Must be that host or a registrable suffix of it.
    pub rp_id: Option<String>,
    /// Name authenticators show for the relying party.
    pub rp_name: String,
    /// OIDC single sign-on, required by the production console.
    pub oidc: Option<OidcConfig>,
    /// Absolute path to the read-only GitHub Releases cache. By default its
    /// location comes from the `SINETE_RELEASE_CACHE_DIR` environment variable.
    pub release_cache_dir: Option<PathBuf>,
    /// The vault's gRPC endpoint. The binary builds the mTLS channel to it
    /// and passes it in [`ConsoleDeps`].
    pub vault_endpoint: String,
    /// Administrators' approvals a change needs (besides the proposer).
    pub approval_quorum: u8,
    /// Approvals a request to open recorded content needs.
    pub content_access_quorum: u8,
    /// How long an approved content access stays valid, in seconds.
    pub content_access_secs: u64,
    /// Largest `.pfx` accepted by the certificate import, in bytes.
    pub max_pfx_bytes: usize,
    /// Failed logins per account allowed in each rate-limit window.
    pub login_max_failures: u32,
    /// Length of the rate-limit window, in seconds.
    pub login_window_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        let policy = SessionPolicy::default();
        Self {
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_PORT)),
            public_origin: format!("https://localhost:{DEFAULT_PORT}"),
            session_idle_timeout_secs: policy.idle_timeout.as_secs(),
            session_absolute_timeout_secs: policy.absolute_timeout.as_secs(),
            database_url_file: None,
            database_ca_file: None,
            database_tls_disabled_for_local_dev: false,
            database_max_connections: 10,
            rp_id: None,
            rp_name: "Sinete".to_owned(),
            oidc: None,
            release_cache_dir: None,
            vault_endpoint: DEFAULT_VAULT_ENDPOINT.to_owned(),
            approval_quorum: 2,
            content_access_quorum: 1,
            content_access_secs: 3600,
            max_pfx_bytes: 64 * 1024,
            login_max_failures: 5,
            login_window_secs: 15 * 60,
        }
    }
}

impl Config {
    /// Session lifetimes from this configuration.
    #[must_use]
    pub fn session_policy(&self) -> SessionPolicy {
        SessionPolicy {
            idle_timeout: Duration::from_secs(self.session_idle_timeout_secs),
            absolute_timeout: Duration::from_secs(self.session_absolute_timeout_secs),
            ..SessionPolicy::default()
        }
    }
}

/// Errors that stop the console from starting or running.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `public_origin` is not a bare `https://host[:port]` origin.
    #[error("console.public_origin must be a bare https://host[:port] origin")]
    PublicOrigin,
    /// A setting is out of range or inconsistent.
    #[error("invalid console configuration: {0}")]
    Config(&'static str),
    /// An embedded asset (htmx, fonts) does not match its pinned hash.
    #[error(transparent)]
    Integrity(#[from] assets::IntegrityError),
    /// The random number generator failed.
    #[error(transparent)]
    Random(#[from] store::RandomError),
    /// Password hashing failed.
    #[error(transparent)]
    Password(#[from] auth::password::PasswordError),
    /// A storage backend failed while seeding or starting.
    #[error(transparent)]
    Store(#[from] store::StoreError),
    /// The database could not be reached or migrated.
    #[error(transparent)]
    Db(#[from] sinete_db::Error),
    /// OIDC is misconfigured.
    #[error(transparent)]
    Oidc(#[from] auth::oidc::OidcError),
    /// The outbound HTTPS client could not be built.
    #[error(transparent)]
    Http(#[from] http_client::HttpError),
    /// Binding, serving or reading a file failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Runs the process with empty in-memory backends until `shutdown`
/// resolves: nobody can sign in. Production uses [`ConsoleServer::serve`].
///
/// # Errors
///
/// Fails if the embedded assets are corrupt, the configuration is invalid,
/// the listen address cannot be bound or the server stops with an I/O error.
pub async fn run(
    config: Config,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Error> {
    assets::verify_integrity()?;
    let state = AppState::new(&config, Services::in_memory())?;
    let listener = TcpListener::bind(config.listen).await?;
    tracing::info!(process = "console", listen = %listener.local_addr()?, "listening");
    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listens_on_loopback_by_default() {
        assert!(Config::default().listen.ip().is_loopback());
    }

    #[test]
    fn default_config_is_valid() {
        let config = Config::default();
        assert_eq!(config.session_policy(), SessionPolicy::default());
        assert!(config.public_origin.starts_with("https://"));
        assert!(!config.database_tls_disabled_for_local_dev);
        assert!(config.oidc.is_none());
        assert!(config.approval_quorum >= 2);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let bad: Result<Config, _> = serde_json::from_str(r#"{"listen_all": true}"#);
        assert!(bad.is_err());
        let bad: Result<Config, _> =
            serde_json::from_str(r#"{"oidc": {"issuer": "https://i", "client_id": "c", "x": 1}}"#);
        assert!(bad.is_err());
        let ok: Config = serde_json::from_str(
            r#"{"oidc": {"issuer": "https://idp.example", "client_id": "sinete"}}"#,
        )
        .unwrap();
        let oidc = ok.oidc.unwrap();
        assert!(!oidc.jit_provisioning, "JIT is off by default");
        assert_eq!(oidc.algorithms, ["RS256", "ES256"]);
    }
}
