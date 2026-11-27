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
//! - password login (Argon2id) that always requires a second factor
//!   ([`auth`]); OIDC is planned in [`auth::oidc`].
//!
//! Storage is reached through traits (`SessionStore`, `UserDirectory`,
//! `HistoryLog`, `OverviewStats`, `CertificateCatalog`, `RuleBook`,
//! `ApprovalQueue`, `SessionArchive`) implemented by `sinete-db`;
//! [`Services::in_memory`] provides empty in-memory versions and
//! [`demo::services`] the illustrative data of the screen designs.
//!
//! Screens follow `docs/design/screens/` in the "Tinta e lacre" palette
//! (`assets/brand/README.md`), with Geist and Geist Mono self-hosted. All UI
//! copy (Portuguese) lives in one module, ready for translation.
//!
//! To look at the screens with the demo data, run
//! `cargo run -p sinete-console --example demo` (see `examples/demo.rs`).

mod app;
pub mod approvals;
pub mod assets;
pub mod auth;
pub mod certificates;
pub mod demo;
pub mod history;
mod html;
pub mod overview;
mod pages;
pub mod replay;
mod routes;
pub mod rules;
pub mod security;
pub mod session;
pub mod store;
mod text;

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use serde::Deserialize;
use tokio::net::TcpListener;

pub use app::{AppState, Services, router};
pub use html::{CSRF_FIELD, HTMX_CONFIG};
pub use routes::{LOGIN_FAILED, SECOND_FACTOR_FAILED, TOO_MANY_ATTEMPTS};

use crate::session::SessionPolicy;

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
    /// Origin browsers use to reach the console (`https://host[:port]`),
    /// behind the TLS-terminating proxy. State-changing requests must carry
    /// this exact `Origin`.
    pub public_origin: String,
    /// Seconds without a request after which a session expires.
    pub session_idle_timeout_secs: u64,
    /// Seconds after sign-in after which a session expires regardless of
    /// activity.
    pub session_absolute_timeout_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        let policy = SessionPolicy::default();
        Self {
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, DEFAULT_PORT)),
            public_origin: format!("https://localhost:{DEFAULT_PORT}"),
            session_idle_timeout_secs: policy.idle_timeout.as_secs(),
            session_absolute_timeout_secs: policy.absolute_timeout.as_secs(),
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
    /// Binding or serving failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Runs the process until `shutdown` resolves.
///
/// Uses [`Services::in_memory`] until `sinete-db` provides the Postgres
/// backends: nobody can sign in yet.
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
    }
}
