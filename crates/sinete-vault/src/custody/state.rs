//! The state the custody routes share.

use std::sync::Arc;

use axum::http::HeaderValue;
use sqlx::PgPool;
use tokio::sync::Semaphore;

use sinete_keys::a1::LocalA1Vault;

use super::login_http::LoginSlot;

pub(super) struct Custody {
    pub(super) db: PgPool,
    pub(super) vault: Arc<LocalA1Vault>,
    /// The installation's public origin, as the `Origin` header value every
    /// browser write must carry.
    pub(super) origin: HeaderValue,
    pub(super) agent_mode: bool,
    pub(super) in_flight: Arc<Semaphore>,
    /// Login, when the operator configured an OIDC policy file. Empty until the
    /// client is built and its registration is the active one.
    pub(super) login: Option<Arc<LoginSlot>>,
    /// Permits for the browser login routes, half the pool: see
    /// [`super::browser_permits`].
    pub(super) login_permits: Arc<Semaphore>,
    /// Permits for the console's approval endpoint, separate from the browser
    /// routes': see [`super::approval_permits`].
    pub(super) approval_permits: Arc<Semaphore>,
}
