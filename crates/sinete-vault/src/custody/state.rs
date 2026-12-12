//! The state the custody routes share.

use std::sync::{Arc, OnceLock};

use axum::http::HeaderValue;
use sqlx::PgPool;
use tokio::sync::Semaphore;

use sinete_keys::a1::LocalA1Vault;

use super::login_http::LoginSlot;
use crate::login::device_ca::DeviceCa;
use crate::login::discovery::Discovery;

/// What the Vault tells agents and gives them (`[vault.agent]`, plan 0005).
pub(super) struct AgentState {
    /// Signs the device certificate of a redeemed pairing.
    pub(super) ca: DeviceCa,
    /// The document served at `/.well-known/sinete`.
    pub(super) discovery: Discovery,
}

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
    /// The registration bound by this replica, shared with the gRPC signer.
    pub(super) registration: Arc<OnceLock<[u8; 32]>>,
    /// Permits for the browser login routes, half the pool: see
    /// [`super::browser_permits`].
    pub(super) login_permits: Arc<Semaphore>,
    /// Permits for the console's approval endpoint, separate from the browser
    /// routes': see [`super::approval_permits`].
    pub(super) approval_permits: Arc<Semaphore>,
    /// The agent settings, when the operator configured `[vault.agent]`. Without
    /// them discovery answers `404` and pairing cannot be redeemed.
    pub(super) agent: Option<AgentState>,
}
