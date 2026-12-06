//! Where the console reads browser sessions from.
//!
//! Two sources answer the same questions. The database source runs the
//! queries the console has always run, in the caller's transaction where there
//! is one. The Vault source asks the Vault's internal session endpoint
//! (`docs/protocol/internal-session-v1.md`) over the custody gateway's mutual
//! TLS client. Only the SHA-256 of the session cookie crosses that boundary,
//! never the cookie value.
//!
//! # Check-then-write is not atomic with the Vault source (decision D6)
//!
//! With the database source, [`require_admin`] checks the session and the
//! caller writes in one transaction that holds the policy lock and the user and
//! session row locks. With the Vault source the check happens in the Vault's
//! own transaction, which has ended before the caller writes, and the caller's
//! transaction holds none of those locks. The callers that stop holding them
//! are:
//!
//! - `inventory.rs`: the five certificate inventory writes;
//! - `usage.rs`: the two usage draft writes;
//! - `http.rs`: the four administrator handlers (`admin_users`, `admin_invite`,
//!   `admin_disable`, `admin_revoke`);
//! - `policy_admin.rs`: the policy page;
//! - `approval_keys.rs`: approval key enrolment (moves to the Vault later);
//! - `device_pair.rs` and `history.rs` through [`read_session_in_tx`], which
//!   no longer holds the policy lock for the rest of its transaction.
//!
//! The window is the time between the Vault's answer and the caller's commit.
//! What bounds it: the Vault re-checks at the moments that matter
//! (`custody.apply_a1_usage_grant` and `custody.vault_a1_authorize`), so a
//! session revoked inside the window can leave a stale draft, proposal or
//! inventory row, with the actor named in the ledger, and cannot make the Vault
//! apply a change or accept an upload.

use std::time::Duration;

use axum::http::HeaderMap;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Client, Response, StatusCode, Url, header};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    auth::{AuthError, CookieKind, Origin},
    custody_gateway::{APPROVAL_PATH, CustodyGateway, DEVICES_PATH, READY_PATH},
    http::{Console, check_workspace_context, required_cookie},
    store::{self, Session},
    webauthn::{Assertion, b64},
};

/// Total time the site waits for the Vault's answer. There is no retry.
const VAULT_TIMEOUT: Duration = Duration::from_secs(2);
/// Largest answer the site reads from the Vault.
const MAX_ANSWER: usize = 16 * 1024;

/// Which implementation answers session lookups.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SessionSourceKind {
    /// Query the session tables directly. The rollback for `Vault`.
    Database,
    /// Ask the Vault's internal session endpoint.
    #[default]
    Vault,
}

/// The configured session source of a console.
pub(crate) enum SessionSource {
    /// Today's queries against `custody.console_sessions`.
    Database,
    /// The Vault's internal session endpoint.
    Vault(Box<VaultSessions>),
}

impl SessionSource {
    /// Builds the source named by the configuration.
    pub(crate) fn configured(
        kind: SessionSourceKind,
        gateway: Option<&CustodyGateway>,
        origin: &Origin,
    ) -> Result<Self, AuthError> {
        match kind {
            SessionSourceKind::Database => Ok(Self::Database),
            SessionSourceKind::Vault => {
                let (http, session_url) = gateway
                    .and_then(CustodyGateway::session_transport)
                    .ok_or(AuthError::CustodyGateway)?;
                Ok(Self::Vault(Box::new(VaultSessions::new(
                    http,
                    session_url,
                    origin.value.clone(),
                    VAULT_TIMEOUT,
                ))))
            }
        }
    }

    /// Whether the source can serve lookups. The database source has no extra
    /// condition; the Vault source needs `ready` to answer 200.
    pub(crate) async fn ready(&self) -> bool {
        match self {
            Self::Database => true,
            Self::Vault(vault) => vault.ready().await,
        }
    }
}

/// What the Vault is asked about a cookie hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// The semantics of `read_session_in_tx`.
    Session,
    /// The semantics of `require_admin`, without the workspace header check.
    Admin,
}

impl Kind {
    fn wire(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Admin => "admin",
        }
    }
}

/// Whether the person may confirm their identity again to gain a role.
#[derive(Clone, Copy, Debug)]
struct Elevation {
    /// `eligible_role(admin_only = false)`.
    member: bool,
    /// `eligible_role(admin_only = true)`.
    admin: bool,
}

/// A session found by a source.
pub(crate) struct Lookup {
    pub(crate) session: Session,
    /// A local (non-SSO) session, accepted only when SSO-only is off.
    pub(crate) local: bool,
    /// Present when the source already derived eligibility (the Vault source).
    elevation: Option<Elevation>,
}

/// Client of the Vault's internal session endpoint.
pub(crate) struct VaultSessions {
    http: Client,
    session_url: Url,
    ready_url: Url,
    devices_url: Url,
    approval_url: Url,
    origin: String,
    timeout: Duration,
}

/// What the Vault's devices endpoint says the `/devices` page shows.
pub(crate) struct DeviceList {
    /// Device ids with a live agent session.
    pub(crate) devices: Vec<String>,
    /// Device ids with an approved pairing no machine redeemed yet.
    pub(crate) pending: Vec<String>,
}

#[derive(Serialize)]
struct DevicesRequest<'a> {
    proof: &'a str,
    origin: &'a str,
}

// Unknown fields are ignored on purpose: the contract allows adding fields.
#[derive(Deserialize)]
struct DevicesReply {
    status: WireStatus,
    #[serde(default)]
    devices: Vec<String>,
    #[serde(default)]
    pending: Vec<String>,
}

#[derive(Serialize)]
struct WireRequest<'a> {
    proof: &'a str,
    origin: &'a str,
    kind: &'static str,
}

#[derive(Serialize)]
struct WireApproval<'a> {
    proof: &'a str,
    origin: &'a str,
    challenge: &'a str,
    assertion: WireAssertion,
}

#[derive(Serialize)]
struct WireAssertion {
    credential_id: String,
    authenticator_data: String,
    client_data_json: String,
    signature: String,
    user_handle: Option<String>,
}

// Unknown fields are ignored on purpose: the contract allows adding fields.
#[derive(Deserialize)]
struct WireApproved {
    credential_id: String,
    user_id: String,
    sign_count: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum WireStatus {
    Active,
    None,
}

// Unknown fields are ignored on purpose: the contract allows adding fields.
#[derive(Deserialize)]
struct WireReply {
    status: WireStatus,
    session: Option<WireSession>,
    #[serde(default)]
    local: bool,
    #[serde(default)]
    may_elevate: bool,
    #[serde(default)]
    may_elevate_admin: bool,
}

#[derive(Deserialize)]
struct WireSession {
    id: Uuid,
    user_id: Uuid,
    organization_id: Uuid,
    is_admin: bool,
    is_auditor: bool,
    oidc_registration: Option<String>,
    oidc_admin_issued_at: Option<i64>,
    oidc_auditor_issued_at: Option<i64>,
    expires_at: i64,
    oidc_privileged_until: Option<i64>,
    display_name: String,
    organization_name: String,
}

impl WireSession {
    fn into_session(self) -> Result<Session, AuthError> {
        let oidc_registration = self
            .oidc_registration
            .map(|value| URL_SAFE_NO_PAD.decode(value))
            .transpose()
            .map_err(|_| AuthError::Unavailable)?;
        Ok(Session {
            id: self.id,
            user_id: self.user_id,
            organization_id: self.organization_id,
            is_admin: self.is_admin,
            is_auditor: self.is_auditor,
            oidc_registration,
            oidc_admin_issued_at: self.oidc_admin_issued_at,
            oidc_auditor_issued_at: self.oidc_auditor_issued_at,
            expires_at: self.expires_at,
            oidc_privileged_until: self.oidc_privileged_until,
            display_name: self.display_name,
            organization_name: self.organization_name,
        })
    }
}

impl VaultSessions {
    pub(crate) fn new(http: Client, session_url: Url, origin: String, timeout: Duration) -> Self {
        let mut ready_url = session_url.clone();
        ready_url.set_path(READY_PATH);
        let mut devices_url = session_url.clone();
        devices_url.set_path(DEVICES_PATH);
        let mut approval_url = session_url.clone();
        approval_url.set_path(APPROVAL_PATH);
        Self {
            http,
            session_url,
            ready_url,
            devices_url,
            approval_url,
            origin,
            timeout,
        }
    }

    /// Asks the Vault about one cookie hash.
    ///
    /// `Ok(None)` is the Vault's `none` answer. A timeout, a connection or TLS
    /// failure, a 503 or an answer that cannot be read is
    /// [`AuthError::Unavailable`], never a signed-out visitor. A 400 is a bug
    /// of this program and is a server error.
    pub(crate) async fn lookup(
        &self,
        proof: &[u8],
        kind: Kind,
    ) -> Result<Option<Lookup>, AuthError> {
        let proof = URL_SAFE_NO_PAD.encode(proof);
        let body = serde_json::to_vec(&WireRequest {
            proof: &proof,
            origin: &self.origin,
            kind: kind.wire(),
        })
        .map_err(|_| AuthError::Data)?;
        let response = self
            .http
            .post(self.session_url.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .timeout(self.timeout)
            .body(body)
            .send()
            .await
            .map_err(|_| AuthError::Unavailable)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::BAD_REQUEST => return Err(AuthError::Data),
            _ => return Err(AuthError::Unavailable),
        }
        let bytes = read_capped(response).await?;
        let reply: WireReply =
            serde_json::from_slice(&bytes).map_err(|_| AuthError::Unavailable)?;
        match (reply.status, reply.session) {
            (WireStatus::None, _) => Ok(None),
            (WireStatus::Active, Some(session)) => Ok(Some(Lookup {
                session: session.into_session()?,
                local: reply.local,
                elevation: Some(Elevation {
                    member: reply.may_elevate,
                    admin: reply.may_elevate_admin,
                }),
            })),
            (WireStatus::Active, None) => Err(AuthError::Unavailable),
        }
    }

    /// Asks the Vault what the `/devices` page shows for one cookie hash
    /// (contract `internal-devices-v1`).
    ///
    /// `Ok(None)` is the Vault's `none` answer. Failures are as for
    /// [`lookup`](Self::lookup).
    pub(crate) async fn devices(&self, proof: &[u8]) -> Result<Option<DeviceList>, AuthError> {
        let proof = URL_SAFE_NO_PAD.encode(proof);
        let body = serde_json::to_vec(&DevicesRequest {
            proof: &proof,
            origin: &self.origin,
        })
        .map_err(|_| AuthError::Data)?;
        let response = self
            .http
            .post(self.devices_url.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .timeout(self.timeout)
            .body(body)
            .send()
            .await
            .map_err(|_| AuthError::Unavailable)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::BAD_REQUEST => return Err(AuthError::Data),
            _ => return Err(AuthError::Unavailable),
        }
        let bytes = read_capped(response).await?;
        let reply: DevicesReply =
            serde_json::from_slice(&bytes).map_err(|_| AuthError::Unavailable)?;
        Ok(match reply.status {
            WireStatus::None => None,
            WireStatus::Active => Some(DeviceList {
                devices: reply.devices,
                pending: reply.pending,
            }),
        })
    }

    /// Has the Vault verify an approval assertion and advance the passkey's
    /// counter (`docs/protocol/internal-approval-v1.md`), and returns the new
    /// counter.
    ///
    /// `proof` is the session cookie's hash, `challenge` the proposal's challenge
    /// and `user` the Workspace user the console resolved for the session. The
    /// Vault's `403` is [`AuthError::Forbidden`], whatever its reason; a timeout,
    /// a connection failure, a `503` or an answer that cannot be read is
    /// [`AuthError::Unavailable`]; a `400` is a bug of this program. An accepted
    /// answer that names another credential or user than the request is refused:
    /// the console never records an approval the Vault did not verify for them.
    /// The Vault's transaction has committed by the time this returns `Ok`.
    pub(crate) async fn approve(
        &self,
        proof: &[u8],
        challenge: &[u8],
        assertion: &Assertion,
        user: &str,
    ) -> Result<u32, AuthError> {
        let proof = URL_SAFE_NO_PAD.encode(proof);
        let challenge = b64(challenge);
        let body = serde_json::to_vec(&WireApproval {
            proof: &proof,
            origin: &self.origin,
            challenge: &challenge,
            assertion: WireAssertion {
                credential_id: b64(&assertion.credential_id),
                authenticator_data: b64(&assertion.authenticator_data),
                client_data_json: b64(&assertion.client_data_json),
                signature: b64(&assertion.signature),
                user_handle: assertion.user_handle.as_deref().map(b64),
            },
        })
        .map_err(|_| AuthError::Data)?;
        let response = self
            .http
            .post(self.approval_url.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .timeout(self.timeout)
            .body(body)
            .send()
            .await
            .map_err(|_| AuthError::Unavailable)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::FORBIDDEN => return Err(AuthError::Forbidden),
            StatusCode::BAD_REQUEST => return Err(AuthError::Data),
            _ => return Err(AuthError::Unavailable),
        }
        let bytes = read_capped(response).await?;
        let approved: WireApproved =
            serde_json::from_slice(&bytes).map_err(|_| AuthError::Unavailable)?;
        if approved.credential_id != b64(&assertion.credential_id) || approved.user_id != user {
            return Err(AuthError::Forbidden);
        }
        Ok(approved.sign_count)
    }

    /// True only when `ready` answers 200. A 404 (a Vault without the login
    /// handlers), a 503, a timeout or a connection failure keep the console
    /// not ready.
    pub(crate) async fn ready(&self) -> bool {
        self.http
            .get(self.ready_url.clone())
            .timeout(self.timeout)
            .send()
            .await
            .is_ok_and(|response| response.status() == StatusCode::OK)
    }
}

async fn read_capped(mut response: Response) -> Result<Vec<u8>, AuthError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| AuthError::Unavailable)? {
        if bytes.len() + chunk.len() > MAX_ANSWER {
            return Err(AuthError::Unavailable);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// The Vault applies `session_access` itself; the console only refuses an
/// answer that contradicts its own configuration, as `session_access` does for
/// a session of another registration or a local session under SSO-only.
fn consistent(state: &Console, lookup: &Lookup) -> bool {
    match lookup.session.oidc_registration.as_deref() {
        None => lookup.local && !state.sso_only,
        Some(registration) => {
            !lookup.local
                && state
                    .oidc
                    .as_ref()
                    .is_some_and(|client| client.registration() == registration)
        }
    }
}

async fn vault_lookup(
    state: &Console,
    vault: &VaultSessions,
    proof: &[u8],
    kind: Kind,
) -> Result<Option<Lookup>, AuthError> {
    Ok(vault
        .lookup(proof, kind)
        .await?
        .filter(|lookup| consistent(state, lookup)))
}

/// Reads the session of the request, if any, from the configured source.
pub(crate) async fn lookup(
    state: &Console,
    headers: &HeaderMap,
) -> Result<Option<Lookup>, AuthError> {
    let Some(proof) = state.origin.cookie_hash(headers, CookieKind::Session) else {
        return Ok(None);
    };
    match &state.sessions {
        SessionSource::Database => {
            let mut tx = state.pool.begin().await?;
            let found = database_read(state, &mut tx, proof).await?;
            tx.commit().await?;
            Ok(found.map(|(session, local)| Lookup {
                session,
                local,
                elevation: None,
            }))
        }
        SessionSource::Vault(vault) => vault_lookup(state, vault, &proof, Kind::Session).await,
    }
}

/// The session of the request and whether it is a local one.
pub(crate) async fn read_session(
    state: &Console,
    headers: &HeaderMap,
) -> Result<Option<(Session, bool)>, AuthError> {
    Ok(lookup(state, headers)
        .await?
        .map(|found| (found.session, found.local)))
}

/// Like [`read_session`] for a caller that already holds a transaction.
///
/// With the database source the lookup runs in `tx` and takes the policy lock
/// the transaction then holds. With the Vault source `tx` is not used.
pub(crate) async fn read_session_in_tx(
    state: &Console,
    headers: &HeaderMap,
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Option<(Session, bool)>, AuthError> {
    let Some(proof) = state.origin.cookie_hash(headers, CookieKind::Session) else {
        return Ok(None);
    };
    match &state.sessions {
        SessionSource::Database => database_read(state, tx, proof).await,
        SessionSource::Vault(vault) => Ok(vault_lookup(state, vault, &proof, Kind::Session)
            .await?
            .map(|found| (found.session, found.local))),
    }
}

/// Whether the found session may confirm its identity again to gain a role.
pub(crate) async fn may_elevate(state: &Console, found: &Lookup) -> Result<bool, AuthError> {
    match found.elevation {
        Some(elevation) => Ok(elevation.member),
        None => eligible_role(state, &state.pool, &found.session, false).await,
    }
}

/// Whether a session already read for this request may confirm its identity
/// again to gain a role (an administrator role when `admin_only`).
///
/// With the Vault source this asks again, with the request's cookie hash.
pub(crate) async fn can_step_up(
    state: &Console,
    headers: &HeaderMap,
    session: &Session,
    admin_only: bool,
) -> Result<bool, AuthError> {
    match &state.sessions {
        SessionSource::Database => eligible_role(state, &state.pool, session, admin_only).await,
        SessionSource::Vault(vault) => {
            let Some(proof) = state.origin.cookie_hash(headers, CookieKind::Session) else {
                return Ok(false);
            };
            Ok(vault_lookup(state, vault, &proof, Kind::Session)
                .await?
                .and_then(|found| found.elevation)
                .is_some_and(|elevation| {
                    if admin_only {
                        elevation.admin
                    } else {
                        elevation.member
                    }
                }))
        }
    }
}

/// The administrator of the request, or the reason there is none.
///
/// With the database source this locks the policy, user and session rows in
/// `tx`, which the caller keeps until it commits. With the Vault source `tx` is
/// not used and no lock is held; see the module documentation (D6).
pub(crate) async fn require_admin(
    state: &Console,
    headers: &HeaderMap,
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Session, AuthError> {
    let proof = required_cookie(&state.origin, headers, CookieKind::Session)?;
    match &state.sessions {
        SessionSource::Database => database_admin(state, headers, tx, proof).await,
        SessionSource::Vault(vault) => {
            let found = vault_lookup(state, vault, &proof, Kind::Admin)
                .await?
                .ok_or(AuthError::Unauthorized)?;
            check_workspace_context(headers, &found.session)?;
            let may_elevate_admin = found.elevation.is_some_and(|elevation| elevation.admin);
            if found.session.is_admin {
                Ok(found.session)
            } else if may_elevate_admin {
                Err(AuthError::AssuranceRequired)
            } else {
                Err(AuthError::Forbidden)
            }
        }
    }
}

async fn lock_registration(
    state: &Console,
    tx: &mut Transaction<'_, Postgres>,
) -> Result<(), AuthError> {
    if let Some(client) = &state.oidc {
        crate::policy_revision::require_current(tx, client.registration()).await?;
    }
    Ok(())
}

/// The database source of [`read_session_in_tx`].
async fn database_read(
    state: &Console,
    tx: &mut Transaction<'_, Postgres>,
    proof: Vec<u8>,
) -> Result<Option<(Session, bool)>, AuthError> {
    lock_registration(state, tx).await?;
    let Some(session) = store::session(&mut **tx, &state.origin, proof, false).await? else {
        return Ok(None);
    };
    session_access(state, &mut **tx, session).await
}

/// The database source of [`require_admin`].
async fn database_admin(
    state: &Console,
    headers: &HeaderMap,
    tx: &mut Transaction<'_, Postgres>,
    proof: Vec<u8>,
) -> Result<Session, AuthError> {
    lock_registration(state, tx).await?;
    let session = store::session(&mut **tx, &state.origin, proof, true)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    check_workspace_context(headers, &session)?;
    let (session, _) = session_access(state, &mut **tx, session)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    if session.is_admin {
        Ok(session)
    } else if eligible_role(state, &mut **tx, &session, true).await? {
        Err(AuthError::AssuranceRequired)
    } else {
        Err(AuthError::Forbidden)
    }
}

async fn eligible_role<'e>(
    state: &Console,
    db: impl sqlx::PgExecutor<'e>,
    session: &Session,
    admin_only: bool,
) -> Result<bool, AuthError> {
    let Some(client) = &state.oidc else {
        return Ok(false);
    };
    if !state.sso_only
        || !client.privileged_requires_mfa()
        || session.oidc_registration.as_deref() != Some(client.registration())
    {
        return Ok(false);
    }
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM custody.console_sessions s
            JOIN custody.console_users u ON u.id = s.user_id
            JOIN custody.console_oidc_links l ON l.user_id = s.user_id
            WHERE s.id = $1 AND s.oidc_registration = $2 AND l.issuer = $3
              AND u.disabled_at IS NULL AND s.expires_at > clock_timestamp()
              AND l.last_oidc_admitted AND (l.last_oidc_admin OR (NOT $4 AND l.last_oidc_auditor))
        )",
    )
    .bind(session.id)
    .bind(client.registration())
    .bind(client.issuer())
    .bind(admin_only)
    .fetch_one(db)
    .await?)
}

async fn session_access<'e>(
    state: &Console,
    db: impl sqlx::PgExecutor<'e>,
    mut session: Session,
) -> Result<Option<(Session, bool)>, AuthError> {
    let Some(registration) = session.oidc_registration.as_deref() else {
        return Ok((!state.sso_only).then_some((session, true)));
    };
    let Some(client) = &state.oidc else {
        return Ok(None);
    };
    if registration != client.registration() {
        return Ok(None);
    }
    session.is_admin = false;
    let lease = session
        .oidc_admin_issued_at
        .map(|issued_at| (issued_at, true))
        .or_else(|| {
            session
                .oidc_auditor_issued_at
                .map(|issued_at| (issued_at, false))
        });
    if let Some((issued_at, is_admin)) = lease.filter(|_| state.sso_only) {
        let current =
            store::oidc_role_is_current(db, &session, client.issuer(), issued_at, is_admin).await?;
        if !current {
            session.oidc_privileged_until = None;
        }
        session.is_admin = current && is_admin;
        session.is_auditor = current && !is_admin;
    }
    Ok(Some((session, false)))
}

#[cfg(test)]
mod approval_tests;

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        sync::{Arc, Mutex},
    };

    use axum::{
        Json, Router,
        body::{Body, to_bytes},
        extract::State,
        http::Request,
        response::IntoResponse,
        routing::{get, post},
    };
    use secrecy::ExposeSecret;
    use serde_json::{Value, json};
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use tokio::net::TcpListener;
    use tower::ServiceExt;

    use super::*;
    use crate::{
        Config,
        auth::{new_proof, proof_hash},
        custody_gateway::SESSION_PATH,
        http::{console_router, new_console},
        oidc,
    };

    const ORIGIN: &str = "https://console.example.test";

    /// What the stub Vault answers and what it saw.
    struct Stub {
        status: StatusCode,
        body: String,
        ready: StatusCode,
        delay: Duration,
        only_origin: Option<String>,
        seen: Mutex<Vec<Value>>,
    }

    impl Stub {
        fn answering(status: StatusCode, body: impl Into<String>) -> Self {
            Self {
                status,
                body: body.into(),
                ready: StatusCode::OK,
                delay: Duration::ZERO,
                only_origin: None,
                seen: Mutex::new(Vec::new()),
            }
        }
    }

    /// The request body of the contract. Any other field is refused.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct StubRequest {
        proof: String,
        origin: String,
        kind: String,
    }

    async fn session_route(
        State(stub): State<Arc<Stub>>,
        Json(request): Json<StubRequest>,
    ) -> impl IntoResponse {
        let origin_matches = stub
            .only_origin
            .as_deref()
            .is_none_or(|only| request.origin == only);
        stub.seen.lock().unwrap().push(json!({
            "proof": request.proof,
            "origin": request.origin,
            "kind": request.kind,
        }));
        tokio::time::sleep(stub.delay).await;
        let body = if origin_matches {
            stub.body.clone()
        } else {
            json!({ "status": "none" }).to_string()
        };
        (
            stub.status,
            [(header::CONTENT_TYPE, "application/json")],
            body,
        )
    }

    async fn ready_route(State(stub): State<Arc<Stub>>) -> impl IntoResponse {
        tokio::time::sleep(stub.delay).await;
        (
            stub.ready,
            Json(json!({ "ready": stub.ready == StatusCode::OK })),
        )
    }

    async fn serve(router: Router) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        address
    }

    async fn serve_stub(stub: &Arc<Stub>) -> SocketAddr {
        serve(
            Router::new()
                .route(SESSION_PATH, post(session_route))
                .route(READY_PATH, get(ready_route))
                .with_state(Arc::clone(stub)),
        )
        .await
    }

    fn sessions_at(address: SocketAddr, timeout: Duration) -> VaultSessions {
        VaultSessions::new(
            Client::builder().no_proxy().build().unwrap(),
            Url::parse(&format!("http://{address}{SESSION_PATH}")).unwrap(),
            ORIGIN.to_owned(),
            timeout,
        )
    }

    /// An address nothing listens on.
    async fn closed_address() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    }

    fn origin() -> Origin {
        Origin::from_config(&Config {
            origin: Some(ORIGIN.to_owned()),
            ..Config::default()
        })
        .unwrap()
    }

    fn lazy_pool() -> sqlx::PgPool {
        PgPoolOptions::new().connect_lazy_with(PgConnectOptions::new().port(1))
    }

    fn router_with(
        pool: sqlx::PgPool,
        sessions: SessionSource,
        sso_only: bool,
        with_client: bool,
    ) -> Router {
        let origin = origin();
        let client = with_client.then(|| oidc::tests::sso_client(&origin));
        console_router(
            new_console(
                pool, origin, sso_only, client, None, None, sessions, None, None,
            )
            .unwrap(),
        )
    }

    fn registration() -> Vec<u8> {
        oidc::tests::sso_client(&origin()).registration().to_vec()
    }

    fn active(registration: &[u8], may_elevate: bool, is_admin: bool) -> Value {
        json!({
            "status": "active",
            "session": {
                "id": Uuid::now_v7(),
                "user_id": Uuid::now_v7(),
                "organization_id": Uuid::now_v7(),
                "is_admin": is_admin,
                "is_auditor": false,
                "oidc_registration": URL_SAFE_NO_PAD.encode(registration),
                "oidc_admin_issued_at": null,
                "oidc_auditor_issued_at": null,
                "expires_at": 4_102_444_800_i64,
                "oidc_privileged_until": null,
                "display_name": "Member",
                "organization_name": "Example",
            },
            "local": false,
            "may_elevate": may_elevate,
            "may_elevate_admin": false,
            "server_now": 1,
            "a_field_added_later": { "ignored": true },
        })
    }

    /// A cookie generated per run, and the header carrying it.
    fn cookie() -> (String, String) {
        let value = new_proof().unwrap().expose_secret().to_owned();
        let header = format!("__Host-sinete-session={value}");
        (value, header)
    }

    fn status_request(cookie: &str) -> Request<Body> {
        Request::get("/auth/session-status")
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap()
    }

    async fn vault_router(stub: &Arc<Stub>, timeout: Duration) -> Router {
        let address = serve_stub(stub).await;
        router_with(
            lazy_pool(),
            SessionSource::Vault(Box::new(sessions_at(address, timeout))),
            true,
            true,
        )
    }

    #[tokio::test]
    async fn the_vault_is_sent_the_hash_origin_and_kind_and_never_the_cookie() {
        let stub = Arc::new(Stub::answering(
            StatusCode::OK,
            active(&registration(), true, false).to_string(),
        ));
        let app = vault_router(&stub, Duration::from_secs(5)).await;
        let (value, cookie) = cookie();
        let response = app.oneshot(status_request(&cookie)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let status: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status["role"], "member");
        assert_eq!(status["may_elevate"], true);
        assert_eq!(status["can_reauth"], true);

        let seen = stub.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let expected = URL_SAFE_NO_PAD.encode(proof_hash(&value).unwrap());
        assert_eq!(seen[0]["proof"], expected.as_str());
        assert_eq!(seen[0]["origin"], ORIGIN);
        assert_eq!(seen[0]["kind"], "session");
        assert_eq!(seen[0].as_object().unwrap().len(), 3);
        assert!(!seen[0].to_string().contains(&value));
    }

    #[tokio::test]
    async fn a_timeout_or_an_unavailable_vault_answers_503_and_never_signed_out() {
        let slow = Stub {
            delay: Duration::from_millis(700),
            ..Stub::answering(
                StatusCode::OK,
                active(&registration(), false, false).to_string(),
            )
        };
        let cases = [
            ("timeout", slow),
            (
                "unavailable",
                Stub::answering(
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({ "error": "unavailable" }).to_string(),
                ),
            ),
            (
                "an old vault",
                Stub::answering(StatusCode::NOT_FOUND, String::new()),
            ),
            ("not json", Stub::answering(StatusCode::OK, "<html>")),
            (
                "active without a session",
                Stub::answering(StatusCode::OK, json!({ "status": "active" }).to_string()),
            ),
            (
                "an unknown status",
                Stub::answering(StatusCode::OK, json!({ "status": "maybe" }).to_string()),
            ),
        ];
        for (what, stub) in cases {
            let app = vault_router(&Arc::new(stub), Duration::from_millis(150)).await;
            let (_, cookie) = cookie();
            for path in ["/auth/session-status", "/downloads", "/"] {
                let request = Request::get(path)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap();
                let response = app.clone().oneshot(request).await.unwrap();
                assert_eq!(
                    response.status(),
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{what} {path}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_vault_that_cannot_be_reached_answers_503() {
        let address = closed_address().await;
        let app = router_with(
            lazy_pool(),
            SessionSource::Vault(Box::new(sessions_at(address, Duration::from_secs(1)))),
            true,
            true,
        );
        let (_, cookie) = cookie();
        let response = app.oneshot(status_request(&cookie)).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn an_oversized_answer_is_unavailable() {
        let stub = Arc::new(Stub::answering(StatusCode::OK, "x".repeat(MAX_ANSWER + 1)));
        let address = serve_stub(&stub).await;
        let result = sessions_at(address, Duration::from_secs(2))
            .lookup(&[0; 32], Kind::Session)
            .await;
        assert!(matches!(result, Err(AuthError::Unavailable)));
    }

    #[tokio::test]
    async fn a_bad_request_is_a_server_error_not_a_signed_out_visitor() {
        let stub = Arc::new(Stub::answering(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_request" }).to_string(),
        ));
        let app = vault_router(&stub, Duration::from_secs(2)).await;
        let (_, cookie) = cookie();
        let response = app.oneshot(status_request(&cookie)).await.unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn the_none_answer_is_a_signed_out_visitor() {
        let stub = Arc::new(Stub::answering(
            StatusCode::OK,
            json!({ "status": "none" }).to_string(),
        ));
        let app = vault_router(&stub, Duration::from_secs(2)).await;
        let (_, cookie) = cookie();
        let response = app.clone().oneshot(status_request(&cookie)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let request = Request::get("/downloads")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        // No cookie: the Vault is not asked at all.
        let before = stub.seen.lock().unwrap().len();
        let request = Request::get("/auth/session-status")
            .body(Body::empty())
            .unwrap();
        let app = vault_router(&stub, Duration::from_secs(2)).await;
        assert_eq!(
            app.oneshot(request).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(stub.seen.lock().unwrap().len(), before);
    }

    #[tokio::test]
    async fn an_answer_for_a_different_origin_is_refused() {
        // The Vault only knows sessions of another console. It answers `none` for
        // the origin this console sends, and the console treats that as signed out.
        let stub = Arc::new(Stub {
            only_origin: Some("https://other.example.test".to_owned()),
            ..Stub::answering(
                StatusCode::OK,
                active(&registration(), false, false).to_string(),
            )
        });
        let app = vault_router(&stub, Duration::from_secs(2)).await;
        let (_, cookie) = cookie();
        let response = app.oneshot(status_request(&cookie)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(stub.seen.lock().unwrap()[0]["origin"], ORIGIN);
    }

    #[tokio::test]
    async fn an_answer_for_another_registration_or_a_local_session_is_refused() {
        let local = {
            let mut reply = active(&registration(), false, false);
            reply["session"]["oidc_registration"] = Value::Null;
            reply["local"] = json!(true);
            reply
        };
        for (what, reply) in [
            ("another registration", active(&[9; 32], false, false)),
            ("local under SSO-only", local),
        ] {
            let stub = Arc::new(Stub::answering(StatusCode::OK, reply.to_string()));
            let app = vault_router(&stub, Duration::from_secs(2)).await;
            let (_, cookie) = cookie();
            let response = app.oneshot(status_request(&cookie)).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{what}");
        }
    }

    #[tokio::test]
    async fn ready_is_true_only_for_a_200() {
        for (status, expected) in [
            (StatusCode::OK, true),
            (StatusCode::NOT_FOUND, false),
            (StatusCode::SERVICE_UNAVAILABLE, false),
            (StatusCode::BAD_GATEWAY, false),
        ] {
            let stub = Arc::new(Stub {
                ready: status,
                ..Stub::answering(StatusCode::OK, String::new())
            });
            let address = serve_stub(&stub).await;
            let sessions = sessions_at(address, Duration::from_secs(2));
            assert_eq!(sessions.ready().await, expected, "{status}");
        }
        let slow = Arc::new(Stub {
            delay: Duration::from_millis(700),
            ..Stub::answering(StatusCode::OK, String::new())
        });
        let address = serve_stub(&slow).await;
        assert!(
            !sessions_at(address, Duration::from_millis(150))
                .ready()
                .await
        );
        let closed = closed_address().await;
        assert!(!sessions_at(closed, Duration::from_secs(1)).ready().await);
    }

    #[test]
    fn the_ready_probe_is_the_sibling_path_of_the_session_url() {
        let sessions = sessions_at(SocketAddr::from(([127, 0, 0, 1], 7445)), VAULT_TIMEOUT);
        assert_eq!(sessions.ready_url.path(), "/internal/login/v1/ready");
        assert_eq!(sessions.session_url.path(), "/internal/login/v1/session");
        assert_eq!(sessions.ready_url.port(), sessions.session_url.port());
    }

    #[test]
    fn the_vault_source_needs_a_session_url() {
        let origin = origin();
        assert!(matches!(
            SessionSource::configured(SessionSourceKind::Vault, None, &origin),
            Err(AuthError::CustodyGateway)
        ));
        assert!(matches!(
            SessionSource::configured(SessionSourceKind::Database, None, &origin),
            Ok(SessionSource::Database)
        ));
    }

    #[test]
    fn the_session_source_defaults_to_the_vault_and_rejects_unknown_values() {
        let config =
            toml::from_str::<Config>(r#"origin = "https://console.example.test""#).unwrap();
        assert_eq!(config.session_source, SessionSourceKind::Vault);
        let config = toml::from_str::<Config>(
            r#"
origin = "https://console.example.test"
session_source = "database"
"#,
        )
        .unwrap();
        assert_eq!(config.session_source, SessionSourceKind::Database);
        assert!(toml::from_str::<Config>("session_source = \"file\"").is_err());
    }

    #[cfg(sinete_db_tests)]
    mod with_database {
        use sqlx::PgPool;

        use super::*;

        struct Seeded {
            what: &'static str,
            cookie: String,
        }

        async fn organization(pool: &PgPool) -> Uuid {
            let id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO custody.console_organizations (id, name, origin) VALUES ($1, 'Example', $2)",
            )
            .bind(id)
            .bind(ORIGIN)
            .execute(pool)
            .await
            .unwrap();
            id
        }

        struct Case {
            what: &'static str,
            registration: Option<Vec<u8>>,
            // (issued_at, admin) of the session lease, and the link's last observation.
            lease: Option<(i64, bool)>,
            link: Option<(i64, bool)>,
            disabled: bool,
        }

        async fn seed(pool: &PgPool, organization: Uuid, case: &Case) -> Seeded {
            let user = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin, disabled_at)
                 VALUES ($1, $2, $3, 'Person', FALSE, CASE WHEN $4 THEN clock_timestamp() END)",
            )
            .bind(user)
            .bind(organization)
            .bind(format!("user-{user}"))
            .bind(case.disabled)
            .execute(pool)
            .await
            .unwrap();
            if let Some((issued_at, admin)) = case.link {
                sqlx::query(
                    "INSERT INTO custody.console_oidc_links
                     (issuer, subject, user_id, last_oidc_issued_at, last_oidc_admin, last_oidc_auditor)
                     VALUES ('https://idp.example.test', $1, $2, $3, $4, NOT $4)",
                )
                .bind(user.to_string())
                .bind(user)
                .bind(issued_at)
                .bind(admin)
                .execute(pool)
                .await
                .unwrap();
            }
            let (value, header) = super::cookie();
            sqlx::query(
                "INSERT INTO custody.console_sessions
                 (proof_hash, id, user_id, expires_at, oidc_registration,
                  oidc_admin_issued_at, oidc_auditor_issued_at, oidc_privileged_until)
                 VALUES ($1, $2, $3, clock_timestamp() + interval '5 minutes', $4,
                         CASE WHEN $5::boolean THEN $6::bigint END,
                         CASE WHEN NOT $5::boolean THEN $6::bigint END,
                         CASE WHEN $6::bigint IS NOT NULL
                              THEN clock_timestamp() + interval '4 minutes' END)",
            )
            .bind(proof_hash(&value).unwrap())
            .bind(Uuid::now_v7())
            .bind(user)
            .bind(case.registration.as_deref())
            .bind(case.lease.is_some_and(|(_, admin)| admin))
            .bind(case.lease.map(|(issued_at, _)| issued_at))
            .execute(pool)
            .await
            .unwrap();
            Seeded {
                what: case.what,
                cookie: header,
            }
        }

        fn cases() -> Vec<Case> {
            let registration = registration();
            vec![
                Case {
                    what: "member without a lease",
                    registration: Some(registration.clone()),
                    lease: None,
                    link: Some((10, true)),
                    disabled: false,
                },
                Case {
                    what: "administrator with a current lease",
                    registration: Some(registration.clone()),
                    lease: Some((10, true)),
                    link: Some((10, true)),
                    disabled: false,
                },
                Case {
                    what: "administrator whose link moved on",
                    registration: Some(registration.clone()),
                    lease: Some((10, true)),
                    link: Some((11, true)),
                    disabled: false,
                },
                Case {
                    what: "auditor with a current lease",
                    registration: Some(registration.clone()),
                    lease: Some((10, false)),
                    link: Some((10, false)),
                    disabled: false,
                },
                Case {
                    what: "another registration",
                    registration: Some(vec![9; 32]),
                    lease: None,
                    link: None,
                    disabled: false,
                },
                Case {
                    what: "disabled user",
                    registration: Some(registration.clone()),
                    lease: None,
                    link: None,
                    disabled: true,
                },
                Case {
                    what: "local session",
                    registration: None,
                    lease: None,
                    link: None,
                    disabled: false,
                },
            ]
        }

        /// The stub Vault: today's queries behind the contract's JSON.
        async fn database_backed_vault(console: Arc<Console>) -> SocketAddr {
            async fn answer(
                State(console): State<Arc<Console>>,
                Json(request): Json<super::StubRequest>,
            ) -> Json<Value> {
                let proof = URL_SAFE_NO_PAD.decode(&request.proof).unwrap();
                if request.origin != console.origin.value {
                    return Json(json!({ "status": "none" }));
                }
                let mut tx = console.pool.begin().await.unwrap();
                let found = database_read(&console, &mut tx, proof).await.unwrap();
                tx.commit().await.unwrap();
                let Some((session, local)) = found else {
                    return Json(json!({ "status": "none" }));
                };
                let may_elevate = eligible_role(&console, &console.pool, &session, false)
                    .await
                    .unwrap();
                let may_elevate_admin = eligible_role(&console, &console.pool, &session, true)
                    .await
                    .unwrap();
                Json(json!({
                    "status": "active",
                    "session": {
                        "id": session.id,
                        "user_id": session.user_id,
                        "organization_id": session.organization_id,
                        "is_admin": session.is_admin,
                        "is_auditor": session.is_auditor,
                        "oidc_registration": session.oidc_registration.as_deref()
                            .map(|value| URL_SAFE_NO_PAD.encode(value)),
                        "oidc_admin_issued_at": session.oidc_admin_issued_at,
                        "oidc_auditor_issued_at": session.oidc_auditor_issued_at,
                        "expires_at": session.expires_at,
                        "oidc_privileged_until": session.oidc_privileged_until,
                        "display_name": session.display_name,
                        "organization_name": session.organization_name,
                    },
                    "local": local,
                    "may_elevate": may_elevate,
                    "may_elevate_admin": may_elevate_admin,
                    "server_now": 0,
                }))
            }
            serve(
                Router::new()
                    .route(SESSION_PATH, post(answer))
                    .route(READY_PATH, get(|| async { StatusCode::OK }))
                    .with_state(console),
            )
            .await
        }

        fn console(pool: &PgPool, sessions: SessionSource, sso_only: bool) -> Arc<Console> {
            let origin = origin();
            let client = sso_only.then(|| oidc::tests::sso_client(&origin));
            new_console(
                pool.clone(),
                origin,
                sso_only,
                client,
                None,
                None,
                sessions,
                None,
                None,
            )
            .unwrap()
        }

        fn headers(cookie: &str) -> HeaderMap {
            let mut headers = HeaderMap::new();
            headers.insert(header::COOKIE, cookie.parse().unwrap());
            headers
        }

        fn same(what: &str, left: &Session, right: &Session) {
            assert_eq!(left.id, right.id, "{what}");
            assert_eq!(left.user_id, right.user_id, "{what}");
            assert_eq!(left.organization_id, right.organization_id, "{what}");
            assert_eq!(left.is_admin, right.is_admin, "{what}");
            assert_eq!(left.is_auditor, right.is_auditor, "{what}");
            assert_eq!(left.oidc_registration, right.oidc_registration, "{what}");
            assert_eq!(
                left.oidc_admin_issued_at, right.oidc_admin_issued_at,
                "{what}"
            );
            assert_eq!(
                left.oidc_auditor_issued_at, right.oidc_auditor_issued_at,
                "{what}"
            );
            assert_eq!(left.expires_at, right.expires_at, "{what}");
            assert_eq!(
                left.oidc_privileged_until, right.oidc_privileged_until,
                "{what}"
            );
            assert_eq!(left.display_name, right.display_name, "{what}");
            assert_eq!(left.organization_name, right.organization_name, "{what}");
        }

        #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
        async fn both_sources_return_the_same_session_for_the_same_cases(pool: PgPool) {
            let organization = organization(&pool).await;
            let mut seeded = Vec::new();
            for case in cases() {
                seeded.push(seed(&pool, organization, &case).await);
            }
            seeded.push(Seeded {
                what: "unknown cookie",
                cookie: cookie().1,
            });
            for sso_only in [true, false] {
                let database = console(&pool, SessionSource::Database, sso_only);
                let address = database_backed_vault(Arc::clone(&database)).await;
                let vault = console(
                    &pool,
                    SessionSource::Vault(Box::new(sessions_at(address, Duration::from_secs(5)))),
                    sso_only,
                );
                assert!(vault.sessions.ready().await);
                let mut found = 0;
                for case in &seeded {
                    let what = format!("{} (sso_only={sso_only})", case.what);
                    let headers = headers(&case.cookie);
                    let direct = lookup(&database, &headers).await.unwrap();
                    let through = lookup(&vault, &headers).await.unwrap();
                    assert_eq!(direct.is_some(), through.is_some(), "{what}");
                    if let (Some(direct), Some(through)) = (direct, through) {
                        found += 1;
                        same(&what, &direct.session, &through.session);
                        assert_eq!(direct.local, through.local, "{what}");
                        assert_eq!(
                            may_elevate(&database, &direct).await.unwrap(),
                            may_elevate(&vault, &through).await.unwrap(),
                            "{what}"
                        );
                        for admin_only in [false, true] {
                            assert_eq!(
                                can_step_up(&database, &headers, &direct.session, admin_only)
                                    .await
                                    .unwrap(),
                                can_step_up(&vault, &headers, &through.session, admin_only)
                                    .await
                                    .unwrap(),
                                "{what} admin_only={admin_only}"
                            );
                        }
                    }
                    let mut tx = pool.begin().await.unwrap();
                    let direct = read_session_in_tx(&database, &headers, &mut tx)
                        .await
                        .map(|found| found.map(|(session, local)| (session.id, local)));
                    let through = read_session_in_tx(&vault, &headers, &mut tx)
                        .await
                        .map(|found| found.map(|(session, local)| (session.id, local)));
                    assert_eq!(format!("{direct:?}"), format!("{through:?}"), "{what}");
                    tx.rollback().await.unwrap();

                    let mut tx = pool.begin().await.unwrap();
                    let direct = require_admin(&database, &headers, &mut tx)
                        .await
                        .map(|session| session.id);
                    tx.rollback().await.unwrap();
                    let mut tx = pool.begin().await.unwrap();
                    let through = require_admin(&vault, &headers, &mut tx)
                        .await
                        .map(|session| session.id);
                    tx.rollback().await.unwrap();
                    assert_eq!(format!("{direct:?}"), format!("{through:?}"), "{what}");
                }
                // The table is not vacuous: sessions were found, and some were not.
                assert!(found >= 1 && found < seeded.len(), "sso_only={sso_only}");
            }
        }

        #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
        async fn the_sso_only_table_has_the_expected_outcomes(pool: PgPool) {
            let organization = organization(&pool).await;
            let database = console(&pool, SessionSource::Database, true);
            for case in cases() {
                let seeded = seed(&pool, organization, &case).await;
                let found = lookup(&database, &headers(&seeded.cookie)).await.unwrap();
                let admin = found.as_ref().map(|found| found.session.is_admin);
                let auditor = found.as_ref().map(|found| found.session.is_auditor);
                let expected = match case.what {
                    "member without a lease" | "administrator whose link moved on" => {
                        (Some(false), Some(false))
                    }
                    "administrator with a current lease" => (Some(true), Some(false)),
                    "auditor with a current lease" => (Some(false), Some(true)),
                    _ => (None, None),
                };
                assert_eq!((admin, auditor), expected, "{}", case.what);
            }
        }

        #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
        async fn administrator_routes_follow_the_vault_decision(pool: PgPool) {
            for (what, reply, expected) in [
                (
                    "none",
                    json!({ "status": "none" }),
                    StatusCode::UNAUTHORIZED,
                ),
                (
                    "member",
                    active(&registration(), true, false),
                    StatusCode::FORBIDDEN,
                ),
                (
                    "administrator",
                    {
                        let mut reply = active(&registration(), false, true);
                        reply["session"]["oidc_admin_issued_at"] = json!(10);
                        reply
                    },
                    StatusCode::OK,
                ),
            ] {
                let stub = Arc::new(Stub::answering(StatusCode::OK, reply.to_string()));
                let address = serve_stub(&stub).await;
                let app = router_with(
                    pool.clone(),
                    SessionSource::Vault(Box::new(sessions_at(address, Duration::from_secs(5)))),
                    true,
                    true,
                );
                let (_, cookie) = cookie();
                let request = Request::get("/admin/users")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap();
                let response = app.oneshot(request).await.unwrap();
                assert_eq!(response.status(), expected, "{what}");
                assert_eq!(stub.seen.lock().unwrap()[0]["kind"], "admin", "{what}");
            }
            // A member who may confirm their identity again is asked to, not refused.
            let mut reply = active(&registration(), true, false);
            reply["may_elevate_admin"] = json!(true);
            let stub = Arc::new(Stub::answering(StatusCode::OK, reply.to_string()));
            let address = serve_stub(&stub).await;
            let app = router_with(
                pool,
                SessionSource::Vault(Box::new(sessions_at(address, Duration::from_secs(5)))),
                true,
                true,
            );
            let request = Request::get("/admin/users")
                .header(header::COOKIE, cookie().1)
                .body(Body::empty())
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert_eq!(
                response.headers()["x-sinete-auth-result"],
                "assurance-required"
            );
        }

        #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
        async fn the_console_is_ready_only_when_the_vault_probe_answers_200(pool: PgPool) {
            let database = router_with(pool.clone(), SessionSource::Database, true, true);
            let response = database
                .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "database source");
            for (ready, expected) in [
                (StatusCode::OK, StatusCode::OK),
                (StatusCode::NOT_FOUND, StatusCode::SERVICE_UNAVAILABLE),
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    StatusCode::SERVICE_UNAVAILABLE,
                ),
            ] {
                let stub = Arc::new(Stub {
                    ready,
                    ..Stub::answering(StatusCode::OK, String::new())
                });
                let address = serve_stub(&stub).await;
                let app = router_with(
                    pool.clone(),
                    SessionSource::Vault(Box::new(sessions_at(address, Duration::from_secs(5)))),
                    true,
                    true,
                );
                let response = app
                    .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected, "ready answered {ready}");
            }
        }
    }

    /// A stub of the Vault's devices endpoint: records the request and answers
    /// with `reply`.
    async fn devices_stub(reply: Value) -> (SocketAddr, Arc<Mutex<Vec<Value>>>) {
        async fn route(
            State((reply, seen)): State<(Value, Arc<Mutex<Vec<Value>>>)>,
            Json(request): Json<Value>,
        ) -> impl IntoResponse {
            seen.lock().unwrap().push(request);
            Json(reply)
        }
        let seen = Arc::new(Mutex::new(Vec::new()));
        let address = serve(
            Router::new()
                .route(DEVICES_PATH, post(route))
                .with_state((reply, Arc::clone(&seen))),
        )
        .await;
        (address, seen)
    }

    #[tokio::test]
    async fn the_devices_are_asked_with_the_hash_only_and_read_back() {
        let (address, seen) = devices_stub(json!({
            "status": "active",
            "devices": ["PC-1"],
            "pending": ["PC-2"],
            "added_later": true,
        }))
        .await;
        let sessions = sessions_at(address, Duration::from_secs(5));
        let list = sessions.devices(&[7; 32]).await.unwrap().unwrap();
        assert_eq!(list.devices, ["PC-1"]);
        assert_eq!(list.pending, ["PC-2"]);
        let sent = seen.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["proof"], URL_SAFE_NO_PAD.encode([7; 32]).as_str());
        assert_eq!(sent[0]["origin"], ORIGIN);
        assert_eq!(sent[0].as_object().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn no_session_and_a_failing_vault_are_not_the_same_for_devices() {
        let (address, _) = devices_stub(json!({ "status": "none" })).await;
        let sessions = sessions_at(address, Duration::from_secs(5));
        assert!(sessions.devices(&[7; 32]).await.unwrap().is_none());

        let closed = closed_address().await;
        let sessions = sessions_at(closed, Duration::from_secs(1));
        assert!(matches!(
            sessions.devices(&[7; 32]).await,
            Err(AuthError::Unavailable)
        ));
    }

    /// The page with the Vault source: a Vault that answers the session and
    /// the devices endpoints, and the body of `GET /devices` + `query`.
    async fn devices_page(query: &str) -> (StatusCode, String, Arc<Mutex<Vec<Value>>>) {
        let origin = origin();
        let client = oidc::tests::versioned_sso_client(&origin);
        let session = active(client.registration(), false, false);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        let address = serve(
            Router::new()
                .route(
                    SESSION_PATH,
                    post(move || {
                        let session = session.clone();
                        async move { Json(session) }
                    }),
                )
                .route(
                    DEVICES_PATH,
                    post(move |Json(request): Json<Value>| {
                        let record = Arc::clone(&record);
                        async move {
                            record.lock().unwrap().push(request);
                            Json(json!({
                                "status": "active",
                                "devices": ["PC-1"],
                                "pending": [],
                            }))
                        }
                    }),
                ),
        )
        .await;
        let sessions = SessionSource::Vault(Box::new(sessions_at(address, Duration::from_secs(5))));
        let app = console_router(
            new_console(
                lazy_pool(),
                origin,
                true,
                Some(client),
                None,
                None,
                sessions,
                None,
                None,
            )
            .unwrap(),
        );
        let (_, cookie) = cookie();
        let response = app
            .oneshot(
                Request::get(format!("/devices{query}"))
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&body).into_owned(), seen)
    }

    #[tokio::test]
    async fn a_code_in_the_address_never_renders_a_confirmation() {
        // A link carrying a valid-looking pending code is only the page.
        let (status, body, seen) = devices_page("?review=ABCDE-FGHJK").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("Dispositivos autorizados"));
        assert!(body.contains("PC-1"));
        assert!(!body.contains("Confirmar dispositivo"));
        assert!(!body.contains("value=\"approve\""));
        assert!(!body.contains("ABCDE-FGHJK"));
        // The Vault is not asked about the code.
        {
            let sent = seen.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert!(sent[0].get("review_code").is_none());
        }

        // The notices the Vault's redirect names are worded; others are not.
        let (_, body, _) = devices_page("?notice=approved").await;
        assert!(body.contains("Pareamento autorizado"));
        let (_, body, _) = devices_page("?notice=anything").await;
        assert!(!body.contains("Pareamento autorizado"));
    }
}
