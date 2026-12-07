//! Where the console reads browser sessions from: the Vault.
//!
//! The console asks the Vault's internal session endpoint
//! (`docs/protocol/internal-session.md`) over the custody gateway's mutual
//! TLS client. Only the SHA-256 of the session cookie crosses that boundary,
//! never the cookie value. The console holds no session code of its own: it
//! neither creates, rotates nor deletes a session, and it does not decide which
//! role a session has. The Vault applies the active registration and the role
//! lease before it answers.
//!
//! # The check is made before the transaction, and is not atomic (decision D6)
//!
//! A handler that writes calls [`require_admin`] (or [`read_session`]) first and
//! only then opens its database transaction: the call is an HTTP request to the
//! Vault of up to [`VAULT_TIMEOUT`], and no pooled connection is held while it
//! runs, and an anonymous request costs no `BEGIN`. The one exception is the
//! approval path (`review/actions.rs`, `approve`): it begins its transaction
//! first and then holds the proposal row locked across the Vault's
//! verification (`VaultSessions::approve`), because the challenge is computed
//! from that row.
//!
//! The Vault's check happens in its own transaction, which has ended before the
//! caller writes, and the caller's transaction holds none of the policy, user or
//! session row locks. The callers that write after [`require_admin`] are:
//!
//! - `inventory.rs`: the five certificate inventory writes;
//! - `usage.rs`: the two usage draft writes;
//! - `approval_keys.rs`: the passkey proposals (the account page reads);
//! - `review/actions.rs`: `approve` (its `scope` call opens inside the
//!   transaction) and `retry`;
//!
//! and `history.rs` after [`read_session`]. `http.rs` (the user list) and
//! `policy_admin.rs` only read.
//!
//! The window is the time between the Vault's answer and the caller's commit.
//! What bounds it: the Vault re-checks at the moments that matter
//! (`custody.apply_a1_usage_grant` and `custody.vault_a1_authorize`), so a
//! session revoked inside the window can leave a stale draft, proposal or
//! inventory row, with the actor named in the ledger, and cannot make the Vault
//! apply a change or accept an upload.
//!
//! The issuer a query binds is [`Session::issuer`], the Vault's answer, never a
//! value the console derives from the person's link rows.

use std::time::Duration;

use axum::http::HeaderMap;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::{Client, Response, StatusCode, Url, header};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::{AuthError, Origin};
use crate::custody_gateway::{
    APPROVAL_PATH, CustodyGateway, DEVICES_PATH, POLICY_PATH, READY_PATH,
};
use crate::http::{self, Console};
use crate::store::Session;
use crate::webauthn::{self, Assertion};

#[cfg(test)]
mod approval_tests;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

/// Total time the site waits for the Vault's answer. There is no retry.
const VAULT_TIMEOUT: Duration = Duration::from_secs(2);
/// Largest answer the site reads from the Vault.
const MAX_ANSWER: usize = 16 * 1024;

/// What the Vault is asked about a cookie hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// The semantics of [`read_session`].
    Session,
    /// The semantics of [`require_admin`], without the workspace header check.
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
    /// The Vault's `may_elevate`.
    member: bool,
    /// The Vault's `may_elevate_admin`.
    admin: bool,
}

/// A session the Vault found.
pub(crate) struct Lookup {
    pub(crate) session: Session,
    /// A local (non-SSO) session, which the console refuses.
    local: bool,
    elevation: Elevation,
}

/// Client of the Vault's internal session endpoint.
pub(crate) struct VaultSessions {
    http: Client,
    session_url: Url,
    ready_url: Url,
    devices_url: Url,
    approval_url: Url,
    policy_url: Url,
    origin: String,
    timeout: Duration,
}

/// The facts of the active SSO policy, as the Vault's policy endpoint answers
/// them (`docs/protocol/internal-policy.md`). None of it is a secret.
// Unknown fields are ignored on purpose: the contract allows adding fields.
#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct PolicyFacts {
    /// The active revision number.
    pub(crate) revision: i64,
    /// The provider's exact issuer.
    pub(crate) issuer: String,
    /// The OAuth client identifier.
    pub(crate) client_id: String,
    /// The organization label the policy sets up.
    pub(crate) organization: String,
    /// The ID token claim a person needs to be admitted.
    pub(crate) admission_claim: String,
    /// One of these values in the admission claim admits the person.
    pub(crate) admission_values: Vec<String>,
    /// The claim that maps to roles.
    pub(crate) role_claim: String,
    /// Claim values that grant the administrator role.
    pub(crate) admin_roles: Vec<String>,
    /// Claim values that grant the auditor role.
    pub(crate) auditor_roles: Vec<String>,
    /// An ordinary sign-in needs proven MFA.
    pub(crate) login_requires_mfa: bool,
    /// Administrator and auditor access needs fresh MFA.
    pub(crate) privileged_requires_mfa: bool,
    /// The authentication context classes accepted as MFA evidence.
    pub(crate) accepted_acr: Vec<String>,
    /// How long fresh MFA lasts, in seconds.
    pub(crate) max_age_seconds: u64,
}

/// What the Vault's devices endpoint says the `/devices` page shows.
pub(crate) struct DeviceList {
    /// Device ids with a live agent session.
    pub(crate) devices: Vec<String>,
    /// Device ids with an approved pairing no machine redeemed yet.
    pub(crate) pending: Vec<String>,
    /// Whether the session holds the administrator role now. Only then are
    /// `waiting` and `released` filled.
    pub(crate) administrator: bool,
    /// Computers whose code a person confirmed and nobody released.
    pub(crate) waiting: Vec<OrgDevice>,
    /// Computers an administrator released and nobody revoked.
    pub(crate) released: Vec<OrgDevice>,
}

/// A computer of the organization, as the administrator's lists show it.
///
/// `name`, `os`, `remote_addr` and `confirmed_by` are text the agent or a
/// person chose: the page escapes them.
#[derive(Deserialize)]
pub(crate) struct OrgDevice {
    /// The device id the Vault derived from the computer's key.
    pub(crate) device_id: String,
    /// The computer's name, as the agent sent it.
    pub(crate) name: String,
    /// The operating system, as the agent sent it.
    pub(crate) os: String,
    /// The address the Vault's gateway saw, if any.
    pub(crate) remote_addr: Option<String>,
    /// Unix seconds: the last confirmation of a code while it waited, or its
    /// release.
    pub(crate) at: i64,
    /// The display name of the person who first confirmed the code.
    pub(crate) confirmed_by: String,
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
    #[serde(default)]
    administrator: bool,
    #[serde(default)]
    waiting: Vec<OrgDevice>,
    #[serde(default)]
    released: Vec<OrgDevice>,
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
    /// Required: an answer without it is refused, never completed from the
    /// person's link rows.
    issuer: String,
    id: Uuid,
    user_id: Uuid,
    organization_id: Uuid,
    is_admin: bool,
    is_auditor: bool,
    oidc_registration: Option<String>,
    expires_at: i64,
    oidc_privileged_until: Option<i64>,
    display_name: String,
    organization_name: String,
}

impl WireSession {
    fn into_session(self) -> Result<Session, AuthError> {
        if self.issuer.is_empty() {
            return Err(AuthError::Unavailable);
        }
        let oidc_registration = self
            .oidc_registration
            .map(|value| URL_SAFE_NO_PAD.decode(value))
            .transpose()
            .map_err(|_| AuthError::Unavailable)?;
        Ok(Session {
            issuer: self.issuer,
            id: self.id,
            user_id: self.user_id,
            organization_id: self.organization_id,
            is_admin: self.is_admin,
            is_auditor: self.is_auditor,
            oidc_registration,
            expires_at: self.expires_at,
            oidc_privileged_until: self.oidc_privileged_until,
            display_name: self.display_name,
            organization_name: self.organization_name,
        })
    }
}

impl VaultSessions {
    /// The client for the session endpoint named by `gateway`.
    ///
    /// # Errors
    /// [`AuthError::CustodyGateway`] without a configured custody gateway.
    pub(crate) fn from_gateway(
        gateway: Option<&CustodyGateway>,
        origin: &Origin,
    ) -> Result<Self, AuthError> {
        let (http, session_url) = gateway
            .map(CustodyGateway::session_transport)
            .ok_or(AuthError::CustodyGateway)?;
        Ok(Self::new(
            http,
            session_url,
            origin.value.clone(),
            VAULT_TIMEOUT,
        ))
    }

    pub(crate) fn new(http: Client, session_url: Url, origin: String, timeout: Duration) -> Self {
        let mut ready_url = session_url.clone();
        ready_url.set_path(READY_PATH);
        let mut devices_url = session_url.clone();
        devices_url.set_path(DEVICES_PATH);
        let mut approval_url = session_url.clone();
        approval_url.set_path(APPROVAL_PATH);
        let mut policy_url = session_url.clone();
        policy_url.set_path(POLICY_PATH);
        Self {
            http,
            session_url,
            ready_url,
            devices_url,
            approval_url,
            policy_url,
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
                elevation: Elevation {
                    member: reply.may_elevate,
                    admin: reply.may_elevate_admin,
                },
            })),
            (WireStatus::Active, None) => Err(AuthError::Unavailable),
        }
    }

    /// Asks the Vault what the `/devices` page shows for one cookie hash
    /// (contract `internal-devices`).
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
                administrator: reply.administrator,
                waiting: reply.waiting,
                released: reply.released,
            }),
        })
    }

    /// Has the Vault verify an approval assertion and advance the passkey's
    /// counter (`docs/protocol/internal-approval.md`), and returns the new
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
        let challenge = webauthn::b64(challenge);
        let body = serde_json::to_vec(&WireApproval {
            proof: &proof,
            origin: &self.origin,
            challenge: &challenge,
            assertion: WireAssertion {
                credential_id: webauthn::b64(&assertion.credential_id),
                authenticator_data: webauthn::b64(&assertion.authenticator_data),
                client_data_json: webauthn::b64(&assertion.client_data_json),
                signature: webauthn::b64(&assertion.signature),
                user_handle: assertion.user_handle.as_deref().map(webauthn::b64),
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
        if approved.credential_id != webauthn::b64(&assertion.credential_id)
            || approved.user_id != user
        {
            return Err(AuthError::Forbidden);
        }
        Ok(approved.sign_count)
    }

    /// Asks the Vault for the facts of the active policy
    /// (`docs/protocol/internal-policy.md`).
    ///
    /// A timeout, a connection or TLS failure, a non-200 answer (a Vault that
    /// is not ready answers 503) or an answer that cannot be read is
    /// [`AuthError::Unavailable`]: the page shows nothing rather than stale
    /// facts.
    pub(crate) async fn policy(&self) -> Result<PolicyFacts, AuthError> {
        let response = self
            .http
            .get(self.policy_url.clone())
            .header(header::ACCEPT, "application/json")
            .timeout(self.timeout)
            .send()
            .await
            .map_err(|_| AuthError::Unavailable)?;
        if response.status() != StatusCode::OK {
            return Err(AuthError::Unavailable);
        }
        let bytes = read_capped(response).await?;
        serde_json::from_slice(&bytes).map_err(|_| AuthError::Unavailable)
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

/// The Vault applies the active registration and the role lease itself. The
/// console only refuses an answer that is not an SSO session: the Vault never
/// returns one, and the console has no local login to accept it.
fn consistent(lookup: &Lookup) -> bool {
    !lookup.local && lookup.session.oidc_registration.is_some()
}

async fn vault_lookup(
    state: &Console,
    proof: &[u8],
    kind: Kind,
) -> Result<Option<Lookup>, AuthError> {
    Ok(state.sessions.lookup(proof, kind).await?.filter(consistent))
}

/// The session of the request and what the Vault says about confirming again.
pub(crate) async fn lookup(
    state: &Console,
    headers: &HeaderMap,
) -> Result<Option<Lookup>, AuthError> {
    let Some(proof) = state.origin.cookie_hash(headers) else {
        return Ok(None);
    };
    vault_lookup(state, &proof, Kind::Session).await
}

/// The session of the request, if any.
pub(crate) async fn read_session(
    state: &Console,
    headers: &HeaderMap,
) -> Result<Option<Session>, AuthError> {
    Ok(lookup(state, headers).await?.map(|found| found.session))
}

/// Whether the found session may confirm its identity again to gain a role.
pub(crate) fn may_elevate(found: &Lookup) -> bool {
    found.elevation.member
}

/// Whether the session of the request may confirm its identity again to gain a
/// role (an administrator role when `admin_only`). This asks the Vault again,
/// with the request's cookie hash.
pub(crate) async fn can_step_up(
    state: &Console,
    headers: &HeaderMap,
    admin_only: bool,
) -> Result<bool, AuthError> {
    let Some(proof) = state.origin.cookie_hash(headers) else {
        return Ok(false);
    };
    Ok(vault_lookup(state, &proof, Kind::Session)
        .await?
        .is_some_and(|found| {
            if admin_only {
                found.elevation.admin
            } else {
                found.elevation.member
            }
        }))
}

/// The administrator of the request, or the reason there is none.
///
/// No lock is held on the Vault's rows; see the module documentation (D6).
pub(crate) async fn require_admin(
    state: &Console,
    headers: &HeaderMap,
) -> Result<Session, AuthError> {
    let proof = http::required_cookie(&state.origin, headers)?;
    let found = vault_lookup(state, &proof, Kind::Admin)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    http::check_workspace_context(headers, &found.session)?;
    if found.session.is_admin {
        Ok(found.session)
    } else if found.elevation.admin {
        Err(AuthError::AssuranceRequired)
    } else {
        Err(AuthError::Forbidden)
    }
}
