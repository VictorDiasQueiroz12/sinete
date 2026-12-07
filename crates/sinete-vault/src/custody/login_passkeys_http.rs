//! Passkey registration and approval verification on the custody listener
//! (plan 0003, slice L8).
//!
//! - for the gateway peer, with the browser guards of the other login routes
//!   (exact `Origin`, `Sec-Fetch-Site`, body limit, a database permit) and the
//!   same response headers: `POST /account/passkeys/start` and
//!   `POST /account/passkeys`, ports of the console's `approval_keys.rs`;
//! - for the console peer only: `POST /internal/login/approval`, the
//!   contract of `docs/protocol/internal-approval.md`.
//!
//! The gateway does not route the passkey paths here yet; browsers register
//! passkeys through the console until the routing change.

use std::sync::Arc;

use axum::Router;
use axum::body::{self, Body};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sinete_core::webauthn::{Assertion, RelyingParty as CoreRelyingParty};
use sqlx::{Postgres, Transaction};

use super::Custody;
use super::login_http::{self, Failure, LoginState};
use crate::login;
use crate::login::LoginError;
use crate::login::approval::{self, ApprovalError};
use crate::login::passkeys;
use crate::login::session::{self, CookieKind};
use crate::login::store::Session;
use crate::login::webauthn::{self, RegistrationResponse, RelyingParty};

const START_PATH: &str = "/account/passkeys/start";
const FINISH_PATH: &str = "/account/passkeys";
const APPROVAL_PATH: &str = "/internal/login/approval";

/// Largest body of the registration and approval requests.
const MAX_BODY: usize = 32 * 1024;
/// Largest decoded fields of an assertion, as the console's approval route.
const MAX_CREDENTIAL_ID: usize = 1023;
const MAX_AUTHENTICATOR_DATA: usize = 4096;
const MAX_CLIENT_DATA: usize = 4096;
const MAX_SIGNATURE: usize = 512;
const MAX_USER_HANDLE: usize = 64;
const MAX_ATTESTATION: usize = 16384;

/// The routes for the gateway peer. The caller adds the peer check and wraps
/// the result in `login_http::harden`.
pub(super) fn browser_routes(state: &Arc<Custody>) -> Router<Arc<Custody>> {
    Router::new()
        .route(START_PATH, post(start))
        .route(FINISH_PATH, post(finish))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(state),
            login_http::guard,
        ))
}

/// The route for the console peer. The caller adds the peer check and wraps the
/// result in `login_http::no_store`.
pub(super) fn internal_routes() -> Router<Arc<Custody>> {
    Router::new().route(APPROVAL_PATH, post(approval_route))
}

// ---------------------------------------------------------------------------
// Registration, for the browser.
// ---------------------------------------------------------------------------

/// What a registration route answers when it cannot do what was asked.
enum Refusal {
    /// The body is malformed or a field is out of bounds. `400`.
    Bad,
    /// Any other refusal, with the login routes' answers.
    Failed(Failure),
}

impl From<Failure> for Refusal {
    fn from(failure: Failure) -> Self {
        Self::Failed(failure)
    }
}

impl From<LoginError> for Refusal {
    fn from(error: LoginError) -> Self {
        Self::Failed(error.into())
    }
}

impl From<sqlx::Error> for Refusal {
    fn from(error: sqlx::Error) -> Self {
        Self::Failed(error.into())
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Self::Bad => (StatusCode::BAD_REQUEST, "Bad Request").into_response(),
            Self::Failed(failure) => failure.into_response(),
        }
    }
}

/// The administrator session of the request, with its transaction's locks: the
/// console's `require_admin`. A session that could become an administrator by
/// confirming its identity gets the assurance answer, any other gets `403`.
async fn admin_session(
    login: &LoginState,
    headers: &HeaderMap,
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Session, Failure> {
    let token = session::cookie_token(headers, CookieKind::Session).ok_or(Failure::Unauthorized)?;
    let hash = login::proof_hash(&token)?;
    let access = session::lookup(tx, &login.client, login.origin.as_str(), &hash)
        .await?
        .ok_or(Failure::Unauthorized)?;
    if access.session.is_admin {
        Ok(access.session)
    } else if access.may_elevate_admin {
        Err(Failure::AssuranceRequired)
    } else {
        Err(Failure::Forbidden)
    }
}

fn relying_party(state: &Custody) -> Result<RelyingParty, Failure> {
    state
        .origin
        .to_str()
        .ok()
        .and_then(RelyingParty::from_origin)
        .ok_or(Failure::Internal)
}

#[derive(Serialize)]
struct RegistrationOptions {
    challenge: String,
    user_handle: String,
    display_name: String,
    rp_id: String,
    exclude: Vec<String>,
}

/// `POST /account/passkeys/start`: a fresh challenge for the signed-in
/// administrator and the credentials to exclude.
async fn start(State(state): State<Arc<Custody>>, headers: HeaderMap) -> Result<Response, Refusal> {
    let login = login_http::login_state(&state).ok_or(Failure::Unavailable)?;
    let rp = relying_party(&state)?;
    let mut tx = state.db.begin().await?;
    let session = admin_session(login, &headers, &mut tx).await?;
    let approver = passkeys::approver(&mut tx, &session, login.client.issuer())
        .await?
        .ok_or(Failure::Forbidden)?;
    let options = passkeys::start(&mut tx, &session, &approver).await?;
    tx.commit().await?;
    Ok(login_http::json_response(
        StatusCode::OK,
        &RegistrationOptions {
            challenge: options.challenge,
            user_handle: options.user_handle,
            display_name: session.display_name,
            rp_id: rp.id,
            exclude: options.exclude,
        },
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationForm {
    client_data_json: String,
    attestation_object: String,
}

/// Decodes a base64url field with no padding, non-empty and at most `max`
/// bytes once decoded.
fn decode_field(value: &str, max: usize) -> Option<Vec<u8>> {
    if value.is_empty() || value.len() > max * 4 / 3 + 4 {
        return None;
    }
    let bytes = webauthn::unb64(value).ok()?;
    (!bytes.is_empty() && bytes.len() <= max).then_some(bytes)
}

async fn json_body<T: for<'de> Deserialize<'de>>(headers: &HeaderMap, body: Body) -> Option<T> {
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let json = types
        .next()
        .is_some_and(|value| value == "application/json")
        && types.next().is_none();
    if !json {
        return None;
    }
    let bytes = body::to_bytes(body, MAX_BODY).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// `POST /account/passkeys`: verifies the attestation against the session's
/// challenge (taken once, committed before the verification, so a failed
/// attempt cannot be retried against the same challenge) and stores the
/// credential in a second transaction that checks the session and the user
/// are still the same.
async fn finish(State(state): State<Arc<Custody>>, request: Request) -> Result<Response, Refusal> {
    let (parts, body) = request.into_parts();
    let headers = parts.headers;
    let login = login_http::login_state(&state).ok_or(Failure::Unavailable)?;
    let rp = relying_party(&state)?;
    let form: RegistrationForm = json_body(&headers, body).await.ok_or(Refusal::Bad)?;
    let response = RegistrationResponse {
        client_data_json: decode_field(&form.client_data_json, MAX_CLIENT_DATA)
            .ok_or(Refusal::Bad)?,
        attestation_object: decode_field(&form.attestation_object, MAX_ATTESTATION)
            .ok_or(Refusal::Bad)?,
    };

    let mut tx = state.db.begin().await?;
    let session = admin_session(login, &headers, &mut tx).await?;
    let approver = passkeys::approver(&mut tx, &session, login.client.issuer())
        .await?
        .ok_or(Failure::Forbidden)?;
    let challenge = passkeys::take_challenge(&mut tx, &session, &approver)
        .await?
        .ok_or(Failure::OidcAttemptExpired)?;
    tx.commit().await?;

    let credential =
        webauthn::verify_registration(&rp, &challenge, &response).map_err(|_| Refusal::Bad)?;

    let mut tx = state.db.begin().await?;
    let current = admin_session(login, &headers, &mut tx).await?;
    let current_approver = passkeys::approver(&mut tx, &current, login.client.issuer())
        .await?
        .ok_or(Failure::Forbidden)?;
    if current.id != session.id || current_approver.primary_id != approver.primary_id {
        return Err(Failure::Forbidden.into());
    }
    passkeys::register(&mut tx, &session, &approver, &credential)
        .await
        .map_err(|error| match error {
            // A duplicate credential id is the caller's conflict, not a fault.
            LoginError::Storage => Failure::Conflict,
            other => other.into(),
        })?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---------------------------------------------------------------------------
// The internal approval endpoint, for the console.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireAssertion {
    credential_id: String,
    authenticator_data: String,
    client_data_json: String,
    signature: String,
    user_handle: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalRequest {
    /// Base64url, no padding, of the SHA-256 of the session cookie value.
    proof: String,
    /// The console's configured public origin.
    origin: String,
    /// Base64url, no padding, of the 32-byte challenge of the proposal.
    challenge: String,
    assertion: WireAssertion,
}

/// A validated [`ApprovalRequest`].
struct Submission {
    hash: Vec<u8>,
    origin: String,
    challenge: [u8; 32],
    assertion: Assertion,
    user_handle: Option<Vec<u8>>,
}

impl ApprovalRequest {
    fn validate(self) -> Option<Submission> {
        let hash = URL_SAFE_NO_PAD
            .decode(self.proof.as_bytes())
            .ok()
            .filter(|hash| hash.len() == 32)?;
        if self.origin.is_empty()
            || self.origin.len() > 255
            || !self.origin.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return None;
        }
        let challenge: [u8; 32] = webauthn::unb64(&self.challenge).ok()?.try_into().ok()?;
        let wire = self.assertion;
        // A handle that is present must decode; one that is absent stays absent.
        let user_handle = match wire.user_handle.as_deref() {
            Some(handle) => Some(decode_field(handle, MAX_USER_HANDLE)?),
            None => None,
        };
        Some(Submission {
            hash,
            origin: self.origin,
            challenge,
            assertion: Assertion {
                credential_id: decode_field(&wire.credential_id, MAX_CREDENTIAL_ID)?,
                authenticator_data: decode_field(&wire.authenticator_data, MAX_AUTHENTICATOR_DATA)?,
                client_data_json: decode_field(&wire.client_data_json, MAX_CLIENT_DATA)?,
                signature: decode_field(&wire.signature, MAX_SIGNATURE)?,
            },
            user_handle,
        })
    }
}

/// The answers of the approval endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ApprovalAnswer {
    /// `400`: the request is malformed. A bug of the caller.
    InvalidRequest,
    /// `403`: the one answer to every reason the approval is not accepted.
    Refused,
    /// `503`: the database or the policy is not available.
    Unavailable,
    /// `503` with `Retry-After`: no permit for a database transaction is free.
    Busy,
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

impl IntoResponse for ApprovalAnswer {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Self::InvalidRequest => (StatusCode::BAD_REQUEST, "invalid_request"),
            Self::Refused => (StatusCode::FORBIDDEN, "refused"),
            Self::Unavailable | Self::Busy => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        };
        let mut response = login_http::json_response(status, &ErrorBody { error });
        if self == Self::Busy {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        response
    }
}

impl From<ApprovalError> for ApprovalAnswer {
    fn from(error: ApprovalError) -> Self {
        // Storage failures were logged where they happened.
        match error {
            ApprovalError::Refused => Self::Refused,
            ApprovalError::Unavailable => Self::Unavailable,
        }
    }
}

impl From<sqlx::Error> for ApprovalAnswer {
    fn from(_: sqlx::Error) -> Self {
        // The error can echo key values: log that it happened, not what it said.
        tracing::error!("vault approval storage failed");
        Self::Unavailable
    }
}

#[derive(Serialize)]
struct ApprovedBody {
    credential_id: String,
    user_id: String,
    sign_count: u32,
}

/// `POST /internal/login/approval`.
async fn approval_route(State(state): State<Arc<Custody>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    match approve(&state, &parts.headers, body).await {
        Ok(response) => response,
        Err(answer) => answer.into_response(),
    }
}

async fn approve(
    state: &Custody,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, ApprovalAnswer> {
    let request: ApprovalRequest = json_body(headers, body)
        .await
        .ok_or(ApprovalAnswer::InvalidRequest)?;
    let submission = request.validate().ok_or(ApprovalAnswer::InvalidRequest)?;
    // The approval endpoint has its own permits, so a burst of approvals cannot
    // starve the browser routes or the console's session lookups. None free:
    // answer at once, as the browser routes do.
    let Ok(_permit) = Arc::clone(&state.approval_permits).try_acquire_owned() else {
        return Err(ApprovalAnswer::Busy);
    };
    let login = login_http::login_state(state).ok_or(ApprovalAnswer::Unavailable)?;
    let origin = state
        .origin
        .to_str()
        .map_err(|_| ApprovalAnswer::Unavailable)?;
    // The approval is for the console's own origin and nobody else's.
    if submission.origin != origin {
        tracing::debug!("vault approval refused: origin");
        return Err(ApprovalAnswer::Refused);
    }
    let rp = CoreRelyingParty {
        id: RelyingParty::from_origin(origin)
            .ok_or(ApprovalAnswer::Unavailable)?
            .id,
        origins: vec![origin.to_owned()],
    };
    let mut tx = state.db.begin().await?;
    let found = session::resolve(&mut tx, &login.client, origin, &submission.hash)
        .await
        .map_err(|error| match error {
            // Not a refusal of this approval: nothing can be verified now.
            LoginError::InactivePolicy => ApprovalAnswer::Unavailable,
            LoginError::Storage => {
                tracing::error!(error = %error, "vault approval storage failed");
                ApprovalAnswer::Unavailable
            }
            _ => {
                tracing::debug!("vault approval refused: session");
                ApprovalAnswer::Refused
            }
        })?;
    let Some((session, _local)) = found.filter(|(session, _)| session.is_admin) else {
        tracing::debug!("vault approval refused: session");
        return Err(ApprovalAnswer::Refused);
    };
    let approved = approval::verify(
        &mut tx,
        &session,
        login.client.issuer(),
        &rp,
        &submission.challenge,
        &submission.assertion,
        submission.user_handle.as_deref(),
    )
    .await?;
    tx.commit().await?;
    Ok(login_http::json_response(
        StatusCode::OK,
        &ApprovedBody {
            credential_id: webauthn::b64(&approved.credential_id),
            user_id: approved.user_id,
            sign_count: approved.sign_count,
        },
    ))
}

/// Whether `text` is a well-formed approval request (tests only).
#[cfg(test)]
pub(super) fn validate_approval(text: &str) -> bool {
    serde_json::from_str::<ApprovalRequest>(text)
        .ok()
        .and_then(ApprovalRequest::validate)
        .is_some()
}
