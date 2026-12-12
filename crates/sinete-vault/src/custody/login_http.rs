//! The login routes of the custody listener (plan 0003, slice L3).
//!
//! Two groups, both mounted only in the single-origin gateway mode:
//!
//! - for the gateway peer, and only when the operator configured an OIDC policy
//!   file: `POST /auth/oidc/login`, `GET /auth/oidc/callback`,
//!   `POST /auth/oidc/reauth` and `POST /auth/logout`, with the guards of the
//!   console's `protect` (exact `Origin`, `Sec-Fetch-Site`, body limit, rate
//!   budget) and the console's response headers;
//! - for the console peer: `POST /internal/login/session` and
//!   `GET /internal/login/ready`, the transitional contract of
//!   `docs/protocol/internal-session.md`, and `GET /internal/login/policy`,
//!   the active policy's facts (`docs/protocol/internal-policy.md`).
//!
//! The handlers are ports of the console's (`sinete-site`, `oidc_routes.rs` and
//! `http.rs`). The gateway does not route to them yet.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{self, SHA256};
use axum::Router;
use axum::body::{self, Body};
use axum::extract::{RawQuery, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sinete_db::custody_sso;
use sinete_keys::a1::LoginPendingKey;
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{Custody, login_pairing_http};
use crate::login;
use crate::login::LoginError;
use crate::login::fetch::FetchGuard;
use crate::login::oidc::{
    self, CALLBACK_PATH, Callback, FederatedIdentity, FederatedRole, Flow, OidcClient, OidcError,
    OidcFiles, Origin, PolicySummary, PrivilegedLease, VerifiedObservation,
};
use crate::login::pages::{self, AccessPage, ConfirmationOutcome};
use crate::login::session::{self, CookieKind};
use crate::login::store::{self, Restriction, TakenLogin};

const LOGIN_PATH: &str = "/auth/oidc/login";
const REAUTH_PATH: &str = "/auth/oidc/reauth";
const LOGOUT_PATH: &str = "/auth/logout";
const SESSION_PATH: &str = "/internal/login/session";
const READY_PATH: &str = "/internal/login/ready";
const POLICY_PATH: &str = "/internal/login/policy";

/// Largest declared body a browser route accepts. Only the passkey registration
/// reads one.
const MAX_BROWSER_BODY: u64 = 32 * 1024;
/// Largest body of the internal session endpoint.
const MAX_INTERNAL_BODY: usize = 4 * 1024;
/// How long a client may keep a budget of requests.
const AUTH_WINDOW: Duration = Duration::from_secs(60);
/// Requests of the budget per window, per process.
const AUTH_REQUESTS: u16 = 120;
/// Most client keys a [`KeyedBudget`] tracks at once. Past it, a new key shares
/// one overflow window, so memory stays bounded whoever sends the keys.
const MAX_BUDGET_KEYS: usize = 4096;
/// Time between attempts to build the OIDC client until one succeeds.
const SETUP_RETRY: Duration = Duration::from_secs(30);

const STRICT_TRANSPORT_SECURITY: &str = "max-age=63072000; includeSubDomains";
const CONTENT_POLICY: &str = concat!(
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; ",
    "base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
);
/// Powerful features off, except `WebAuthn` for this origin: the console's value.
const PERMISSIONS_POLICY: &str = "accelerometer=(), autoplay=(), camera=(), \
     display-capture=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), \
     midi=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), \
     publickey-credentials-create=(self), publickey-credentials-get=(self)";

/// A fixed window of requests, as the console's `AuthBudget`.
pub(super) struct AuthBudget {
    started: Instant,
    remaining: u16,
}

impl AuthBudget {
    pub(super) fn new() -> Self {
        Self {
            started: Instant::now(),
            remaining: AUTH_REQUESTS,
        }
    }

    fn started_at(now: Instant) -> Self {
        Self {
            started: now,
            remaining: AUTH_REQUESTS,
        }
    }

    pub(super) fn take(&mut self, now: Instant) -> bool {
        if now.duration_since(self.started) >= AUTH_WINDOW {
            self.started = now;
            self.remaining = AUTH_REQUESTS;
        }
        let Some(remaining) = self.remaining.checked_sub(1) else {
            return false;
        };
        self.remaining = remaining;
        true
    }
}

/// One [`AuthBudget`] window per client key (an address, a session hash, a
/// device id), so that one client spending its requests does not take another's.
///
/// At most [`MAX_BUDGET_KEYS`] keys are tracked. When the map is full, windows
/// that have ended are dropped; if it is still full, a key not yet tracked
/// shares one overflow window with every other such key, so a flood of new keys
/// can slow other new keys but never grows memory and never touches a tracked
/// client.
pub(super) struct KeyedBudget {
    windows: HashMap<Vec<u8>, AuthBudget>,
    overflow: AuthBudget,
}

impl KeyedBudget {
    pub(super) fn new() -> Self {
        Self {
            windows: HashMap::new(),
            overflow: AuthBudget::new(),
        }
    }

    /// Takes one request from the window of `key`.
    pub(super) fn take(&mut self, key: &[u8], now: Instant) -> bool {
        if !self.windows.contains_key(key) {
            if self.windows.len() >= MAX_BUDGET_KEYS {
                self.windows
                    .retain(|_, window| now.duration_since(window.started) < AUTH_WINDOW);
            }
            if self.windows.len() >= MAX_BUDGET_KEYS {
                return self.overflow.take(now);
            }
            self.windows
                .insert(key.to_vec(), AuthBudget::started_at(now));
        }
        self.windows
            .get_mut(key)
            .is_some_and(|window| window.take(now))
    }

    /// How many keys are tracked.
    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.windows.len()
    }
}

/// The built OIDC client and what the handlers need around it.
pub(super) struct LoginState {
    pub(super) client: OidcClient,
    pub(super) origin: Origin,
    /// The registration the policy file computes, before it is bound to the
    /// active revision. `ready` compares the database's answer for it.
    fingerprint: [u8; 32],
    /// Budget of the sign-in starters (login and reauth), per process.
    budget: Mutex<AuthBudget>,
    /// Budget of the callbacks, per process and separate from `budget`, so a
    /// flood of one cannot deny the other.
    callback_budget: Mutex<AuthBudget>,
    /// Budgets of the pairing routes (slice L9), per process.
    pairing: login_pairing_http::Budgets,
}

impl LoginState {
    /// The OIDC client and the console origin, for the pairing routes.
    pub(super) fn parts(&self) -> (&OidcClient, &Origin) {
        (&self.client, &self.origin)
    }

    /// The budgets of the pairing routes.
    pub(super) fn pairing(&self) -> &login_pairing_http::Budgets {
        &self.pairing
    }

    fn allows_request(&self) -> bool {
        self.budget
            .lock()
            .is_ok_and(|mut budget| budget.take(Instant::now()))
    }

    fn allows_callback(&self) -> bool {
        self.callback_budget
            .lock()
            .is_ok_and(|mut budget| budget.take(Instant::now()))
    }
}

/// Holds the login state once it exists.
pub(super) type LoginSlot = OnceLock<LoginState>;

pub(super) fn login_state(state: &Custody) -> Option<&LoginState> {
    state.login.as_ref().and_then(|slot| slot.get())
}

/// Why the login state could not be built. The messages are fixed: they carry
/// nothing of the policy file, the provider's answer or a secret.
#[derive(Debug, thiserror::Error)]
pub(super) enum SetupError {
    /// `public_origin` is not a canonical HTTPS origin.
    #[error("public_origin is not a valid login origin")]
    Origin,
    /// The policy file or the provider's discovery was refused. The message is
    /// the OIDC client's own fixed category.
    #[error("{0}")]
    Oidc(#[from] OidcError),
    /// The policy file's fingerprint is not the active revision's.
    #[error("the policy file does not match the active revision")]
    Inactive,
    /// The fingerprint or the active revision could not be read.
    #[error("the active revision could not be read")]
    Database,
}

/// Everything [`prepare`] needs to build the login state.
pub(super) struct Setup {
    pub(super) slot: Option<Arc<LoginSlot>>,
    pub(super) files: Option<OidcFiles>,
    pub(super) origin: String,
    pub(super) pending_key: LoginPendingKey,
    pub(super) fetch: FetchGuard,
}

/// Builds the OIDC client, binds it to the active revision and publishes it in
/// the slot, retrying until it works: the provider may be unreachable when the
/// Vault starts, and the operator may activate the revision afterwards. It
/// never returns; with no policy file it just waits.
pub(super) async fn prepare(setup: &Setup, db: &PgPool, registration: &OnceLock<[u8; 32]>) {
    if let (Some(slot), Some(files)) = (&setup.slot, &setup.files) {
        let state = retry_until(SETUP_RETRY, || build(setup, files, db)).await;
        if let Ok(bound) = state.client.registration().try_into() {
            let _ = registration.set(bound);
        }
        let _ = slot.set(state);
        tracing::info!("login in the vault is ready");
    }
    std::future::pending::<()>().await;
}

/// Runs `attempt` until it succeeds, waiting `pause` after each failure and
/// logging its fixed message (never more than that).
async fn retry_until<T, E, F, Fut>(pause: Duration, mut attempt: F) -> T
where
    E: std::fmt::Display,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    loop {
        match attempt().await {
            Ok(value) => return value,
            Err(error) => {
                tracing::warn!(reason = %error, "login in the vault is not available yet");
            }
        }
        tokio::time::sleep(pause).await;
    }
}

/// Builds the login state from the policy file: parses it, discovers the
/// provider, and binds the client to the active revision. Fails with
/// [`SetupError::Inactive`] when the file's fingerprint is not the active
/// revision's, and with the OIDC client's category when the provider cannot be
/// trusted or reached.
pub(super) async fn build(
    setup: &Setup,
    files: &OidcFiles,
    db: &PgPool,
) -> Result<LoginState, SetupError> {
    let origin = Origin::parse(&setup.origin).map_err(|_| SetupError::Origin)?;
    let mut client =
        oidc::configured(files, &origin, setup.pending_key.clone(), &setup.fetch).await?;
    let fingerprint: [u8; 32] = client
        .registration()
        .try_into()
        .map_err(|_| SetupError::Database)?;
    // The policy file has one format: the registration must be the
    // activated one, even at revision zero.
    let registration =
        custody_sso::binding(db, &fingerprint)
            .await
            .map_err(|error| match error {
                custody_sso::Error::Inactive => SetupError::Inactive,
                _ => SetupError::Database,
            })?;
    client.bind_registration(registration);
    Ok(LoginState {
        client,
        origin,
        fingerprint,
        budget: Mutex::new(AuthBudget::new()),
        callback_budget: Mutex::new(AuthBudget::new()),
        pairing: login_pairing_http::Budgets::new(),
    })
}

/// The routes for the gateway peer. The caller adds the peer check and wraps
/// the result in [`harden`], so that a refusal of the peer check or of the
/// method carries the headers too.
pub(super) fn browser_routes(state: &Arc<Custody>) -> Router<Arc<Custody>> {
    Router::new()
        .route(LOGIN_PATH, post(login_start))
        .route(CALLBACK_PATH, get(callback))
        .route(REAUTH_PATH, post(reauth_start))
        .route(LOGOUT_PATH, post(logout))
        .merge(super::login_admin_http::routes())
        .route_layer(middleware::from_fn_with_state(Arc::clone(state), guard))
}

/// The routes for the console peer. The caller adds the peer check and wraps
/// the result in [`no_store`].
pub(super) fn internal_routes() -> Router<Arc<Custody>> {
    Router::new()
        .route(SESSION_PATH, post(session_lookup))
        .route(READY_PATH, get(ready))
        .route(POLICY_PATH, get(policy))
}

/// What a login route answers when it cannot do what was asked. The texts and
/// the pages are the console's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Failure {
    /// The request is not allowed (origin, fetch site, or a signed-in browser
    /// starting a sign-in). `403`.
    Forbidden,
    /// No valid session or pending login. `401`.
    Unauthorized,
    /// The write conflicts with the installed organization. `409`.
    Conflict,
    /// The budget of this kind of request is spent. `429` with `Retry-After`.
    TooManyRequests,
    /// The declared body is over the limit. `413`.
    TooLarge,
    /// No permit for a database transaction is free. `503` with `Retry-After`.
    Busy,
    /// Login is not built yet, or this Vault's registration is not the active
    /// one. `503`.
    Unavailable,
    /// Storage, ledger or randomness failed. `500`.
    Internal,
    /// The identity is not admitted. `403`, with a page.
    AdmissionDenied,
    /// The first sign-in of an installation needs an administrator. `403`, with a page.
    BootstrapRoleRequired,
    /// The provider did not prove the configured level to sign in. `403`, with a page.
    LoginAssuranceRequired,
    /// The operation needs a recent confirmation. `403`, with a page.
    AssuranceRequired,
    /// The sign-in attempt expired, was used, or never matched. `401`, with a page.
    OidcAttemptExpired,
    /// The provider's response could not be accepted. `400`, with a page.
    OidcFailed,
    /// The provider confirmed another account. `403`, with a page.
    OidcAccountMismatch,
}

impl Failure {
    fn page(self) -> Option<AccessPage> {
        match self {
            Self::AdmissionDenied => Some(AccessPage::AdmissionDenied),
            Self::BootstrapRoleRequired => Some(AccessPage::BootstrapRoleRequired),
            Self::LoginAssuranceRequired => Some(AccessPage::LoginAssuranceRequired),
            Self::AssuranceRequired => Some(AccessPage::AssuranceRequired),
            Self::OidcAttemptExpired => Some(AccessPage::OidcAttemptExpired),
            Self::OidcFailed => Some(AccessPage::OidcFailed),
            Self::OidcAccountMismatch => Some(AccessPage::OidcAccountMismatch),
            _ => None,
        }
    }

    fn status(self) -> StatusCode {
        match self {
            Self::OidcFailed => StatusCode::BAD_REQUEST,
            Self::Conflict => StatusCode::CONFLICT,
            Self::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Unauthorized | Self::OidcAttemptExpired => StatusCode::UNAUTHORIZED,
            Self::Forbidden
            | Self::AdmissionDenied
            | Self::BootstrapRoleRequired
            | Self::LoginAssuranceRequired
            | Self::AssuranceRequired
            | Self::OidcAccountMismatch => StatusCode::FORBIDDEN,
            Self::Busy | Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let status = self.status();
        let mut response = match self.page() {
            Some(page) => (status, page.render()).into_response(),
            None => (status, status.canonical_reason().unwrap_or("error")).into_response(),
        };
        match self {
            Self::AssuranceRequired => {
                response.headers_mut().insert(
                    "x-sinete-auth-result",
                    HeaderValue::from_static("assurance-required"),
                );
            }
            Self::TooManyRequests => {
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
            }
            Self::Busy => {
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            }
            _ => {}
        }
        response
    }
}

impl From<LoginError> for Failure {
    fn from(error: LoginError) -> Self {
        match error {
            LoginError::Unauthorized => Self::Unauthorized,
            // This Vault's registration is no longer the active one: it cannot
            // serve login, whoever asks. Not an unauthorized request.
            LoginError::InactivePolicy => Self::Unavailable,
            LoginError::Conflict => Self::Conflict,
            LoginError::AdmissionDenied => Self::AdmissionDenied,
            LoginError::BootstrapRoleRequired => Self::BootstrapRoleRequired,
            LoginError::LoginAssuranceRequired => Self::LoginAssuranceRequired,
            LoginError::AccountMismatch => Self::OidcAccountMismatch,
            LoginError::Storage | LoginError::Audit | LoginError::Random | LoginError::Encoding => {
                // The variants carry no data: nothing of a row or a token.
                tracing::error!(error = %error, "vault login operation failed");
                Self::Internal
            }
        }
    }
}

impl From<sqlx::Error> for Failure {
    fn from(_: sqlx::Error) -> Self {
        LoginError::Storage.into()
    }
}

/// Whether the browser says a state-changing request comes from this origin:
/// every `Sec-Fetch-Site` value other than `same-origin` is refused. A request
/// without the header passes, as the console's check does: non-browser clients
/// do not send it, and the exact `Origin` check still applies. Behind a gateway
/// that strips the header this check is inert; the gateway must forward it
/// (slice L6, decision D7).
pub(super) fn fetch_site_allows(headers: &HeaderMap) -> bool {
    headers
        .get_all("sec-fetch-site")
        .iter()
        .all(|value| value.as_bytes() == b"same-origin")
}

/// Whether exactly one `Origin` header is present and it is `origin`.
fn origin_accepts(headers: &HeaderMap, origin: &HeaderValue) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    origins.next().is_some_and(|value| value == origin) && origins.next().is_none()
}

/// The console's `protect` for the Vault's browser routes: a `POST` needs the
/// exact origin and a fetch site that is not cross-site, and the sign-in
/// starters are rate limited. A declared length over the limit is refused here;
/// the handlers that read a body (the passkey registration) bound it again
/// themselves.
pub(super) async fn guard(
    State(state): State<Arc<Custody>>,
    request: Request,
    next: Next,
) -> Response {
    if request.method() == Method::POST {
        let headers = request.headers();
        if !fetch_site_allows(headers) || !origin_accepts(headers, &state.origin) {
            return Failure::Forbidden.into_response();
        }
        let too_large = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|length| length > MAX_BROWSER_BODY);
        if too_large {
            return Failure::TooLarge.into_response();
        }
        if matches!(request.uri().path(), LOGIN_PATH | REAUTH_PATH)
            && login_state(&state).is_some_and(|login| !login.allows_request())
        {
            return Failure::TooManyRequests.into_response();
        }
    } else if request.uri().path() == CALLBACK_PATH
        && login_state(&state).is_some_and(|login| !login.allows_callback())
    {
        return Failure::TooManyRequests.into_response();
    }
    // Every browser route takes a permit before it opens a transaction, so
    // these routes never hold more than their share of the custody pool and
    // the console's session lookups always find a connection. No queueing: a
    // route without a free permit answers 503 at once.
    let Ok(_permit) = Arc::clone(&state.login_permits).try_acquire_owned() else {
        return Failure::Busy.into_response();
    };
    next.run(request).await
}

/// Adds the headers every response of the browser routes carries: the console's
/// page headers and its hardening headers (`harden_response`).
pub(super) async fn harden(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // None of these pages has a form. A page with a form would need
    // `same-origin` instead: with `no-referrer` browsers send `Origin: null`
    // on the form's POST, and the exact-origin check would refuse it.
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_POLICY),
    );
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static(STRICT_TRANSPORT_SECURITY),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(PERMISSIONS_POLICY),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    response
}

/// Marks every response of the internal routes `no-store` and `nosniff`.
pub(super) async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// The session behind the browser's session cookie, if there is one.
async fn read_session(
    state: &Custody,
    login: &LoginState,
    headers: &HeaderMap,
) -> Result<Option<store::Session>, Failure> {
    let Some(token) = session::cookie_token(headers, CookieKind::Session) else {
        return Ok(None);
    };
    let hash = login::proof_hash(&token)?;
    let mut tx = state.db.begin().await?;
    let found = session::resolve(&mut tx, &login.client, login.origin.as_str(), &hash).await?;
    tx.commit().await?;
    Ok(found.map(|(session, _local)| session))
}

async fn login_start(
    State(state): State<Arc<Custody>>,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    let login = login_state(&state).ok_or(Failure::Unavailable)?;
    if read_session(&state, login, &headers).await?.is_some() {
        return Err(Failure::Forbidden);
    }
    start(&state, login, Flow::Login).await
}

async fn reauth_start(
    State(state): State<Arc<Custody>>,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    let login = login_state(&state).ok_or(Failure::Unavailable)?;
    let session = read_session(&state, login, &headers)
        .await?
        .ok_or(Failure::Unauthorized)?;
    start(&state, login, Flow::Reauth(session.id)).await
}

/// Begins an authorization-code flow: stores the sealed pending state against
/// the browser binding and answers with the page that hands the person to the
/// provider. A confirmation (`Flow::Reauth`) names the session it is for.
async fn start(state: &Custody, login: &LoginState, flow: Flow) -> Result<Response, Failure> {
    let client = &login.client;
    let mut tx = state.db.begin().await?;
    store::require_current(&mut tx, client.registration()).await?;
    let require_fresh_auth = match flow {
        Flow::Login if client.privileged_requires_mfa() => {
            store::installation_is_empty(&mut tx).await?
        }
        Flow::Reauth(_) => client.has_accepted_acr(),
        Flow::Link => true,
        Flow::Login => false,
    };
    let request = client
        .begin(false, require_fresh_auth)
        .map_err(|_| Failure::Internal)?;
    let browser = login::new_proof()?;
    let sealed = client
        .seal_pending(&request.pending, &login::proof_hash(&browser)?, flow)
        .map_err(|_| Failure::Internal)?;
    let expires_at = i64::try_from(request.pending.expires_at()).map_err(|_| Failure::Internal)?;
    let reauth = match flow {
        Flow::Reauth(session) => Some(session),
        Flow::Login | Flow::Link => None,
    };
    let mut response = pages::oidc_continue(request.location.expose_secret()).into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        session::set_cookie(CookieKind::Oidc, Some(&browser))?,
    );
    store::save_pending(
        &mut tx,
        digest::digest(&SHA256, request.pending.state().as_bytes()).as_ref(),
        &browser,
        None,
        reauth,
        &sealed,
        expires_at,
    )
    .await?;
    tx.commit().await?;
    Ok(response)
}

async fn callback(
    State(state): State<Arc<Custody>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, Failure> {
    let login = login_state(&state).ok_or(Failure::Unavailable)?;
    let client = &login.client;
    let browser =
        session::cookie_token(&headers, CookieKind::Oidc).ok_or(Failure::OidcAttemptExpired)?;
    let callback = Callback::parse(query.as_deref().ok_or(Failure::OidcFailed)?)
        .map_err(|_| Failure::OidcFailed)?;
    let mut tx = state.db.begin().await?;
    store::require_current(&mut tx, client.registration()).await?;
    // Commit the one-time take before contacting the provider. The row is
    // gone for a replay, and for any other browser it never matched.
    let taken = store::take_pending(
        &mut tx,
        digest::digest(&SHA256, callback.state().as_bytes()).as_ref(),
        &browser,
        client.registration(),
    )
    .await
    .map_err(|error| match error {
        LoginError::Unauthorized => Failure::OidcAttemptExpired,
        other => other.into(),
    })?;
    tx.commit().await?;

    let result = complete(&state, login, &browser, taken, callback).await;
    let mut response = result.into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        session::set_cookie(CookieKind::Oidc, None)?,
    );
    Ok(response)
}

/// What a taken pending login was started for, from its unsealed columns. The
/// sealed state is bound to the flow and, for a confirmation, to the session
/// id, so rewriting either column makes the row unopenable.
fn flow_of(taken: &TakenLogin) -> Option<Flow> {
    match (taken.link_session_id, taken.reauth_session_id) {
        (None, None) => Some(Flow::Login),
        (None, Some(session)) => Some(Flow::Reauth(session)),
        (Some(_), None) => Some(Flow::Link),
        (Some(_), Some(_)) => None,
    }
}

async fn complete(
    state: &Custody,
    login: &LoginState,
    browser: &SecretString,
    taken: TakenLogin,
    callback: Callback,
) -> Result<Response, Failure> {
    let client = &login.client;
    // The Vault serves no link flow: the console's link route is dead in custody.
    let flow = flow_of(&taken)
        .filter(|flow| *flow != Flow::Link)
        .ok_or(Failure::Forbidden)?;
    let uri = format!("{}{CALLBACK_PATH}", login.origin.as_str());
    let pending = client
        .open_pending(
            callback.state(),
            &login::proof_hash(browser)?,
            flow,
            taken.pending,
        )
        .map_err(|error| callback_error(&error, false))?;
    let requested_at = pending.requested_at();
    let confirming_user = match flow {
        Flow::Reauth(_) => Some(taken.reauth_user_id.ok_or(Failure::OidcAttemptExpired)?),
        Flow::Login | Flow::Link => None,
    };
    let identity = match client
        .complete(
            &uri,
            pending,
            callback,
            confirming_user.is_some() && client.has_accepted_acr(),
        )
        .await
    {
        Ok(identity) => identity,
        Err(error) => return complete_rejected(state, login, confirming_user, &error).await,
    };
    let role_reduced =
        persist_returned_demotion(state, login, confirming_user, &identity, requested_at).await?;
    finish(
        state,
        login,
        taken.reauth_session_id,
        &identity,
        role_reduced,
    )
    .await
}

/// Issues the session (a sign-in) or rotates it (a confirmation) in one
/// transaction with its ledger event: if the commit or the ledger fails, no
/// session exists.
async fn finish(
    state: &Custody,
    login: &LoginState,
    reauth_session: Option<Uuid>,
    identity: &FederatedIdentity,
    role_reduced: bool,
) -> Result<Response, Failure> {
    let client = &login.client;
    let mut tx = state.db.begin().await?;
    store::require_current(&mut tx, client.registration()).await?;
    let response = if let Some(previous) = reauth_session {
        let proof = login::new_proof()?;
        let rotation = store::rotate_session(
            &mut tx,
            login.origin.as_str(),
            client.registration(),
            previous,
            identity,
            &proof,
        )
        .await;
        let (_, had_privileged_role) = match rotation {
            Err(LoginError::Unauthorized) if role_reduced => {
                tx.rollback().await?;
                return Ok(demotion_response());
            }
            result => result?,
        };
        let (status, outcome) = reauth_outcome(
            client.has_accepted_acr(),
            identity,
            role_reduced,
            had_privileged_role,
        );
        let mut response = (status, pages::reauth_result(outcome)).into_response();
        response.headers_mut().append(
            header::SET_COOKIE,
            session::set_cookie(CookieKind::Session, Some(&proof))?,
        );
        response
    } else {
        sign_in(login, &mut tx, identity).await?
    };
    tx.commit().await?;
    Ok(response)
}

async fn sign_in(
    login: &LoginState,
    tx: &mut Transaction<'_, Postgres>,
    identity: &FederatedIdentity,
) -> Result<Response, Failure> {
    let client = &login.client;
    let admin = client.admin_policy();
    let (user, organization) =
        store::provision_sso_account(tx, login.origin.as_str(), &admin.organization, identity)
            .await?;
    let proof = login::new_proof()?;
    let mut response = pages::oidc_success().into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        session::set_cookie(CookieKind::Session, Some(&proof))?,
    );
    let id = store::issue_session(tx, client.registration(), identity, user, &proof).await?;
    store::record_session(tx, identity.role, user, organization, id, None).await?;
    Ok(response)
}

/// What a confirmation achieved, from what the token proved and what the
/// session held before.
#[allow(
    clippy::fn_params_excessive_bools,
    reason = "one flat decision table over independent facts; a struct would only rename them"
)]
fn reauth_outcome(
    has_accepted_acr: bool,
    identity: &FederatedIdentity,
    role_reduced: bool,
    had_privileged_role: bool,
) -> (StatusCode, ConfirmationOutcome) {
    match (
        matches!(identity.privilege, Some(PrivilegedLease::VerifiedUntil(_))),
        identity.use_confirmed_until.is_some(),
        role_reduced || (had_privileged_role && identity.role == FederatedRole::Member),
    ) {
        (true, _, _) => (StatusCode::OK, ConfirmationOutcome::Privileged),
        (false, true, true) => (StatusCode::OK, ConfirmationOutcome::UseAfterDemotion),
        (false, true, false) => (StatusCode::OK, ConfirmationOutcome::Use),
        (false, false, true) => (StatusCode::FORBIDDEN, ConfirmationOutcome::Demoted),
        (false, false, false) if !has_accepted_acr => {
            (StatusCode::FORBIDDEN, ConfirmationOutcome::UseUnavailable)
        }
        (false, false, false) => (StatusCode::FORBIDDEN, ConfirmationOutcome::NeedsProof),
    }
}

fn callback_error(error: &OidcError, confirming: bool) -> Failure {
    match error {
        OidcError::AdmissionDenied(_) => Failure::AdmissionDenied,
        OidcError::AssuranceRequired { .. } if confirming => Failure::AssuranceRequired,
        OidcError::AssuranceRequired { .. } => Failure::LoginAssuranceRequired,
        OidcError::InvalidTransaction => Failure::OidcAttemptExpired,
        _ => {
            // OidcError has fixed categories. Never log callback parameters or claims.
            tracing::warn!(reason = %error, "vault SSO response rejected");
            Failure::OidcFailed
        }
    }
}

async fn complete_rejected(
    state: &Custody,
    login: &LoginState,
    confirming_user: Option<Uuid>,
    error: &OidcError,
) -> Result<Response, Failure> {
    let confirming = confirming_user.is_some();
    let (identity, restriction) = match error {
        OidcError::AdmissionDenied(identity) => (identity, Restriction::Admission),
        OidcError::AssuranceRequired { observation, role } => {
            (observation, Restriction::Role(*role))
        }
        _ => return Err(callback_error(error, confirming)),
    };
    let changed = persist_restriction(state, login, confirming_user, identity, restriction).await?;
    if changed && confirming && matches!(restriction, Restriction::Role(_)) {
        return Ok(demotion_response());
    }
    Err(callback_error(error, confirming))
}

fn demotion_response() -> Response {
    (
        StatusCode::FORBIDDEN,
        pages::reauth_result(ConfirmationOutcome::Demoted),
    )
        .into_response()
}

async fn persist_returned_demotion(
    state: &Custody,
    login: &LoginState,
    confirming_user: Option<Uuid>,
    identity: &FederatedIdentity,
    requested_at: u64,
) -> Result<bool, Failure> {
    // A different callback may replace the starting session while the provider
    // responds. Commit any restriction for its verified owner before rotation.
    if identity.role == FederatedRole::Administrator || confirming_user.is_none() {
        return Ok(false);
    }
    let Some(observation) = identity.recent_observation(requested_at) else {
        return Ok(false);
    };
    persist_restriction(
        state,
        login,
        confirming_user,
        &observation,
        Restriction::Role(identity.role),
    )
    .await
}

async fn persist_restriction(
    state: &Custody,
    login: &LoginState,
    confirming_user: Option<Uuid>,
    identity: &VerifiedObservation,
    restriction: Restriction,
) -> Result<bool, Failure> {
    let mut tx = state.db.begin().await?;
    store::require_current(&mut tx, login.client.registration()).await?;
    let changed = store::restrict(
        &mut tx,
        login.origin.as_str(),
        confirming_user,
        identity,
        restriction,
    )
    .await?;
    tx.commit().await?;
    Ok(changed)
}

async fn logout(State(state): State<Arc<Custody>>, headers: HeaderMap) -> Response {
    // Logout does not depend on the OIDC client: with login not built (the
    // provider is down, or the policy is not the active revision) a person can
    // still end their session. The origin is the configured console origin.
    let outcome = end_session(&state, &headers).await;
    let mut response = match outcome {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(failure) => failure.into_response(),
    };
    // The cookie is cleared whatever the outcome, as the console does.
    if let Ok(cleared) = session::set_cookie(CookieKind::Session, None) {
        response.headers_mut().append(header::SET_COOKIE, cleared);
    }
    response
}

async fn end_session(state: &Custody, headers: &HeaderMap) -> Result<(), Failure> {
    let Some(token) = session::cookie_token(headers, CookieKind::Session) else {
        return Ok(());
    };
    let origin = state.origin.to_str().map_err(|_| Failure::Internal)?;
    let mut tx = state.db.begin().await?;
    if let Some(session) = store::session(&mut *tx, origin, &token, true).await? {
        store::end_session(&mut tx, &session).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// A refusal of the internal endpoints, in the contract's two shapes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InternalError {
    /// `400`: the request is malformed. A bug of the caller.
    InvalidRequest,
    /// `503`: the database or the policy is not available. Never "signed out".
    Unavailable,
}

impl IntoResponse for InternalError {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Self::InvalidRequest => (StatusCode::BAD_REQUEST, "invalid_request"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        };
        json_response(status, &ErrorBody { error })
    }
}

impl From<LoginError> for InternalError {
    fn from(error: LoginError) -> Self {
        // An inactive registration is "policy not available" here, not an
        // unauthorized session: the site must not read it as signed out.
        if !matches!(error, LoginError::InactivePolicy) {
            tracing::error!(error = %error, "vault session lookup failed");
        }
        Self::Unavailable
    }
}

impl From<sqlx::Error> for InternalError {
    fn from(_: sqlx::Error) -> Self {
        LoginError::Storage.into()
    }
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

pub(super) fn json_response(status: StatusCode, body: &impl Serialize) -> Response {
    match serde_json::to_vec(body) {
        Ok(bytes) => (status, [(header::CONTENT_TYPE, "application/json")], bytes).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// What the console asks of the session endpoint.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionRequest {
    /// Base64url, no padding, of the SHA-256 of the session cookie value.
    proof: String,
    /// The console's configured public origin.
    origin: String,
    /// `session` or `admin`.
    #[allow(
        dead_code,
        reason = "the contract fixes the field; both kinds are answered alike and the console decides"
    )]
    kind: SessionKind,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum SessionKind {
    Session,
    Admin,
}

/// A validated [`SessionRequest`].
struct Lookup {
    hash: Vec<u8>,
    origin: String,
}

async fn parse_session_request(headers: &HeaderMap, body: Body) -> Result<Lookup, InternalError> {
    let mut content_types = headers.get_all(header::CONTENT_TYPE).iter();
    let json = content_types
        .next()
        .is_some_and(|value| value == "application/json")
        && content_types.next().is_none();
    if !json {
        return Err(InternalError::InvalidRequest);
    }
    let bytes = body::to_bytes(body, MAX_INTERNAL_BODY)
        .await
        .map_err(|_| InternalError::InvalidRequest)?;
    let request: SessionRequest =
        serde_json::from_slice(&bytes).map_err(|_| InternalError::InvalidRequest)?;
    let hash = URL_SAFE_NO_PAD
        .decode(request.proof.as_bytes())
        .ok()
        .filter(|hash| hash.len() == 32)
        .ok_or(InternalError::InvalidRequest)?;
    if request.origin.is_empty()
        || request.origin.len() > 255
        || !request.origin.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(InternalError::InvalidRequest);
    }
    Ok(Lookup {
        hash,
        origin: request.origin,
    })
}

#[derive(Serialize)]
struct SessionBody {
    /// The issuer of the identity provider the active registration names.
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

#[derive(Serialize)]
struct ActiveBody {
    status: &'static str,
    session: SessionBody,
    local: bool,
    may_elevate: bool,
    may_elevate_admin: bool,
    server_now: i64,
}

#[derive(Serialize)]
struct NoneBody {
    status: &'static str,
}

impl From<session::Access> for ActiveBody {
    fn from(access: session::Access) -> Self {
        let session = access.session;
        Self {
            status: "active",
            session: SessionBody {
                issuer: access.issuer,
                id: session.id,
                user_id: session.user_id,
                organization_id: session.organization_id,
                is_admin: session.is_admin,
                is_auditor: session.is_auditor,
                oidc_registration: session
                    .oidc_registration
                    .as_deref()
                    .map(|registration| URL_SAFE_NO_PAD.encode(registration)),
                expires_at: session.expires_at,
                oidc_privileged_until: session.oidc_privileged_until,
                display_name: session.display_name,
                organization_name: session.organization_name,
            },
            local: access.local,
            may_elevate: access.may_elevate,
            may_elevate_admin: access.may_elevate_admin,
            server_now: OffsetDateTime::now_utc().unix_timestamp(),
        }
    }
}

/// `POST /internal/login/session`: what the Vault knows about the session
/// whose cookie hashes to `proof`, in one transaction of its own. The proof is
/// a hash of the cookie, never the cookie; neither it nor the session is logged.
async fn session_lookup(State(state): State<Arc<Custody>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    match lookup_session(&state, &parts.headers, body).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn lookup_session(
    state: &Custody,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, InternalError> {
    let request = parse_session_request(headers, body).await?;
    let login = login_state(state).ok_or(InternalError::Unavailable)?;
    let mut tx = state.db.begin().await?;
    let access = session::lookup(&mut tx, &login.client, &request.origin, &request.hash).await?;
    tx.commit().await?;
    Ok(match access {
        Some(access) => json_response(StatusCode::OK, &ActiveBody::from(access)),
        None => json_response(StatusCode::OK, &NoneBody { status: "none" }),
    })
}

#[derive(Serialize)]
struct ReadyBody {
    ready: bool,
}

/// `GET /internal/login/ready`: `200` only when this Vault carries the login
/// handlers and the policy file it built them from is the active revision.
async fn ready(State(state): State<Arc<Custody>>) -> Response {
    let ready = is_ready(&state).await;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    json_response(status, &ReadyBody { ready })
}

/// The active policy's facts, with the revision they belong to.
#[derive(Serialize)]
struct PolicyBody<'a> {
    revision: i64,
    #[serde(flatten)]
    policy: PolicySummary<'a>,
}

/// `GET /internal/login/policy`: the facts of the policy this Vault serves, for
/// the console's `/admin/sso` page. `503` when login is not built or the policy
/// file is not the active revision. Nothing in the answer is a secret.
async fn policy(State(state): State<Arc<Custody>>) -> Response {
    match active_policy(&state).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn active_policy(state: &Custody) -> Result<Response, InternalError> {
    let login = login_state(state).ok_or(InternalError::Unavailable)?;
    // The revision first: an activation after this read makes the readiness
    // check below fail, so the answer never names a revision newer than the
    // policy it describes.
    let revision = custody_sso::active_revision(&state.db)
        .await
        .map_err(|_| InternalError::Unavailable)?;
    if !is_ready(state).await {
        return Err(InternalError::Unavailable);
    }
    Ok(json_response(
        StatusCode::OK,
        &PolicyBody {
            revision,
            policy: login.client.policy_summary(),
        },
    ))
}

async fn is_ready(state: &Custody) -> bool {
    let Some(login) = login_state(state) else {
        return false;
    };
    // Resolve the fingerprint again, not to rebind the process but to notice
    // that the active revision is no longer the one this process serves.
    custody_sso::binding(&state.db, &login.fingerprint)
        .await
        .is_ok_and(|registration| registration.as_slice() == login.client.registration())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_without_fetch_metadata_passes_and_cross_site_does_not() {
        let mut headers = HeaderMap::new();
        assert!(fetch_site_allows(&headers), "absent: a non-browser client");
        headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(fetch_site_allows(&headers));
        for value in ["cross-site", "same-site", "none", "", "Same-Origin"] {
            headers.insert("sec-fetch-site", HeaderValue::from_str(value).unwrap());
            assert!(!fetch_site_allows(&headers), "{value:?}");
        }
        headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        headers.append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(!fetch_site_allows(&headers));
    }

    #[test]
    fn only_one_exact_origin_is_accepted() {
        let origin = HeaderValue::from_static("https://console.example.test");
        let mut headers = HeaderMap::new();
        assert!(!origin_accepts(&headers, &origin));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://other.example.test"),
        );
        assert!(!origin_accepts(&headers, &origin));
        headers.insert(header::ORIGIN, origin.clone());
        assert!(origin_accepts(&headers, &origin));
        headers.append(header::ORIGIN, origin.clone());
        assert!(!origin_accepts(&headers, &origin));
    }

    #[test]
    fn the_budget_refuses_after_its_requests_and_renews_with_the_window() {
        let mut budget = AuthBudget::new();
        let start = budget.started;
        for _ in 0..AUTH_REQUESTS {
            assert!(budget.take(start));
        }
        assert!(!budget.take(start));
        assert!(budget.take(start + AUTH_WINDOW));
    }

    #[test]
    fn a_keyed_budget_keeps_one_window_per_client() {
        let mut budget = KeyedBudget::new();
        let now = Instant::now();
        for _ in 0..AUTH_REQUESTS {
            assert!(budget.take(b"203.0.113.1", now));
        }
        assert!(
            !budget.take(b"203.0.113.1", now),
            "the first client is spent"
        );
        assert!(budget.take(b"203.0.113.2", now), "another client is not");
        assert!(
            budget.take(b"203.0.113.1", now + AUTH_WINDOW),
            "the window renews"
        );
    }

    #[test]
    fn a_keyed_budget_tracks_a_bounded_number_of_keys() {
        let mut budget = KeyedBudget::new();
        let now = Instant::now();
        for index in 0..MAX_BUDGET_KEYS + 500 {
            let _ = budget.take(&index.to_be_bytes(), now);
        }
        assert_eq!(budget.tracked(), MAX_BUDGET_KEYS);
        // A tracked client keeps its own window while the map is full.
        assert!(budget.take(&0_usize.to_be_bytes(), now));
        // Keys the map has no room for share the overflow window, which runs out.
        let mut refused = false;
        for _ in 0..=AUTH_REQUESTS {
            refused |= !budget.take(b"late arrival", now);
        }
        assert!(refused);
        assert_eq!(budget.tracked(), MAX_BUDGET_KEYS);
        // Once the windows end, room is made and new keys are tracked again.
        assert!(budget.take(b"late arrival", now + AUTH_WINDOW));
        assert!(budget.tracked() < MAX_BUDGET_KEYS);
    }

    #[tokio::test]
    async fn callback_failures_are_distinct() {
        let observation = || VerifiedObservation {
            issuer: "https://idp.example.test".into(),
            subject: "sample".into(),
            issued_at: 1,
        };
        for (error, confirming, status, title, target) in [
            (
                OidcError::AdmissionDenied(observation()),
                true,
                StatusCode::FORBIDDEN,
                "Acesso ao Sinete recusado",
                "/",
            ),
            (
                OidcError::AssuranceRequired {
                    observation: observation(),
                    role: FederatedRole::Member,
                },
                false,
                StatusCode::FORBIDDEN,
                "Confirmação exigida para entrar",
                "/",
            ),
            (
                OidcError::AssuranceRequired {
                    observation: observation(),
                    role: FederatedRole::Member,
                },
                true,
                StatusCode::FORBIDDEN,
                "Confirme sua identidade",
                "/auth/reauth",
            ),
            (
                OidcError::InvalidTransaction,
                false,
                StatusCode::UNAUTHORIZED,
                "Tentativa de login expirada",
                "/",
            ),
            (
                OidcError::AuthorizationFailed,
                false,
                StatusCode::BAD_REQUEST,
                "Falha na entrada pelo SSO",
                "/",
            ),
        ] {
            let response = callback_error(&error, confirming).into_response();
            assert_eq!(response.status(), status);
            assert!(!response.headers().contains_key(header::SET_COOKIE));
            let body = body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap();
            let html = std::str::from_utf8(&body).unwrap();
            assert!(html.contains(title), "{title}");
            assert!(html.contains(&format!("href=\"{target}\"")), "{title}");
        }
    }

    /// What a step-up answers when a concurrent confirmation already replaced
    /// the initiating session and the provider demoted the role: the console's
    /// "role changed" page, with no cookie.
    #[tokio::test]
    async fn a_demotion_answers_with_the_role_changed_page_and_no_cookie() {
        let response = demotion_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        let body = body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains("Seu papel mudou"));
        assert!(html.contains("href=\"/\""));
    }

    #[tokio::test]
    async fn plain_failures_carry_the_statuses_of_the_console() {
        for (failure, status) in [
            (Failure::Forbidden, StatusCode::FORBIDDEN),
            (Failure::Unauthorized, StatusCode::UNAUTHORIZED),
            (Failure::Conflict, StatusCode::CONFLICT),
            (Failure::TooLarge, StatusCode::PAYLOAD_TOO_LARGE),
            (Failure::Unavailable, StatusCode::SERVICE_UNAVAILABLE),
            (Failure::Busy, StatusCode::SERVICE_UNAVAILABLE),
            (Failure::Internal, StatusCode::INTERNAL_SERVER_ERROR),
        ] {
            assert_eq!(failure.into_response().status(), status);
        }
        assert_eq!(
            Failure::Busy.into_response().headers()[header::RETRY_AFTER],
            "1"
        );
        let limited = Failure::TooManyRequests.into_response();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.headers()[header::RETRY_AFTER], "60");
        let step_up = Failure::AssuranceRequired.into_response();
        assert_eq!(
            step_up.headers()["x-sinete-auth-result"],
            "assurance-required"
        );
    }

    #[test]
    fn a_pending_row_with_both_session_columns_is_refused_and_the_rest_map_to_their_flow() {
        let row = |link, reauth| TakenLogin {
            pending: Vec::new(),
            link_session_id: link,
            reauth_session_id: reauth,
            reauth_user_id: None,
        };
        let id = Uuid::now_v7();
        assert_eq!(flow_of(&row(None, None)), Some(Flow::Login));
        assert_eq!(flow_of(&row(None, Some(id))), Some(Flow::Reauth(id)));
        assert_eq!(flow_of(&row(Some(id), None)), Some(Flow::Link));
        assert_eq!(flow_of(&row(Some(id), Some(id))), None);
    }

    fn parse(content_type: Option<&str>, body: &str) -> Result<Lookup, InternalError> {
        let mut headers = HeaderMap::new();
        if let Some(content_type) = content_type {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_str(content_type).unwrap(),
            );
        }
        futures_block(parse_session_request(&headers, Body::from(body.to_owned())))
    }

    /// Runs a future that never waits on I/O.
    fn futures_block<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn the_session_request_is_strict_about_shape() {
        let proof = URL_SAFE_NO_PAD.encode(digest::digest(&SHA256, b"cookie").as_ref());
        let good = format!(
            r#"{{"proof":"{proof}","origin":"https://console.example.test","kind":"session"}}"#
        );
        let parsed = parse(Some("application/json"), &good).unwrap();
        assert_eq!(parsed.hash.len(), 32);
        assert_eq!(parsed.origin, "https://console.example.test");
        assert!(parse(Some("application/json"), &good.replace("session", "admin")).is_ok());

        let invalid = |content_type, body: &str| {
            assert_eq!(
                parse(content_type, body).err(),
                Some(InternalError::InvalidRequest)
            );
        };
        invalid(None, &good);
        invalid(Some("text/plain"), &good);
        invalid(Some("application/json; charset=utf-8"), &good);
        invalid(Some("application/json"), "not json");
        invalid(Some("application/json"), &good.replace("session", "other"));
        invalid(
            Some("application/json"),
            &good.replace('}', r#","extra":1}"#),
        );
        invalid(Some("application/json"), &good.replace(&proof, "AAAA"));
        invalid(
            Some("application/json"),
            &good.replace(&proof, &format!("{proof}=")),
        );
        invalid(
            Some("application/json"),
            &good.replace("https://console.example.test", ""),
        );
        invalid(
            Some("application/json"),
            &format!(
                r#"{{"proof":"{proof}","origin":"{}","kind":"session"}}"#,
                "a".repeat(256)
            ),
        );
        invalid(
            Some("application/json"),
            &format!("{good}{}", " ".repeat(MAX_INTERNAL_BODY)),
        );
    }

    #[tokio::test(start_paused = true)]
    async fn setup_retries_after_each_failure_and_stops_at_the_first_success() {
        let attempts = std::cell::Cell::new(0_u32);
        let started = tokio::time::Instant::now();
        let value = retry_until(SETUP_RETRY, || {
            attempts.set(attempts.get() + 1);
            let attempt = attempts.get();
            async move {
                if attempt < 3 {
                    Err("not yet")
                } else {
                    Ok(attempt)
                }
            }
        })
        .await;
        assert_eq!(value, 3);
        assert_eq!(attempts.get(), 3);
        // Two failures, one pause after each, on the paused clock.
        assert_eq!(started.elapsed(), SETUP_RETRY * 2);
    }

    #[tokio::test]
    async fn internal_errors_use_the_contract_bodies() {
        for (error, status, body) in [
            (
                InternalError::InvalidRequest,
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid_request"}"#,
            ),
            (
                InternalError::Unavailable,
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"unavailable"}"#,
            ),
        ] {
            let response = error.into_response();
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
            let bytes = body::to_bytes(response.into_body(), 1024).await.unwrap();
            assert_eq!(bytes.as_ref(), body.as_bytes());
        }
    }
    /// What a confirmation says to the person, for every combination the match
    /// in `reauth_outcome` distinguishes. Each group of rows names the arm it
    /// covers; a removed or reordered arm changes a row.
    #[test]
    #[rustfmt::skip]
    fn a_confirmation_outcome_follows_what_the_token_proved_and_what_the_session_held() {
        use ConfirmationOutcome as O;
        use FederatedRole::{Administrator as Adm, Auditor as Aud, Member as Mem};
        let verified = Some(PrivilegedLease::VerifiedUntil(2));
        let session_only = Some(PrivilegedLease::ProviderSession);
        let (ok, no) = (StatusCode::OK, StatusCode::FORBIDDEN);
        // accepted acr, role, privilege, use confirmed, role reduced, session
        // held a privileged role; then the answer.
        let table = [
            // The token proved the privileged lease: nothing else matters.
            (true, Adm, verified, false, false, false, ok, O::Privileged),
            (false, Aud, verified, true, true, true, ok, O::Privileged),
            (true, Adm, verified, false, false, true, ok, O::Privileged),
            // Use confirmed, role lost: the demotion is told with the use.
            (true, Mem, None, true, true, false, ok, O::UseAfterDemotion),
            (true, Mem, None, true, false, true, ok, O::UseAfterDemotion),
            (true, Aud, None, true, true, true, ok, O::UseAfterDemotion),
            // Use confirmed, role kept.
            (true, Mem, None, true, false, false, ok, O::Use),
            (true, Adm, session_only, true, false, true, ok, O::Use),
            // Nothing proved, role changed.
            (true, Mem, None, false, true, false, no, O::Demoted),
            (true, Mem, None, false, false, true, no, O::Demoted),
            (false, Aud, None, false, true, true, no, O::Demoted),
            // Nothing proved, no demotion: the acr list decides what to say.
            (false, Mem, None, false, false, false, no, O::UseUnavailable),
            (false, Adm, session_only, false, false, true, no, O::UseUnavailable),
            (true, Mem, None, false, false, false, no, O::NeedsProof),
            (true, Adm, session_only, false, false, true, no, O::NeedsProof),
            (true, Aud, None, false, false, false, no, O::NeedsProof),
        ];
        for (index, row) in table.into_iter().enumerate() {
            let (acr, role, privilege, used, reduced, held, status, outcome) = row;
            let identity = FederatedIdentity {
                issuer: "https://idp.example.test".to_owned(),
                subject: "sample".to_owned(),
                display_name: None,
                issued_at: 1,
                role,
                privilege,
                use_confirmed_until: used.then_some(2),
            };
            assert_eq!(
                reauth_outcome(acr, &identity, reduced, held),
                (status, outcome),
                "row {index}"
            );
        }
    }
}
