//! The device pairing routes of the custody listener (plan 0003, slice L9).
//!
//! Three groups, all mounted only in the single-origin gateway mode:
//!
//! - machine endpoints for the gateway peer, when the operator configured an
//!   OIDC policy file: `POST /agent/pair/start` and `POST /agent/pair/token`.
//!   The agent calls them without a browser, so a request that carries `Origin`
//!   or `Cookie` is refused, as the console's `protect` does. The wire is the
//!   console's: bearer `sat.` token, `challenge` and `verifier`, a 5-minute
//!   pairing and an 8-hour token;
//! - the browser endpoint for the gateway peer: `POST /devices` (review,
//!   approve and revoke), with the guards of the other login routes. Approve and
//!   revoke answer with a `303` back to the page, which the console renders.
//!   Review answers `200` with the confirmation page, rendered here: it is the
//!   answer to the `POST` that carried the typed code, and no part of the
//!   pairing goes into an address (decision B9);
//! - for the console peer: `POST /internal/login/devices`, the transitional
//!   contract of `docs/protocol/internal-devices.md`.
//!
//! The handlers are ports of the console's `device_pair.rs`; the SQL is in
//! `login::pairing`. The gateway does not route to them yet.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::SecretString;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::form_urlencoded;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::login_http::{self, InternalError, KeyedBudget};
use super::{Custody, http as custody_http, native};
use crate::login;
use crate::login::LoginError;
use crate::login::admin::{self, AdminError};
use crate::login::device_key::DeviceKey;
use crate::login::devices;
use crate::login::oidc::{OidcClient, Origin};
use crate::login::pages;
use crate::login::pairing::{self, Binding, Browser, NewPairing, PairingError, Redeemed};
use crate::login::portals::{self, Access};
use crate::login::session::{self, CookieKind};

/// The signed-in browser's page and the path its forms post to.
pub(super) const DEVICES_PATH: &str = "/devices";
/// Machine endpoint for a new pairing challenge.
pub(super) const START_PATH: &str = "/agent/pair/start";
/// Machine endpoint for one-time challenge redemption.
pub(super) const TOKEN_PATH: &str = "/agent/pair/token";
/// Machine endpoint for the portals a device may open.
pub(super) const PORTALS_PATH: &str = "/agent/portals";
/// Machine endpoint for the certificates a person may use natively on a device.
pub(super) const NATIVE_CERTIFICATES_PATH: &str = "/agent/native/certificates";
/// Machine endpoint for one native signature.
pub(super) const NATIVE_SIGN_PATH: &str = "/agent/native/sign";
/// The discovery document an agent reads before it pairs.
pub(super) const DISCOVERY_PATH: &str = "/.well-known/sinete";
/// Header the gateway sets with the address it saw. Clients cannot set it: the
/// gateway replaces it on the pairing start location.
const CLIENT_ADDRESS: &str = "x-sinete-client-address";
/// Internal endpoint of the console's `/devices` page.
pub(super) const DEVICES_INTERNAL_PATH: &str = "/internal/login/devices";

/// Largest body of a machine or browser pairing request, the console's.
const MAX_BODY: usize = 1024;
/// Largest body of the pairing start request: a key, two names and a challenge.
const MAX_START_BODY: usize = 2048;
/// Longest computer name or system string, in characters. The database holds
/// 256 bytes, which a name of this many characters may not exceed.
const MAX_TEXT_CHARS: usize = 128;
/// Largest body of a native request: the gateway's limit for machine routes.
/// A signature request is a token, a proof, a digest and the program claim.
const MAX_NATIVE_BODY: usize = 3 * 1024;
/// Largest portal list the Vault answers with, the agent's limit.
const MAX_PORTALS_BODY: usize = 16 * 1024;
/// How long an agent may keep the discovery document.
const DISCOVERY_CACHE: &str = "max-age=300";
/// Largest body of the internal devices endpoint.
const MAX_INTERNAL_BODY: usize = 4 * 1024;
/// How long a client may take to send a request body.
const BODY_TIMEOUT: Duration = Duration::from_secs(5);
/// The confirmation page has a form, so its content policy allows this origin
/// as a form target; the other Vault pages keep `form-action 'none'`.
const FORM_CONTENT_POLICY: &str = concat!(
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; ",
    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
);

/// Budgets of the pairing routes, per process and per client, so that one
/// client spending its requests does not block another:
///
/// - the machine routes are anonymous and keyed by the address the gateway saw
///   ([`CLIENT_ADDRESS`]); requests with no usable address share one key;
/// - the page's form is keyed by the session once the session resolves, so an
///   administrator's release and revoke have a budget that anonymous traffic
///   cannot spend; a request with no live session spends the budget of its
///   address instead;
/// - the portal list also has a budget per device, spent after the token check.
///
/// Every map tracks a bounded number of keys (see [`KeyedBudget`]).
pub(super) struct Budgets {
    start: Mutex<KeyedBudget>,
    token: Mutex<KeyedBudget>,
    portals: Mutex<KeyedBudget>,
    /// The native certificate list, per address.
    native_list: Mutex<KeyedBudget>,
    /// Native signatures, per address.
    native_sign: Mutex<KeyedBudget>,
    /// The form, for a request with no live session.
    browser: Mutex<KeyedBudget>,
    /// The form, per live session.
    session: Mutex<KeyedBudget>,
    /// The portal list, per device.
    device: Mutex<KeyedBudget>,
}

fn take(budget: &Mutex<KeyedBudget>, key: &[u8]) -> bool {
    budget
        .lock()
        .is_ok_and(|mut budget| budget.take(key, Instant::now()))
}

impl Budgets {
    pub(super) fn new() -> Self {
        Self {
            start: Mutex::new(KeyedBudget::new()),
            token: Mutex::new(KeyedBudget::new()),
            portals: Mutex::new(KeyedBudget::new()),
            native_list: Mutex::new(KeyedBudget::new()),
            native_sign: Mutex::new(KeyedBudget::new()),
            browser: Mutex::new(KeyedBudget::new()),
            session: Mutex::new(KeyedBudget::new()),
            device: Mutex::new(KeyedBudget::new()),
        }
    }

    /// Takes one request from the budget of `path` for the client at `address`.
    /// A path with no budget is always allowed.
    pub(super) fn allows(&self, path: &str, address: Option<&str>) -> bool {
        let budget = match path {
            START_PATH => &self.start,
            TOKEN_PATH => &self.token,
            PORTALS_PATH => &self.portals,
            NATIVE_CERTIFICATES_PATH => &self.native_list,
            NATIVE_SIGN_PATH => &self.native_sign,
            DEVICES_PATH => &self.browser,
            _ => return true,
        };
        take(budget, address.unwrap_or_default().as_bytes())
    }

    /// Takes one request from the form's budget of the live session whose
    /// cookie hashes to `hash`.
    pub(super) fn allows_session(&self, hash: &[u8]) -> bool {
        take(&self.session, hash)
    }

    /// Takes one request from the portal list's budget of `device`, a device
    /// whose token was just checked.
    pub(super) fn allows_device(&self, device: &str) -> bool {
        take(&self.device, device.as_bytes())
    }
}

/// The pairing routes for the gateway peer, machine and browser. The caller
/// adds the peer check and wraps the result in `login_http::harden`.
pub(super) fn routes(state: &Arc<Custody>) -> Router<Arc<Custody>> {
    // The machine budget layer is inside the guard, so a request the guard
    // refuses never spends budget, as in the console. The form spends its own
    // budget in `manage`, once it knows whether the session is live.
    let machine = Router::new()
        .route(START_PATH, post(start))
        .route(TOKEN_PATH, post(token))
        .route(PORTALS_PATH, post(portal_list))
        .route(NATIVE_CERTIFICATES_PATH, post(native_certificates))
        .route(NATIVE_SIGN_PATH, post(native_sign))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(state),
            budget_guard,
        ))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(state),
            machine_guard,
        ));
    let browser = Router::new().route(DEVICES_PATH, post(manage)).route_layer(
        middleware::from_fn_with_state(Arc::clone(state), login_http::guard),
    );
    machine.merge(browser)
}

/// `GET /.well-known/sinete` for the gateway peer, when `[vault.agent]` is
/// configured. The caller adds the peer check. It is outside `login_http::harden`
/// because the document is public and cacheable: it sets its own headers.
pub(super) fn discovery_routes() -> Router<Arc<Custody>> {
    Router::new().route(DISCOVERY_PATH, get(discover))
}

/// The route for the console peer. The caller adds the peer check and wraps the
/// result in `login_http::no_store`.
pub(super) fn internal_routes() -> Router<Arc<Custody>> {
    Router::new().route(DEVICES_INTERNAL_PATH, post(devices_lookup))
}

/// What a pairing route answers when it cannot do what was asked: a status and
/// its reason, as the console's `AuthError` gives for the same cases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    /// The request is malformed. `400`.
    Input,
    /// The request is not allowed: an `Origin` or `Cookie` on a machine
    /// endpoint, a cross-site fetch, or login that does not serve pairing. `403`.
    Forbidden,
    /// An administrator whose privileged lease has lapsed: only a fresh
    /// confirmation of their identity makes the session an administrator's
    /// again. `403`, and the body says so.
    AssuranceRequired,
    /// No live session. `401`.
    Unauthorized,
    /// The form is for another session than the cookie's. `409`.
    Conflict,
    /// The person already has the most computers waiting for release. `409`,
    /// and the body says what to do.
    WaitingFull,
    /// The body is over the limit. `413`.
    TooLarge,
    /// The client took too long to send the body. `408`.
    Timeout,
    /// The budget of this route is spent. `429` with `Retry-After`.
    TooManyRequests,
    /// No permit for a database transaction is free. `429` with a short
    /// `Retry-After`: the shipped agent retries a `429` and treats any other
    /// status as an expired pairing, so a burst of logins must not abort one.
    Busy,
    /// Login is not built yet, or this Vault's registration is not the active
    /// one. `503`.
    Unavailable,
    /// Storage, ledger or randomness failed. `500`.
    Internal,
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let status = match self {
            Self::Input => StatusCode::BAD_REQUEST,
            Self::Forbidden | Self::AssuranceRequired => StatusCode::FORBIDDEN,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Conflict | Self::WaitingFull => StatusCode::CONFLICT,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Timeout => StatusCode::REQUEST_TIMEOUT,
            Self::TooManyRequests | Self::Busy => StatusCode::TOO_MANY_REQUESTS,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let text = match self {
            Self::AssuranceRequired => "Confirm your identity again to continue.",
            Self::WaitingFull => {
                "Too many of your computers wait for release. Ask an administrator to release or revoke some."
            }
            _ => status.canonical_reason().unwrap_or("error"),
        };
        let mut response = (status, text).into_response();
        match self {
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

impl From<LoginError> for Refusal {
    fn from(error: LoginError) -> Self {
        match error {
            LoginError::Unauthorized => Self::Unauthorized,
            // This Vault's registration is no longer the active one: it cannot
            // serve pairing, whoever asks.
            LoginError::InactivePolicy => Self::Unavailable,
            LoginError::Conflict => Self::Conflict,
            _ => {
                // The variants carry no data: nothing of a row or a token.
                tracing::error!(error = %error, "vault pairing operation failed");
                Self::Internal
            }
        }
    }
}

impl From<PairingError> for Refusal {
    fn from(error: PairingError) -> Self {
        match error {
            PairingError::Input => Self::Input,
            PairingError::TooManyWaiting => Self::WaitingFull,
            PairingError::Random | PairingError::Certificate => {
                tracing::error!(error = %error, "vault pairing operation failed");
                Self::Internal
            }
            PairingError::Login(error) => error.into(),
        }
    }
}

impl From<AdminError> for Refusal {
    fn from(error: AdminError) -> Self {
        match error {
            AdminError::Unauthorized => Self::Unauthorized,
            AdminError::Forbidden => Self::Forbidden,
            // Only a fresh confirmation would make the session an
            // administrator's: say so, so the person confirms again.
            AdminError::AssuranceRequired => Self::AssuranceRequired,
            AdminError::Conflict => Self::Conflict,
            AdminError::InactivePolicy => Self::Unavailable,
            AdminError::Audit | AdminError::Storage => {
                tracing::error!(error = %error, "vault device administration failed");
                Self::Internal
            }
        }
    }
}

impl From<sqlx::Error> for Refusal {
    fn from(_: sqlx::Error) -> Self {
        LoginError::Storage.into()
    }
}

impl From<PairingError> for InternalError {
    fn from(error: PairingError) -> Self {
        match error {
            PairingError::Input | PairingError::TooManyWaiting => Self::InvalidRequest,
            PairingError::Random | PairingError::Certificate => Self::Unavailable,
            PairingError::Login(error) => error.into(),
        }
    }
}

/// The OIDC client and the public origin, or `503` when login is not built.
fn provider(state: &Custody) -> Result<(&OidcClient, &Origin), Refusal> {
    let login = login_http::login_state(state).ok_or(Refusal::Unavailable)?;
    Ok(login.parts())
}

/// The guards of the machine endpoints, the console's `protect` for them: no
/// `Origin`, no `Cookie`, no cross-site fetch. The agent is not a browser and
/// a browser has no business here. Every machine route also takes a permit
/// before it opens a transaction.
async fn machine_guard(
    State(state): State<Arc<Custody>>,
    request: Request,
    next: Next,
) -> Response {
    if request.method() == Method::POST {
        let headers = request.headers();
        if !login_http::fetch_site_allows(headers)
            || headers.contains_key(header::ORIGIN)
            || headers.contains_key(header::COOKIE)
        {
            return Refusal::Forbidden.into_response();
        }
    }
    let Ok(_permit) = Arc::clone(&state.login_permits).try_acquire_owned() else {
        return Refusal::Busy.into_response();
    };
    next.run(request).await
}

/// Spends one request of the route's budget for the client the gateway saw.
async fn budget_guard(State(state): State<Arc<Custody>>, request: Request, next: Next) -> Response {
    if request.method() == Method::POST
        && login_http::login_state(&state).is_some_and(|login| {
            !login.pairing().allows(
                request.uri().path(),
                client_address(request.headers()).as_deref(),
            )
        })
    {
        return Refusal::TooManyRequests.into_response();
    }
    next.run(request).await
}

/// Whether the request has exactly one `Content-Type` whose media type is
/// `expected`, ignoring parameters and case.
fn has_media_type(headers: &HeaderMap, expected: &str) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(value) = values.next() else {
        return false;
    };
    values.next().is_none()
        && value
            .to_str()
            .ok()
            .and_then(|text| text.split(';').next())
            .is_some_and(|media| media.trim().eq_ignore_ascii_case(expected))
}

/// Reads a body of at most `limit` bytes of media type `media_type`, in a few
/// seconds, into memory that is cleared when dropped: the token request carries
/// the verifier.
async fn read_body(
    headers: &HeaderMap,
    body: Body,
    media_type: &str,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    if !has_media_type(headers, media_type) {
        return Err(Refusal::Input);
    }
    read_limited(body, limit).await
}

async fn read_limited(mut body: Body, limit: usize) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    tokio::time::timeout(BODY_TIMEOUT, custody_http::read_body(&mut body, limit))
        .await
        .map_err(|_| Refusal::Timeout)?
        .map_err(|status| {
            if status == StatusCode::PAYLOAD_TOO_LARGE {
                Refusal::TooLarge
            } else {
                Refusal::Input
            }
        })
}

async fn read_json<T: DeserializeOwned>(headers: &HeaderMap, body: Body) -> Result<T, Refusal> {
    read_json_up_to(headers, body, MAX_BODY).await
}

async fn read_json_up_to<T: DeserializeOwned>(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<T, Refusal> {
    let bytes = read_body(headers, body, "application/json", limit).await?;
    serde_json::from_slice(&bytes).map_err(|_| Refusal::Input)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartRequest {
    /// Standard base64 of the DER `SubjectPublicKeyInfo` of a P-256 key.
    public_key: String,
    device_name: String,
    os: String,
    challenge: String,
}

#[derive(Serialize)]
struct StartedBody {
    pair_id: Uuid,
    user_code: String,
    verification_uri: String,
}

/// Whether `c` is a Unicode format or line or paragraph separator character
/// (categories Cf, Zl, Zp) that can hide or reorder text on a page: the
/// bidirectional controls, zero-width characters, word joiners and the byte
/// order mark. The standard library has no category table, so the Cf set is
/// listed here.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

/// A computer name or system string the pages may show: not empty, no control
/// character, no format or separator character (see [`is_invisible`], checked
/// before trimming, because trimming removes U+2028 and U+2029), at most
/// [`MAX_TEXT_CHARS`] characters and 256 bytes. Surrounding
/// space is trimmed. The pages escape it all the same.
fn display_text(value: &str) -> Result<&str, Refusal> {
    if value.chars().any(is_invisible) {
        return Err(Refusal::Input);
    }
    let value = value.trim();
    if value.is_empty()
        || value.chars().count() > MAX_TEXT_CHARS
        || value.len() > 256
        || value.chars().any(char::is_control)
    {
        return Err(Refusal::Input);
    }
    Ok(value)
}

/// The address the gateway saw, when it said so in a form that is an address.
fn client_address(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all(CLIENT_ADDRESS).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    value
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_string())
}

/// `POST /agent/pair/start`: a machine asks for a pairing with its public key.
/// Anonymous. The Vault derives the device id from the key.
async fn start(State(state): State<Arc<Custody>>, request: Request) -> Result<Response, Refusal> {
    let (parts, body) = request.into_parts();
    let (client, origin) = provider(&state)?;
    let bytes = read_body(&parts.headers, body, "application/json", MAX_START_BODY).await?;
    let request: StartRequest = serde_json::from_slice(&bytes).map_err(|_| Refusal::Input)?;
    let key = DeviceKey::parse(&request.public_key).map_err(|_| Refusal::Input)?;
    let name = display_text(&request.device_name)?;
    let os = display_text(&request.os)?;
    let remote_addr = client_address(&parts.headers);
    let started = pairing::start(
        &state.db,
        client.registration(),
        NewPairing {
            key: &key,
            name,
            os,
            remote_addr: remote_addr.as_deref(),
            challenge: &request.challenge,
        },
    )
    .await?;
    Ok(login_http::json_response(
        StatusCode::OK,
        &StartedBody {
            pair_id: started.pair_id,
            user_code: started.user_code,
            verification_uri: format!("{}{DEVICES_PATH}", origin.as_str()),
        },
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenRequest {
    pair_id: Uuid,
    verifier: SecretString,
}

#[derive(Serialize)]
struct IssuedBody<'a> {
    token: &'a str,
    expires_at: i64,
    /// PEM, the leaf only, for the key the machine sent.
    device_certificate: &'a str,
}

/// `POST /agent/pair/token`: the machine redeems an approved pairing with its
/// verifier. `404` for no such live pairing or a wrong verifier, `202` while
/// no person approved it, `403` for a device an administrator revoked, `200`
/// with the token and the device certificate once. Neither the verifier nor
/// the token is logged. The token is not enough to use a certificate: the
/// device must also be released (`custody.agent_session`).
async fn token(State(state): State<Arc<Custody>>, request: Request) -> Result<Response, Refusal> {
    let (parts, body) = request.into_parts();
    let (client, _) = provider(&state)?;
    let request: TokenRequest = read_json(&parts.headers, body).await?;
    let binding = Binding {
        registration: client.registration(),
        issuer: client.issuer(),
    };
    let agent = state.agent.as_ref().ok_or(Refusal::Unavailable)?;
    let redeemed = pairing::redeem(
        &state.db,
        binding,
        &agent.ca,
        request.pair_id,
        &request.verifier,
    )
    .await?;
    Ok(match redeemed {
        Redeemed::Unknown => StatusCode::NOT_FOUND.into_response(),
        Redeemed::Pending => StatusCode::ACCEPTED.into_response(),
        Redeemed::Revoked => StatusCode::FORBIDDEN.into_response(),
        Redeemed::Issued {
            token,
            expires_at,
            certificate,
        } => login_http::json_response(
            StatusCode::OK,
            &IssuedBody {
                token: token.as_str(),
                expires_at,
                device_certificate: &certificate.pem,
            },
        ),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PortalsRequest {
    device_id: String,
    token: SecretString,
}

#[derive(Serialize)]
struct PortalEntry {
    id: String,
    name: String,
    url: String,
    authorities: Vec<String>,
}

#[derive(Serialize)]
struct PortalsBody {
    released: bool,
    portals: Vec<PortalEntry>,
}

/// `POST /agent/portals`: the portals the person behind a session may open from
/// this device. Read-only: nothing is written and no event is recorded.
/// `released` is `false`, with no portals, until an administrator releases the
/// device. An unknown, expired or revoked token, another device's token and a
/// revoked device all answer `401`, with no reason.
async fn portal_list(
    State(state): State<Arc<Custody>>,
    request: Request,
) -> Result<Response, Refusal> {
    use secrecy::ExposeSecret as _;
    let (parts, body) = request.into_parts();
    provider(&state)?;
    let agent = state.agent.as_ref().ok_or(Refusal::Unavailable)?;
    let request: PortalsRequest = read_json(&parts.headers, body).await?;
    let mut tx = state.db.begin().await?;
    let access =
        portals::access(&mut tx, request.token.expose_secret(), &request.device_id).await?;
    let answer = match access {
        Access::Invalid => {
            tx.commit().await?;
            return Err(Refusal::Unauthorized);
        }
        // A token that checks out spends its device's own budget, so one
        // device's polling does not use up what other devices of the address
        // have; the address budget was spent before the check.
        Access::NotReleased | Access::Released { .. }
            if !login_http::login_state(&state)
                .is_some_and(|login| login.pairing().allows_device(&request.device_id)) =>
        {
            tx.commit().await?;
            return Err(Refusal::TooManyRequests);
        }
        Access::NotReleased => PortalsBody {
            released: false,
            portals: Vec::new(),
        },
        Access::Released { user, organization } => {
            let mut listed = portals::allowed(&mut tx, organization, user, &agent.portals).await?;
            let mut body = PortalsBody {
                released: true,
                portals: Vec::new(),
            };
            for portal in listed.drain(..) {
                body.portals.push(PortalEntry {
                    id: portal.id,
                    name: portal.name,
                    url: portal.url,
                    authorities: portal.authorities,
                });
                // The agent refuses a larger answer: leave the rest out.
                if !serde_json::to_vec(&body).is_ok_and(|bytes| bytes.len() <= MAX_PORTALS_BODY) {
                    body.portals.pop();
                    break;
                }
            }
            body
        }
    };
    tx.commit().await?;
    Ok(login_http::json_response(StatusCode::OK, &answer))
}

/// What the agent sends to prove a native request: the bearer session, the
/// device, and a signature by the device key over the request (see
/// `native::Proof`). The token and the proof are secrets and never printed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeListRequest {
    device_id: String,
    token: SecretString,
    timestamp: i64,
    nonce: String,
    proof: SecretString,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeProgramClaim {
    path: Option<String>,
    sha256: Option<String>,
    publisher: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeSignRequest {
    device_id: String,
    token: SecretString,
    timestamp: i64,
    nonce: String,
    proof: SecretString,
    certificate_id: String,
    algorithm: String,
    digest: String,
    program: Option<NativeProgramClaim>,
}

#[derive(Serialize)]
struct DeniedBody {
    denied: &'static str,
}

impl From<native::Failure> for Refusal {
    fn from(failure: native::Failure) -> Self {
        match failure {
            native::Failure::Unauthorized => Self::Unauthorized,
            native::Failure::Input => Self::Input,
            native::Failure::TooManyRequests | native::Failure::Budget => Self::TooManyRequests,
            native::Failure::Unavailable => Self::Unavailable,
            // Answered by the route with its reason; reaching here is a bug.
            native::Failure::Denied(_) => Self::Internal,
        }
    }
}

/// `POST /agent/native/certificates`: the certificates the person behind a
/// session may use natively on this computer. The answer is the whole truth:
/// the agent installs what is in it and removes what is not. `released` is
/// `false`, with none, until an administrator releases the device; the list is
/// empty while the organization has native use off. An unknown, expired or
/// revoked token, another device's token, a revoked device and any bad,
/// stale or replayed proof all answer `401`, with no reason.
async fn native_certificates(
    State(state): State<Arc<Custody>>,
    request: Request,
) -> Result<Response, Refusal> {
    use secrecy::ExposeSecret as _;
    let (parts, body) = request.into_parts();
    provider(&state)?;
    state.agent.as_ref().ok_or(Refusal::Unavailable)?;
    let request: NativeListRequest = read_json_up_to(&parts.headers, body, MAX_NATIVE_BODY).await?;
    let proof = native::Proof {
        path: NATIVE_CERTIFICATES_PATH,
        device_id: &request.device_id,
        token: request.token.expose_secret(),
        timestamp: request.timestamp,
        nonce: &request.nonce,
        signature: request.proof.expose_secret(),
    };
    let spend = |device: &str| {
        login_http::login_state(&state).is_some_and(|login| login.pairing().allows_device(device))
    };
    let listing = native::list(&state.db, &proof, &spend).await?;
    Ok(login_http::json_response(StatusCode::OK, &listing))
}

/// `POST /agent/native/sign`: one RSA signature over a digest, with a
/// certificate the person may use natively. `403` with `{"denied": reason}`
/// when the decision is no (recorded in the ledger), `429` when the person's
/// budget on this computer is spent (also recorded), `400` for an unknown
/// scheme or a digest of the wrong length, and the plain `401` of the list for
/// every session or proof failure. The signature is in the answer only after
/// the ledger event committed.
async fn native_sign(
    State(state): State<Arc<Custody>>,
    request: Request,
) -> Result<Response, Refusal> {
    use secrecy::ExposeSecret as _;
    let (parts, body) = request.into_parts();
    provider(&state)?;
    state.agent.as_ref().ok_or(Refusal::Unavailable)?;
    let request: NativeSignRequest = read_json_up_to(&parts.headers, body, MAX_NATIVE_BODY).await?;
    let claim = request.program.as_ref();
    let input = native::SignInput {
        certificate_id: &request.certificate_id,
        algorithm: &request.algorithm,
        digest: &request.digest,
        program: native::Program {
            path: claim
                .and_then(|claim| claim.path.as_deref())
                .unwrap_or_default(),
            sha256: claim
                .and_then(|claim| claim.sha256.as_deref())
                .unwrap_or_default(),
            publisher: claim
                .and_then(|claim| claim.publisher.as_deref())
                .unwrap_or_default(),
        },
    };
    let proof = native::Proof {
        path: NATIVE_SIGN_PATH,
        device_id: &request.device_id,
        token: request.token.expose_secret(),
        timestamp: request.timestamp,
        nonce: &request.nonce,
        signature: request.proof.expose_secret(),
    };
    let spend = |device: &str| {
        login_http::login_state(&state).is_some_and(|login| login.pairing().allows_device(device))
    };
    match native::sign(&state.db, &state.vault, &proof, &input, &spend).await {
        Ok(signed) => Ok(login_http::json_response(StatusCode::OK, &signed)),
        Err(native::Failure::Denied(reason)) => Ok(login_http::json_response(
            StatusCode::FORBIDDEN,
            &DeniedBody { denied: reason },
        )),
        Err(failure) => Err(failure.into()),
    }
}

/// `GET /.well-known/sinete`: the discovery document. The same for every
/// caller and public, so it is cacheable for five minutes. `404` when the
/// Vault has no `[vault.agent]` settings.
async fn discover(State(state): State<Arc<Custody>>) -> Response {
    let Some(agent) = &state.agent else {
        return StatusCode::NOT_FOUND.into_response();
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, DISCOVERY_CACHE),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        agent.discovery.body().to_owned(),
    )
        .into_response()
}

#[derive(Clone, Copy)]
enum Action {
    Review,
    Approve,
    Revoke,
    Release,
}

struct DeviceForm {
    action: Action,
    session_id: Uuid,
    code: Option<String>,
    pair_id: Option<Uuid>,
    device_id: Option<String>,
}

/// Parses the page's form: exactly the console's fields, each at most once.
fn parse_form(bytes: &[u8]) -> Result<DeviceForm, Refusal> {
    let mut action = None;
    let mut session_id = None;
    let mut code = None;
    let mut pair_id = None;
    let mut device_id = None;
    for (name, value) in form_urlencoded::parse(bytes) {
        let repeated = match &*name {
            "action" => {
                let parsed = match &*value {
                    "review" => Action::Review,
                    "approve" => Action::Approve,
                    "revoke" => Action::Revoke,
                    "release" => Action::Release,
                    _ => return Err(Refusal::Input),
                };
                action.replace(parsed).is_some()
            }
            "session_id" => session_id
                .replace(Uuid::parse_str(&value).map_err(|_| Refusal::Input)?)
                .is_some(),
            "code" => code.replace(value.into_owned()).is_some(),
            "pair_id" => pair_id
                .replace(Uuid::parse_str(&value).map_err(|_| Refusal::Input)?)
                .is_some(),
            "device_id" => device_id.replace(value.into_owned()).is_some(),
            _ => return Err(Refusal::Input),
        };
        if repeated {
            return Err(Refusal::Input);
        }
    }
    Ok(DeviceForm {
        action: action.ok_or(Refusal::Input)?,
        session_id: session_id.ok_or(Refusal::Input)?,
        code,
        pair_id,
        device_id,
    })
}

/// Where a form's answer sends the browser: the console's page, with a fixed
/// notice key it knows how to word. Nothing else goes into the address.
fn back_to_the_page(query: &str) -> Response {
    Redirect::to(&format!("{DEVICES_PATH}?{query}")).into_response()
}

/// Spends one request of the form's budget: the session's own when the cookie
/// names a live session, else the address's. A forged or unknown cookie never
/// gets a key of its own, so it cannot make budgets of its own or spend a
/// session's.
async fn spend_form_budget(
    state: &Custody,
    client: &OidcClient,
    origin: &str,
    headers: &HeaderMap,
) -> Result<(), Refusal> {
    let login = login_http::login_state(state).ok_or(Refusal::Unavailable)?;
    let hash = session::cookie_token(headers, CookieKind::Session)
        .and_then(|token| login::proof_hash(&token).ok());
    let mut live = false;
    if let Some(hash) = &hash {
        let mut tx = state.db.begin().await?;
        live = session::resolve(&mut tx, client, origin, hash)
            .await?
            .is_some();
        tx.commit().await?;
    }
    let allowed = match &hash {
        Some(hash) if live => login.pairing().allows_session(hash),
        _ => login
            .pairing()
            .allows(DEVICES_PATH, client_address(headers).as_deref()),
    };
    if allowed {
        Ok(())
    } else {
        Err(Refusal::TooManyRequests)
    }
}

/// `POST /devices`: the signed-in person reviews, approves or revokes a device.
/// The checks and writes are the console's, in one transaction with the ledger
/// event; the answer is a `303` back to the page.
async fn manage(State(state): State<Arc<Custody>>, request: Request) -> Result<Response, Refusal> {
    let (parts, body) = request.into_parts();
    let (client, origin) = provider(&state)?;
    spend_form_budget(&state, client, origin.as_str(), &parts.headers).await?;
    let form = parse_form(
        &read_body(
            &parts.headers,
            body,
            "application/x-www-form-urlencoded",
            MAX_BODY,
        )
        .await?,
    )?;
    let token =
        session::cookie_token(&parts.headers, CookieKind::Session).ok_or(Refusal::Unauthorized)?;
    let hash = login::proof_hash(&token)?;
    let mut tx = state.db.begin().await?;
    let (session, _local) = session::resolve(&mut tx, client, origin.as_str(), &hash)
        .await?
        .ok_or(Refusal::Unauthorized)?;
    if session.id != form.session_id {
        return Err(Refusal::Conflict);
    }
    // The administrator check comes before the session lock: it takes the
    // policy, user and session rows in that order, as every other writer does.
    // A release needs an administrator. A revoke by an administrator ends the
    // device for everyone; a revoke by any other person ends their own access
    // to a device of theirs. An administrator whose lease has lapsed is refused
    // with the same notice as for a release, not treated as another person.
    let administrator = match form.action {
        Action::Release => {
            Some(admin::require_admin(&mut tx, client, origin.as_str(), &hash).await?)
        }
        Action::Revoke => {
            match admin::require_admin(&mut tx, client, origin.as_str(), &hash).await {
                Ok(administrator) => Some(administrator),
                Err(AdminError::Forbidden) => None,
                Err(error) => return Err(error.into()),
            }
        }
        Action::Review | Action::Approve => None,
    };
    if !matches!(form.action, Action::Review)
        && !pairing::lock_active_session(&mut tx, session.id).await?
    {
        return Err(Refusal::Unauthorized);
    }
    let browser = Browser {
        session: session.id,
        user: session.user_id,
        organization: session.organization_id,
    };
    let binding = Binding {
        registration: client.registration(),
        issuer: client.issuer(),
    };
    let query = match form.action {
        Action::Review => {
            let code = form.code.as_deref().ok_or(Refusal::Input)?;
            match pairing::review(&mut tx, code).await? {
                Some(reviewed) => {
                    // The confirmation is the answer to this request and to
                    // nothing else: no part of the pairing goes into an address.
                    let page = confirmation(session.id, &reviewed, code)?;
                    tx.commit().await?;
                    let mut response = (StatusCode::OK, page).into_response();
                    response.extensions_mut().insert(FormPage);
                    return Ok(response);
                }
                None => "notice=invalid".to_owned(),
            }
        }
        Action::Approve => {
            let pair_id = form.pair_id.ok_or(Refusal::Input)?;
            let code = form.code.as_deref().ok_or(Refusal::Input)?;
            if pairing::approve(&mut tx, browser, binding, pair_id, code).await? {
                "notice=approved".to_owned()
            } else {
                "notice=invalid".to_owned()
            }
        }
        Action::Revoke => {
            let device = form.device_id.as_deref().ok_or(Refusal::Input)?;
            if administrator.is_some() {
                devices::revoke(&mut tx, browser, device).await?;
                // The administrator's own sessions and pairings end as well.
                pairing::revoke(&mut tx, browser, device).await?;
                "notice=revoked".to_owned()
            } else {
                // Not an administrator: only a device of the person's own.
                if !pairing::owns_device(&mut tx, browser, device).await? {
                    return Err(Refusal::Forbidden);
                }
                pairing::revoke(&mut tx, browser, device).await?;
                "notice=revoked_own".to_owned()
            }
        }
        Action::Release => {
            let device = form.device_id.as_deref().ok_or(Refusal::Input)?;
            if administrator.is_some() && devices::release(&mut tx, browser, device).await? {
                "notice=released".to_owned()
            } else {
                "notice=invalid".to_owned()
            }
        }
    };
    tx.commit().await?;
    Ok(back_to_the_page(&query))
}

/// The confirmation page for a reviewed pairing and the code the person typed.
fn confirmation(
    session: Uuid,
    reviewed: &pairing::Reviewed,
    code: &str,
) -> Result<maud::Markup, Refusal> {
    Ok(pages::device_review(
        &session.to_string(),
        &reviewed.pair_id.to_string(),
        &pages::ReviewedDevice {
            device_id: &reviewed.device_id,
            name: &reviewed.name,
            os: &reviewed.os,
            remote_addr: reviewed.remote_addr.as_deref(),
            requested_at: reviewed.requested_at,
        },
        &pairing::canonical_code(code)?,
    ))
}

/// Marks the response that is the confirmation page, so that [`form_headers`]
/// gives it the headers a page with a form needs.
#[derive(Clone, Copy)]
struct FormPage;

/// Gives the confirmation page its own policy: `form-action 'self'`, and
/// `Referrer-Policy: same-origin`, because with `no-referrer` browsers send
/// `Origin: null` on the form's `POST` and the exact-origin check would refuse
/// it. The caller layers it outside `login_http::harden`, which sets the
/// policy of the other pages.
pub(super) async fn form_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    if response.extensions().get::<FormPage>().is_some() {
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(FORM_CONTENT_POLICY),
        );
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("same-origin"),
        );
    }
    response
}

/// What the console asks of the devices endpoint.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DevicesRequest {
    /// Base64url, no padding, of the SHA-256 of the session cookie value.
    proof: String,
    /// The console's configured public origin.
    origin: String,
}

#[derive(Serialize)]
struct DevicesBody {
    status: &'static str,
    devices: Vec<String>,
    pending: Vec<String>,
    /// Whether the session is an administrator's: only then are the next two
    /// lists filled. The release and revoke forms are for administrators.
    administrator: bool,
    /// Computers whose code a person confirmed and nobody released yet.
    waiting: Vec<DeviceEntry>,
    /// Computers an administrator released and nobody revoked.
    released: Vec<DeviceEntry>,
}

/// A computer of the organization, for an administrator's page. `name`, `os`
/// and `remote_addr` come from the agent and are untrusted: the page escapes
/// them.
#[derive(Serialize)]
struct DeviceEntry {
    device_id: String,
    name: String,
    os: String,
    remote_addr: Option<String>,
    /// Unix seconds: the last confirmation of a code while it waited, or the
    /// release.
    at: i64,
    confirmed_by: String,
}

impl From<devices::Listed> for DeviceEntry {
    fn from(listed: devices::Listed) -> Self {
        Self {
            device_id: listed.device_id,
            name: listed.name,
            os: listed.os,
            remote_addr: listed.remote_addr,
            at: listed.changed_at.unix_timestamp(),
            confirmed_by: listed.confirmed_by,
        }
    }
}

#[derive(Serialize)]
struct NoneBody {
    status: &'static str,
}

/// `POST /internal/login/devices`: what the console's `/devices` page shows
/// the person behind the session whose cookie hashes to `proof`, in one
/// transaction of its own. Neither the proof nor a user code is logged.
async fn devices_lookup(State(state): State<Arc<Custody>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    match lookup_devices(&state, &parts.headers, body).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn lookup_devices(
    state: &Custody,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, InternalError> {
    if !has_media_type(headers, "application/json") {
        return Err(InternalError::InvalidRequest);
    }
    let bytes = read_limited(body, MAX_INTERNAL_BODY)
        .await
        .map_err(|_| InternalError::InvalidRequest)?;
    let request: DevicesRequest =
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
    let login = login_http::login_state(state).ok_or(InternalError::Unavailable)?;
    let (client, _) = login.parts();
    let mut tx = state.db.begin().await?;
    let Some((session, _local)) = session::resolve(&mut tx, client, &request.origin, &hash).await?
    else {
        tx.commit().await?;
        return Ok(login_http::json_response(
            StatusCode::OK,
            &NoneBody { status: "none" },
        ));
    };
    let listing = pairing::listing(&mut tx, session.user_id, client.registration()).await?;
    let organization = if session.is_admin {
        devices::listing(&mut tx, session.organization_id).await?
    } else {
        devices::Devices {
            waiting: Vec::new(),
            released: Vec::new(),
        }
    };
    tx.commit().await?;
    Ok(login_http::json_response(
        StatusCode::OK,
        &DevicesBody {
            status: "active",
            devices: listing.devices,
            pending: listing.pending,
            administrator: session.is_admin,
            waiting: organization.waiting.into_iter().map(Into::into).collect(),
            released: organization.released.into_iter().map(Into::into).collect(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_form_has_the_consoles_fields_once_each() {
        let session = Uuid::now_v7();
        let ok = format!("action=review&session_id={session}&code=ABCDE-FGHJK");
        let form = parse_form(ok.as_bytes()).unwrap();
        assert!(matches!(form.action, Action::Review));
        assert_eq!(form.session_id, session);
        assert_eq!(form.code.as_deref(), Some("ABCDE-FGHJK"));
        for bad in [
            "action=review".to_owned(),
            format!("session_id={session}"),
            format!("action=other&session_id={session}"),
            format!("action=review&session_id={session}&extra=1"),
            format!("action=review&action=revoke&session_id={session}"),
            "action=review&session_id=not-a-uuid".to_owned(),
        ] {
            assert!(parse_form(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_form_takes_release_and_the_discovery_paths_are_the_routes() {
        let session = Uuid::now_v7();
        let form =
            parse_form(format!("action=release&session_id={session}&device_id=abc").as_bytes())
                .unwrap();
        assert!(matches!(form.action, Action::Release));
        assert_eq!(form.device_id.as_deref(), Some("abc"));
        assert_eq!(crate::login::discovery::PAIRING_START, START_PATH);
        assert_eq!(crate::login::discovery::PAIRING_TOKEN, TOKEN_PATH);
    }

    #[test]
    fn names_are_printable_short_and_trimmed_and_the_address_is_one_ip() {
        assert_eq!(display_text("  Maria's Mac ").unwrap(), "Maria's Mac");
        for bad in ["", "   ", "a\nb", "a\u{0}b", &"x".repeat(129)] {
            assert!(display_text(bad).is_err(), "{bad:?}");
        }
        // Format and separator characters hide or reorder text.
        for hidden in [
            '\u{202E}', '\u{202A}', '\u{200B}', '\u{200F}', '\u{2060}', '\u{2066}', '\u{2069}',
            '\u{FEFF}', '\u{2028}', '\u{2029}', '\u{00AD}',
        ] {
            assert!(display_text(&format!("PC{hidden}1")).is_err(), "{hidden:?}");
            assert!(display_text(&format!("{hidden}PC1")).is_err(), "{hidden:?}");
        }
        assert!(display_text("Computador de São Paulo — 東京").is_ok());
        assert!(display_text(&"é".repeat(128)).is_ok());
        let mut headers = HeaderMap::new();
        assert_eq!(client_address(&headers), None);
        headers.insert(CLIENT_ADDRESS, HeaderValue::from_static("203.0.113.9"));
        assert_eq!(client_address(&headers).as_deref(), Some("203.0.113.9"));
        headers.append(CLIENT_ADDRESS, HeaderValue::from_static("203.0.113.10"));
        assert_eq!(client_address(&headers), None);
        headers.insert(CLIENT_ADDRESS, HeaderValue::from_static("not an address"));
        assert_eq!(client_address(&headers), None);
    }

    #[test]
    fn the_media_type_ignores_parameters_and_case_but_not_repetition() {
        let mut headers = HeaderMap::new();
        assert!(!has_media_type(&headers, "application/json"));
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("Application/JSON; charset=utf-8"),
        );
        assert!(has_media_type(&headers, "application/json"));
        assert!(!has_media_type(
            &headers,
            "application/x-www-form-urlencoded"
        ));
        headers.append(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        assert!(!has_media_type(&headers, "application/json"));
    }

    #[test]
    fn a_budget_is_per_route_and_leaves_other_paths_alone() {
        let budgets = Budgets::new();
        for _ in 0..120 {
            assert!(budgets.allows(START_PATH, None));
        }
        assert!(!budgets.allows(START_PATH, None));
        assert!(budgets.allows(TOKEN_PATH, None));
        assert!(budgets.allows(DEVICES_PATH, None));
        assert!(budgets.allows("/somewhere-else", None));
    }

    #[test]
    fn a_budget_is_per_client_session_and_device() {
        let budgets = Budgets::new();
        for _ in 0..120 {
            assert!(budgets.allows(START_PATH, Some("203.0.113.1")));
            assert!(budgets.allows_session(b"session one"));
            assert!(budgets.allows_device("device-one"));
        }
        assert!(!budgets.allows(START_PATH, Some("203.0.113.1")));
        assert!(!budgets.allows_session(b"session one"));
        assert!(!budgets.allows_device("device-one"));
        // Another address, session and device are untouched, and so is the
        // budget of requests that name no address.
        assert!(budgets.allows(START_PATH, Some("203.0.113.2")));
        assert!(budgets.allows(START_PATH, None));
        assert!(budgets.allows_session(b"session two"));
        assert!(budgets.allows_device("device-two"));
        assert!(budgets.allows(PORTALS_PATH, Some("203.0.113.1")));
    }
}
