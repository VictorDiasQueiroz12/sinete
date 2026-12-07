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
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::SecretString;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::form_urlencoded;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::login_http::{self, AuthBudget, InternalError};
use super::{Custody, http as custody_http};
use crate::login;
use crate::login::LoginError;
use crate::login::oidc::{OidcClient, Origin};
use crate::login::pages;
use crate::login::pairing::{self, Binding, Browser, PairingError, Redeemed};
use crate::login::session::{self, CookieKind};

/// The signed-in browser's page and the path its forms post to.
pub(super) const DEVICES_PATH: &str = "/devices";
/// Machine endpoint for a new pairing challenge.
pub(super) const START_PATH: &str = "/agent/pair/start";
/// Machine endpoint for one-time challenge redemption.
pub(super) const TOKEN_PATH: &str = "/agent/pair/token";
/// Internal endpoint of the console's `/devices` page.
pub(super) const DEVICES_INTERNAL_PATH: &str = "/internal/login/devices";

/// Largest body of a machine or browser pairing request, the console's.
const MAX_BODY: usize = 1024;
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

/// Budgets of the pairing routes, per process, as the console's three: the
/// machine endpoints are anonymous, and the page's forms have their own.
pub(super) struct Budgets {
    start: Mutex<AuthBudget>,
    token: Mutex<AuthBudget>,
    browser: Mutex<AuthBudget>,
}

impl Budgets {
    pub(super) fn new() -> Self {
        Self {
            start: Mutex::new(AuthBudget::new()),
            token: Mutex::new(AuthBudget::new()),
            browser: Mutex::new(AuthBudget::new()),
        }
    }

    /// Takes one request from the budget of `path`. A path with no budget is
    /// always allowed.
    pub(super) fn allows(&self, path: &str) -> bool {
        let budget = match path {
            START_PATH => &self.start,
            TOKEN_PATH => &self.token,
            DEVICES_PATH => &self.browser,
            _ => return true,
        };
        budget
            .lock()
            .is_ok_and(|mut budget| budget.take(Instant::now()))
    }
}

/// The pairing routes for the gateway peer, machine and browser. The caller
/// adds the peer check and wraps the result in `login_http::harden`.
pub(super) fn routes(state: &Arc<Custody>) -> Router<Arc<Custody>> {
    // The budget layer is inside the guard in both groups, so a request the
    // guard refuses never spends budget, as in the console.
    let machine = Router::new()
        .route(START_PATH, post(start))
        .route(TOKEN_PATH, post(token))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(state),
            budget_guard,
        ))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(state),
            machine_guard,
        ));
    let browser = Router::new()
        .route(DEVICES_PATH, post(manage))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(state),
            budget_guard,
        ))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(state),
            login_http::guard,
        ));
    machine.merge(browser)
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
    /// No live session. `401`.
    Unauthorized,
    /// The form is for another session than the cookie's. `409`.
    Conflict,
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
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Conflict => StatusCode::CONFLICT,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Timeout => StatusCode::REQUEST_TIMEOUT,
            Self::TooManyRequests | Self::Busy => StatusCode::TOO_MANY_REQUESTS,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let mut response = (status, status.canonical_reason().unwrap_or("error")).into_response();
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
            PairingError::Random => {
                tracing::error!(error = %error, "vault pairing operation failed");
                Self::Internal
            }
            PairingError::Login(error) => error.into(),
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
            PairingError::Input => Self::InvalidRequest,
            PairingError::Random => Self::Unavailable,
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

/// Spends one request of the route's budget.
async fn budget_guard(State(state): State<Arc<Custody>>, request: Request, next: Next) -> Response {
    if request.method() == Method::POST
        && login_http::login_state(&state)
            .is_some_and(|login| !login.pairing().allows(request.uri().path()))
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
    let bytes = read_body(headers, body, "application/json", MAX_BODY).await?;
    serde_json::from_slice(&bytes).map_err(|_| Refusal::Input)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartRequest {
    device_id: String,
    challenge: String,
}

#[derive(Serialize)]
struct StartedBody {
    pair_id: Uuid,
    user_code: String,
    verification_uri: String,
}

/// `POST /agent/pair/start`: a machine asks for a pairing. Anonymous.
async fn start(State(state): State<Arc<Custody>>, request: Request) -> Result<Response, Refusal> {
    let (parts, body) = request.into_parts();
    let (client, origin) = provider(&state)?;
    let request: StartRequest = read_json(&parts.headers, body).await?;
    let started = pairing::start(
        &state.db,
        client.registration(),
        &request.device_id,
        &request.challenge,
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
}

/// `POST /agent/pair/token`: the machine redeems an approved pairing with its
/// verifier. `404` for no such live pairing or a wrong verifier, `202` while
/// no person approved it, `200` with the token once. Neither the verifier nor
/// the token is logged.
async fn token(State(state): State<Arc<Custody>>, request: Request) -> Result<Response, Refusal> {
    let (parts, body) = request.into_parts();
    let (client, _) = provider(&state)?;
    let request: TokenRequest = read_json(&parts.headers, body).await?;
    let binding = Binding {
        registration: client.registration(),
        issuer: client.issuer(),
    };
    let redeemed = pairing::redeem(&state.db, binding, request.pair_id, &request.verifier).await?;
    Ok(match redeemed {
        Redeemed::Unknown => StatusCode::NOT_FOUND.into_response(),
        Redeemed::Pending => StatusCode::ACCEPTED.into_response(),
        Redeemed::Issued { token, expires_at } => login_http::json_response(
            StatusCode::OK,
            &IssuedBody {
                token: token.as_str(),
                expires_at,
            },
        ),
    })
}

#[derive(Clone, Copy)]
enum Action {
    Review,
    Approve,
    Revoke,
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

/// `POST /devices`: the signed-in person reviews, approves or revokes a device.
/// The checks and writes are the console's, in one transaction with the ledger
/// event; the answer is a `303` back to the page.
async fn manage(State(state): State<Arc<Custody>>, request: Request) -> Result<Response, Refusal> {
    let (parts, body) = request.into_parts();
    let (client, origin) = provider(&state)?;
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
                Some((pair_id, device)) => {
                    // The confirmation is the answer to this request and to
                    // nothing else: no part of the pairing goes into an address.
                    let page = pages::device_review(
                        &session.id.to_string(),
                        &pair_id.to_string(),
                        &device,
                        &pairing::canonical_code(code)?,
                    );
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
            pairing::revoke(&mut tx, browser, device).await?;
            "notice=revoked".to_owned()
        }
    };
    tx.commit().await?;
    Ok(back_to_the_page(&query))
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
    tx.commit().await?;
    Ok(login_http::json_response(
        StatusCode::OK,
        &DevicesBody {
            status: "active",
            devices: listing.devices,
            pending: listing.pending,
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
            assert!(budgets.allows(START_PATH));
        }
        assert!(!budgets.allows(START_PATH));
        assert!(budgets.allows(TOKEN_PATH));
        assert!(budgets.allows(DEVICES_PATH));
        assert!(budgets.allows("/somewhere-else"));
    }
}
