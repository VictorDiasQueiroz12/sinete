//! The device pairing routes of the custody listener (plan 0003, slice L9).
//!
//! Three groups, all mounted only in the single-origin gateway mode:
//!
//! - machine endpoints for the gateway peer, when the operator configured an
//!   OIDC policy file: `POST /agent/pair/start` and `POST /agent/pair/token`.
//!   The agent calls them without a browser, so a request that carries `Origin`
//!   or `Cookie` is refused, as the console's `protect` does. The wire is the
//!   console's: bearer `sat1.` token, `challenge` and `verifier`, a 5-minute
//!   pairing and an 8-hour token;
//! - the browser endpoint for the gateway peer: `POST /devices` (review,
//!   approve and revoke), with the guards of the other login routes. It answers
//!   with a `303` back to the page, which the console renders;
//! - for the console peer: `POST /internal/login/v1/devices`, the transitional
//!   contract of `docs/protocol/internal-devices-v1.md`.
//!
//! The handlers are ports of the console's `device_pair.rs`; the SQL is in
//! `login::pairing`. The gateway does not route to them yet.

use std::{
    sync::{Arc, Mutex},
    time::Instant,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Redirect, Response},
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use secrecy::SecretString;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use url::form_urlencoded;
use uuid::Uuid;

use super::{
    Custody,
    login_http::{self, AuthBudget, InternalError, json_response},
};
use crate::login::{
    LoginError,
    oidc::{OidcClient, Origin},
    pairing::{self, Binding, Browser, PairingError, Redeemed},
    proof_hash,
    session::{self, CookieKind, cookie_token},
};

/// The signed-in browser's page and the path its forms post to.
pub(super) const DEVICES_PATH: &str = "/devices";
/// Machine endpoint for a new pairing challenge.
pub(super) const START_PATH: &str = "/agent/pair/start";
/// Machine endpoint for one-time challenge redemption.
pub(super) const TOKEN_PATH: &str = "/agent/pair/token";
/// Internal endpoint of the console's `/devices` page.
pub(super) const DEVICES_INTERNAL_PATH: &str = "/internal/login/v1/devices";

/// Largest body of a machine or browser pairing request, the console's.
const MAX_BODY: usize = 1024;
/// Largest body of the internal devices endpoint.
const MAX_INTERNAL_BODY: usize = 4 * 1024;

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
        .route_layer(from_fn_with_state(Arc::clone(state), budget_guard))
        .route_layer(from_fn_with_state(Arc::clone(state), machine_guard));
    let browser = Router::new()
        .route(DEVICES_PATH, post(manage))
        .route_layer(from_fn_with_state(Arc::clone(state), budget_guard))
        .route_layer(from_fn_with_state(Arc::clone(state), login_http::guard));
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
    /// The budget of this route is spent. `429` with `Retry-After`.
    TooManyRequests,
    /// No permit for a database transaction is free. `503` with `Retry-After`.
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
            Self::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            Self::Busy | Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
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

/// The OIDC client and the console origin, or why this Vault cannot serve
/// pairing: login is not built (`503`), or the policy is not the versioned one
/// the console's `provider` requires (`403`).
fn provider(state: &Custody) -> Result<(&OidcClient, &Origin), Refusal> {
    let login = login_http::login_state(state).ok_or(Refusal::Unavailable)?;
    let (client, origin) = login.parts();
    if client.is_versioned() {
        Ok((client, origin))
    } else {
        Err(Refusal::Forbidden)
    }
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

/// Reads a body of at most `limit` bytes of media type `media_type`.
async fn read_body(
    headers: &HeaderMap,
    body: Body,
    media_type: &str,
    limit: usize,
) -> Result<Vec<u8>, Refusal> {
    if !has_media_type(headers, media_type) {
        return Err(Refusal::Input);
    }
    to_bytes(body, limit)
        .await
        .map(|bytes| bytes.to_vec())
        .map_err(|_| Refusal::Input)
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
    Ok(json_response(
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
        Redeemed::Issued { token, expires_at } => json_response(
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
/// notice key it knows how to word, or the code to review.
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
    let token = cookie_token(&parts.headers, CookieKind::Session).ok_or(Refusal::Unauthorized)?;
    let hash = proof_hash(&token)?;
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
                Some(_) => format!("review={}", pairing::canonical_code(code)?),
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

/// What the console asks of the devices endpoint.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DevicesRequest {
    /// Base64url, no padding, of the SHA-256 of the session cookie value.
    proof: String,
    /// The console's configured public origin.
    origin: String,
    /// A user code typed on the page, to look up the pairing it names.
    #[serde(default)]
    review_code: Option<String>,
}

#[derive(Serialize)]
struct ReviewBody {
    pair_id: Uuid,
    device_id: String,
}

#[derive(Serialize)]
struct DevicesBody {
    status: &'static str,
    devices: Vec<String>,
    pending: Vec<String>,
    review: Option<ReviewBody>,
}

#[derive(Serialize)]
struct NoneBody {
    status: &'static str,
}

/// `POST /internal/login/v1/devices`: what the console's `/devices` page shows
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
    let bytes = to_bytes(body, MAX_INTERNAL_BODY)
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
        return Ok(json_response(StatusCode::OK, &NoneBody { status: "none" }));
    };
    let listing = pairing::listing(&mut tx, session.user_id, client.registration()).await?;
    // A malformed code names no pairing; it is not a malformed request.
    let review = match request.review_code.as_deref() {
        Some(code) => match pairing::review(&mut tx, code).await {
            Ok(found) => found,
            Err(PairingError::Input) => None,
            Err(error) => return Err(error.into()),
        },
        None => None,
    };
    tx.commit().await?;
    Ok(json_response(
        StatusCode::OK,
        &DevicesBody {
            status: "active",
            devices: listing.devices,
            pending: listing.pending,
            review: review.map(|(pair_id, device_id)| ReviewBody { pair_id, device_id }),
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
