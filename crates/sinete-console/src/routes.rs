//! Console sign-in, logout, and common session helpers.

use std::time::{Duration, SystemTime};

use axum::Extension;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::app::{AppError, AppState};
use crate::auth::UserRecord;
use crate::auth::webauthn::Challenge;
use crate::html::{self, auth::PasskeyForm};
use crate::session::{AuthState, ChallengePurpose, PendingChallenge, Session, clear_cookie};

/// How long a `WebAuthn` challenge stays valid.
pub(crate) const CHALLENGE_TTL: Duration = Duration::from_mins(5);

pub(crate) type CurrentSession = Option<Extension<Session>>;

/// Whether this is an htmx request that wants a fragment. A history
/// restore asks for the full page.
pub(crate) fn wants_fragment(headers: &HeaderMap) -> bool {
    headers.get("hx-request").is_some_and(|v| v == "true")
        && !headers.contains_key("hx-history-restore-request")
}

/// Redirects; for htmx requests uses `HX-Redirect` so the target page is not
/// swapped into a fragment.
pub(crate) fn redirect(headers: &HeaderMap, to: &'static str) -> Response {
    if headers.contains_key("hx-request") {
        (
            StatusCode::OK,
            [(
                HeaderName::from_static("hx-redirect"),
                HeaderValue::from_static(to),
            )],
        )
            .into_response()
    } else {
        (StatusCode::SEE_OTHER, [(header::LOCATION, to)]).into_response()
    }
}

pub(crate) fn with_cookie(value: HeaderValue, res: impl IntoResponse) -> Response {
    let mut res = res.into_response();
    res.headers_mut().append(header::SET_COOKIE, value);
    res
}

/// The signed-in user, or the response that sends the browser where it
/// belongs (SSO sign-in).
pub(crate) async fn require_user(
    app: &AppState,
    session: CurrentSession,
    headers: &HeaderMap,
) -> Result<(Session, UserRecord), Box<Response>> {
    let Some(Extension(session)) = session else {
        return Err(Box::new(redirect(headers, "/login")));
    };
    let AuthState::Authenticated { user: user_id, .. } = &session.state else {
        return Err(Box::new(redirect(headers, "/login")));
    };
    let user = app
        .services()
        .users
        .find_by_id(user_id)
        .await
        .map_err(|e| Box::new(AppError::from(e).into_response()))?;
    match user {
        Some(user) if user.enabled => Ok((session, user)),
        _ => {
            app.services()
                .sessions
                .remove(session.key)
                .await
                .map_err(|e| Box::new(AppError::from(e).into_response()))?;
            Err(Box::new(with_cookie(
                clear_cookie(),
                redirect(headers, "/login"),
            )))
        }
    }
}

/// Stores a fresh `WebAuthn` challenge for `purpose` in `session`.
pub(crate) async fn issue_challenge(
    app: &AppState,
    session: &mut Session,
    purpose: ChallengePurpose,
) -> Result<Challenge, AppError> {
    let challenge = Challenge::random()?;
    session.challenge = Some(PendingChallenge {
        challenge,
        purpose,
        issued_at: SystemTime::now(),
    });
    app.services().sessions.update(session.clone()).await?;
    Ok(challenge)
}

/// Takes the session's challenge if it is for `purpose` and still fresh.
/// The challenge is cleared in the store first, so it works once.
pub(crate) async fn take_challenge(
    app: &AppState,
    session: &mut Session,
    purpose: ChallengePurpose,
) -> Result<Option<Challenge>, AppError> {
    let Some(pending) = session.challenge.take() else {
        return Ok(None);
    };
    app.services().sessions.update(session.clone()).await?;
    let fresh = SystemTime::now()
        .duration_since(pending.issued_at)
        .is_ok_and(|age| age <= CHALLENGE_TTL);
    Ok((pending.purpose == purpose && fresh).then_some(pending.challenge))
}

/// Passkey form data for a challenge, allowing `allow` credentials (empty:
/// any discoverable passkey).
pub(crate) fn passkey_form(
    app: &AppState,
    challenge: &Challenge,
    allow: Vec<String>,
) -> PasskeyForm {
    PasskeyForm {
        challenge: challenge.to_b64(),
        rp_id: app.rp().id.clone(),
        allow,
    }
}

/// `GET /login`.
pub(crate) async fn login_form(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if session.is_some() {
        return Ok(redirect(&headers, "/"));
    }
    let org = app.services().overview.shell().await?.organization;
    Ok(html::login(org.as_deref(), app.services().oidc.is_some()).into_response())
}

/// `POST /logout`.
pub(crate) async fn logout(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Some(Extension(s)) = session {
        app.services().sessions.remove(s.key).await?;
    }
    Ok(with_cookie(clear_cookie(), redirect(&headers, "/login")))
}
