//! Page handlers.
//!
//! Login is two steps (ADR 0006): the password yields only a
//! [`AuthState::PendingSecondFactor`] session; the second factor yields
//! [`AuthState::Authenticated`]. The session id is rotated at each step.
//! Error messages are generic and identical for unknown users, wrong
//! passwords and disabled accounts.

use std::time::SystemTime;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Form};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;

use crate::app::{AppError, AppState};
use crate::auth::{UserRecord, normalize_email};
use crate::html::{self, auth::SecondFactorView};
use crate::session::{AuthState, Session, clear_cookie};
use crate::text;

pub use crate::text::{LOGIN_FAILED, SECOND_FACTOR_FAILED, TOO_MANY_ATTEMPTS};

const MAX_EMAIL_LEN: usize = 254;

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

fn with_cookie(value: HeaderValue, res: impl IntoResponse) -> Response {
    let mut res = res.into_response();
    res.headers_mut().insert(header::SET_COOKIE, value);
    res
}

/// The signed-in user, or the response that sends the browser where it
/// belongs (login or second factor).
pub(crate) async fn require_user(
    app: &AppState,
    session: CurrentSession,
    headers: &HeaderMap,
) -> Result<(Session, UserRecord), Box<Response>> {
    let Some(Extension(session)) = session else {
        return Err(Box::new(redirect(headers, "/login")));
    };
    let user_id = match &session.state {
        AuthState::Authenticated { user } => user.clone(),
        AuthState::PendingSecondFactor { .. } => {
            return Err(Box::new(redirect(headers, "/login/second-factor")));
        }
        AuthState::Anonymous => return Err(Box::new(redirect(headers, "/login"))),
    };
    let user = app
        .services()
        .users
        .find_by_id(&user_id)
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

/// `GET /login`.
pub(crate) async fn login_form(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let org = app.services().overview.shell().await?.organization;
    let org = org.as_deref();
    if let Some(Extension(s)) = session {
        return Ok(match s.state {
            AuthState::Authenticated { .. } => redirect(&headers, "/"),
            AuthState::PendingSecondFactor { .. } => redirect(&headers, "/login/second-factor"),
            AuthState::Anonymous => html::login(&s.csrf, org, "", None).into_response(),
        });
    }
    let (id, s) = app.start_session(AuthState::Anonymous).await?;
    Ok(with_cookie(
        id.set_cookie(),
        html::login(&s.csrf, org, "", None),
    ))
}

/// Body of `POST /login`.
#[derive(Deserialize)]
pub(crate) struct LoginForm {
    email: String,
    password: SecretString,
}

/// `POST /login`: checks the password and starts a pending second-factor
/// session.
pub(crate) async fn login(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Result<Response, AppError> {
    // The CSRF layer guarantees a session; be defensive anyway.
    let Some(Extension(old)) = session else {
        return Ok(redirect(&headers, "/login"));
    };
    let services = app.services();
    let org = services.overview.shell().await?.organization;
    let org = org.as_deref();
    let email = normalize_email(&form.email);
    let shown_email: String = form.email.trim().chars().take(MAX_EMAIL_LEN).collect();

    let limiter = &services.rate_limiter;
    if !limiter.allow(&email).await {
        return Ok((
            StatusCode::TOO_MANY_REQUESTS,
            html::login(&old.csrf, org, &shown_email, Some(TOO_MANY_ATTEMPTS)),
        )
            .into_response());
    }

    let user = if email.len() <= MAX_EMAIL_LEN {
        services.users.find_by_email(&email).await?
    } else {
        None
    };
    let user = user.filter(|u| u.enabled);
    let stored = user.as_ref().and_then(|u| u.password.clone());
    let known = stored.is_some();
    // Unknown users still pay for one Argon2id run, so timing does not
    // reveal which e-mails exist.
    let hash = stored.unwrap_or_else(|| app.0.dummy_hash.clone());
    let hasher = services.password_hasher;
    let password = form.password;
    let matches = tokio::task::spawn_blocking(move || hasher.verify(&password, &hash)).await?;

    let Some(user) = user.filter(|_| matches && known) else {
        limiter.record_failure(&email).await;
        return Ok((
            StatusCode::UNAUTHORIZED,
            html::login(&old.csrf, org, &shown_email, Some(LOGIN_FAILED)),
        )
            .into_response());
    };

    // Rotate: the pre-login session (and its CSRF token) is gone.
    services.sessions.remove(old.key).await?;
    let (id, _) = app
        .start_session(AuthState::PendingSecondFactor {
            user: user.id,
            started_at: SystemTime::now(),
            failed_attempts: 0,
        })
        .await?;
    Ok(with_cookie(
        id.set_cookie(),
        redirect(&headers, "/login/second-factor"),
    ))
}

/// Renders the second-factor page for a pending session.
async fn second_factor_page(
    app: &AppState,
    session: &Session,
    error: Option<&str>,
) -> Result<maud::Markup, AppError> {
    let (user, started_at) = match &session.state {
        AuthState::PendingSecondFactor {
            user, started_at, ..
        } => (user, *started_at),
        _ => return Ok(html::error(text::ERROR_TITLE, text::ERROR_TEXT)),
    };
    let email = app
        .services()
        .users
        .find_by_id(user)
        .await?
        .map(|u| u.email)
        .unwrap_or_default();
    let policy = app.policy();
    let elapsed = SystemTime::now()
        .duration_since(started_at)
        .unwrap_or_default();
    let seconds_left = policy
        .second_factor_timeout
        .saturating_sub(elapsed)
        .as_secs();
    Ok(html::second_factor(
        &session.csrf,
        &SecondFactorView {
            email: &email,
            seconds_left,
            max_attempts: policy.max_second_factor_attempts,
            error,
        },
    ))
}

/// `GET /login/second-factor`.
pub(crate) async fn second_factor_form(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    match session {
        Some(Extension(s)) if matches!(s.state, AuthState::PendingSecondFactor { .. }) => {
            Ok(second_factor_page(&app, &s, None).await?.into_response())
        }
        _ => Ok(redirect(&headers, "/login")),
    }
}

/// Body of `POST /login/second-factor`.
#[derive(Deserialize)]
pub(crate) struct SecondFactorForm {
    code: SecretString,
}

/// `POST /login/second-factor`: completes the login.
pub(crate) async fn second_factor(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Form(form): Form<SecondFactorForm>,
) -> Result<Response, AppError> {
    let Some(Extension(mut session)) = session else {
        return Ok(redirect(&headers, "/login"));
    };
    let AuthState::PendingSecondFactor {
        user,
        started_at,
        failed_attempts,
    } = session.state.clone()
    else {
        return Ok(redirect(&headers, "/login"));
    };
    let services = app.services();
    let limiter_key = format!("second-factor:{}", user.as_str());

    let code_ok = form.code.expose_secret().len() <= 64;
    let accepted = services.rate_limiter.allow(&limiter_key).await
        && code_ok
        && services
            .second_factor
            .verify_code(&user, &form.code)
            .await?;

    if accepted {
        services.rate_limiter.record_success(&limiter_key).await;
        services.sessions.remove(session.key).await?;
        let (id, _) = app.start_session(AuthState::Authenticated { user }).await?;
        return Ok(with_cookie(id.set_cookie(), redirect(&headers, "/")));
    }

    services.rate_limiter.record_failure(&limiter_key).await;
    let failed_attempts = failed_attempts.saturating_add(1);
    if failed_attempts >= app.policy().max_second_factor_attempts {
        services.sessions.remove(session.key).await?;
        return Ok(with_cookie(clear_cookie(), redirect(&headers, "/login")));
    }
    session.state = AuthState::PendingSecondFactor {
        user,
        started_at,
        failed_attempts,
    };
    services.sessions.update(session.clone()).await?;
    Ok((
        StatusCode::UNAUTHORIZED,
        second_factor_page(&app, &session, Some(SECOND_FACTOR_FAILED)).await?,
    )
        .into_response())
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
