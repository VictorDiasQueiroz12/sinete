//! Page handlers.
//!
//! Login is two steps (ADR 0006): the password yields only a
//! [`AuthState::PendingSecondFactor`] session; the second factor yields
//! [`AuthState::Authenticated`]. The session id is rotated at each step.
//! Error messages are generic and identical for unknown users, wrong
//! passwords and disabled accounts.

use std::time::SystemTime;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Form};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;

use crate::app::{AppError, AppState};
use crate::auth::{UserRecord, normalize_email};
use crate::history::{HistoryFilter, HistoryQuery};
use crate::html;
use crate::session::{AuthState, Session, clear_cookie};

/// Shown for every failed sign-in, whatever the cause.
pub const LOGIN_FAILED: &str = "Sign-in failed. Check your e-mail and password and try again.";
/// Shown for every failed second factor.
pub const SECOND_FACTOR_FAILED: &str = "The code was not accepted. Try again.";
/// Shown when the rate limiter refuses an attempt.
pub const TOO_MANY_ATTEMPTS: &str = "Too many attempts. Wait a few minutes and try again.";

const MAX_EMAIL_LEN: usize = 254;

type CurrentSession = Option<Extension<Session>>;

/// Whether this is an htmx request that wants a fragment. A history
/// restore asks for the full page.
fn wants_fragment(headers: &HeaderMap) -> bool {
    headers.get("hx-request").is_some_and(|v| v == "true")
        && !headers.contains_key("hx-history-restore-request")
}

/// Redirects; for htmx requests uses `HX-Redirect` so the target page is not
/// swapped into a fragment.
fn redirect(headers: &HeaderMap, to: &'static str) -> Response {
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
async fn require_user(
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

/// `GET /`: the dashboard.
pub(crate) async fn dashboard(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> Response {
    match require_user(&app, session, &headers).await {
        Ok((session, user)) => html::dashboard(&session.csrf, &user.display_name).into_response(),
        Err(res) => *res,
    }
}

/// `GET /login`.
pub(crate) async fn login_form(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Some(Extension(s)) = session {
        return Ok(match s.state {
            AuthState::Authenticated { .. } => redirect(&headers, "/"),
            AuthState::PendingSecondFactor { .. } => redirect(&headers, "/login/second-factor"),
            AuthState::Anonymous => html::login(&s.csrf, "", None).into_response(),
        });
    }
    let (id, s) = app.start_session(AuthState::Anonymous).await?;
    Ok(with_cookie(id.set_cookie(), html::login(&s.csrf, "", None)))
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
    let email = normalize_email(&form.email);
    let shown_email: String = form.email.trim().chars().take(MAX_EMAIL_LEN).collect();

    let limiter = &services.rate_limiter;
    if !limiter.allow(&email).await {
        return Ok((
            StatusCode::TOO_MANY_REQUESTS,
            html::login(&old.csrf, &shown_email, Some(TOO_MANY_ATTEMPTS)),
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
            html::login(&old.csrf, &shown_email, Some(LOGIN_FAILED)),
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

/// `GET /login/second-factor`.
pub(crate) async fn second_factor_form(session: CurrentSession, headers: HeaderMap) -> Response {
    match session {
        Some(Extension(s)) if matches!(s.state, AuthState::PendingSecondFactor { .. }) => {
            html::second_factor(&s.csrf, None).into_response()
        }
        _ => redirect(&headers, "/login"),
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
        html::second_factor(&session.csrf, Some(SECOND_FACTOR_FAILED)),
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

/// `GET /history`: the full page, or only the table rows for htmx.
pub(crate) async fn history(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Query(query): Query<HistoryQuery>,
) -> Response {
    let (session, user) = match require_user(&app, session, &headers).await {
        Ok(v) => v,
        Err(res) => return *res,
    };
    let filter = HistoryFilter::from(query);
    let entries = match app.services().history.search(&filter).await {
        Ok(entries) => entries,
        Err(e) => return AppError::from(e).into_response(),
    };
    let body = if wants_fragment(&headers) {
        html::history_rows(&entries)
    } else {
        html::history(&session.csrf, &user.display_name, &filter, &entries)
    };
    (
        [(
            header::VARY,
            HeaderValue::from_static("HX-Request, HX-History-Restore-Request"),
        )],
        body,
    )
        .into_response()
}
