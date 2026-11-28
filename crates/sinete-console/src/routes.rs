//! Password login and the second-factor step.
//!
//! Login is two steps (ADR 0006): the password (or a single-factor SSO
//! login, see [`crate::login`]) yields only an
//! [`AuthState::PendingSecondFactor`] session; a TOTP code or a passkey
//! yields [`AuthState::Authenticated`]. The session id is rotated at each
//! step, and every outcome is linked into the ledger in the same
//! transaction as the session change (fail closed). Error messages are
//! generic and identical for unknown users, wrong passwords and disabled
//! accounts.

use std::time::{Duration, SystemTime};

use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Form};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;

use crate::app::{AppError, AppState};
use crate::auth::webauthn::{Challenge, b64};
use crate::auth::{UserId, UserRecord, normalize_email};
use crate::html::{self, auth::PasskeyForm, auth::SecondFactorView};
use crate::session::{
    AuthState, ChallengePurpose, FirstFactor, PendingChallenge, Session, clear_cookie,
};
use crate::{audit, text};

pub use crate::text::{LOGIN_FAILED, SECOND_FACTOR_FAILED, TOO_MANY_ATTEMPTS};

const MAX_EMAIL_LEN: usize = 254;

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
        AuthState::Authenticated { user, .. } => user.clone(),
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

async fn login_page(
    app: &AppState,
    session: &mut Session,
    email: &str,
    error: Option<&str>,
) -> Result<maud::Markup, AppError> {
    let org = app.services().overview.shell().await?.organization;
    let challenge = issue_challenge(app, session, ChallengePurpose::Login).await?;
    let passkey = passkey_form(app, &challenge, Vec::new());
    Ok(html::login(
        &session.csrf,
        org.as_deref(),
        email,
        error,
        &passkey,
        app.services().oidc.is_some(),
    ))
}

/// `GET /login`.
pub(crate) async fn login_form(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Some(Extension(mut s)) = session {
        return Ok(match s.state {
            AuthState::Authenticated { .. } => redirect(&headers, "/"),
            AuthState::PendingSecondFactor { .. } => redirect(&headers, "/login/second-factor"),
            AuthState::Anonymous => login_page(&app, &mut s, "", None).await?.into_response(),
        });
    }
    let (id, mut s) = app.start_session(AuthState::Anonymous).await?;
    let page = login_page(&app, &mut s, "", None).await?;
    Ok(with_cookie(id.set_cookie(), page))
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
    let Some(Extension(mut old)) = session else {
        return Ok(redirect(&headers, "/login"));
    };
    if !matches!(old.state, AuthState::Anonymous) {
        return Ok(redirect(&headers, "/login"));
    }
    let services = app.services();
    let email = normalize_email(&form.email);
    let shown_email: String = form.email.trim().chars().take(MAX_EMAIL_LEN).collect();

    let limiter = &services.rate_limiter;
    if !limiter.allow(&email).await {
        let page = login_page(&app, &mut old, &shown_email, Some(TOO_MANY_ATTEMPTS)).await?;
        return Ok((StatusCode::TOO_MANY_REQUESTS, page).into_response());
    }

    let user = if email.len() <= MAX_EMAIL_LEN {
        services.users.find_by_email(&email).await?
    } else {
        None
    };
    let found_id = user.as_ref().map(|u| u.id.clone());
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
        let reason = match (&found_id, known) {
            (None, _) => "unknown-account",
            (Some(_), false) => "no-password-or-disabled",
            (Some(_), true) => "wrong-password",
        };
        let event = audit::login_failure(found_id.as_ref(), "password", reason, Some(&email));
        limiter.record_failure(&email, event).await?;
        let page = login_page(&app, &mut old, &shown_email, Some(LOGIN_FAILED)).await?;
        return Ok((StatusCode::UNAUTHORIZED, page).into_response());
    };

    // Rotate: the pre-login session (and its CSRF token) is gone.
    limiter.record_success(&email).await;
    let event = audit::login_pending(&user.id, FirstFactor::Password.as_str());
    let (id, _) = app
        .rotate_session(
            Some(&old),
            AuthState::PendingSecondFactor {
                user: user.id,
                first_factor: FirstFactor::Password,
                started_at: SystemTime::now(),
                failed_attempts: 0,
            },
            Some(event),
        )
        .await?;
    Ok(with_cookie(
        id.set_cookie(),
        redirect(&headers, "/login/second-factor"),
    ))
}

/// Renders the second-factor page for a pending session, with a fresh
/// passkey challenge for the user's passkeys.
async fn second_factor_page(
    app: &AppState,
    session: &mut Session,
    error: Option<&str>,
) -> Result<maud::Markup, AppError> {
    let (user, started_at) = match &session.state {
        AuthState::PendingSecondFactor {
            user, started_at, ..
        } => (user.clone(), *started_at),
        _ => return Ok(html::error(text::ERROR_TITLE, text::ERROR_TEXT)),
    };
    let services = app.services();
    let email = services
        .users
        .find_by_id(&user)
        .await?
        .map(|u| u.email)
        .unwrap_or_default();
    let allow: Vec<String> = services
        .passkeys
        .for_user(&user)
        .await?
        .iter()
        .map(|p| b64(&p.credential_id))
        .collect();
    let passkey = if allow.is_empty() {
        None
    } else {
        let challenge = issue_challenge(app, session, ChallengePurpose::SecondFactor).await?;
        Some(passkey_form(app, &challenge, allow))
    };
    let totp = services.second_factor.totp_status(&user).await? == crate::auth::TotpStatus::Active;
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
            passkey: passkey.as_ref(),
            totp,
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
        Some(Extension(mut s)) if matches!(s.state, AuthState::PendingSecondFactor { .. }) => {
            Ok(second_factor_page(&app, &mut s, None)
                .await?
                .into_response())
        }
        _ => Ok(redirect(&headers, "/login")),
    }
}

/// The method recorded for a completed login.
pub(crate) fn method(first: FirstFactor, second: &str) -> String {
    format!("{}+{second}", first.as_str())
}

/// Counts a failed second factor: records it (fail closed), and ends the
/// pending session after too many.
pub(crate) async fn second_factor_failed(
    app: &AppState,
    mut session: Session,
    headers: &HeaderMap,
    reason: &str,
) -> Result<Response, AppError> {
    let AuthState::PendingSecondFactor {
        user,
        first_factor,
        started_at,
        failed_attempts,
    } = session.state.clone()
    else {
        return Ok(redirect(headers, "/login"));
    };
    let services = app.services();
    let event = audit::login_failure(Some(&user), first_factor.as_str(), reason, None);
    services
        .rate_limiter
        .record_failure(&limiter_key(&user), event)
        .await?;
    let failed_attempts = failed_attempts.saturating_add(1);
    if failed_attempts >= app.policy().max_second_factor_attempts {
        services.sessions.remove(session.key).await?;
        return Ok(with_cookie(clear_cookie(), redirect(headers, "/login")));
    }
    session.state = AuthState::PendingSecondFactor {
        user,
        first_factor,
        started_at,
        failed_attempts,
    };
    services.sessions.update(session.clone()).await?;
    Ok((
        StatusCode::UNAUTHORIZED,
        second_factor_page(app, &mut session, Some(SECOND_FACTOR_FAILED)).await?,
    )
        .into_response())
}

/// Rate-limit key of second-factor attempts.
pub(crate) fn limiter_key(user: &UserId) -> String {
    format!("second-factor:{}", user.as_str())
}

/// Body of `POST /login/second-factor`.
#[derive(Deserialize)]
pub(crate) struct SecondFactorForm {
    code: SecretString,
}

/// `POST /login/second-factor`: completes the login with a TOTP code.
pub(crate) async fn second_factor(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Form(form): Form<SecondFactorForm>,
) -> Result<Response, AppError> {
    let Some(Extension(session)) = session else {
        return Ok(redirect(&headers, "/login"));
    };
    let AuthState::PendingSecondFactor {
        user, first_factor, ..
    } = session.state.clone()
    else {
        return Ok(redirect(&headers, "/login"));
    };
    let services = app.services();
    let key = limiter_key(&user);

    let code_ok = form.code.expose_secret().len() <= 64;
    let accepted = services.rate_limiter.allow(&key).await
        && code_ok
        && services
            .second_factor
            .verify_code(&user, &form.code)
            .await?;

    if accepted {
        return complete_login(&app, &session, &headers, user, method(first_factor, "totp")).await;
    }
    second_factor_failed(&app, session, &headers, "wrong-code").await
}

/// Rotates to an authenticated session and records the sign-in with it.
pub(crate) async fn complete_login(
    app: &AppState,
    old: &Session,
    headers: &HeaderMap,
    user: UserId,
    method: String,
) -> Result<Response, AppError> {
    app.services()
        .rate_limiter
        .record_success(&limiter_key(&user))
        .await;
    let event = audit::login_success(&user, &method);
    let (id, _) = app
        .rotate_session(
            Some(old),
            AuthState::Authenticated { user, method },
            Some(event),
        )
        .await?;
    Ok(with_cookie(id.set_cookie(), redirect(headers, "/")))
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
