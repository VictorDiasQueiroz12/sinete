//! Passkey sign-in, the passkey second factor, and OIDC SSO
//! ([`crate::auth::oidc`] explains the OIDC flow and its checks).

use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Form};
use serde::Deserialize;
use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::id::ActorId;

use crate::app::{AppError, AppState};
use crate::auth::oidc::{IdClaims, OidcClient};
use crate::auth::webauthn::{self, Assertion, Challenge, WebauthnError, unb64};
use crate::auth::{SsoProfile, StoredPasskey, UserId, UserRecord};
use crate::routes::{
    CurrentSession, complete_login, method, redirect, second_factor_failed, take_challenge,
    with_cookie,
};
use crate::session::{
    AuthState, ChallengePurpose, FirstFactor, OidcPending, PREAUTH_TTL, clear_preauth_cookie,
    new_preauth_cookie, preauth_key,
};
use crate::store::constant_time_eq;
use crate::{audit, html, text};

/// Largest base64url field of a posted assertion.
const MAX_FIELD: usize = 8 * 1024;

/// A `navigator.credentials.get()` result as `passkey.js` posts it
/// (base64url fields).
#[derive(Deserialize)]
#[serde(default)]
#[derive(Default)]
pub(crate) struct AssertionForm {
    credential_id: String,
    authenticator_data: String,
    client_data_json: String,
    signature: String,
    #[serde(default)]
    user_handle: String,
}

impl AssertionForm {
    pub(crate) fn decode(&self) -> Result<Assertion, WebauthnError> {
        let field = |s: &str| {
            if s.len() > MAX_FIELD || s.is_empty() {
                Err(WebauthnError::Malformed)
            } else {
                unb64(s)
            }
        };
        Ok(Assertion {
            credential_id: field(&self.credential_id)?,
            authenticator_data: field(&self.authenticator_data)?,
            client_data_json: field(&self.client_data_json)?,
            signature: field(&self.signature)?,
            user_handle: if self.user_handle.is_empty() {
                None
            } else {
                Some(field(&self.user_handle)?)
            },
        })
    }
}

/// Verifies an assertion against `challenge` and the stored passkey, and
/// moves its counter (compare and set). `expected` restricts the owner.
/// Returns the passkey and its owner, or `None` for any failure (logged
/// without request data).
pub(crate) async fn verify_passkey(
    app: &AppState,
    challenge: &Challenge,
    assertion: &Assertion,
    expected: Option<&UserId>,
) -> Result<Option<(StoredPasskey, UserRecord)>, AppError> {
    let services = app.services();
    let Some(passkey) = services.passkeys.get(&assertion.credential_id).await? else {
        tracing::info!("passkey assertion for an unknown credential");
        return Ok(None);
    };
    if expected.is_some_and(|u| *u != passkey.user) {
        tracing::info!("passkey assertion from another user's credential");
        return Ok(None);
    }
    let Some(owner) = services.users.find_by_id(&passkey.user).await? else {
        return Ok(None);
    };
    if !owner.enabled {
        return Ok(None);
    }
    if let Some(handle) = &assertion.user_handle
        && !constant_time_eq(handle, &owner.webauthn_handle)
    {
        tracing::info!("passkey user handle does not match its credential");
        return Ok(None);
    }
    let count = match webauthn::verify_assertion(
        app.rp(),
        challenge,
        assertion,
        &passkey.public_key,
        passkey.sign_count,
    ) {
        Ok(count) => count,
        Err(e) => {
            tracing::info!(reason = %e, "passkey assertion refused");
            return Ok(None);
        }
    };
    if !services
        .passkeys
        .advance_counter(&passkey.credential_id, passkey.sign_count, count)
        .await?
    {
        tracing::info!("passkey counter moved concurrently");
        return Ok(None);
    }
    Ok(Some((passkey, owner)))
}

/// `POST /login/passkey`: sign-in with a discoverable passkey (user
/// verification required, so it is two factors on its own).
pub(crate) async fn passkey_login(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Form(form): Form<AssertionForm>,
) -> Result<Response, AppError> {
    let Some(Extension(mut session)) = session else {
        return Ok(redirect(&headers, "/login"));
    };
    if !matches!(session.state, AuthState::Anonymous) {
        return Ok(redirect(&headers, "/login"));
    }
    let challenge = take_challenge(&app, &mut session, ChallengePurpose::Login).await?;
    let verified = match (challenge, form.decode()) {
        (Some(challenge), Ok(assertion)) => {
            verify_passkey(&app, &challenge, &assertion, None).await?
        }
        _ => None,
    };
    if let Some((_, user)) = verified {
        return complete_login(&app, &session, &headers, user.id, "passkey".to_owned()).await;
    }
    let event = audit::login_failure(None, "passkey", "passkey-refused", None);
    app.services()
        .rate_limiter
        .record_failure("passkey", event)
        .await?;
    Ok(redirect(&headers, "/login?passkey=failed"))
}

/// `POST /login/second-factor/passkey`: completes a pending login with one
/// of the user's passkeys.
pub(crate) async fn second_factor_passkey(
    State(app): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
    Form(form): Form<AssertionForm>,
) -> Result<Response, AppError> {
    let Some(Extension(mut session)) = session else {
        return Ok(redirect(&headers, "/login"));
    };
    let AuthState::PendingSecondFactor {
        user, first_factor, ..
    } = session.state.clone()
    else {
        return Ok(redirect(&headers, "/login"));
    };
    let challenge = take_challenge(&app, &mut session, ChallengePurpose::SecondFactor).await?;
    let verified = match (challenge, form.decode()) {
        (Some(challenge), Ok(assertion)) => {
            verify_passkey(&app, &challenge, &assertion, Some(&user)).await?
        }
        _ => None,
    };
    if verified.is_some() {
        return complete_login(
            &app,
            &session,
            &headers,
            user,
            method(first_factor, "passkey"),
        )
        .await;
    }
    second_factor_failed(&app, session, &headers, "passkey-refused").await
}

fn sso_error(status: StatusCode) -> Response {
    with_cookie(
        clear_preauth_cookie(),
        (
            status,
            html::error(text::SSO_FAILED_TITLE, text::SSO_FAILED_TEXT),
        ),
    )
}

/// `GET /login/oidc`: starts SSO.
pub(crate) async fn oidc_start(State(app): State<AppState>) -> Result<Response, AppError> {
    let Some(oidc) = app.services().oidc.clone() else {
        return Ok((
            StatusCode::NOT_FOUND,
            html::error(text::NOT_FOUND_TITLE, text::NOT_FOUND_TEXT),
        )
            .into_response());
    };
    let request = match oidc.begin().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "SSO could not start");
            return Ok(sso_error(StatusCode::BAD_GATEWAY));
        }
    };
    let (cookie, key) = new_preauth_cookie()?;
    app.services()
        .sessions
        .put_preauth(
            key,
            OidcPending {
                state: request.state,
                nonce: request.nonce,
                code_verifier: request.code_verifier,
                created_at: SystemTime::now(),
            },
        )
        .await?;
    let location = axum::http::HeaderValue::from_str(&request.url)
        .map_err(|_| crate::store::StoreError::new("authorization URL is not a valid header"))?;
    let mut res = (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response();
    res.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(res)
}

/// Query of the OIDC callback.
#[derive(Deserialize)]
pub(crate) struct CallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

async fn sso_failure(
    app: &AppState,
    user: Option<&UserId>,
    reason: &str,
) -> Result<Response, AppError> {
    let event = audit::login_failure(user, "sso", reason, None);
    app.services()
        .rate_limiter
        .record_failure("sso", event)
        .await?;
    Ok(sso_error(StatusCode::UNAUTHORIZED))
}

/// Just-in-time provisioning of an unknown SSO identity, if enabled and the
/// e-mail is usable. `Err(reason)` refuses the login.
async fn provision(
    app: &AppState,
    oidc: &OidcClient,
    claims: &IdClaims,
) -> Result<Result<UserRecord, &'static str>, AppError> {
    let email = claims
        .email
        .clone()
        .filter(|e| e.contains('@') && e.len() <= 254);
    let verified = claims.email_verified != Some(false);
    let (true, Some(email), true) = (oidc.config().jit_provisioning, email, verified) else {
        return Ok(Err("unknown-account"));
    };
    let profile = SsoProfile {
        issuer: claims.issuer.clone(),
        subject: claims.subject.clone(),
        display_name: claims.name.clone().unwrap_or_else(|| email.clone()),
        email,
        groups: claims.groups.clone(),
    };
    let event = AuditEvent::new(EventKind::RuleChanged, ActorId::new("process:console"))
        .with("stage", "user-provisioned")
        .with("issuer", claims.issuer.clone())
        .with("subject", claims.subject.clone());
    match app.services().users.provision_sso(&profile, event).await {
        Ok(u) => Ok(Ok(u)),
        Err(e) => {
            tracing::warn!(error = %e, "SSO provisioning refused");
            Ok(Err("provisioning"))
        }
    }
}

/// `GET /login/oidc/callback`.
pub(crate) async fn oidc_callback(
    State(app): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Result<Response, AppError> {
    let Some(oidc) = app.services().oidc.clone() else {
        return Ok(sso_error(StatusCode::NOT_FOUND));
    };
    let services = app.services();
    // One use: the state is deleted whatever happens next.
    let pending = match preauth_key(&headers) {
        Some(key) => services.sessions.take_preauth(key, PREAUTH_TTL).await?,
        None => None,
    };
    let Some(pending) = pending else {
        return sso_failure(&app, None, "no-preauth").await;
    };
    let state_ok = q
        .state
        .as_deref()
        .and_then(|s| unb64(s).ok())
        .is_some_and(|s| constant_time_eq(&s, &pending.state));
    if !state_ok {
        return sso_failure(&app, None, "state").await;
    }
    if q.error.is_some() {
        return sso_failure(&app, None, "provider-error").await;
    }
    let Some(code) = q.code.filter(|c| !c.is_empty() && c.len() <= 4096) else {
        return sso_failure(&app, None, "no-code").await;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0);
    let claims = match oidc
        .complete(&code, &pending.code_verifier, &pending.nonce, now)
        .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "SSO login refused");
            return sso_failure(&app, None, "id-token").await;
        }
    };

    let found = services
        .users
        .find_by_sso(&claims.issuer, &claims.subject)
        .await?;
    let user = if let Some(u) = found {
        u
    } else {
        match provision(&app, &oidc, &claims).await? {
            Ok(u) => u,
            Err(reason) => return sso_failure(&app, None, reason).await,
        }
    };
    if !user.enabled {
        return sso_failure(&app, Some(&user.id), "disabled").await;
    }
    services
        .users
        .sync_sso_groups(&user.id, &claims.groups)
        .await?;

    let (state, event, next) = if claims.mfa {
        let method = "sso+mfa".to_owned();
        (
            AuthState::Authenticated {
                user: user.id.clone(),
                method: method.clone(),
            },
            audit::login_success(&user.id, &method),
            "/",
        )
    } else {
        (
            AuthState::PendingSecondFactor {
                user: user.id.clone(),
                first_factor: FirstFactor::Sso,
                started_at: SystemTime::now(),
                failed_attempts: 0,
            },
            audit::login_pending(&user.id, FirstFactor::Sso.as_str()),
            "/login/second-factor",
        )
    };
    let (id, _) = app.rotate_session(None, state, Some(event)).await?;
    // A page, not a redirect: the next request then starts on our own
    // origin, so the browser sends the new SameSite=Strict session cookie.
    let mut res = html::continue_to(next).into_response();
    res.headers_mut()
        .append(header::SET_COOKIE, id.set_cookie());
    res.headers_mut()
        .append(header::SET_COOKIE, clear_preauth_cookie());
    Ok(res)
}
