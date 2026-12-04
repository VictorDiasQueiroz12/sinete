//! Passkeys for signed Custody approvals, using the existing Workspace
//! credential format and `WebAuthn` verification under the Custody origin.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use maud::{Markup, html};
use serde::{Deserialize, Serialize};
use sinete_console::auth::webauthn::{
    Challenge, RegistrationResponse, RelyingParty, b64, unb64, verify_registration,
};
use sinete_core::audit::EventKind;
use sqlx::{Postgres, Transaction};

use crate::{
    auth::AuthError,
    http::{Console, ConsoleState, require_admin},
    store::{Session, audit, user_event},
    ui::{self, WorkspacePage},
};

pub(crate) const PATH: &str = "/account";
pub(crate) const START_PATH: &str = "/account/passkeys/start";
pub(crate) const FINISH_PATH: &str = "/account/passkeys";
pub(crate) const SCRIPT_PATH: &str = "/assets/custody-passkeys.js";

pub(crate) fn routes() -> Router<Arc<Console>> {
    Router::new()
        .route(PATH, get(account))
        .route(START_PATH, post(start))
        .route(FINISH_PATH, post(finish))
        .route(SCRIPT_PATH, get(script))
        .layer(DefaultBodyLimit::max(32 * 1024))
}

async fn script() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("approval_passkeys.js"),
    )
}

#[derive(sqlx::FromRow)]
pub(crate) struct Approver {
    pub(crate) primary_id: String,
    pub(crate) org_id: String,
    pub(crate) user_handle: Vec<u8>,
}

pub(crate) async fn scope(
    state: &Console,
    headers: &HeaderMap,
    tx: &mut Transaction<'_, Postgres>,
) -> Result<(Session, Approver), AuthError> {
    let session = require_admin(state, headers, tx).await?;
    let client = state.oidc.as_ref().ok_or(AuthError::Forbidden)?;
    let approver = sqlx::query_as(
        "SELECT u.id AS primary_id, u.org_id, u.webauthn_user_handle AS user_handle
         FROM public.console_users AS u
         WHERE u.id = custody.a1_usage_proposer($1, $2, $3, $4) AND u.enabled AND u.origin = 'sso'
         FOR SHARE OF u",
    )
    .bind(session.user_id)
    .bind(session.organization_id)
    .bind(session.id)
    .bind(client.issuer())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(AuthError::Forbidden)?;
    Ok((session, approver))
}

pub(crate) fn relying_party(state: &Console) -> RelyingParty {
    RelyingParty {
        id: state.origin.rp_id.clone(),
        origin: state.origin.value.clone(),
        name: "Sinete".into(),
    }
}

pub(crate) fn decode_field(value: &str, max_len: usize) -> Result<Vec<u8>, AuthError> {
    if value.is_empty() || value.len() > max_len * 4 / 3 + 4 {
        return Err(AuthError::Input);
    }
    let bytes = unb64(value).map_err(|_| AuthError::Input)?;
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(AuthError::Input);
    }
    Ok(bytes)
}

pub(crate) async fn credential_ids(
    tx: &mut Transaction<'_, Postgres>,
    approver: &Approver,
) -> Result<Vec<String>, AuthError> {
    let credentials: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT credential_id FROM public.console_webauthn_credentials
         WHERE user_id = $1 ORDER BY created_at, credential_id LIMIT 40",
    )
    .bind(&approver.primary_id)
    .fetch_all(&mut **tx)
    .await?;
    Ok(credentials.iter().map(|id| b64(id)).collect())
}

async fn account(State(state): ConsoleState, headers: HeaderMap) -> Result<Markup, AuthError> {
    let mut tx = state.pool.begin().await?;
    let (session, actor) = scope(&state, &headers, &mut tx).await?;
    let labels: Vec<String> = sqlx::query_scalar(
        "SELECT label FROM public.console_webauthn_credentials
         WHERE user_id = $1 ORDER BY created_at, credential_id LIMIT 40",
    )
    .bind(&actor.primary_id)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ui::workspace(
        &session,
        WorkspacePage::Account,
        &html! {
            section class="console-card" {
                h2 { "Passkeys de aprovação" }
                p { "Use uma passkey para assinar propostas do cofre. Sua conta corporativa continua sendo a entrada do Sinete." }
                @if labels.is_empty() {
                    p { "Nenhuma passkey de aprovação cadastrada." }
                } @else {
                    ul {
                        @for label in &labels {
                            li { (label) }
                        }
                    }
                }
                button type="button" class="primary-action console-card-action"
                    data-approval-register="" { "Cadastrar passkey" }
                a class="secondary-action" href="/approvals" { "Ver propostas" }
                p role="status" data-approval-status="" {}
            }
        },
    ))
}

#[derive(Serialize)]
struct RegistrationOptions {
    challenge: String,
    user_handle: String,
    display_name: String,
    rp_id: String,
    exclude: Vec<String>,
}

async fn start(
    State(state): ConsoleState,
    headers: HeaderMap,
) -> Result<Json<RegistrationOptions>, AuthError> {
    let mut tx = state.pool.begin().await?;
    let (session, actor) = scope(&state, &headers, &mut tx).await?;
    let exclude = credential_ids(&mut tx, &actor).await?;
    if exclude.len() >= 40 {
        return Err(AuthError::Conflict);
    }
    sqlx::query("DELETE FROM custody.approval_registrations WHERE session_id = $1")
        .bind(session.id)
        .execute(&mut *tx)
        .await?;
    let challenge = Challenge::random().map_err(|_| AuthError::Random)?;
    sqlx::query(
        "INSERT INTO custody.approval_registrations
         (session_id, primary_user_id, challenge, expires_at)
         VALUES ($1, $2, $3, statement_timestamp() + interval '2 minutes')",
    )
    .bind(session.id)
    .bind(&actor.primary_id)
    .bind(&challenge.0[..])
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(RegistrationOptions {
        challenge: challenge.to_b64(),
        user_handle: b64(&actor.user_handle),
        display_name: session.display_name,
        rp_id: state.origin.rp_id.clone(),
        exclude,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    client_data_json: String,
    attestation_object: String,
}

async fn finish(
    State(state): ConsoleState,
    headers: HeaderMap,
    Json(form): Json<Registration>,
) -> Result<StatusCode, AuthError> {
    let mut tx = state.pool.begin().await?;
    let (session, actor) = scope(&state, &headers, &mut tx).await?;
    let pending: Vec<u8> = sqlx::query_scalar(
        "DELETE FROM custody.approval_registrations
         WHERE session_id = $1 AND primary_user_id = $2 AND expires_at > clock_timestamp()
         RETURNING challenge",
    )
    .bind(session.id)
    .bind(&actor.primary_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AuthError::OidcAttemptExpired)?;
    tx.commit().await?;
    let challenge = Challenge(pending.try_into().map_err(|_| AuthError::Data)?);
    let response = RegistrationResponse {
        client_data_json: decode_field(&form.client_data_json, 4096)?,
        attestation_object: decode_field(&form.attestation_object, 16384)?,
    };
    let credential = verify_registration(&relying_party(&state), &challenge, &response)
        .map_err(|_| AuthError::Input)?;
    let mut tx = state.pool.begin().await?;
    let (current_session, current_actor) = scope(&state, &headers, &mut tx).await?;
    if current_session.id != session.id || current_actor.primary_id != actor.primary_id {
        return Err(AuthError::Forbidden);
    }
    sqlx::query(
        "INSERT INTO public.console_webauthn_credentials
         (credential_id, user_id, public_key_cose, public_key_sec1, sign_count, aaguid, label)
         VALUES ($1, $2, $3, $4, $5, $6, 'Passkey de aprovação')",
    )
    .bind(credential.id)
    .bind(actor.primary_id)
    .bind(credential.cose_key)
    .bind(&credential.public_key[..])
    .bind(i64::from(credential.sign_count))
    .bind(&credential.aaguid[..])
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &user_event(
            EventKind::RuleChanged,
            session.user_id,
            session.organization_id,
        )
        .with("action", "console.approval_passkey.registered"),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
