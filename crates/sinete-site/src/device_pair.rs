//! A browser session approves a machine challenge. Only the machine can
//! redeem it, and the resulting credential is bound to its device certificate.

use std::sync::Arc;

use aws_lc_rs::{constant_time::verify_slices_are_equal, digest, rand};
use axum::{
    Form, Json, Router,
    extract::{DefaultBodyLimit, RawQuery, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use maud::{Markup, html};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sinete_core::audit::EventKind;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    auth::{AuthError, CookieKind},
    http::{Console, ConsoleState, read_session, read_session_in_tx},
    oidc::OidcClient,
    policy_revision,
    session_source::SessionSource,
    store::{Session, audit, user_event},
    ui::{self, WorkspacePage},
};

/// The signed-in browser's pairing and device management page.
pub(crate) const PATH: &str = "/devices";
/// Public machine endpoint for a new pairing challenge.
pub(crate) const START_PATH: &str = "/agent/pair/start";
/// Public machine endpoint for one-time challenge redemption.
pub(crate) const TOKEN_PATH: &str = "/agent/pair/token";

const TOKEN_PREFIX: &str = "sat1.";
const PAIRING_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub(crate) fn routes() -> Router<Arc<Console>> {
    Router::new()
        .route(PATH, get(index).post(manage))
        .route(START_PATH, post(start))
        .route(TOKEN_PATH, post(token))
        .layer(DefaultBodyLimit::max(1024))
}

fn provider(state: &Console) -> Result<&OidcClient, AuthError> {
    state
        .oidc
        .as_ref()
        .filter(|client| state.sso_only && client.is_versioned())
        .ok_or(AuthError::Forbidden)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    device_id: String,
    challenge: String,
}

#[derive(Serialize)]
struct Started {
    pair_id: Uuid,
    user_code: String,
    verification_uri: String,
}

async fn start(
    State(state): ConsoleState,
    Json(request): Json<Start>,
) -> Result<Json<Started>, AuthError> {
    let client = provider(&state)?;
    let challenge = decode_32(&request.challenge).ok_or(AuthError::Input)?;
    if !valid_device_id(&request.device_id) {
        return Err(AuthError::Input);
    }
    let code = new_user_code()?;
    let pair_id = Uuid::now_v7();
    let mut tx = state.pool.begin().await?;
    policy_revision::require_current(&mut tx, client.registration()).await?;
    sqlx::query("DELETE FROM custody.agent_pairings WHERE expires_at <= clock_timestamp()")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO custody.agent_pairings
             (id, device_id, challenge, user_code_hash, expires_at)
         VALUES ($1, $2, $3, $4, statement_timestamp() + interval '5 minutes')",
    )
    .bind(pair_id)
    .bind(request.device_id)
    .bind(&challenge[..32])
    .bind(code_hash(&code)?.as_ref())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(Started {
        pair_id,
        user_code: code,
        verification_uri: format!("{}{PATH}", state.origin.value),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenRequest {
    pair_id: Uuid,
    verifier: SecretString,
}

#[derive(Serialize)]
struct Issued<'a> {
    token: &'a str,
    expires_at: i64,
}

async fn token(
    State(state): ConsoleState,
    Json(request): Json<TokenRequest>,
) -> Result<Response, AuthError> {
    let client = provider(&state)?;
    let verifier = request.verifier.expose_secret();
    let _decoded = decode_32(verifier).ok_or(AuthError::Input)?;
    let challenge = digest::digest(&digest::SHA256, verifier.as_bytes());
    let mut tx = state.pool.begin().await?;
    policy_revision::require_current(&mut tx, client.registration()).await?;
    let pairing: Option<(Vec<u8>, Option<Uuid>)> = sqlx::query_as(
        "SELECT challenge, session_id FROM custody.agent_pairings
         WHERE id = $1 AND expires_at > clock_timestamp()",
    )
    .bind(request.pair_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((expected, session)) = pairing else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    if verify_slices_are_equal(&expected, challenge.as_ref()).is_err() {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    let Some(session) = session else {
        tx.commit().await?;
        return Ok(StatusCode::ACCEPTED.into_response());
    };
    // Session rotation locks the user and session before moving its pairings.
    // Use the same order and let the PC retry if rotation already won.
    if !lock_active_session(&mut tx, session).await? {
        tx.commit().await?;
        return Ok(StatusCode::ACCEPTED.into_response());
    }
    let ready = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM custody.agent_pairings
         WHERE id = $1 AND session_id = $2 AND expires_at > clock_timestamp() FOR UPDATE",
    )
    .bind(request.pair_id)
    .bind(session)
    .fetch_optional(&mut *tx)
    .await?;
    if ready.is_none() {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }

    let token = new_agent_token()?;
    let token_hash = digest::digest(&digest::SHA256, token.as_bytes());
    let issued = issue(
        &mut tx,
        request.pair_id,
        session,
        client,
        token_hash.as_ref(),
    )
    .await?;
    let Some((device, user, organization, expires_at)) = issued else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    sqlx::query("DELETE FROM custody.agent_pairings WHERE id = $1")
        .bind(request.pair_id)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        &user_event(EventKind::RuleChanged, user, organization)
            .with("action", "console.device.paired")
            .with("device_id", device),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(Issued {
        token: token.as_str(),
        expires_at,
    })
    .into_response())
}

async fn lock_active_session(
    tx: &mut Transaction<'_, Postgres>,
    session: Uuid,
) -> Result<bool, AuthError> {
    Ok(sqlx::query_scalar::<_, Uuid>(
        "WITH locked_user AS MATERIALIZED (
             SELECT u.id FROM custody.console_sessions AS s
             JOIN custody.console_users AS u ON u.id = s.user_id
             WHERE s.id = $1 AND s.oidc_registration IS NOT NULL
               AND s.expires_at > clock_timestamp() AND u.disabled_at IS NULL
             FOR SHARE OF u
         )
         SELECT s.id FROM custody.console_sessions AS s
         JOIN locked_user AS u ON u.id = s.user_id
         WHERE s.id = $1 AND s.oidc_registration IS NOT NULL
           AND s.expires_at > clock_timestamp()
         FOR SHARE OF s",
    )
    .bind(session)
    .fetch_optional(&mut **tx)
    .await?
    .is_some())
}

async fn issue(
    tx: &mut Transaction<'_, Postgres>,
    pairing: Uuid,
    session: Uuid,
    client: &OidcClient,
    hash: &[u8],
) -> Result<Option<(String, Uuid, Uuid, i64)>, AuthError> {
    Ok(sqlx::query_as(
        "WITH issued AS (
             INSERT INTO custody.agent_sessions
                 (proof_hash, device_id, session_id, issuer, subject, registration, expires_at)
             SELECT $1, p.device_id, s.id, l.issuer, l.subject, s.oidc_registration,
                    LEAST(s.expires_at, statement_timestamp() + interval '8 hours')
             FROM custody.agent_pairings AS p
             JOIN custody.console_sessions AS s ON s.id = p.session_id
             JOIN custody.console_users AS u ON u.id = s.user_id
             JOIN custody.console_oidc_links AS l ON l.user_id = u.id
               AND l.issuer = p.issuer AND l.subject = p.subject
             WHERE p.id = $2 AND s.id = $3 AND p.expires_at > clock_timestamp()
               AND p.registration = $4 AND s.oidc_registration = $4 AND l.issuer = $5
               AND s.expires_at > clock_timestamp() AND u.disabled_at IS NULL AND l.last_oidc_admitted
             RETURNING device_id, session_id, expires_at
         )
         SELECT i.device_id, u.id, u.organization_id, trunc(extract(epoch FROM i.expires_at))::bigint
         FROM issued AS i JOIN custody.console_sessions AS s ON s.id = i.session_id
         JOIN custody.console_users AS u ON u.id = s.user_id",
    )
    .bind(hash)
    .bind(pairing)
    .bind(session)
    .bind(client.registration())
    .bind(client.issuer())
    .fetch_optional(&mut **tx)
    .await?)
}

const NOTICE_APPROVED: &str = "Pareamento autorizado. Volte ao agente para concluir.";
const NOTICE_REVOKED: &str = "Acesso do dispositivo revogado.";
const NOTICE_INVALID: &str = "Código inválido ou expirado.";

/// What the page's query asks for: a user code to review, and a notice the
/// Vault's `303` after a form names (`docs/protocol/internal-devices-v1.md`).
/// Unknown notice keys are ignored.
fn page_query(query: Option<&str>) -> (Option<String>, Option<&'static str>) {
    let mut review = None;
    let mut notice = None;
    for (name, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match (&*name, &*value) {
            ("review", code) => review = Some(code.to_owned()),
            ("notice", "approved") => notice = Some(NOTICE_APPROVED),
            ("notice", "revoked") => notice = Some(NOTICE_REVOKED),
            ("notice", "invalid") => notice = Some(NOTICE_INVALID),
            _ => {}
        }
    }
    (review, notice)
}

async fn index(
    State(state): ConsoleState,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Markup, AuthError> {
    let client = provider(&state)?;
    let (session, _) = read_session(&state, &headers)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    let (code, notice) = page_query(query.as_deref());
    let (devices, review) =
        devices_view(&state, client, &session, &headers, code.as_deref()).await?;
    // A code that names nothing is the same notice a wrong code gets.
    let notice = match (notice, code.is_some(), review.is_some()) {
        (None, true, false) => Some(NOTICE_INVALID),
        (notice, _, _) => notice,
    };
    Ok(render(&session, &devices, review.as_ref(), notice))
}

/// The devices the page lists, and the pairing a typed `code` names, from the
/// configured source: the Vault's devices endpoint, or today's queries.
async fn devices_view(
    state: &Console,
    client: &OidcClient,
    session: &Session,
    headers: &HeaderMap,
    code: Option<&str>,
) -> Result<(Vec<String>, Option<Review>), AuthError> {
    match &state.sessions {
        SessionSource::Database => {
            let devices = database_devices(state, client, session).await?;
            let review = match code.and_then(|code| canonical_code(code).ok()) {
                Some(code) => database_review(state, code).await?,
                None => None,
            };
            Ok((devices, review))
        }
        SessionSource::Vault(vault) => {
            let proof = state
                .origin
                .cookie_hash(headers, CookieKind::Session)
                .ok_or(AuthError::Unauthorized)?;
            let list = vault
                .devices(&proof, code)
                .await?
                .ok_or(AuthError::Unauthorized)?;
            let mut devices = list.devices;
            devices.extend(list.pending);
            devices.sort();
            devices.dedup();
            let review = match (list.review, code.and_then(|code| canonical_code(code).ok())) {
                (Some((pair_id, device)), Some(code)) => Some(Review {
                    pair_id,
                    device,
                    code,
                }),
                _ => None,
            };
            Ok((devices, review))
        }
    }
}

async fn database_review(state: &Console, code: String) -> Result<Option<Review>, AuthError> {
    let hash = code_hash(&code)?;
    let found: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT id, device_id FROM custody.agent_pairings
         WHERE user_code_hash = $1 AND session_id IS NULL AND expires_at > clock_timestamp()",
    )
    .bind(hash.as_ref())
    .fetch_optional(&state.pool)
    .await?;
    Ok(found.map(|(pair_id, device)| Review {
        pair_id,
        device,
        code,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Review,
    Approve,
    Revoke,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceForm {
    action: Action,
    session_id: Uuid,
    code: Option<String>,
    pair_id: Option<Uuid>,
    device_id: Option<String>,
}

struct Review {
    pair_id: Uuid,
    device: String,
    code: String,
}

async fn manage(
    State(state): ConsoleState,
    headers: HeaderMap,
    Form(form): Form<DeviceForm>,
) -> Result<(StatusCode, Markup), AuthError> {
    let client = provider(&state)?;
    let mut tx = state.pool.begin().await?;
    let (session, _) = read_session_in_tx(&state, &headers, &mut tx)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    if session.id != form.session_id {
        return Err(AuthError::Conflict);
    }
    if !matches!(form.action, Action::Review) && !lock_active_session(&mut tx, session.id).await? {
        return Err(AuthError::Unauthorized);
    }
    let (status, review, notice) = match form.action {
        Action::Review => {
            let code = form.code.as_deref().ok_or(AuthError::Input)?;
            let hash = code_hash(code)?;
            let request: Option<(Uuid, String)> = sqlx::query_as(
                "SELECT id, device_id FROM custody.agent_pairings
                 WHERE user_code_hash = $1 AND session_id IS NULL AND expires_at > clock_timestamp()",
            )
            .bind(hash.as_ref())
            .fetch_optional(&mut *tx)
            .await?;
            match request {
                Some((pair_id, device)) => (
                    StatusCode::OK,
                    Some(Review {
                        pair_id,
                        device,
                        code: code.to_owned(),
                    }),
                    None,
                ),
                None => (StatusCode::NOT_FOUND, None, Some(NOTICE_INVALID)),
            }
        }
        Action::Approve => {
            let pair_id = form.pair_id.ok_or(AuthError::Input)?;
            let hash = code_hash(form.code.as_deref().ok_or(AuthError::Input)?)?;
            if approve(&mut tx, &session, client, pair_id, hash.as_ref()).await? {
                (StatusCode::OK, None, Some(NOTICE_APPROVED))
            } else {
                (StatusCode::NOT_FOUND, None, Some(NOTICE_INVALID))
            }
        }
        Action::Revoke => {
            let device = form
                .device_id
                .as_deref()
                .filter(|id| valid_device_id(id))
                .ok_or(AuthError::Input)?;
            revoke(&mut tx, &session, device).await?;
            (StatusCode::OK, None, Some(NOTICE_REVOKED))
        }
    };
    tx.commit().await?;
    let devices = database_devices(&state, client, &session).await?;
    Ok((status, render(&session, &devices, review.as_ref(), notice)))
}

async fn approve(
    tx: &mut Transaction<'_, Postgres>,
    session: &Session,
    client: &OidcClient,
    pair_id: Uuid,
    hash: &[u8],
) -> Result<bool, AuthError> {
    let device: Option<String> = sqlx::query_scalar(
        "UPDATE custody.agent_pairings AS p
         SET session_id = s.id, issuer = l.issuer, subject = l.subject, registration = s.oidc_registration
         FROM custody.console_sessions AS s
         JOIN custody.console_users AS u ON u.id = s.user_id
         JOIN custody.console_oidc_links AS l ON l.user_id = u.id
         WHERE p.id = $1 AND p.user_code_hash = $2 AND p.session_id IS NULL
           AND p.expires_at > clock_timestamp() AND s.id = $3
           AND s.oidc_registration = $4 AND s.expires_at > clock_timestamp()
           AND l.issuer = $5 AND l.last_oidc_admitted AND u.disabled_at IS NULL
         RETURNING p.device_id",
    )
    .bind(pair_id)
    .bind(hash)
    .bind(session.id)
    .bind(client.registration())
    .bind(client.issuer())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(device) = device else {
        return Ok(false);
    };
    audit(
        tx,
        &user_event(
            EventKind::RuleChanged,
            session.user_id,
            session.organization_id,
        )
        .with("action", "console.device.approved")
        .with("device_id", device),
    )
    .await?;
    Ok(true)
}

async fn revoke(
    tx: &mut Transaction<'_, Postgres>,
    session: &Session,
    device: &str,
) -> Result<(), AuthError> {
    // Cancel approved but unclaimed challenges before updating tokens. A
    // concurrent redemption either sees the cancellation or inserts its
    // credential before this transaction's UPDATE can run.
    let canceled = sqlx::query(
        "DELETE FROM custody.agent_pairings AS p USING custody.console_sessions AS s
         WHERE p.session_id = s.id AND s.user_id = $1 AND p.device_id = $2",
    )
    .bind(session.user_id)
    .bind(device)
    .execute(&mut **tx)
    .await?;
    let revoked = sqlx::query(
        "UPDATE custody.agent_sessions AS a SET revoked_at = clock_timestamp()
         FROM custody.console_sessions AS s
         WHERE a.session_id = s.id AND s.user_id = $1 AND a.device_id = $2 AND a.revoked_at IS NULL",
    )
    .bind(session.user_id)
    .bind(device)
    .execute(&mut **tx)
    .await?;
    if canceled.rows_affected() > 0 || revoked.rows_affected() > 0 {
        audit(
            tx,
            &user_event(
                EventKind::RuleChanged,
                session.user_id,
                session.organization_id,
            )
            .with("action", "console.device.revoked")
            .with("device_id", device),
        )
        .await?;
    }
    Ok(())
}

/// Moves approved pairings and credentials to a verified replacement browser
/// session. The caller holds the original user and session locks. Their
/// deadlines are kept independently of the replacement session.
pub(crate) async fn transfer(
    tx: &mut Transaction<'_, Postgres>,
    previous: Uuid,
    replacement: Uuid,
) -> Result<(), AuthError> {
    for sql in [
        "UPDATE custody.agent_pairings SET session_id = $2
         WHERE session_id = $1 AND expires_at > clock_timestamp()",
        "UPDATE custody.agent_sessions SET session_id = $2
         WHERE session_id = $1 AND revoked_at IS NULL AND expires_at > clock_timestamp()",
    ] {
        sqlx::query(sql)
            .bind(previous)
            .bind(replacement)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// The console's own query for the devices the page lists.
async fn database_devices(
    state: &Console,
    client: &OidcClient,
    session: &Session,
) -> Result<Vec<String>, AuthError> {
    Ok(sqlx::query_scalar(
        "SELECT a.device_id FROM custody.agent_sessions AS a
         JOIN custody.console_sessions AS s ON s.id = a.session_id
         WHERE s.user_id = $1 AND a.registration = $2 AND a.expires_at > clock_timestamp()
           AND s.expires_at > clock_timestamp() AND a.revoked_at IS NULL
         UNION
         SELECT p.device_id FROM custody.agent_pairings AS p
         JOIN custody.console_sessions AS s ON s.id = p.session_id
         WHERE s.user_id = $1 AND p.registration = $2 AND p.expires_at > clock_timestamp()
           AND s.expires_at > clock_timestamp()
         ORDER BY device_id",
    )
    .bind(session.user_id)
    .bind(client.registration())
    .fetch_all(&state.pool)
    .await?)
}

fn render(
    session: &Session,
    devices: &[String],
    review: Option<&Review>,
    notice: Option<&str>,
) -> Markup {
    ui::workspace(
        session,
        WorkspacePage::Devices,
        &html! {
            @if let Some(notice) = notice {
                p role="status" { (notice) }
            }
            section class="console-card" {
                @if let Some(review) = review {
                    h2 { "Confira o dispositivo" }
                    p { "Compare o código e o identificador com os dados que aparecem no agente." }
                    dl {
                        dt { "Identificador do dispositivo" }
                        dd { code { (review.device) } }
                        dt { "Código de pareamento" }
                        dd { code { (review.code) } }
                    }
                    form method="post" action=(PATH) {
                        input type="hidden" name="action" value="approve";
                        input type="hidden" name="session_id" value=(session.id);
                        input type="hidden" name="pair_id" value=(review.pair_id);
                        input type="hidden" name="code" value=(review.code);
                        button type="submit" class="primary-action" { "Confirmar dispositivo" }
                        a href=(PATH) { "Cancelar" }
                    }
                } @else {
                    h2 { "Parear agente" }
                    p { "Digite o código que aparece no agente do seu computador." }
                    form method="post" action=(PATH) {
                        input type="hidden" name="action" value="review";
                        input type="hidden" name="session_id" value=(session.id);
                        label for="pair-code" { "Código de pareamento" }
                        input id="pair-code" name="code" placeholder="XXXXX-XXXXX"
                            required maxlength="11" autocomplete="off" spellcheck="false";
                        button type="submit" class="primary-action" { "Ver dispositivo" }
                    }
                }
            }
            section class="console-card" {
                h2 { "Dispositivos autorizados" }
                @if devices.is_empty() {
                    p { "Nenhum agente autorizado nesta conta." }
                } @else {
                    ul {
                        @for device in devices {
                            li {
                                code { (device) }
                                form method="post" action=(PATH) {
                                    input type="hidden" name="action" value="revoke";
                                    input type="hidden" name="session_id" value=(session.id);
                                    input type="hidden" name="device_id" value=(device);
                                    button type="submit" class="secondary-action" { "Revogar acesso" }
                                }
                            }
                        }
                    }
                }
            }
        },
    )
}

fn valid_device_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('.')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn decode_32(value: &str) -> Option<Zeroizing<[u8; 33]>> {
    if value.len() != 43 {
        return None;
    }
    let mut decoded = Zeroizing::new([0; 33]);
    (URL_SAFE_NO_PAD.decode_slice(value, &mut decoded[..]).ok()? == 32).then_some(decoded)
}

fn new_agent_token() -> Result<Zeroizing<String>, AuthError> {
    let mut raw = Zeroizing::new([0u8; 32]);
    rand::fill(&mut raw[..]).map_err(|_| AuthError::Random)?;
    let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(&raw[..]));
    Ok(Zeroizing::new(format!(
        "{TOKEN_PREFIX}{}",
        encoded.as_str()
    )))
}

fn new_user_code() -> Result<String, AuthError> {
    let mut random = [0; 10];
    rand::fill(&mut random).map_err(|_| AuthError::Random)?;
    let mut code = String::with_capacity(11);
    for (index, byte) in random.into_iter().enumerate() {
        if index == 5 {
            code.push('-');
        }
        code.push(char::from(PAIRING_ALPHABET[usize::from(byte & 31)]));
    }
    Ok(code)
}

fn code_hash(code: &str) -> Result<digest::Digest, AuthError> {
    let canonical = canonical_code(code)?;
    Ok(digest::digest(&digest::SHA256, canonical.as_bytes()))
}

/// The user code in the form it is stored and compared in.
fn canonical_code(code: &str) -> Result<String, AuthError> {
    let canonical = code.trim().to_ascii_uppercase();
    let bytes = canonical.as_bytes();
    if bytes.len() != 11
        || bytes[5] != b'-'
        || !bytes[..5]
            .iter()
            .chain(&bytes[6..])
            .all(|byte| PAIRING_ALPHABET.contains(byte))
    {
        return Err(AuthError::Input);
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_values_have_distinct_formats() {
        let code = new_user_code().unwrap();
        assert_eq!(code.len(), 11);
        assert!(code_hash(&code).is_ok());
        assert_eq!(
            code_hash(&code).unwrap().as_ref(),
            code_hash(&code.to_ascii_lowercase()).unwrap().as_ref()
        );
        assert!(code_hash("O0000-OOOOO").is_err());

        let value = URL_SAFE_NO_PAD.encode([1; 32]);
        let decoded = decode_32(&value).unwrap();
        assert_eq!(&decoded[..32], &[1; 32]);
        assert!(decode_32(&format!("{value}=")).is_none());
        assert!(decode_32(&format!("{TOKEN_PREFIX}{value}")).is_none());
        let token = new_agent_token().unwrap();
        assert!(decode_32(token.strip_prefix(TOKEN_PREFIX).unwrap()).is_some());
        // An alternate encoding of the final byte must be rejected.
        let mut suffix = URL_SAFE_NO_PAD.encode([0; 32]);
        suffix.pop();
        suffix.push('B');
        assert!(decode_32(&suffix).is_none());
        assert!(valid_device_id("PC.financeiro-01"));
        assert!(!valid_device_id(".hidden"));
        assert!(!valid_device_id("PC/financeiro"));
    }
}

#[cfg(all(test, sinete_db_tests))]
mod database_tests {
    #![allow(
        clippy::unwrap_used,
        reason = "fixture setup must fail the test on error"
    )]

    use sqlx::PgPool;

    use super::*;

    const ISSUER: &str = "https://idp.example.test";

    async fn installation(pool: &PgPool) -> (Uuid, Uuid) {
        let organization = Uuid::now_v7();
        let user = Uuid::now_v7();
        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO custody.console_organizations (id, name, origin)
             VALUES ($1, 'Example', 'https://console.example.test')",
        )
        .bind(organization)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query("UPDATE custody.console_installation SET organization_id = $1 WHERE singleton")
            .bind(organization)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_users (id, organization_id, username, display_name, is_admin)
             VALUES ($1, $2, 'fixture', 'Fixture', FALSE)",
        )
        .bind(user)
        .bind(organization)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_oidc_links (issuer, subject, user_id, last_oidc_issued_at)
             VALUES ($1, 'fixture', $2, 1)",
        )
        .bind(ISSUER)
        .bind(user)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE custody.sso_policy SET revision = 1, fingerprint = $1, registration = $1 WHERE singleton",
        )
        .bind(&[42u8; 32][..])
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        (organization, user)
    }

    async fn browser_session(pool: &PgPool, user: Uuid, fixture: u8) -> Uuid {
        let session = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO custody.console_sessions (proof_hash, id, user_id, expires_at, oidc_registration)
             VALUES ($1, $2, $3, clock_timestamp() + interval '1 hour', $4)",
        )
        .bind(&[fixture; 32][..])
        .bind(session)
        .bind(user)
        .bind(&[42u8; 32][..])
        .execute(pool)
        .await
        .unwrap();
        session
    }

    async fn agent(pool: &PgPool, device: &str) -> Option<(Uuid, Uuid, Uuid, bool)> {
        sqlx::query_as(
            "SELECT session_id, user_id, organization_id, use_confirmed_until IS NOT NULL
             FROM custody.agent_session($1, $2)",
        )
        .bind(&[43u8; 32][..])
        .bind(device)
        .fetch_optional(pool)
        .await
        .unwrap()
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn device_identity_mfa_and_browser_replacement_are_checked_in_the_vault(pool: PgPool) {
        let (organization, user) = installation(&pool).await;
        let previous = browser_session(&pool, user, 1).await;
        let next = browser_session(&pool, user, 2).await;
        sqlx::query(
            "INSERT INTO custody.agent_sessions
                (proof_hash, device_id, session_id, issuer, subject, registration, expires_at)
             VALUES ($1, 'PC-1', $2, $3, 'fixture', $4, clock_timestamp() + interval '40 minutes')",
        )
        .bind(&[43u8; 32][..])
        .bind(previous)
        .bind(ISSUER)
        .bind(&[42u8; 32][..])
        .execute(&pool)
        .await
        .unwrap();

        assert_eq!(
            agent(&pool, "PC-1").await,
            Some((previous, user, organization, false))
        );
        assert!(agent(&pool, "pc-1").await.is_none());
        let mut tx = pool.begin().await.unwrap();
        transfer(&mut tx, previous, next).await.unwrap();
        sqlx::query("DELETE FROM custody.console_sessions WHERE id = $1")
            .bind(previous)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(
            agent(&pool, "PC-1").await,
            Some((next, user, organization, false))
        );
        sqlx::query(
            "UPDATE custody.console_sessions
             SET oidc_use_confirmed_until = clock_timestamp() + interval '2 minutes' WHERE id = $1",
        )
        .bind(next)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            agent(&pool, "PC-1").await,
            Some((next, user, organization, true))
        );
        sqlx::query(
            "UPDATE custody.console_oidc_links SET last_oidc_admitted = FALSE WHERE user_id = $1",
        )
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
        assert!(agent(&pool, "PC-1").await.is_none());
    }
}
