//! Passkeys for signed Custody approvals, using the existing Workspace
//! credential format and `WebAuthn` verification under the Custody origin.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use maud::{Markup, html};
use serde::{Deserialize, Serialize};
use sinete_core::{
    audit::EventKind,
    change::{PasskeyChange, challenge_of, hex_lower},
};
use sinete_db::console_store::{ConsoleStore, NewProposal};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    auth::AuthError,
    http::{Console, ConsoleState, require_admin},
    store::{Session, audit, user_event},
    ui::{self, WorkspacePage},
    webauthn::{Challenge, RegistrationResponse, RelyingParty, b64, unb64, verify_registration},
};

pub(crate) const PATH: &str = "/account";
pub(crate) const START_PATH: &str = "/account/passkeys/start";
pub(crate) const FINISH_PATH: &str = "/account/passkeys";
pub(crate) const SCRIPT_PATH: &str = "/assets/custody-passkeys.js";
pub(crate) const PROPOSAL_PATH: &str = "/account/passkey-proposals/{id}";

pub(crate) fn routes() -> Router<Arc<Console>> {
    Router::new()
        .route(PATH, get(account))
        .route(START_PATH, post(start))
        .route(FINISH_PATH, post(finish))
        .route(PROPOSAL_PATH, post(propose))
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

/// The passkeys that can sign an approval: those that count toward the quorum.
/// Registration uses [`credential_ids`] instead, which lists every passkey so an
/// authenticator is never registered twice.
pub(crate) async fn approving_credential_ids(
    tx: &mut Transaction<'_, Postgres>,
    approver: &Approver,
) -> Result<Vec<String>, AuthError> {
    let credentials: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT credential_id FROM public.console_webauthn_credentials
         WHERE user_id = $1 AND counts ORDER BY created_at, credential_id LIMIT 40",
    )
    .bind(&approver.primary_id)
    .fetch_all(&mut **tx)
    .await?;
    Ok(credentials.iter().map(|id| b64(id)).collect())
}

#[derive(sqlx::FromRow)]
struct Listed {
    credential_id: Vec<u8>,
    label: String,
    counts: bool,
    requested: bool,
    fingerprint: Vec<u8>,
}

async fn account(State(state): ConsoleState, headers: HeaderMap) -> Result<Markup, AuthError> {
    let mut tx = state.pool.begin().await?;
    let (session, actor) = scope(&state, &headers, &mut tx).await?;
    let listed: Vec<Listed> = sqlx::query_as(
        "SELECT c.credential_id, c.label, c.counts, sha256(c.public_key_sec1) AS fingerprint,
                EXISTS (SELECT 1 FROM custody.passkey_proposals AS bridge
                        JOIN public.console_proposals AS p ON p.id = bridge.proposal_id
                        WHERE bridge.credential_id = c.credential_id
                          AND p.status IN ('pending', 'quorum')) AS requested
         FROM public.console_webauthn_credentials AS c
         WHERE c.user_id = $1 ORDER BY c.created_at, c.credential_id LIMIT 40",
    )
    .bind(&actor.primary_id)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let can_propose = state.usage_approval_quorum.is_some();
    Ok(ui::workspace(
        &session,
        WorkspacePage::Account,
        &html! {
            section class="console-card" {
                h2 { "Passkeys de aprovação" }
                p { "Use uma passkey para assinar propostas do cofre. Sua conta corporativa continua sendo a entrada do Sinete." }
                @if listed.is_empty() {
                    p { "Nenhuma passkey de aprovação cadastrada." }
                } @else {
                    p { "Uma passkey cadastrada nesta sessão só vale como aprovação depois que o quórum atual a aceitar. O operador do Sinete confirma a primeira." }
                    ul {
                        @for passkey in &listed {
                            li {
                                (passkey.label) " · "
                                "impressão digital " code { (hex_lower(&passkey.fingerprint)) } " · "
                                @if passkey.counts { "vale para o quórum" } @else { "ainda não vale para o quórum" }
                                " "
                                @if !can_propose {
                                } @else if passkey.requested {
                                    "(pedido em análise)"
                                } @else if passkey.counts {
                                    button type="button" class="secondary-action"
                                        data-passkey-propose="remove"
                                        data-passkey-credential=(b64(&passkey.credential_id)) {
                                        "Pedir a retirada"
                                    }
                                } @else {
                                    button type="button" class="secondary-action"
                                        data-passkey-propose="enrol"
                                        data-passkey-credential=(b64(&passkey.credential_id)) {
                                        "Pedir aprovação do quórum"
                                    }
                                }
                            }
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyProposal {
    action: String,
}

/// Open passkey proposals one person may have at once.
const MAX_OPEN_PASSKEY_PROPOSALS: i64 = 5;

/// Opens a proposal that the existing quorum let one of the signed-in
/// administrator's passkeys count (`enrol`) or stop counting (`remove`). The
/// Vault applies it only with a quorum that does not include the proposer.
async fn propose(
    State(state): ConsoleState,
    headers: HeaderMap,
    Path(credential): Path<String>,
    Json(form): Json<PasskeyProposal>,
) -> Result<StatusCode, AuthError> {
    let enrol = match form.action.as_str() {
        "enrol" => true,
        "remove" => false,
        _ => return Err(AuthError::Input),
    };
    let credential_id = decode_field(&credential, 1023)?;
    let quorum = state.usage_approval_quorum.ok_or(AuthError::Forbidden)?;
    let mut tx = state.pool.begin().await?;
    let (session, actor) = scope(&state, &headers, &mut tx).await?;
    queue_passkey_proposal(
        &mut tx,
        &session,
        &actor.primary_id,
        &credential_id,
        enrol,
        quorum,
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Stores the proposal for `primary_id`'s own passkey `credential_id` and its
/// bridge row, in `tx`. Refused (`Forbidden`) for a passkey of anyone else,
/// and (`Conflict`) when the passkey is already in the wanted state, a
/// proposal for it is open, or the person has [`MAX_OPEN_PASSKEY_PROPOSALS`]
/// open already. The credential row is locked, so two requests for one passkey
/// cannot both pass the check for an open proposal.
#[expect(
    clippy::too_many_lines,
    reason = "one linear sequence of checks and writes, clearer unsplit"
)]
pub(crate) async fn queue_passkey_proposal(
    tx: &mut Transaction<'_, Postgres>,
    session: &Session,
    primary_id: &str,
    credential_id: &[u8],
    enrol: bool,
    quorum: u8,
) -> Result<Uuid, AuthError> {
    let (key, counts): (Vec<u8>, bool) = sqlx::query_as(
        "SELECT public_key_sec1, counts FROM public.console_webauthn_credentials
         WHERE credential_id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(credential_id)
    .bind(primary_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(AuthError::Forbidden)?;
    let open: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM custody.passkey_proposals AS bridge
                        JOIN public.console_proposals AS p ON p.id = bridge.proposal_id
                        WHERE bridge.credential_id = $1 AND p.status IN ('pending', 'quorum'))",
    )
    .bind(credential_id)
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('passkey_proposals:' || $1, 0))")
        .bind(primary_id)
        .execute(&mut **tx)
        .await?;
    let outstanding: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM custody.passkey_proposals AS bridge
         JOIN public.console_proposals AS p ON p.id = bridge.proposal_id
         WHERE p.proposed_by = $1 AND p.status IN ('pending', 'quorum')",
    )
    .bind(primary_id)
    .fetch_one(&mut **tx)
    .await?;
    if counts == enrol || open || outstanding >= MAX_OPEN_PASSKEY_PROPOSALS {
        return Err(AuthError::Conflict);
    }
    let passkey = PasskeyChange {
        organization_id: session.organization_id,
        user_id: session.user_id,
        credential_id: credential_id.to_vec(),
        public_key_sha256: challenge_of(&key),
    };
    let proposal = Uuid::now_v7();
    let id = proposal.to_string();
    let change = if enrol {
        passkey.enrol(&id, primary_id)
    } else {
        passkey.remove(&id, primary_id)
    }
    .canonical_bytes();
    let hash = challenge_of(&change);
    let diff = format!(
        " Organização: {}\n Usuário: {}\n Passkey: {}\n Impressão digital da chave: {}\n",
        passkey.organization_id,
        passkey.user_id,
        b64(&passkey.credential_id),
        hex_lower(&passkey.public_key_sha256),
    );
    let row = NewProposal {
        id: proposal,
        kind: "rule-change",
        applies_in: "vault",
        title: if enrol {
            "Passkey de aprovação passa a valer para o quórum"
        } else {
            "Passkey de aprovação deixa de valer para o quórum"
        },
        target: Some("passkey"),
        subject: None,
        diff: &diff,
        impact: "[]",
        proposed_by: primary_id,
        required: i16::from(quorum),
        change_plain: Some(change.as_slice()),
        change_sealed: None,
        change_sha256: &hash,
        grant_user: None,
        grant_target: None,
    };
    ConsoleStore::insert_proposal_in(tx, &row)
        .await
        .map_err(|_| AuthError::Storage)?;
    sqlx::query(
        "INSERT INTO custody.passkey_proposals (proposal_id, credential_id, enrol)
         VALUES ($1, $2, $3)",
    )
    .bind(proposal)
    .bind(credential_id)
    .bind(enrol)
    .execute(&mut **tx)
    .await?;
    audit(
        tx,
        &user_event(
            EventKind::RuleChanged,
            session.user_id,
            session.organization_id,
        )
        .with(
            "action",
            if enrol {
                "console.passkey.enrolment_requested"
            } else {
                "console.passkey.removal_requested"
            },
        )
        .with("proposal_id", id),
    )
    .await?;
    Ok(proposal)
}

#[cfg(all(test, sinete_db_tests))]
#[allow(
    clippy::unwrap_used,
    reason = "a failed fixture must fail its database test"
)]
mod tests {
    use sqlx::PgPool;

    use super::*;

    fn session() -> Session {
        Session {
            id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            organization_id: Uuid::now_v7(),
            is_admin: true,
            is_auditor: false,
            oidc_registration: None,
            oidc_admin_issued_at: None,
            oidc_auditor_issued_at: None,
            expires_at: i64::MAX,
            oidc_privileged_until: None,
            display_name: "Me".into(),
            organization_name: "Org".into(),
        }
    }

    /// Two users, and `count` passkeys for `user:me` that do not count, one
    /// that does (id 100) and one for `user:other` (id 200).
    async fn seed(pool: &PgPool, count: u8) {
        sqlx::query("INSERT INTO public.console_organizations (id, name) VALUES ('org', 'Org')")
            .execute(pool)
            .await
            .unwrap();
        for (n, user) in [(1u8, "user:me"), (2u8, "user:other")] {
            sqlx::query(
                "INSERT INTO public.console_users
                     (id, org_id, email, display_name, origin, webauthn_user_handle)
                 VALUES ($1, 'org', $2, $1, 'sso', $3)",
            )
            .bind(user)
            .bind(format!("{n}@example.test"))
            .bind(vec![n; 16])
            .execute(pool)
            .await
            .unwrap();
        }
        let mut passkeys: Vec<(u8, &str, bool)> =
            (1..=count).map(|id| (id, "user:me", false)).collect();
        passkeys.push((100, "user:me", true));
        passkeys.push((200, "user:other", false));
        for (id, user, counts) in passkeys {
            sqlx::query(
                "INSERT INTO public.console_webauthn_credentials
                 (credential_id, user_id, public_key_cose, public_key_sec1, aaguid, label, counts)
                 VALUES ($1, $2, decode(repeat('01', 64), 'hex'), decode(repeat('02', 65), 'hex'),
                         decode(repeat('00', 16), 'hex'), 'Key', $3)",
            )
            .bind(vec![id; 16])
            .bind(user)
            .bind(counts)
            .execute(pool)
            .await
            .unwrap();
        }
    }

    async fn ask(pool: &PgPool, id: u8, enrol: bool) -> Result<Uuid, AuthError> {
        let mut tx = pool.begin().await.unwrap();
        let queued =
            queue_passkey_proposal(&mut tx, &session(), "user:me", &[id; 16], enrol, 1).await;
        tx.commit().await.unwrap();
        queued
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn a_proposal_is_for_the_callers_own_passkey_only(pool: PgPool) {
        seed(&pool, 1).await;
        assert!(matches!(
            ask(&pool, 200, true).await,
            Err(AuthError::Forbidden)
        ));
        assert!(matches!(
            ask(&pool, 77, true).await,
            Err(AuthError::Forbidden)
        ));
        let proposal = ask(&pool, 1, true).await.unwrap();
        let (kind, proposer, required): (String, String, i16) = sqlx::query_as(
            "SELECT p.kind, p.proposed_by, p.required
             FROM public.console_proposals AS p
             JOIN custody.passkey_proposals AS b ON b.proposal_id = p.id WHERE p.id = $1",
        )
        .bind(proposal)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            (kind.as_str(), proposer.as_str(), required),
            ("rule-change", "user:me", 1)
        );
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn a_passkey_already_in_the_wanted_state_is_refused(pool: PgPool) {
        seed(&pool, 1).await;
        // 100 counts already; 1 does not.
        assert!(matches!(
            ask(&pool, 100, true).await,
            Err(AuthError::Conflict)
        ));
        assert!(matches!(
            ask(&pool, 1, false).await,
            Err(AuthError::Conflict)
        ));
        assert!(ask(&pool, 100, false).await.is_ok());
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn one_proposal_may_be_open_for_a_passkey(pool: PgPool) {
        seed(&pool, 1).await;
        assert!(ask(&pool, 1, true).await.is_ok());
        assert!(matches!(
            ask(&pool, 1, true).await,
            Err(AuthError::Conflict)
        ));
        // Once it is no longer open, another may be made.
        sqlx::query("UPDATE public.console_proposals SET status = 'refused', decided_at = now()")
            .execute(&pool)
            .await
            .unwrap();
        assert!(ask(&pool, 1, true).await.is_ok());
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn open_passkey_proposals_per_person_are_capped(pool: PgPool) {
        seed(&pool, 6).await;
        for id in 1..=MAX_OPEN_PASSKEY_PROPOSALS {
            ask(&pool, u8::try_from(id).unwrap(), true).await.unwrap();
        }
        assert!(matches!(
            ask(&pool, 6, true).await,
            Err(AuthError::Conflict)
        ));
    }
}
