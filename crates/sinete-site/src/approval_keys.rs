//! The account page for signed Custody approvals and the passkey proposals.
//!
//! Registering a passkey is the Vault's: the page's script posts to the Vault's
//! `POST /account/passkeys/start` and `POST /account/passkeys` through the
//! gateway. The console lists the passkeys, and opens the quorum proposals for
//! one to count or stop counting.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use maud::{Markup, html};
use serde::Deserialize;
use sinete_core::audit::EventKind;
use sinete_core::change::{self, PasskeyChange};
use sinete_db::console_store::{ConsoleStore, NewProposal};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::auth::AuthError;
use crate::http::{self, Console, ConsoleState};
use crate::store::{self, Session};
use crate::ui;
use crate::ui::WorkspacePage;
use crate::webauthn;

pub(crate) const PATH: &str = "/account";
pub(crate) const SCRIPT_PATH: &str = "/assets/custody-passkeys.js";
pub(crate) const PROPOSAL_PATH: &str = "/account/passkey-proposals/{id}";

pub(crate) fn routes() -> Router<Arc<Console>> {
    Router::new()
        .route(PATH, get(account))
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
}

/// The administrator of the request and their primary account, in `tx`.
///
/// This asks the Vault (`require_admin`) with `tx` already open, which holds a
/// pooled connection for up to the Vault client's timeout. Callers that do not
/// need a row locked before that call use [`http::require_admin`] first and
/// [`approver`] after; only the approval path, which locks the proposal row
/// (`review::actions::approve`), starts with a transaction.
pub(crate) async fn scope(
    state: &Console,
    headers: &HeaderMap,
    tx: &mut Transaction<'_, Postgres>,
) -> Result<(Session, Approver), AuthError> {
    let session = http::require_admin(state, headers).await?;
    let approver = approver(&session, tx).await?;
    Ok((session, approver))
}

/// The primary account of `session` that may approve and propose, under the
/// issuer the Vault named for the session. The row is locked `FOR SHARE`.
///
/// # Errors
/// [`AuthError::Forbidden`] when the session's person has no such account.
pub(crate) async fn approver(
    session: &Session,
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Approver, AuthError> {
    sqlx::query_as(
        "SELECT u.id AS primary_id, u.org_id
         FROM public.console_users AS u
         WHERE u.id = custody.a1_usage_proposer($1, $2, $3, $4) AND u.enabled AND u.origin = 'sso'
         FOR SHARE OF u",
    )
    .bind(session.user_id)
    .bind(session.organization_id)
    .bind(session.id)
    .bind(&session.issuer)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(AuthError::Forbidden)
}

pub(crate) fn decode_field(value: &str, max_len: usize) -> Result<Vec<u8>, AuthError> {
    if value.is_empty() || value.len() > max_len * 4 / 3 + 4 {
        return Err(AuthError::Input);
    }
    let bytes = webauthn::unb64(value).ok_or(AuthError::Input)?;
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(AuthError::Input);
    }
    Ok(bytes)
}

/// The passkeys that can sign an approval: those that count toward the quorum.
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
    Ok(credentials.iter().map(|id| webauthn::b64(id)).collect())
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
    let session = http::require_admin(&state, &headers).await?;
    let mut tx = state.pool.begin().await?;
    let actor = approver(&session, &mut tx).await?;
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
                                "impressão digital " code { (change::hex_lower(&passkey.fingerprint)) } " · "
                                @if passkey.counts { "vale para o quórum" } @else { "ainda não vale para o quórum" }
                                " "
                                @if !can_propose {
                                } @else if passkey.requested {
                                    "(pedido em análise)"
                                } @else if passkey.counts {
                                    button type="button" class="secondary-action"
                                        data-passkey-propose="remove"
                                        data-passkey-credential=(webauthn::b64(&passkey.credential_id)) {
                                        "Pedir a retirada"
                                    }
                                } @else {
                                    button type="button" class="secondary-action"
                                        data-passkey-propose="enrol"
                                        data-passkey-credential=(webauthn::b64(&passkey.credential_id)) {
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
    let session = http::require_admin(&state, &headers).await?;
    let mut tx = state.pool.begin().await?;
    let actor = approver(&session, &mut tx).await?;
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
        public_key_sha256: change::challenge_of(&key),
    };
    let proposal = Uuid::now_v7();
    let id = proposal.to_string();
    let change = if enrol {
        passkey.enrol(&id, primary_id)
    } else {
        passkey.remove(&id, primary_id)
    }
    .canonical_bytes();
    let hash = change::challenge_of(&change);
    let diff = format!(
        " Organização: {}\n Usuário: {}\n Passkey: {}\n Impressão digital da chave: {}\n",
        passkey.organization_id,
        passkey.user_id,
        webauthn::b64(&passkey.credential_id),
        change::hex_lower(&passkey.public_key_sha256),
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
    store::audit(
        tx,
        &store::user_event(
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
            issuer: "https://sso.example.test".to_owned(),
            id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            organization_id: Uuid::now_v7(),
            is_admin: true,
            is_auditor: false,
            oidc_registration: None,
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
