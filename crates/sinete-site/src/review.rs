//! Review Workspace proposals and sign Custody A1 and passkey proposals at the
//! same origin.

use std::sync::Arc;

use axum::{
    Router,
    extract::{DefaultBodyLimit, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use maud::{Markup, html};
use sinete_core::{
    audit::EventKind,
    change::{A1UsageConfirmation, PasskeyChange},
};
use sqlx::{PgExecutor, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    approval_keys,
    auth::{AuthError, CookieKind},
    http::{Console, ConsoleState, required_cookie},
    store::{Session, audit, user_event},
    ui::{WorkspacePage, workspace},
    webauthn::b64,
};

mod actions;
mod apply;

pub(crate) const PATH: &str = "/approvals";
const LIMIT: i64 = 50;

pub(crate) fn routes() -> Router<Arc<Console>> {
    Router::new()
        .route(PATH, get(index))
        .route(actions::APPROVE, post(actions::approve))
        .route(actions::APPLY, post(actions::retry))
        .layer(DefaultBodyLimit::max(16 * 1024))
}

pub(crate) async fn can_read(state: &Console, session: &Session) -> Result<bool, AuthError> {
    Ok(primary_org(state, session, &state.pool).await?.is_some())
}

async fn primary_org<'e>(
    state: &Console,
    session: &Session,
    db: impl PgExecutor<'e>,
) -> Result<Option<String>, AuthError> {
    let Some(client) = &state.oidc else {
        return Ok(None);
    };
    if !session.is_admin {
        return Ok(None);
    }
    Ok(
        sqlx::query_scalar("SELECT custody.primary_admin_org($1, $2, $3, $4)")
            .bind(session.user_id)
            .bind(session.organization_id)
            .bind(session.id)
            .bind(client.issuer())
            .fetch_one(db)
            .await?,
    )
}

pub(crate) async fn index(
    State(state): ConsoleState,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    // Reject anonymous requests without acquiring a database connection.
    let _ = required_cookie(&state.origin, &headers, CookieKind::Session)?;
    let mut tx = state.pool.begin().await?;
    let (session, actor) = approval_keys::scope(&state, &headers, &mut tx).await?;
    let proposals = open_proposals(&mut tx, &actor.org_id, &actor.primary_id).await?;
    let credentials = approval_keys::approving_credential_ids(&mut tx, &actor).await?;
    let credentials_json = serde_json::to_string(&credentials).map_err(|_| AuthError::Data)?;
    audit(
        &mut tx,
        &user_event(
            EventKind::HistorySearched,
            session.user_id,
            session.organization_id,
        )
        .with("action", "console.approvals.reviewed"),
    )
    .await?;
    tx.commit().await?;
    Ok(workspace(
        &session,
        WorkspacePage::Approvals,
        &list(
            &proposals,
            session.organization_id,
            &actor.primary_id,
            &state.origin.rp_id,
            &credentials_json,
        ),
    )
    .into_response())
}

#[derive(sqlx::FromRow)]
struct Proposal {
    id: Uuid,
    title: String,
    kind: String,
    status: String,
    proposed_by: String,
    signed: bool,
    required: i16,
    received: i64,
    change_plain: Option<Vec<u8>>,
    change_sha256: Vec<u8>,
}

async fn open_proposals(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    current_user: &str,
) -> Result<Vec<Proposal>, sqlx::Error> {
    sqlx::query_as(
        "SELECT p.id, p.title, p.kind, p.status, p.proposed_by, p.required, p.change_sha256,
                CASE WHEN mapped.proposal_id IS NOT NULL OR passkey.proposal_id IS NOT NULL
                     THEN p.change_plain END AS change_plain,
                EXISTS (SELECT 1 FROM public.console_proposal_approvals signed
                        WHERE signed.proposal_id = p.id AND signed.approver = $3) AS signed,
                (SELECT count(*) FROM public.console_proposal_approvals a
                 WHERE a.proposal_id = p.id) AS received
         FROM public.console_proposals p
         JOIN public.console_users proposer ON p.proposed_by = proposer.id
         LEFT JOIN custody.a1_usage_proposals mapped ON mapped.proposal_id = p.id
         LEFT JOIN custody.passkey_proposals passkey ON passkey.proposal_id = p.id
         WHERE proposer.org_id = $1 AND p.status IN ('pending', 'quorum')
         ORDER BY p.proposed_at DESC, p.id DESC LIMIT $2",
    )
    .bind(organization)
    .bind(LIMIT)
    .bind(current_user)
    .fetch_all(&mut **tx)
    .await
}

fn list(
    proposals: &[Proposal],
    organization: Uuid,
    current_user: &str,
    rp_id: &str,
    credentials_json: &str,
) -> Markup {
    html! {
        section class="console-card console-card--wide" aria-label="Propostas pendentes" {
            @if proposals.is_empty() {
                p { "Nenhuma proposta aguarda revisão." }
            } @else {
                p class="console-table-note" { "Até 50 propostas recentes. Consulte o estado do quórum de cada proposta." }
                table class="console-table" {
                    thead {
                        tr {
                            th scope="col" { "Proposta" }
                            th scope="col" { "Tipo" }
                            th scope="col" { "Estado" }
                            th scope="col" { "Confirmações" }
                            th scope="col" { "Revisão" }
                        }
                    }
                    tbody {
                        @for proposal in proposals {
                            tr {
                                th scope="row" { (proposal.title) }
                                td {
                                    (match proposal.kind.as_str() {
                                        "rule-change" => "Regra",
                                        "access-grant" => "Acesso ao conteúdo",
                                        "certificate" => "Certificado",
                                        _ => "Proposta",
                                    })
                                }
                                td {
                                    @if proposal.status == "quorum" { "Quórum atingido" } @else { "Aguardando quórum" }
                                }
                                td { (proposal.received) " de " (proposal.required) }
                                td { (proposal_actions(proposal, organization, current_user, rp_id, credentials_json)) }
                            }
                        }
                    }
                }
            }
        }
        p role="status" data-approval-status="" {}
    }
}

fn proposal_actions(
    proposal: &Proposal,
    organization: Uuid,
    current_user: &str,
    rp_id: &str,
    credentials_json: &str,
) -> Markup {
    let reviewed = proposal.change_plain.as_deref().and_then(|canonical| {
        actions::reviewed(
            canonical,
            &proposal.change_sha256,
            &proposal.proposed_by,
            proposal.id,
            organization,
        )
    });
    html! {
        @if let Some(reviewed) = reviewed {
            details {
                summary {
                    @match &reviewed {
                        actions::Reviewed::Usage(_) => { "Ver regra de uso" }
                        actions::Reviewed::Passkey { .. } => { "Ver passkey" }
                    }
                }
                @match &reviewed {
                    actions::Reviewed::Usage(usage) => {
                        dl {
                            dt { "Operação" }
                            dd { @if usage.active { "Liberar uso" } @else { "Revogar uso" } }
                            dt { "Portal" }
                            dd { (usage.application_id) }
                            dt { "Usuário" }
                            dd { (usage.user_id) }
                            dt { "Certificado e versão" }
                            dd { (usage.certificate_id) " · " (usage.version_id) }
                            dt { "Confirmação para uso" }
                            dd {
                                @if usage.confirmation == A1UsageConfirmation::VerifiedMfa {
                                    "MFA recente"
                                } @else {
                                    "Sessão da empresa"
                                }
                            }
                        }
                    }
                    actions::Reviewed::Passkey { enrol, change } => { (passkey_details(*enrol, change)) }
                }
                @if proposal.status == "quorum" {
                    button type="button" class="secondary-action" data-approval-apply=(proposal.id) {
                        "Aplicar proposta"
                    }
                } @else if proposal.proposed_by == current_user {
                    p { "Outra pessoa precisa aprovar esta proposta." }
                } @else if proposal.signed {
                    p { "Sua aprovação já foi registrada." }
                } @else if credentials_json == "[]" {
                    a href=(approval_keys::PATH) { "Cadastrar passkey de aprovação" }
                } @else {
                    button type="button" class="primary-action"
                        data-approval-id=(proposal.id)
                        data-approval-rp-id=(rp_id)
                        data-approval-challenge=(b64(&proposal.change_sha256))
                        data-approval-credentials=(credentials_json) { "Aprovar com passkey" }
                }
            }
        }
    }
}

/// What a passkey proposal changes, as the approvers see it before signing:
/// the person, the passkey and the fingerprint of its key.
fn passkey_details(enrol: bool, change: &PasskeyChange) -> Markup {
    let fingerprint: String = change
        .public_key_sha256
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    html! {
        dl {
            dt { "Operação" }
            dd {
                @if enrol { "A passkey passa a valer para o quórum" }
                @else { "A passkey deixa de valer para o quórum" }
            }
            dt { "Usuário" }
            dd { (change.user_id) }
            dt { "Passkey" }
            dd { (b64(&change.credential_id)) }
            dt { "Impressão digital da chave" }
            dd { (fingerprint) }
        }
    }
}
