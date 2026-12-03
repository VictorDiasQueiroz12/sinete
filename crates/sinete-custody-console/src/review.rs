//! Read-only review of workspace proposals from the authenticated custody console.

use axum::{
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use maud::{Markup, html};
use sinete_core::audit::EventKind;
use sqlx::{PgExecutor, Postgres, Transaction};

use crate::{
    auth::{AuthError, CookieKind},
    http::{Console, ConsoleState, require_admin, required_cookie},
    store::{Session, audit, user_event},
    ui::{WorkspacePage, workspace},
};

pub(crate) const PATH: &str = "/approvals";
const LIMIT: i64 = 50;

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
    let session = require_admin(&state, &headers, &mut tx).await?;
    let organization = primary_org(&state, &session, &mut *tx)
        .await?
        .ok_or(AuthError::Forbidden)?;
    let proposals = open_proposals(&mut tx, &organization).await?;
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
    Ok(workspace(&session, WorkspacePage::Approvals, &list(&proposals)).into_response())
}

#[derive(sqlx::FromRow)]
struct Proposal {
    title: String,
    kind: String,
    status: String,
    required: i16,
    received: i64,
}

async fn open_proposals(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
) -> Result<Vec<Proposal>, sqlx::Error> {
    sqlx::query_as(
        "SELECT p.title, p.kind, p.status, p.required,
                (SELECT count(*) FROM public.console_proposal_approvals a
                 WHERE a.proposal_id = p.id) AS received
         FROM public.console_proposals p
         JOIN public.console_users proposer ON p.proposed_by = proposer.id
         WHERE proposer.org_id = $1 AND p.status IN ('pending', 'quorum')
         ORDER BY p.proposed_at DESC, p.id DESC LIMIT $2",
    )
    .bind(organization)
    .bind(LIMIT)
    .fetch_all(&mut **tx)
    .await
}

fn list(proposals: &[Proposal]) -> Markup {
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
                            }
                        }
                    }
                }
            }
        }
    }
}
