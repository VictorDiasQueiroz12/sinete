//! Read-only console view of organization audit events.

use std::collections::HashMap;

use axum::{
    extract::{RawQuery, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use maud::{Markup, html};
use sinete_core::audit::EventKind;
use sinete_db::history::{self, Action, Outcome, Page};
use uuid::Uuid;

use crate::{
    auth::{AuthError, CookieKind},
    http::{ConsoleState, can_step_up, read_session_in_tx, required_cookie},
    store::{audit, user_event},
    ui::{WorkspacePage, workspace},
};

pub(crate) async fn index(
    State(state): ConsoleState,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, AuthError> {
    let _ = required_cookie(&state.origin, &headers, CookieKind::Session)?;
    let mut tx = state.pool.begin().await?;
    let (session, _) = read_session_in_tx(&state, &headers, &mut tx)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    if !session.can_read_history() {
        tx.rollback().await?;
        if can_step_up(&state, &session, false).await? {
            return Err(AuthError::AssuranceRequired);
        }
        return Err(AuthError::Forbidden);
    }

    let before = parse_before(query.as_deref())?;
    let page = history::load(&mut tx, session.organization_id, before).await?;
    let actor_ids: Vec<Uuid> = page.entries.iter().filter_map(|row| row.actor_id).collect();
    let actors: HashMap<Uuid, String> = if actor_ids.is_empty() {
        HashMap::new()
    } else {
        sqlx::query_as(
            "SELECT id, display_name FROM custody.console_users
             WHERE organization_id = $1 AND id = ANY($2)",
        )
        .bind(session.organization_id)
        .bind(&actor_ids)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .collect()
    };
    audit(
        &mut tx,
        &user_event(
            EventKind::HistorySearched,
            session.user_id,
            session.organization_id,
        ),
    )
    .await?;
    tx.commit().await?;

    Ok(workspace(
        &session,
        WorkspacePage::History,
        &history_panel(&page, &actors, before.is_some()),
    )
    .into_response())
}

fn parse_before(query: Option<&str>) -> Result<Option<i64>, AuthError> {
    let Some(query) = query.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let digits = query.strip_prefix("before=").ok_or(AuthError::Input)?;
    let value = digits.parse::<i64>().map_err(|_| AuthError::Input)?;
    if value <= 0 || digits.len() > 19 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(AuthError::Input);
    }
    Ok(Some(value))
}

fn history_panel(page: &Page, actors: &HashMap<Uuid, String>, older_page: bool) -> Markup {
    html! {
        section class="console-card console-card--wide" aria-label="Eventos de auditoria" {
            @if page.entries.is_empty() {
                p {
                    @if page.next_before.is_some() {
                        "Nenhum evento da organização nesta página."
                    } @else if older_page {
                        "Você chegou ao fim do histórico."
                    } @else {
                        "Nenhum evento disponível no histórico."
                    }
                }
            } @else {
                p class="console-table-note" { "Horário registrado no evento em UTC." }
                ol class="history-events" role="list" {
                    @for entry in &page.entries {
                        li class="history-event" {
                            div {
                                strong class="history-event-title" { (action_label(entry.action)) }
                                span class="history-event-actor" {
                                    @if let Some(name) = entry.actor_id.and_then(|id| actors.get(&id)) {
                                        @if matches!(entry.action, Action::RoleReduced | Action::AdmissionRevoked) {
                                            "Conta de " (name)
                                        } @else { "Por " (name) }
                                    } @else if matches!(entry.action, Action::SsoPolicyActivated | Action::CustodyQuorumGranted | Action::CustodyQuorumRevoked) {
                                        "Operador da instalação"
                                    } @else {
                                        "Responsável indisponível"
                                    }
                                }
                            }
                            time class="history-event-time" datetime=(entry.occurred_at) { (entry.date_label) }
                            span class="user-status history-event-result"
                                data-outcome=(match entry.outcome {
                                    Outcome::Completed => "completed",
                                    Outcome::Allowed => "allowed",
                                    Outcome::Denied => "denied",
                                }) { (outcome_label(entry.outcome)) }
                        }
                    }
                }
            }
            @if older_page || page.next_before.is_some() {
                nav class="history-pager" aria-label="Páginas do histórico" {
                    @if older_page {
                        a class="secondary-action console-card-action" href="/history" { "Eventos mais recentes" }
                    }
                    @if let Some(next) = page.next_before {
                        a class="secondary-action console-card-action" href=(format!("/history?before={next}")) rel="next" {
                            "Eventos mais antigos"
                        }
                    }
                }
            }
        }
    }
}

fn action_label(action: Action) -> &'static str {
    match action {
        Action::Login => "Acesso ao console",
        Action::Logout => "Saída do console",
        Action::Bootstrap => "Organização inicializada",
        Action::InviteIssued => "Convite criado",
        Action::InviteRevoked => "Convite revogado",
        Action::UserJoined => "Conta cadastrada",
        Action::IdentityLinked => "Conta externa vinculada",
        Action::UserDisabled => "Conta desativada",
        Action::AdmissionRevoked => "SSO retirou o acesso ao Sinete",
        Action::RoleReduced => "SSO reduziu o papel da conta",
        Action::SsoPolicyActivated => "Política de SSO ativada",
        Action::A1Imported => "Certificado A1 importado",
        Action::A1Updated => "Certificado A1 substituído",
        Action::A1Deleted => "Certificado A1 excluído",
        Action::A3Registered => "Referência A3 cadastrada",
        Action::A3Updated => "Referência A3 atualizada",
        Action::A3Deleted => "Referência A3 excluída",
        Action::CertificateUsageProposed => "Proposta de regra de uso criada",
        Action::CertificateUsageConfirmationChanged => "Confirmação da proposta de uso alterada",
        Action::CertificateUsageWithdrawn => "Proposta de regra de uso retirada",
        Action::A1UsagePublicationRequested => "Publicação de regra de uso solicitada",
        Action::A1UsageWithdrawalRequested => "Retirada de regra de uso solicitada",
        Action::A1UsagePublished => "Regra de uso publicada pelo Vault",
        Action::A1UsageWithdrawn => "Regra de uso retirada pelo Vault",
        Action::CustodyQuorumGranted => "Membro incluído no quórum",
        Action::CustodyQuorumRevoked => "Membro removido do quórum",
        Action::CertificateUsed => "Certificado utilizado",
        Action::PolicyDenied => "Solicitação de uso de certificado",
        Action::SessionOpened => "Sessão de portal aberta",
        _ => "Evento de auditoria",
    }
}

fn outcome_label(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Completed => "Concluído",
        Outcome::Allowed => "Permitido",
        Outcome::Denied => "Negado",
    }
}

#[cfg(test)]
mod tests {
    use super::parse_before;

    #[test]
    fn accepts_only_a_positive_sequence_cursor() {
        assert_eq!(parse_before(None).unwrap(), None);
        assert_eq!(parse_before(Some("before=45")).unwrap(), Some(45));
        for query in [
            "before=0",
            "before=-1",
            "before=+1",
            "before=1&before=2",
            "org=1",
        ] {
            assert!(parse_before(Some(query)).is_err());
        }
    }
}
