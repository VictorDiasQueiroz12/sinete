//! Read-only console view of organization audit events.

use std::collections::HashMap;

use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use maud::{Markup, html};
use sinete_core::audit::EventKind;
use sinete_db::history::{self, Action, Entry, Outcome, Page, UseContext};
use uuid::Uuid;

use crate::auth::AuthError;
use crate::http::{self, ConsoleState};
use crate::inventory;
use crate::store;
use crate::ui::{self, WorkspacePage};
use crate::usage::{self, Application};

/// The organization's current A1 inventory record for a certificate named by an event.
#[derive(sqlx::FromRow)]
struct Certificate {
    id: Uuid,
    label: String,
    version_id: Uuid,
    fingerprint: String,
}

/// What the page resolves within the organization for the listed events.
struct Names<'a> {
    actors: HashMap<Uuid, String>,
    certificates: HashMap<Uuid, Certificate>,
    applications: &'a [Application],
}

pub(crate) async fn index(
    State(state): ConsoleState,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, AuthError> {
    let _ = http::required_cookie(&state.origin, &headers)?;
    let session = http::read_session(&state, &headers)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    if !session.can_read_history() {
        if http::can_step_up(&state, &headers, false).await? {
            return Err(AuthError::AssuranceRequired);
        }
        return Err(AuthError::Forbidden);
    }
    let mut tx = state.pool.begin().await?;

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
    let certificate_ids: Vec<Uuid> = page
        .entries
        .iter()
        .filter_map(|row| row.context.certificate_id)
        .collect();
    let certificates: HashMap<Uuid, Certificate> = if certificate_ids.is_empty() {
        HashMap::new()
    } else {
        sqlx::query_as::<_, Certificate>(
            "SELECT id, label, version_id, fingerprint FROM custody.vault_a1_inventory
             WHERE organization_id = $1 AND id = ANY($2)",
        )
        .bind(session.organization_id)
        .bind(&certificate_ids)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|certificate| (certificate.id, certificate))
        .collect()
    };
    store::audit(
        &mut tx,
        &store::user_event(
            EventKind::HistorySearched,
            session.user_id,
            session.organization_id,
        ),
    )
    .await?;
    tx.commit().await?;

    Ok(ui::workspace(
        &session,
        WorkspacePage::History,
        &history_panel(
            &page,
            &Names {
                actors,
                certificates,
                applications: &state.applications,
            },
            before.is_some(),
        ),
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

fn history_panel(page: &Page, names: &Names<'_>, older_page: bool) -> Markup {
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
                                    @if let Some(name) = entry.actor_id.and_then(|id| names.actors.get(&id)) {
                                        @if matches!(entry.action, Action::RoleReduced | Action::AdmissionRevoked) {
                                            "Conta de " (name)
                                        } @else { "Por " (name) }
                                    } @else if matches!(entry.action, Action::SsoPolicyActivated | Action::CustodyQuorumGranted | Action::CustodyQuorumRevoked) {
                                        "Operador da instalação"
                                    } @else {
                                        "Responsável indisponível"
                                    }
                                }
                                (use_details(entry, names))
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

/// Certificate, A1 version, portal and computer recorded by a use event.
///
/// Every value comes from the event or the organization's inventory and is
/// rendered escaped. Fields the event did not record are left out.
fn use_details(entry: &Entry, names: &Names<'_>) -> Markup {
    let UseContext {
        certificate_id,
        version_id,
        application_id,
        host,
        device,
    } = &entry.context;
    let certificate = certificate_id.and_then(|id| names.certificates.get(&id));
    let application = application_id
        .as_deref()
        .map(|id| usage::application_name(names.applications, id).unwrap_or(id));
    html! {
        @if !entry.context.is_empty() {
            dl class="history-event-details" {
                @if let Some(id) = certificate_id {
                    div {
                        dt { "Certificado" }
                        dd {
                            @if let Some(certificate) = certificate {
                                (certificate.label)
                            } @else {
                                code title=(id) { (short_id(*id)) }
                            }
                        }
                    }
                }
                @if let Some(version) = version_id {
                    div {
                        dt { "Versão do A1" }
                        dd {
                            code title=(version) { (short_id(*version)) }
                            @if let Some(current) = certificate.filter(|certificate| certificate.version_id == *version) {
                                " · versão atual, " (inventory::short_fingerprint(&current.fingerprint))
                            }
                        }
                    }
                }
                @if application.is_some() || host.is_some() {
                    div {
                        dt { "Portal" }
                        dd {
                            @if let Some(application) = application {
                                (application)
                                @if host.is_some() { " · " }
                            }
                            @if let Some(host) = host { (host) }
                        }
                    }
                }
                @if let Some(device) = device {
                    div {
                        dt { "Computador" }
                        dd { code { (device) } }
                    }
                }
            }
        }
    }
}

/// The last eight hexadecimal digits of an identifier, the random part of a
/// time-ordered UUID; the full value is kept in the element's title.
fn short_id(id: Uuid) -> String {
    format!("{:08x}", id.as_u128() & 0xffff_ffff)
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
        Action::A1UsagePublishedByAdministrator => {
            "Regra de uso publicada por um administrador, sem segunda aprovação"
        }
        Action::A1UsageWithdrawnByAdministrator => {
            "Regra de uso retirada por um administrador, sem segunda aprovação"
        }
        Action::NativeUseEnabled => "Uso nativo ativado para a organização",
        Action::NativeUseDisabled => "Uso nativo desativado para a organização",
        Action::NativeUseGranted => "Uso nativo de certificado concedido",
        Action::NativeUseConverted => "Uso nativo concedido a partir de uma regra antiga de portal",
        Action::NativeUseWithdrawn => "Uso nativo de certificado retirado",
        Action::CustodyQuorumGranted => "Membro incluído no quórum",
        Action::CustodyQuorumRevoked => "Membro removido do quórum",
        Action::CertificateUsed => "Certificado utilizado",
        Action::CertificateUsedNative => "Certificado utilizado em aplicativo nativo",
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
