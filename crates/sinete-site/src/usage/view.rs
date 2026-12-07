use maud::{Markup, html};

use super::store::Page;
use super::{Application, Confirmation, ReleaseStatus, Scope};

pub(super) fn panel(
    scope: Scope,
    page: &Page,
    applications: &[Application],
    can_submit: bool,
) -> Markup {
    let (back_url, back_label, target_kind) = match scope {
        Scope::Certificate(_) => ("/certificates", "Voltar aos certificados", "Certificado A1"),
        Scope::User(_) => ("/admin/users", "Voltar aos usuários", "Usuário"),
    };

    html! {
        div class="usage-panel" {
            a class="usage-back" href=(back_url) { (back_label) }
            section class="console-card usage-context" aria-labelledby="usage-target" {
                p class="usage-target-kind" { (target_kind) }
                h2 id="usage-target" { (page.target_name) }
                p class="usage-notice" {
                    "Envie a regra para Aprovações. Quando o quórum aprovar, ela passa a valer para esta versão do A1. "
                    "Um cadastro A3 serve apenas como referência e fica fora deste editor."
                }
                @if !can_submit {
                    p class="usage-notice" { "Para enviar a proposta, peça ao operador que habilite sua conta no quórum de aprovação." }
                }
            }
            div class="usage-grid" {
                section class="console-card usage-drafts" aria-labelledby="usage-drafts-title" {
                    h2 id="usage-drafts-title" { "Regras e propostas" }
                    @if page.entries.is_empty() {
                        p class="usage-empty" { "Nenhuma proposta cadastrada." }
                    } @else {
                        ul class="usage-entries" role="list" {
                            @for entry in &page.entries {
                                @let application = applications.iter().find(|item| item.id == entry.application_id);
                                @let available = application.is_some_and(|item| item.available);
                                @let portal = application.map_or(entry.application_id.as_str(), |item| item.name.as_str());
                                @let counterpart = match scope {
                                    Scope::Certificate(_) => entry.user_label.as_str(),
                                    Scope::User(_) => entry.certificate_label.as_str(),
                                };
                                @let pending = matches!(entry.approval_status.as_deref(), Some("pending" | "quorum"));
                                li class="usage-entry" {
                                    div class="usage-entry-label" {
                                        h3 { (portal) }
                                        @if !available {
                                            span class="usage-tag" { "Portal indisponível neste ambiente" }
                                        }
                                        p {
                                            @match scope {
                                                Scope::Certificate(_) => { "Usuário · " }
                                                Scope::User(_) => { "Certificado A1 · " }
                                            }
                                            (counterpart)
                                        }
                                        p class="usage-assurance" {
                                            "Confirmação proposta · " (entry.confirmation.label())
                                        }
                                        (publication_status(entry, available))
                                        @if entry.user_disabled {
                                            p class="usage-unavailable" { "Usuário desativado" }
                                        } @else {
                                            details class="usage-confirmation" {
                                                summary { "Alterar confirmação" }
                                                form class="usage-form" method="post" data-usage-form="" {
                                                    input type="hidden" name="operation" value="set_confirmation";
                                                    input type="hidden" name="draft_id" value=(entry.id);
                                                    input type="hidden" name="current_confirmation" value=(entry.confirmation.value());
                                                    (confirmation_field(entry.confirmation))
                                                    button class="secondary-action console-card-action" type="submit" { "Atualizar rascunho" }
                                                    (feedback())
                                                }
                                            }
                                        }
                                    }
                                    div {
                                        @if can_submit {
                                            @if available && !pending && !entry.user_disabled && entry.active_confirmation.as_deref() != Some(entry.confirmation.value()) {
                                                (grant_operation(entry.id, "publish", "Enviar ao quórum"))
                                            }
                                            @if entry.active_revision.is_some() && (!pending || (!available && entry.approval_active == Some(true))) {
                                                (grant_operation(entry.id, "withdraw", "Solicitar retirada"))
                                            }
                                        }
                                        @if !pending && entry.approval_status.as_deref() != Some("failed") && entry.active_revision.is_none() {
                                            (grant_operation(entry.id, "remove", "Remover rascunho"))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                section class="console-card usage-editor" aria-labelledby="usage-editor-title" {
                    h2 id="usage-editor-title" { "Adicionar proposta" }
                    (add_form(scope, page, applications))
                }
            }
        }
    }
}

fn publication_status(entry: &super::store::Entry, available: bool) -> Markup {
    html! {
        @if let (Some(revision), Some(confirmation)) = (entry.active_revision, entry.active_confirmation.as_deref()) {
            p class="usage-assurance" {
                @if available { "Publicada" }
                @else { "Publicada, sem efeito neste ambiente" }
                " · revisão " (revision) " · "
                @if confirmation == "verified_mfa" { "MFA recente do próprio usuário" }
                @else { "Sessão SSO ativa" }
            }
        }
        @match entry.approval_status.as_deref() {
            Some("pending") => {
                p class="usage-assurance" {
                    @if entry.approval_active == Some(false) { "Retirada aguardando aprovação" }
                    @else { "Publicação aguardando aprovação" }
                }
            }
            Some("quorum") => { p class="usage-assurance" { "Quórum atingido · aguardando aplicação no Vault" } }
            Some("failed") => { p class="usage-unavailable" { "Confira a proposta em Aprovações para ver o resultado da aplicação." } }
            Some("refused") => { p class="usage-unavailable" { "Proposta recusada" } }
            Some("superseded") => { p class="usage-unavailable" { "Proposta vencida após mudança da política de SSO" } }
            Some("applied") if entry.active_revision.is_none() => {
                p class="usage-assurance" { "Autorização retirada" }
            }
            _ if entry.active_revision.is_none() => { p class="usage-assurance" { "Rascunho" } }
            _ => {}
        }
    }
}

fn grant_operation(id: uuid::Uuid, operation: &str, label: &str) -> Markup {
    html! {
        form class="usage-remove" method="post" data-usage-form="" {
            input type="hidden" name="operation" value=(operation);
            input type="hidden" name="draft_id" value=(id);
            button class="table-action" type="submit" { (label) }
            (feedback())
        }
    }
}

fn add_form(scope: Scope, page: &Page, applications: &[Application]) -> Markup {
    let (fixed_field, fixed_id, candidate_field, candidate_label, no_candidate) = match scope {
        Scope::Certificate(_) => (
            "version_id",
            page.certificate_version,
            "user_id",
            "Usuário",
            "Nenhum usuário ativo disponível.",
        ),
        Scope::User(user_id) => (
            "user_id",
            Some(user_id),
            "version_id",
            "Certificado A1",
            "Nenhum certificado A1 disponível.",
        ),
    };

    if page.target_disabled {
        let reason = match scope {
            Scope::Certificate(_) => "Certificado indisponível para novas propostas.",
            Scope::User(_) => "Usuário desativado. As propostas existentes podem ser removidas.",
        };
        return html! { p class="usage-unavailable" { (reason) } };
    }
    let Some(fixed_id) = fixed_id else {
        return html! { p class="usage-unavailable" { "A versão atual do certificado está indisponível." } };
    };
    if page.candidates.is_empty() || applications.is_empty() {
        let reason = if applications.is_empty() {
            "Nenhum portal disponível para proposta."
        } else {
            no_candidate
        };
        return html! { p class="usage-unavailable" { (reason) } };
    }

    html! {
        form class="usage-form" method="post" data-usage-form="" {
            input type="hidden" name="operation" value="add";
            input type="hidden" name=(fixed_field) value=(fixed_id);
            label {
                (candidate_label)
                select name=(candidate_field) required {
                    option value="" disabled selected { "Selecione uma opção" }
                    @for candidate in &page.candidates {
                        option value=(candidate.id) { (candidate.label) }
                    }
                }
            }
            label {
                "Portal"
                select name="application_id" required {
                    option value="" disabled selected { "Selecione um portal" }
                    @for application in applications {
                        option value=(application.id) {
                            (application.name)
                            @if application.status == ReleaseStatus::Draft { " (em validação)" }
                            @else if !application.available { " (indisponível neste ambiente)" }
                        }
                    }
                }
            }
            (confirmation_field(Confirmation::default()))
            button class="primary-action console-card-action" type="submit" { "Salvar rascunho" }
            (feedback())
        }
    }
}

fn confirmation_field(current: Confirmation) -> Markup {
    html! {
        label {
            "Autenticação para usar o certificado"
            select name="confirmation" required {
                @for confirmation in [Confirmation::ProviderSession, Confirmation::VerifiedMfa] {
                    option value=(confirmation.value()) selected[confirmation == current] {
                        (confirmation.label())
                    }
                }
            }
        }
    }
}

fn feedback() -> Markup {
    html! { p class="usage-feedback" role="status" tabindex="-1" {} }
}
