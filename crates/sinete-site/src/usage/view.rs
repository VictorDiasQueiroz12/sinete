use maud::{Markup, html};

use super::native::{Grant, Native, Publisher};
use super::routes::ORGANIZATION;
use super::store::{Entry, Page};
use super::{Application, Confirmation, ReleaseStatus, Scope};

/// The usage page. `native` is the native use of the certificate on a
/// certificate's page, and `None` on a person's page.
#[allow(
    clippy::too_many_lines,
    reason = "one markup template per page; the person's page is the earlier layout"
)]
pub(super) fn panel(
    scope: Scope,
    page: &Page,
    applications: &[Application],
    publisher: Publisher,
    native: Option<&Native>,
) -> Markup {
    if let (Scope::Certificate(_), Some(native)) = (scope, native) {
        return certificate_panel(page, applications, publisher, native);
    }
    let can_submit = publisher == Publisher::Allowed;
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
                    "Uma regra publicada por um administrador passa a valer na hora, sem segunda aprovação, e continua valendo quando o certificado for renovado. "
                    "Escolha \"Todos os usuários da organização\" para que qualquer pessoa admitida pelo SSO use este certificado no portal. "
                    "Um cadastro A3 serve apenas como referência e fica fora deste editor."
                }
                p class="usage-notice" {
                    "Regras de portal não têm efeito sobre o uso nativo do certificado pelo computador. "
                    "Para dar ou retirar uso nativo, abra a página do certificado."
                }
                (publisher_notice(publisher))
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
                                            "Confirmação da regra · " (entry.confirmation.label())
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
                                            @if available && !entry.user_disabled && entry.active_confirmation.as_deref() != Some(entry.confirmation.value()) {
                                                (grant_operation(entry.id, "publish", "Publicar agora"))
                                            }
                                            @if entry.active_revision.is_some() {
                                                (grant_operation(entry.id, "withdraw", "Retirar agora"))
                                            }
                                        }
                                        @if entry.active_revision.is_none() {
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

fn publication_status(entry: &Entry, available: bool) -> Markup {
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
        @if entry.active_revision.is_none() {
            p class="usage-assurance" { "Rascunho" }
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
        Scope::Certificate(certificate_id) => (
            "certificate_id",
            certificate_id,
            "user_id",
            "Usuário",
            "Nenhum usuário ativo disponível.",
        ),
        Scope::User(user_id) => (
            "user_id",
            user_id,
            "certificate_id",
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
    let everyone = matches!(scope, Scope::Certificate(_));
    if (page.candidates.is_empty() && !everyone) || applications.is_empty() {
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
                    @if matches!(scope, Scope::Certificate(_)) {
                        option value=(super::routes::ORGANIZATION) { "Todos os usuários da organização" }
                    }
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

/// Tells why the publish controls are missing, so the person knows what to do.
fn publisher_notice(publisher: Publisher) -> Markup {
    html! {
        @match publisher {
            Publisher::Allowed => {}
            Publisher::NeedsRecentConfirmation => {
                p class="usage-notice" { "Somente um administrador com a confirmação recente pode publicar ou retirar uma regra." }
            }
            Publisher::NeedsLocalAdminGroup => {
                p class="usage-notice" {
                    "Os botões de publicar e retirar estão ocultos porque o seu usuário não pertence a um grupo de administradores local. "
                    "Ter o papel de administrador pelo SSO não basta. Peça a um operador da instalação para rodar "
                    code { "sinete quorum-member" }
                    " para a sua conta e entre de novo no Sinete."
                }
            }
        }
    }
}

fn certificate_panel(
    page: &Page,
    applications: &[Application],
    publisher: Publisher,
    native: &Native,
) -> Markup {
    let can_submit = publisher == Publisher::Allowed;
    html! {
        div class="usage-panel" {
            a class="usage-back" href="/certificates" { "Voltar aos certificados" }
            section class="console-card usage-context" aria-labelledby="usage-target" {
                p class="usage-target-kind" { "Certificado A1" }
                h2 id="usage-target" { (page.target_name) }
                p class="usage-notice" {
                    "Uso nativo: a pessoa escolhe este certificado na lista de certificados do próprio computador (macOS ou Windows), em qualquer site e navegador, "
                    "e o Vault assina cada pedido sem que a chave saia dele. "
                    "Uma concessão publicada por um administrador passa a valer na hora, sem segunda aprovação, e continua valendo quando o certificado for renovado. "
                    "Escolha \"Todos os usuários da organização\" para que qualquer pessoa admitida pelo SSO use este certificado em um computador liberado. "
                    "Um cadastro A3 serve apenas como referência e fica fora deste editor."
                }
                (publisher_notice(publisher))
            }
            section class="console-card usage-native-setting" aria-labelledby="usage-native-title" {
                h2 id="usage-native-title" { "Uso nativo na organização" }
                @if native.setting.enabled {
                    p class="usage-assurance" { "Ativado · revisão " (native.setting.revision) }
                    p { "As concessões abaixo valem em computadores liberados." }
                } @else {
                    p class="usage-assurance" { "Desativado" }
                    p { "Nenhuma pessoa usa certificados pela lista do computador enquanto estiver desativado, mesmo com concessões publicadas." }
                }
                @if can_submit {
                    form class="usage-remove" method="post" data-usage-form="" {
                        input type="hidden" name="operation" value="set_native_use";
                        input type="hidden" name="enabled" value=(if native.setting.enabled { "off" } else { "on" });
                        input type="hidden" name="base_revision" value=(native.setting.revision);
                        button class="table-action" type="submit" {
                            @if native.setting.enabled { "Desativar uso nativo" } @else { "Ativar uso nativo" }
                        }
                        (feedback())
                    }
                }
            }
            div class="usage-grid" {
                section class="console-card usage-drafts" aria-labelledby="usage-native-grants-title" {
                    h2 id="usage-native-grants-title" { "Quem pode usar este certificado" }
                    @if native.grants.is_empty() {
                        p class="usage-empty" { "Nenhuma concessão de uso nativo." }
                    } @else {
                        ul class="usage-entries" role="list" {
                            @for grant in &native.grants {
                                (native_grant(grant, page, can_submit))
                            }
                        }
                    }
                }
                section class="console-card usage-editor" aria-labelledby="usage-native-add-title" {
                    h2 id="usage-native-add-title" { "Dar uso nativo" }
                    (native_form(page, can_submit))
                }
            }
            section class="console-card usage-drafts" aria-labelledby="usage-portal-title" {
                h2 id="usage-portal-title" { "Regras antigas de portal (sem efeito)" }
                p class="usage-notice" {
                    "O agente não abre mais portais, e o uso nativo não lê estas regras. Elas ficam guardadas. "
                    "Converter cria a concessão de uso nativo para a mesma pessoa e a mesma confirmação, mas ela vale para todos os sites, não só para o portal da regra; por isso a conversão é uma ação explícita."
                }
                @if page.entries.is_empty() {
                    p class="usage-empty" { "Nenhuma regra antiga de portal." }
                } @else {
                    ul class="usage-entries" role="list" {
                        @for entry in &page.entries {
                            (portal_rule(entry, applications, native, can_submit))
                        }
                    }
                }
            }
        }
    }
}

fn subject_value(user: Option<uuid::Uuid>) -> String {
    user.map_or_else(|| ORGANIZATION.to_owned(), |id| id.to_string())
}

fn native_grant(grant: &Grant, page: &Page, can_submit: bool) -> Markup {
    let certificate = page.certificate_id;
    html! {
        li class="usage-entry" {
            div class="usage-entry-label" {
                h3 { (grant.user_label) }
                p class="usage-assurance" {
                    "Confirmação da concessão · " (grant.confirmation.label())
                }
                p class="usage-assurance" { "Publicada · revisão " (grant.revision) }
                @if let Some(application) = &grant.converted_from {
                    p { "Criada a partir da regra antiga do portal " (application) }
                }
                @if grant.user_disabled {
                    p class="usage-unavailable" { "Usuário desativado" }
                }
            }
            div {
                @if can_submit {
                    form class="usage-remove" method="post" data-usage-form="" {
                        input type="hidden" name="operation" value="withdraw_native";
                        input type="hidden" name="certificate_id" value=(certificate);
                        input type="hidden" name="user_id" value=(subject_value(grant.user_id));
                        button class="table-action" type="submit" { "Retirar uso nativo" }
                        (feedback())
                    }
                }
            }
        }
    }
}

fn native_form(page: &Page, can_submit: bool) -> Markup {
    if !can_submit {
        return html! { p class="usage-unavailable" { "Somente um administrador que pode publicar dá uso nativo." } };
    }
    if page.target_disabled {
        return html! { p class="usage-unavailable" { "Certificado indisponível para novas concessões." } };
    }
    html! {
        form class="usage-form" method="post" data-usage-form="" {
            input type="hidden" name="operation" value="grant_native";
            input type="hidden" name="certificate_id" value=(page.certificate_id);
            label {
                "Usuário"
                select name="user_id" required {
                    option value="" disabled selected { "Selecione uma opção" }
                    option value=(ORGANIZATION) { "Todos os usuários da organização" }
                    @for candidate in &page.candidates {
                        option value=(candidate.id) { (candidate.label) }
                    }
                }
            }
            (confirmation_field(Confirmation::default()))
            button class="primary-action console-card-action" type="submit" { "Dar uso nativo agora" }
            (feedback())
        }
    }
}

fn portal_rule(
    entry: &Entry,
    applications: &[Application],
    native: &Native,
    can_submit: bool,
) -> Markup {
    let portal = applications
        .iter()
        .find(|item| item.id == entry.application_id)
        .map_or(entry.application_id.as_str(), |item| item.name.as_str());
    let published = entry.active_revision.is_some();
    let converted = native
        .grants
        .iter()
        .any(|grant| grant.user_id == entry.user_id);
    html! {
        li class="usage-entry" {
            div class="usage-entry-label" {
                h3 { (portal) }
                p { "Usuário · " (entry.user_label) }
                p class="usage-assurance" {
                    "Confirmação da regra · "
                    (entry.active_confirmation.as_deref().map_or_else(
                        || entry.confirmation.label(),
                        |value| if value == "verified_mfa" {
                            Confirmation::VerifiedMfa.label()
                        } else {
                            Confirmation::ProviderSession.label()
                        },
                    ))
                }
                p class="usage-assurance" {
                    @if published { "Publicada, sem efeito" } @else { "Rascunho, sem efeito" }
                }
                @if converted {
                    p { "Já existe uso nativo deste certificado para este usuário." }
                }
                @if entry.user_disabled {
                    p class="usage-unavailable" { "Usuário desativado" }
                }
            }
            div {
                @if can_submit && published && !converted && !entry.user_disabled {
                    (grant_operation(entry.id, "convert_to_native", "Converter em uso nativo"))
                }
                @if can_submit && published {
                    (grant_operation(entry.id, "withdraw", "Retirar regra antiga"))
                }
                @if !published {
                    (grant_operation(entry.id, "remove", "Remover rascunho"))
                }
            }
        }
    }
}
