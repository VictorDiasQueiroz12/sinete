use maud::{Markup, html};

use super::{Application, Scope, store::Page};

pub(super) fn panel(scope: Scope, page: &Page, applications: &[Application]) -> Markup {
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
                    "As propostas ficam em rascunho. O certificado A1 permanece bloqueado para uso. "
                    "Um cadastro A3 serve apenas como referência e fica fora deste editor."
                }
            }
            div class="usage-grid" {
                section class="console-card usage-drafts" aria-labelledby="usage-drafts-title" {
                    h2 id="usage-drafts-title" { "Propostas em rascunho" }
                    @if page.entries.is_empty() {
                        p class="usage-empty" { "Nenhuma proposta cadastrada." }
                    } @else {
                        ul class="usage-entries" role="list" {
                            @for entry in &page.entries {
                                @let application = applications.iter().find(|item| item.id == entry.application_id);
                                @let portal = application.map_or(entry.application_id.as_str(), |item| item.name.as_str());
                                @let counterpart = match scope {
                                    Scope::Certificate(_) => entry.user_label.as_str(),
                                    Scope::User(_) => entry.certificate_label.as_str(),
                                };
                                li class="usage-entry" {
                                    div class="usage-entry-label" {
                                        h3 { (portal) }
                                        @if application.is_some_and(|item| item.status == "draft") {
                                            span class="usage-tag" { "Portal em validação" }
                                        }
                                        p {
                                            @match scope {
                                                Scope::Certificate(_) => { "Usuário · " }
                                                Scope::User(_) => { "Certificado A1 · " }
                                            }
                                            (counterpart)
                                        }
                                        @if entry.user_disabled {
                                            p class="usage-unavailable" { "Usuário desativado" }
                                        }
                                    }
                                    form class="usage-remove" method="post" data-usage-form="" {
                                        input type="hidden" name="operation" value="remove";
                                        input type="hidden" name="draft_id" value=(entry.id);
                                        button class="table-action" type="submit"
                                            aria-label=(format!("Remover proposta para {counterpart} no portal {portal}")) {
                                            "Remover"
                                        }
                                        (feedback())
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
                            @if application.status == "draft" { " (em validação)" }
                        }
                    }
                }
            }
            button class="primary-action console-card-action" type="submit" { "Salvar rascunho" }
            (feedback())
        }
    }
}

fn feedback() -> Markup {
    html! { p class="usage-feedback" role="status" tabindex="-1" {} }
}
