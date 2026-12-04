use axum::http::{StatusCode, header};
use maud::{DOCTYPE, Markup, html};
use uuid::Uuid;

use sinete_console::downloads::{Catalog, Platform, RELEASES_URL};

use crate::{oidc_routes, review, store::Session};

fn document(title: &str, content: &Markup, current: Option<WorkspacePage>) -> Markup {
    html! {
        (DOCTYPE)
        html lang="pt-BR" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " | Sinete" }
                link rel="stylesheet" href="/assets/console.css";
                script src="/assets/console.js" defer {}
                @if matches!(current, Some(WorkspacePage::Account | WorkspacePage::Approvals)) {
                    script src="/assets/custody-passkeys.js" defer {}
                }
                @if current == Some(WorkspacePage::Certificates) {
                    link rel="stylesheet" href="/assets/inventory.css";
                    script src="/assets/inventory.js" defer {}
                }
                @if matches!(current, Some(WorkspacePage::CertificateUsage | WorkspacePage::UserCertificateUsage)) {
                    link rel="stylesheet" href="/assets/usage.css";
                }
            }
            body { (content) }
        }
    }
}

fn brand() -> Markup {
    html! {
        span class="brand" {
            span class="brand-mark" aria-hidden="true" { "S" }
            span { "Sinete" }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorkspacePage {
    Home,
    Certificates,
    Users,
    History,
    Approvals,
    Account,
    Downloads,
    Devices,
    SsoPolicy,
    CertificateUsage,
    UserCertificateUsage,
}

pub(crate) fn workspace(session: &Session, current: WorkspacePage, content: &Markup) -> Markup {
    let title = match current {
        WorkspacePage::Home => "Visão geral",
        WorkspacePage::Certificates => "Certificados",
        WorkspacePage::Users => "Usuários",
        WorkspacePage::History => "Histórico",
        WorkspacePage::Approvals => "Aprovações",
        WorkspacePage::Account => "Chave de aprovação",
        WorkspacePage::Devices => "Computadores",
        WorkspacePage::Downloads => "Baixar cliente",
        WorkspacePage::SsoPolicy => "Política de SSO",
        WorkspacePage::CertificateUsage => "Regras de uso do A1",
        WorkspacePage::UserCertificateUsage => "Uso de certificados",
    };
    let initials: String = session
        .display_name
        .split_whitespace()
        .filter_map(|word| word.chars().next())
        .flat_map(char::to_uppercase)
        .take(2)
        .collect();
    document(
        title,
        &html! {
            a class="console-skip" href="#console-content" { "Ir para o conteúdo" }
            div class="console-shell" {
                aside class="console-rail" {
                    a class="console-brand" href="/" aria-label="Início do Sinete" { (brand()) }
                    nav class="console-nav" data-session-private="" aria-label="Console" {
                        a href="/" aria-current=[(current == WorkspacePage::Home).then_some("page")] {
                            span class="nav-icon icon-home" aria-hidden="true" {}
                            "Visão geral"
                        }
                        a href="/certificates" data-session-needs="admin" hidden[!session.is_admin]
                            aria-current=[match current {
                                WorkspacePage::Certificates => Some("page"),
                                WorkspacePage::CertificateUsage => Some("location"),
                                _ => None,
                            }] {
                            span class="nav-icon icon-certificate" aria-hidden="true" {}
                            "Certificados"
                        }
                        a href="/admin/users" data-session-needs="admin" hidden[!session.is_admin]
                            aria-current=[match current {
                                WorkspacePage::Users => Some("page"),
                                WorkspacePage::UserCertificateUsage => Some("location"),
                                _ => None,
                            }] {
                            span class="nav-icon icon-users" aria-hidden="true" {}
                            "Usuários"
                        }
                        a href="/history" data-session-needs="audit" hidden[!session.can_read_history()]
                            aria-current=[(current == WorkspacePage::History).then_some("page")] {
                            span class="nav-icon icon-history" aria-hidden="true" {}
                            "Histórico"
                        }
                        a href="/admin/sso" data-session-needs="admin" hidden[!session.is_admin]
                            aria-current=[(current == WorkspacePage::SsoPolicy).then_some("page")] {
                            span class="nav-icon icon-session" aria-hidden="true" {}
                            "Política de SSO"
                        }
                        a href="/devices" aria-current=[(current == WorkspacePage::Devices).then_some("page")] {
                            span class="nav-icon icon-session" aria-hidden="true" {}
                            "Computadores"
                        }
                        a href="/downloads" aria-current=[(current == WorkspacePage::Downloads).then_some("page")] {
                            span class="nav-icon icon-download" aria-hidden="true" {}
                            "Baixar cliente"
                        }
                    }
                    button class="console-signout" type="button" data-action="logout" data-session-private="" {
                        span class="nav-icon icon-signout" aria-hidden="true" {}
                        "Sair"
                    }
                }
                div class="console-main" {
                    header class="console-topbar" data-session-private="" {
                        span class="console-org" { (session.organization_name) }
                        div class="console-profile" {
                            span class="profile-avatar" aria-hidden="true" { (initials) }
                            span class="profile-name" { (session.display_name) }
                        }
                    }
                    main class="workspace" id="console-content" tabindex="-1" {
                        header class="workspace-heading" {
                            h1 { (title) }
                        }
                        @if session.oidc_registration.is_some() {
                            (session_notice(session, current))
                        }
                        div data-session-content="" {
                            (content)
                            p id="status" role="status" {}
                        }
                    }
                }
            }
        },
        Some(current),
    )
}

fn session_notice(session: &Session, page: WorkspacePage) -> Markup {
    let required_role = match page {
        WorkspacePage::Home | WorkspacePage::Downloads | WorkspacePage::Devices => "member",
        WorkspacePage::History => "audit",
        WorkspacePage::Approvals | WorkspacePage::Account => "review",
        WorkspacePage::Certificates
        | WorkspacePage::Users
        | WorkspacePage::SsoPolicy
        | WorkspacePage::CertificateUsage
        | WorkspacePage::UserCertificateUsage => "admin",
    };
    let current_role = match (session.is_admin, session.is_auditor) {
        (true, _) => "admin",
        (false, true) => "auditor",
        (false, false) => "member",
    };
    html! {
        div class="session-rail" data-session-context=(format!("{}:{}", session.organization_id, session.user_id))
            data-session-role=(current_role) data-session-required=(required_role)
            data-session-expires=(session.expires_at)
            data-privileged-until=[session.oidc_privileged_until] {
            div class="session-notice" hidden {
                p class="session-message" {}
                div class="session-actions" {
                    a class="secondary-action session-renew" href="/auth/reauth" target="_blank" rel="noopener" {
                        "Confirmar acesso"
                    }
                    a class="secondary-action session-home" href="/" hidden { "Abrir o console" }
                }
            }
            p class="session-announcement" role="status" {}
        }
    }
}

fn access_page(title: &str, description: &str, content: &Markup) -> Markup {
    document(
        title,
        &html! {
            div class="access-layout" {
                aside class="brand-panel" aria-label="Sinete" {
                    (brand())
                    div class="seal-art" aria-hidden="true" {
                        span class="seal-track" {}
                        span class="seal-face" { "S" }
                    }
                    p class="product-name" { "Cofre de certificados digitais" }
                }
                main class="access-content" {
                    div class="access-card" {
                        h1 { (title) }
                        p class="description" { (description) }
                        (content)
                        p id="status" role="status" {}
                    }
                }
            }
        },
        None,
    )
}

pub(crate) fn reauth() -> Markup {
    access_page(
        "Confirmar acesso",
        "Entre no provedor SSO com a mesma conta e confirme sua identidade. Mantenha aberta a aba onde começou a operação.",
        &html! {
            div class="access-actions" {
                form method="post" action=(oidc_routes::REAUTH_PATH) {
                    button class="primary-action" type="submit" { "Confirmar com SSO" }
                }
            }
        },
    )
}

#[derive(Clone, Copy)]
pub(crate) enum ConfirmationOutcome {
    Privileged,
    Use,
    UseAfterDemotion,
    Session,
    Demoted,
    NeedsProof,
    UseUnavailable,
}

pub(crate) fn reauth_result(outcome: ConfirmationOutcome) -> Markup {
    let (title, description) = match outcome {
        ConfirmationOutcome::Privileged => (
            "Identidade confirmada",
            "Volte à aba da operação para continuar. O Sinete vai verificar seu acesso antes de mostrar a edição.",
        ),
        ConfirmationOutcome::Use => (
            "Identidade confirmada",
            "Volte à operação para usar o certificado autorizado.",
        ),
        ConfirmationOutcome::UseAfterDemotion => (
            "Identidade confirmada",
            "A confirmação vale para usos autorizados de certificados. Seu acesso às áreas protegidas pelo papel anterior foi encerrado.",
        ),
        ConfirmationOutcome::Session => (
            "Sessão confirmada",
            "Sua sessão continua disponível. O provedor não atribuiu um papel com permissão para a operação.",
        ),
        ConfirmationOutcome::Demoted => (
            "Seu papel mudou",
            "Sua sessão continua disponível. O provedor alterou seu papel. Volte ao console para ver as ações disponíveis.",
        ),
        ConfirmationOutcome::UseUnavailable => (
            "MFA indisponível",
            "As regras de uso que exigem MFA precisam de uma classe de autenticação configurada para este provedor. Sua sessão continua disponível.",
        ),
        ConfirmationOutcome::NeedsProof => (
            "Confirmação adicional necessária",
            "Sua sessão continua disponível. O provedor precisa comprovar o nível de autenticação configurado para esta operação.",
        ),
    };
    access_page(
        title,
        description,
        &html! {
            div class="access-actions" {
                @if matches!(outcome, ConfirmationOutcome::NeedsProof) {
                    a class="primary-action" href="/auth/reauth" { "Confirmar com SSO" }
                }
                a class="secondary-action" href="/" data-session-changed="" {
                    "Abrir o console nesta aba"
                }
            }
        },
    )
}

#[derive(Clone, Copy)]
pub(crate) enum AccessPage {
    AdmissionDenied,
    BootstrapRoleRequired,
    LoginAssuranceRequired,
    AssuranceRequired,
    OidcAttemptExpired,
    OidcFailed,
    OidcAccountMismatch,
    Confirmation(ConfirmationOutcome),
}

impl AccessPage {
    pub(crate) fn render(self) -> Markup {
        let (title, description, action, target) = match self {
            Self::AdmissionDenied => (
                "Acesso ao Sinete recusado",
                "A conta corporativa precisa de permissão para entrar no Sinete. Solicite o acesso ao responsável da sua organização.",
                "Voltar ao console",
                "/",
            ),
            Self::BootstrapRoleRequired => (
                "Administrador necessário",
                "Um administrador autorizado pela organização precisa concluir a configuração inicial pelo SSO.",
                "Voltar ao login",
                "/",
            ),
            Self::LoginAssuranceRequired => (
                "Confirmação exigida para entrar",
                "A organização exige que seu provedor comprove o nível de autenticação configurado. Inicie uma nova tentativa pelo SSO.",
                "Entrar novamente",
                "/",
            ),
            Self::AssuranceRequired => (
                "Confirme sua identidade",
                "Esta operação exige uma confirmação recente pelo SSO. Continue com a mesma conta corporativa.",
                "Confirmar com SSO",
                "/auth/reauth",
            ),
            Self::OidcAttemptExpired => (
                "Tentativa de login expirada",
                "Abra o Console para iniciar uma nova tentativa de acesso pelo SSO.",
                "Entrar novamente",
                "/",
            ),
            Self::OidcFailed => (
                "Falha na entrada pelo SSO",
                "O Sinete não conseguiu validar a resposta do provedor. Tente novamente e procure o responsável da sua organização se o erro continuar.",
                "Voltar ao console",
                "/",
            ),
            Self::OidcAccountMismatch => (
                "Confirme com a mesma conta",
                "O provedor confirmou uma conta diferente da conta usada no Console. A sessão anterior continua disponível.",
                "Confirmar com SSO",
                "/auth/reauth",
            ),
            Self::Confirmation(outcome) => return reauth_result(outcome),
        };
        access_page(
            title,
            description,
            &html! {
                div class="access-actions" {
                    a class="primary-action" href=(target) { (action) }
                    @if target != "/" {
                        a class="secondary-action" href="/" { "Voltar ao console" }
                    }
                }
            },
        )
    }
}

pub(crate) fn access_notice(status: StatusCode) -> Markup {
    let (title, description, action) = match status {
        StatusCode::UNAUTHORIZED => (
            "Sessão encerrada",
            "Entre novamente para acessar o console.",
            "Entrar novamente",
        ),
        StatusCode::FORBIDDEN => (
            "Acesso negado",
            "Seu papel não permite acessar esta página.",
            "Voltar ao console",
        ),
        _ => (
            "Acesso indisponível",
            "Tente acessar o console novamente.",
            "Voltar ao console",
        ),
    };
    access_page(
        title,
        description,
        &html! {
            div class="access-actions" {
                a class="primary-action" href="/" { (action) }
            }
        },
    )
}

pub(crate) fn home(session: Option<&Session>, oidc_enabled: bool, can_review: bool) -> Markup {
    let Some(session) = session else {
        return access_page(
            "Entrar no Sinete",
            "Acesse o console da sua organização.",
            &html! {
                div class="access-actions" {
                    @if oidc_enabled {
                        form method="post" action=(oidc_routes::LOGIN_PATH) {
                            button class="primary-action" type="submit" { "Entrar com SSO" }
                        }
                    } @else {
                        button class="secondary-action" type="button" disabled {
                            "Entrar com SSO"
                        }
                    }
                }
            },
        );
    };

    workspace(
        session,
        WorkspacePage::Home,
        &html! {
            div class="workspace-grid workspace-home" {
                section class="console-card" data-session-needs="admin" hidden[!session.is_admin]
                    aria-labelledby="certificates-title" {
                    span class="console-card-icon icon-certificate" aria-hidden="true" {}
                    h2 id="certificates-title" { "Certificados" }
                    p { "Importe um certificado A1 ou registre a referência de um A3." }
                    a class="primary-action console-card-action" href="/certificates" { "Gerenciar certificados" }
                }
                section class="console-card" data-session-needs="admin" hidden[!session.is_admin]
                    aria-labelledby="access-title" {
                    span class="console-card-icon icon-users" aria-hidden="true" {}
                    h2 id="access-title" { "Usuários" }
                    p { "Consulte as contas da organização e desative acessos quando necessário." }
                    a class="secondary-action console-card-action" href="/admin/users" { "Gerenciar usuários" }
                }
                section class="console-card" data-session-needs="audit" hidden[!session.can_read_history()]
                    aria-labelledby="history-title" {
                    span class="console-card-icon icon-history" aria-hidden="true" {}
                    h2 id="history-title" { "Histórico" }
                    p { "Consulte os acessos e alterações registrados na sua organização." }
                    a class="secondary-action console-card-action" href="/history" { "Consultar histórico" }
                }
                @if can_review {
                    section class="console-card" data-session-needs="review" aria-labelledby="approvals-title" {
                        span class="console-card-icon icon-history" aria-hidden="true" {}
                        h2 id="approvals-title" { "Aprovações" }
                        p { "Acompanhe o quórum das propostas pendentes." }
                        a class="secondary-action console-card-action" href=(review::PATH) { "Revisar propostas" }
                        a href="/account" { "Gerenciar minha chave de aprovação" }
                    }
                }
                section class="console-card" aria-labelledby="session-title" {
                    span class="console-card-icon icon-session" aria-hidden="true" {}
                    h2 id="session-title" { "Sua sessão" }
                    dl class="console-facts" {
                        div { dt { "Acesso ativo" } dd data-session-role-label="" { (role(session.is_admin, session.is_auditor)) } }
                        div {
                            dt { "Método de entrada" }
                            dd { span class="console-method" { "SSO" } }
                        }
                    }
                }
            }
        },
    )
}

pub(crate) fn downloads(session: &Session, catalog: Option<&Catalog>) -> Markup {
    workspace(
        session,
        WorkspacePage::Downloads,
        &html! {
            div class="workspace-grid" {
                section class="console-card console-card--wide" aria-labelledby="downloads-releases-title" {
                    h2 id="downloads-releases-title" { "GitHub Releases" }
                    @match catalog {
                        None => p { "Catálogo de releases indisponível." },
                        Some(catalog) if catalog.is_empty() => p { "Nenhum cliente publicado nas Releases do GitHub." },
                        Some(_) => p { "Escolha a versão para o seu computador." },
                    }
                    p { a href=(RELEASES_URL) rel="noreferrer" { "Ver releases do Sinete" } }
                }
                @if let Some(catalog) = catalog.filter(|catalog| !catalog.is_empty()) {
                    @for platform in Platform::ALL {
                        section class="console-card" aria-label=(platform.label()) {
                            h2 { (platform.label()) }
                            @if let Some(asset) = catalog.asset(platform) {
                                p {
                                    (asset.tag) " · "
                                    @if asset.prerelease { "Pré-lançamento" } @else { "Release" }
                                }
                                @if asset.is_preview() {
                                    p { "A interface de prévia usa dados simulados. A partir da alpha.3, o comando portal conecta o computador aos portais configurados pela organização." }
                                }
                                a class="primary-action console-card-action" href=(asset.download_path()) {
                                    "Baixar " (asset.name)
                                }
                                p { a href=(asset.release_url()) rel="noreferrer" { "Ver no GitHub" } }
                                details class="download-checksum" {
                                    summary { "Verificar arquivo" }
                                    p { "SHA-256" br; code { (asset.sha256) } }
                                }
                            } @else {
                                p { "Nenhum cliente publicado para esta plataforma." }
                            }
                        }
                    }
                }
            }
        },
    )
}

pub(crate) fn oidc_continue(location: &str, linking: bool) -> Markup {
    let title = if linking {
        "Vincular conta externa"
    } else {
        "Entrar com SSO"
    };
    access_page(
        title,
        "Confirme sua identidade no provedor da sua organização.",
        &html! {
            div class="access-actions" {
                a class="primary-action" href=(location) rel="noreferrer" { "Continuar para o provedor" }
            }
            p { a href="/" { "Cancelar" } }
        },
    )
}

pub(crate) fn oidc_success(linking: bool) -> Markup {
    let title = if linking {
        "Conta externa vinculada"
    } else {
        "Acesso confirmado"
    };
    access_page(
        title,
        "Abra o console para continuar.",
        &html! {
            div class="access-actions" {
                a class="primary-action" href="/" data-session-changed[!linking] { "Abrir console" }
            }
        },
    )
}

pub(crate) fn claim() -> Markup {
    access_page(
        "Crie sua passkey",
        "Use o link de configuração ou convite para cadastrar sua chave de acesso.",
        &html! {
            div class="access-actions" {
                button class="primary-action" type="button" data-action="enroll" {
                    span class="key-icon" aria-hidden="true" {}
                    "Cadastrar passkey"
                }
            }
            p { a href="/" { "Voltar para o login" } }
        },
    )
}

fn role(is_admin: bool, is_auditor: bool) -> &'static str {
    match (is_admin, is_auditor) {
        (true, _) => "Administrador",
        (false, true) => "Auditor",
        (false, false) => "Membro",
    }
}

pub(crate) fn admin_users(
    session: &Session,
    users: impl IntoIterator<Item = (Uuid, String, String, bool, bool, bool)>,
    invites: impl IntoIterator<Item = (Uuid, String, bool)>,
    sso_only: bool,
) -> Markup {
    workspace(
        session,
        WorkspacePage::Users,
        &html! {
            section class="console-card console-card--wide" aria-label="Contas da organização" {
                @if sso_only {
                    p class="console-table-note" {
                        "Os papéis são atribuídos no provedor SSO. A lista mostra o papel do último login."
                    }
                }
                details class="role-guide" {
                    summary { "Permissões dos papéis" }
                    dl class="console-facts" {
                        div { dt { "Administrador" } dd { "Gerencia usuários, certificados e histórico." } }
                        @if sso_only {
                            div { dt { "Auditor" } dd { "Consulta o histórico da organização." } }
                        }
                        div { dt { "Membro" } dd { "Acessa sua sessão no console." } }
                    }
                }
                table class="console-table users-table" role="table" aria-label="Usuários" {
                    thead role="rowgroup" {
                        tr role="row" {
                            th role="columnheader" scope="col" { "Usuário" }
                            th role="columnheader" scope="col" { "Papel" }
                            th role="columnheader" scope="col" { "Status" }
                            th role="columnheader" scope="col" { "Ação" }
                        }
                    }
                    tbody role="rowgroup" {
                        @for (id, username, display_name, is_admin, is_auditor, disabled) in users {
                            tr role="row" {
                                th class="user-account" role="rowheader" scope="row" {
                                    span class="user-identity" {
                                        (display_name)
                                        @if id == session.user_id { span class="user-self" { "Você" } }
                                    }
                                    span class="user-handle" { (username) }
                                }
                                td role="cell" {
                                    span class="user-field-label" aria-hidden="true" { "Papel" }
                                    (role(is_admin, is_auditor))
                                }
                                td role="cell" {
                                    span class="user-field-label" aria-hidden="true" { "Status" }
                                    span class="user-status" data-state=(if disabled { "disabled" } else { "active" }) {
                                        @if disabled { "Desativado" } @else { "Ativo" }
                                    }
                                }
                                td class="user-action" role="cell" {
                                    div class="user-actions" {
                                        a class="secondary-action table-action"
                                            href=(format!("/admin/users/{id}/certificate-usage"))
                                            aria-label=(format!("Uso de certificados de {display_name}")) { "Uso de certificados" }
                                        @if !disabled && id != session.user_id {
                                            @let feedback_id = format!("disable-error-{id}");
                                            button class="table-action" type="button" data-action="disable" data-id=(id)
                                                aria-describedby=(feedback_id)
                                                aria-label=(format!("Desativar {display_name}")) { "Desativar" }
                                        }
                                    }
                                    @if !disabled && id != session.user_id {
                                        @let feedback_id = format!("disable-error-{id}");
                                        p class="user-action-error" id=(feedback_id) role="status" tabindex="-1" {}
                                    }
                                }
                            }
                        }
                    }
                }
            }
            @if !sso_only {
                (invitation_panels(invites))
            }
        },
    )
}

fn invitation_panels(invites: impl IntoIterator<Item = (Uuid, String, bool)>) -> Markup {
    html! {
        div class="workspace-grid" {
            section class="console-card console-invite-panel" {
                h2 { "Convidar usuário" }
                form id="invite" {
                    p { label { "Usuário " input name="username" required maxlength="64" autocomplete="off"; } }
                    p { label { "Nome de exibição " input name="display_name" required maxlength="120"; } }
                    p { label { input name="is_admin" type="checkbox"; " Administrador" } }
                    button class="primary-action" type="submit" { "Criar convite" }
                }
                p id="invite-result" hidden {
                    label { "Link de convite " input id="invite-link" type="text" readonly; }
                    " Compartilhe com o destinatário. O convite expira em 24 horas."
                }
            }
            section class="console-card console-invite-panel" {
                h2 { "Convites pendentes" }
                ul id="pending-invites" class="console-invite-list" {
                    @for (id, username, is_admin) in invites {
                        li {
                            (username) " · " (role(is_admin, false)) " "
                            button type="button" data-action="revoke" data-id=(id) { "Revogar" }
                        }
                    }
                }
                p class="console-invite-empty" { "Nenhum convite pendente." }
            }
        }
    }
}

pub(crate) fn stylesheet() -> ([(header::HeaderName, &'static str); 1], &'static str) {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("console.css"),
    )
}

pub(crate) fn script() -> ([(header::HeaderName, &'static str); 1], &'static str) {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("console.js"),
    )
}

#[cfg(test)]
mod tests {
    use super::{downloads, home};
    use crate::{
        downloads::tests::{PREVIEW_SHA256, SampleCache, preview_asset},
        store::Session,
    };
    use uuid::Uuid;

    #[test]
    fn login_offers_only_sso_when_configured() {
        for oidc_enabled in [false, true] {
            let html = home(None, oidc_enabled, false).into_string();
            assert!(html.contains("Entrar com SSO"));
            assert!(!html.contains("passkey"));
            assert!(!html.contains("data-action=\"login\""));
            assert!(!html.contains("href=\"/claim\""));
            assert!(!html.contains("Aprovações"));
            assert_eq!(html.contains("action=\"/auth/oidc/login\""), oidc_enabled);
        }
    }

    #[tokio::test]
    async fn downloads_distinguishes_a_failed_sync_from_an_empty_release_catalog() {
        let session = Session {
            id: Uuid::nil(),
            user_id: Uuid::nil(),
            organization_id: Uuid::nil(),
            is_admin: false,
            is_auditor: false,
            oidc_registration: Some(vec![]),
            oidc_admin_issued_at: None,
            oidc_auditor_issued_at: None,
            expires_at: 60,
            oidc_privileged_until: None,
            display_name: "Membro".to_owned(),
            organization_name: "Organização de teste".to_owned(),
        };
        let cache = SampleCache::new();
        let unavailable = downloads(&session, None).into_string();
        assert!(unavailable.contains("Catálogo de releases indisponível."));
        assert!(!unavailable.contains("Nenhum cliente publicado"));
        cache.publish(&[]);
        let empty = downloads(&session, cache.catalog().await.as_ref()).into_string();
        assert!(empty.contains("Nenhum cliente publicado nas Releases do GitHub."));
        assert!(empty.contains("href=\"https://github.com/ryro-hq/sinete/releases\""));
        assert!(!empty.contains("href=\"/downloads/macos-arm64/"));

        cache.publish(&[preview_asset()]);
        let ready = downloads(&session, cache.catalog().await.as_ref()).into_string();
        assert!(ready.contains("href=\"/downloads\" aria-current=\"page\""));
        assert!(ready.contains("<h1>Baixar cliente</h1>"));
        assert!(ready.contains(">Windows · x64</h2>"));
        assert!(ready.contains(" · Pré-lançamento</p>"));
        assert!(ready.contains("dados simulados"));
        assert!(ready.contains(&format!("href=\"/downloads/macos-arm64/{PREVIEW_SHA256}\"")));
        assert!(ready.contains("https://github.com/ryro-hq/sinete/releases/tag/v1.2.3"));
        assert!(ready.contains(PREVIEW_SHA256));
        assert!(!ready.contains("href=\"/downloads/windows-x86_64/"));
    }
}
