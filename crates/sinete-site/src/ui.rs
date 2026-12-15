use axum::http::{StatusCode, header};
use maud::{DOCTYPE, Markup, html};
use uuid::Uuid;

use crate::release_catalog::{Catalog, Platform, RELEASES_URL};
use crate::review;
use crate::store::Session;

/// The Vault's sign-in start, which the login page posts to.
const LOGIN_PATH: &str = "/auth/oidc/login";
/// The Vault's step-up start, which the confirmation page posts to.
const REAUTH_PATH: &str = "/auth/oidc/reauth";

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
        WorkspacePage::CertificateUsage => "Uso nativo do A1",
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
                form method="post" action=(REAUTH_PATH) {
                    button class="primary-action" type="submit" { "Confirmar com SSO" }
                }
            }
        },
    )
}

/// A refusal page the console renders for a request that needs a recent
/// confirmation.
#[derive(Clone, Copy)]
pub(crate) enum AccessPage {
    AssuranceRequired,
}

impl AccessPage {
    pub(crate) fn render(self) -> Markup {
        let Self::AssuranceRequired = self;
        let (title, description, action, target) = (
            "Confirme sua identidade",
            "Esta operação exige uma confirmação recente pelo SSO. Continue com a mesma conta corporativa.",
            "Confirmar com SSO",
            "/auth/reauth",
        );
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

pub(crate) fn home(session: Option<&Session>, can_review: bool) -> Markup {
    let Some(session) = session else {
        return access_page(
            "Entrar no Sinete",
            "Acesse o console da sua organização.",
            &html! {
                div class="access-actions" {
                    form method="post" action=(LOGIN_PATH) {
                        button class="primary-action" type="submit" { "Entrar com SSO" }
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
                                @if asset.is_unsigned_windows_msi() {
                                    p {
                                        strong { "Instalador sem assinatura digital." }
                                        " O Windows SmartScreen pode exibir um aviso. Respeite a política de segurança da sua organização. Antes de instalar, verifique o SHA-256 e a atestação de compilação conforme as instruções no GitHub."
                                    }
                                } @else if asset.is_signed_windows_msi() {
                                    p { "Instalador publicado com assinatura digital." }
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
) -> Markup {
    workspace(
        session,
        WorkspacePage::Users,
        &html! {
            section class="console-card console-card--wide" aria-label="Contas da organização" {
                p class="console-table-note" {
                    "Os papéis são atribuídos no provedor SSO. A lista mostra o papel do último login."
                }
                details class="role-guide" {
                    summary { "Permissões dos papéis" }
                    dl class="console-facts" {
                        div { dt { "Administrador" } dd { "Gerencia usuários, certificados e histórico." } }
                        div { dt { "Auditor" } dd { "Consulta o histórico da organização." } }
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
        },
    )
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
pub(crate) mod tests {
    use super::{
        AccessPage, WorkspacePage, access_notice, admin_users, downloads, home, reauth, workspace,
    };
    use crate::{
        downloads::tests::{PREVIEW_SHA256, SampleCache, preview_asset},
        release_catalog::tests::{MSI_SHA256, windows_msi_asset},
        store::Session,
    };
    use axum::http::StatusCode;
    use maud::html;
    use uuid::Uuid;

    /// Names of the attributes of one tag's text (`a href="x" hidden`), skipping
    /// quoted values so that escaped user text cannot pass for an attribute.
    fn attribute_names(tag: &str) -> Vec<String> {
        let mut names = Vec::new();
        let mut chars = tag.chars().peekable();
        while chars.next_if(|c| !c.is_whitespace()).is_some() {}
        loop {
            while chars.next_if(|c| c.is_whitespace() || *c == '/').is_some() {}
            let mut name = String::new();
            while let Some(c) = chars.next_if(|c| !c.is_whitespace() && *c != '=' && *c != '/') {
                name.push(c.to_ascii_lowercase());
            }
            if name.is_empty() {
                break;
            }
            names.push(name);
            if chars.next_if_eq(&'=').is_some() {
                match chars.next_if(|c| *c == '"' || *c == '\'') {
                    Some(quote) => {
                        while chars.next_if(|c| *c != quote).is_some() {}
                        chars.next();
                    }
                    None => while chars.next_if(|c| !c.is_whitespace()).is_some() {},
                }
            }
        }
        names
    }

    /// Fails unless `html` runs no code of its own: scripts only load files
    /// from `/assets/`, and no tag has an event handler, a `style` attribute
    /// or a `javascript:` address. The content policy forbids all of these
    /// at runtime; this keeps them out of the markup.
    pub(crate) fn assert_static_markup(html: &str, what: &str) {
        let mut rest = html;
        while let Some(start) = rest.find('<') {
            let after = &rest[start + 1..];
            let end = after.find('>').unwrap_or(after.len());
            let tag = &after[..end];
            rest = &after[end..];
            if tag.starts_with('/') || tag.starts_with('!') {
                continue;
            }
            if tag.split_whitespace().next() == Some("script") {
                assert!(
                    tag.contains(" src=\"/assets/") && rest.starts_with("></script>"),
                    "{what}: inline or foreign script: <{tag}>"
                );
            }
            for name in attribute_names(tag) {
                let handler = name.len() > 2
                    && name.starts_with("on")
                    && name.bytes().all(|byte| byte.is_ascii_lowercase());
                assert!(!handler, "{what}: inline event handler `{name}` in <{tag}>");
                assert!(
                    name != "style" && name != "srcdoc",
                    "{what}: `{name}` attribute in <{tag}>"
                );
            }
        }
        assert!(
            !html.to_ascii_lowercase().contains("javascript:"),
            "{what}: javascript: address"
        );
    }

    pub(crate) fn sample_session(display_name: &str, organization_name: &str) -> Session {
        Session {
            issuer: "https://sso.example.test".to_owned(),
            id: Uuid::nil(),
            user_id: Uuid::nil(),
            organization_id: Uuid::nil(),
            is_admin: true,
            is_auditor: true,
            oidc_registration: Some(vec![]),
            expires_at: 60,
            oidc_privileged_until: Some(30),
            display_name: display_name.to_owned(),
            organization_name: organization_name.to_owned(),
        }
    }

    const WORKSPACE_PAGES: [WorkspacePage; 11] = [
        WorkspacePage::Home,
        WorkspacePage::Certificates,
        WorkspacePage::Users,
        WorkspacePage::History,
        WorkspacePage::Approvals,
        WorkspacePage::Account,
        WorkspacePage::Downloads,
        WorkspacePage::Devices,
        WorkspacePage::SsoPolicy,
        WorkspacePage::CertificateUsage,
        WorkspacePage::UserCertificateUsage,
    ];

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the guard under test panics on forbidden markup; the test asserts it does"
    )]
    fn the_markup_guard_rejects_what_the_policy_forbids() {
        for (bad, what) in [
            ("<script>alert(1)</script>", "inline script"),
            (
                "<script src=\"https://evil.example/x.js\"></script>",
                "foreign script",
            ),
            (
                "<script src=\"/assets/a.js\">alert(1)</script>",
                "script with a body",
            ),
            ("<p onclick=\"go()\">x</p>", "event handler"),
            (
                "<p class=a onmouseover=go()>x</p>",
                "unquoted event handler",
            ),
            ("<p style=\"color: red\">x</p>", "style attribute"),
            ("<iframe srcdoc=\"x\"></iframe>", "srcdoc"),
            ("<a href=\"JavaScript:go()\">x</a>", "javascript address"),
        ] {
            let caught = std::panic::catch_unwind(|| assert_static_markup(bad, what));
            assert!(caught.is_err(), "{what} passed the guard");
        }
        assert_static_markup(
            "<script src=\"/assets/console.js\" defer></script><p title=\"a onclick=b\">x</p>",
            "allowed markup",
        );
    }

    #[test]
    fn every_rendered_ui_page_is_static_markup() {
        let session = sample_session("Maria Souza", "Organização de teste");
        let mut pages = vec![
            ("login", home(None, false)),
            ("home", home(Some(&session), true)),
            ("reauth", reauth()),
            ("downloads", downloads(&session, None)),
            (
                "users",
                admin_users(
                    &session,
                    [(
                        Uuid::nil(),
                        "maria".into(),
                        "Maria".into(),
                        true,
                        false,
                        false,
                    )],
                ),
            ),
        ];
        for page in WORKSPACE_PAGES {
            pages.push((
                "workspace",
                workspace(&session, page, &html! { p { "conteúdo" } }),
            ));
        }
        pages.push(("access", AccessPage::AssuranceRequired.render()));
        for status in [
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::BAD_REQUEST,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            pages.push(("access notice", access_notice(status)));
        }
        assert!(pages.len() > 15);
        for (what, page) in pages {
            let html = page.into_string();
            assert!(html.contains("<html"), "{what} is a whole page");
            assert_static_markup(&html, what);
        }
    }

    #[test]
    fn names_from_the_identity_provider_and_the_database_are_escaped() {
        let script = "<script>alert(1)</script>\"&";
        let script_escaped = "&lt;script&gt;alert(1)&lt;/script&gt;&quot;&amp;";
        let breakout = "x\" onmouseover=\"alert(1)";
        let breakout_escaped = "x&quot; onmouseover=&quot;alert(1)";
        let session = sample_session(script, breakout);
        let other = Uuid::from_u128(1);
        let pages = [
            home(Some(&session), true).into_string(),
            workspace(&session, WorkspacePage::Home, &html! { p { "x" } }).into_string(),
            admin_users(
                &session,
                [
                    (other, script.into(), breakout.into(), false, false, false),
                    (
                        Uuid::nil(),
                        breakout.into(),
                        script.into(),
                        true,
                        true,
                        false,
                    ),
                ],
            )
            .into_string(),
        ];
        for (index, html) in pages.iter().enumerate() {
            assert!(!html.contains("<script>alert"), "page {index}");
            assert!(!html.contains("x\" onmouseover"), "page {index}");
            assert_static_markup(html, "hostile names");
        }
        // Shown as text, in the header and the user table.
        assert!(pages[0].contains(script_escaped) && pages[0].contains(breakout_escaped));
        assert!(pages[1].contains(script_escaped) && pages[1].contains(breakout_escaped));
        assert!(pages[2].contains(script_escaped) && pages[2].contains(breakout_escaped));
        // Used inside attributes (`aria-label`) without breaking out of them.
        assert!(pages[2].contains(&format!("aria-label=\"Desativar {breakout_escaped}\"")));
        assert!(pages[2].contains(&format!(
            "aria-label=\"Uso de certificados de {script_escaped}\""
        )));
    }

    #[test]
    fn login_offers_only_sso() {
        let html = home(None, false).into_string();
        assert!(html.contains("Entrar com SSO"));
        assert!(!html.contains("passkey"));
        assert!(!html.contains("data-action=\"login\""));
        assert!(!html.contains("href=\"/claim\""));
        assert!(!html.contains("Aprovações"));
        assert!(html.contains("action=\"/auth/oidc/login\""));
    }

    #[tokio::test]
    async fn downloads_distinguishes_a_failed_sync_from_an_empty_release_catalog() {
        let session = Session {
            issuer: "https://sso.example.test".to_owned(),
            id: Uuid::nil(),
            user_id: Uuid::nil(),
            organization_id: Uuid::nil(),
            is_admin: false,
            is_auditor: false,
            oidc_registration: Some(vec![]),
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

    #[tokio::test]
    async fn downloads_warns_about_unsigned_windows_msi_but_not_signed_msi() {
        let session = sample_session("Membro", "Organização de teste");
        let cache = SampleCache::new();
        for unsigned in [false, true] {
            cache.publish(&[windows_msi_asset(unsigned)]);
            let ready = downloads(&session, cache.catalog().await.as_ref()).into_string();
            assert!(ready.contains(&format!("href=\"/downloads/windows-x86_64/{MSI_SHA256}\"")));
            assert!(ready.contains(MSI_SHA256));
            assert_eq!(
                ready.contains("Instalador sem assinatura digital."),
                unsigned
            );
            assert_eq!(
                ready.contains("Instalador publicado com assinatura digital."),
                !unsigned
            );
            assert_eq!(ready.contains("Windows SmartScreen"), unsigned);
            assert!(!ready.contains("dados simulados"));
        }
    }
}
