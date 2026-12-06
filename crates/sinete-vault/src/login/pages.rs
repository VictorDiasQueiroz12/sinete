//! The pages the login routes render: the hand-off to the identity provider,
//! the outcome of a sign-in or a confirmation, and the access notices.
//!
//! The markup, the classes and the texts are the console's (`sinete-site`,
//! `ui.rs`); the stylesheet and the script are the console's too, served from
//! `/assets/` on the same origin, so a page rendered here looks and behaves
//! like the console's own. No page carries a script, a handler or a style of
//! its own: the content policy of these routes forbids them.

use maud::{DOCTYPE, Markup, html};

/// What a confirmation (reauthentication) achieved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfirmationOutcome {
    /// The person may now perform privileged operations.
    Privileged,
    /// The person may now use authorized certificates.
    Use,
    /// As [`Use`](Self::Use), after the privileged role was withdrawn.
    UseAfterDemotion,
    /// The session continues; the provider assigned no role for the operation.
    Session,
    /// The session continues; the provider changed the person's role.
    Demoted,
    /// The provider must prove the configured authentication level.
    NeedsProof,
    /// The configured rules need evidence the provider cannot give.
    UseUnavailable,
}

/// An error or notice page of the login routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccessPage {
    /// The identity is not admitted.
    AdmissionDenied,
    /// The first sign-in of an installation needs an administrator.
    BootstrapRoleRequired,
    /// The provider did not prove the authentication level to sign in.
    LoginAssuranceRequired,
    /// The operation needs a recent confirmation.
    AssuranceRequired,
    /// The sign-in attempt expired or was already used.
    OidcAttemptExpired,
    /// The provider's response could not be accepted.
    OidcFailed,
    /// The provider confirmed another account.
    OidcAccountMismatch,
}

fn document(title: &str, content: &Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="pt-BR" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " | Sinete" }
                link rel="stylesheet" href="/assets/console.css";
                script src="/assets/console.js" defer {}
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
    )
}

/// The page that hands the person to the identity provider at `location`.
pub(crate) fn oidc_continue(location: &str) -> Markup {
    access_page(
        "Entrar com SSO",
        "Confirme sua identidade no provedor da sua organização.",
        &html! {
            div class="access-actions" {
                a class="primary-action" href=(location) rel="noreferrer" { "Continuar para o provedor" }
            }
            p { a href="/" { "Cancelar" } }
        },
    )
}

/// The page after a completed sign-in.
pub(crate) fn oidc_success() -> Markup {
    access_page(
        "Acesso confirmado",
        "Abra o console para continuar.",
        &html! {
            div class="access-actions" {
                a class="primary-action" href="/" data-session-changed="" { "Abrir console" }
            }
        },
    )
}

/// The page after a confirmation.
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
            "As regras de uso que exigem MFA precisam de comprovação adicional do provedor. Sua sessão continua disponível.",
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

impl AccessPage {
    /// Renders the page.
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

/// The confirmation a person sees after typing a pairing code: the device and
/// the code to compare with the agent's screen, and the form that approves it.
///
/// The Vault renders it because the pairing must not travel in an address: the
/// page exists only as the answer to the `POST` that carried the typed code.
/// Every value is escaped; the page carries the only form of these pages, so
/// its route gives it a `form-action 'self'` policy.
pub(crate) fn device_review(session_id: &str, pair_id: &str, device: &str, code: &str) -> Markup {
    access_page(
        "Confira o dispositivo",
        "Compare o código e o identificador com os dados que aparecem no agente.",
        &html! {
            dl {
                dt { "Identificador do dispositivo" }
                dd { code { (device) } }
                dt { "Código de pareamento" }
                dd { code { (code) } }
            }
            form method="post" action="/devices" {
                input type="hidden" name="action" value="approve";
                input type="hidden" name="session_id" value=(session_id);
                input type="hidden" name="pair_id" value=(pair_id);
                input type="hidden" name="code" value=(code);
                div class="access-actions" {
                    button type="submit" class="primary-action" { "Confirmar dispositivo" }
                    a class="secondary-action" href="/devices" { "Cancelar" }
                }
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [AccessPage; 7] = [
        AccessPage::AdmissionDenied,
        AccessPage::BootstrapRoleRequired,
        AccessPage::LoginAssuranceRequired,
        AccessPage::AssuranceRequired,
        AccessPage::OidcAttemptExpired,
        AccessPage::OidcFailed,
        AccessPage::OidcAccountMismatch,
    ];

    const OUTCOMES: [ConfirmationOutcome; 7] = [
        ConfirmationOutcome::Privileged,
        ConfirmationOutcome::Use,
        ConfirmationOutcome::UseAfterDemotion,
        ConfirmationOutcome::Session,
        ConfirmationOutcome::Demoted,
        ConfirmationOutcome::NeedsProof,
        ConfirmationOutcome::UseUnavailable,
    ];

    /// Fails unless `html` runs no code of its own: scripts only load files
    /// from `/assets/`, and no tag has an event handler, a `style` attribute
    /// or a `javascript:` address.
    fn assert_static(html: &str) {
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("javascript:"));
        assert!(!lower.contains(" style="));
        assert!(!lower.contains(" onclick="));
        assert!(!lower.contains(" onload="));
        assert!(!lower.contains(" srcdoc="));
        for (at, _) in lower.match_indices("<script") {
            assert!(lower[at..].starts_with("<script src=\"/assets/"));
        }
    }

    #[test]
    fn every_page_is_static_markup_that_links_the_console_assets() {
        let mut pages: Vec<String> = ALL.iter().map(|page| page.render().into_string()).collect();
        pages.extend(
            OUTCOMES
                .iter()
                .map(|outcome| reauth_result(*outcome).into_string()),
        );
        pages.push(oidc_success().into_string());
        pages.push(oidc_continue("https://idp.example.test/authorize").into_string());
        for page in &pages {
            assert_static(page);
            assert!(page.contains("href=\"/assets/console.css\""));
            assert!(page.contains("src=\"/assets/console.js\""));
            assert!(page.contains("<h1>"));
        }
    }

    #[test]
    fn the_device_review_is_static_and_escapes_every_value() {
        let page = device_review(
            "00000000-0000-0000-0000-000000000000",
            "11111111-1111-1111-1111-111111111111",
            "<b onmouseover=x>\"&",
            "ABCDE-FGHJK",
        )
        .into_string();
        assert_static(&page);
        assert!(!page.contains("<b onmouseover"));
        assert!(page.contains("&lt;b onmouseover=x&gt;&quot;&amp;"));
        assert!(page.contains("name=\"action\" value=\"approve\""));
        assert!(page.contains("action=\"/devices\""));
        assert!(page.contains("href=\"/devices\""));
        assert!(page.contains("ABCDE-FGHJK"));
    }

    #[test]
    fn the_provider_address_is_escaped_into_the_link() {
        let page = oidc_continue("https://idp.example.test/a?x=\"><b>&y=1").into_string();
        assert!(!page.contains("\"><b>"));
        assert!(page.contains("&quot;&gt;&lt;b&gt;&amp;y=1"));
        assert!(page.contains("rel=\"noreferrer\""));
    }

    #[test]
    fn notices_point_at_the_console_pages_that_start_a_new_attempt() {
        assert!(
            AccessPage::AssuranceRequired
                .render()
                .into_string()
                .contains("href=\"/auth/reauth\"")
        );
        let expired = AccessPage::OidcAttemptExpired.render().into_string();
        assert!(expired.contains("Tentativa de login expirada"));
        assert!(expired.contains("href=\"/\""));
    }
}
