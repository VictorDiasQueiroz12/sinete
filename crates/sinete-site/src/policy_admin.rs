//! Read-only view of the SSO registration serving this installation.
//!
//! The policy file belongs to the Vault, which reads it and talks to the
//! identity provider; the console holds no copy of it. The page shows the facts
//! the Vault answers for the active policy
//! (`docs/protocol/internal-policy.md`), and points at the operator commands that
//! check and activate a policy.

use axum::{
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use maud::{Markup, html};

use crate::{
    auth::AuthError,
    http::{ConsoleState, require_admin, required_cookie},
    session_source::PolicyFacts,
    ui::{WorkspacePage, workspace},
};

pub(crate) async fn index(
    State(state): ConsoleState,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let _ = required_cookie(&state.origin, &headers)?;
    let admin = require_admin(&state, &headers).await?;
    let policy = state.sessions.policy().await?;
    Ok(workspace(&admin, WorkspacePage::SsoPolicy, &panel(&policy)).into_response())
}

fn panel(policy: &PolicyFacts) -> Markup {
    html! {
        section class="console-card console-card--wide" {
            h2 { "Acesso pela conta corporativa" }
            p { "Revisão ativa " (policy.revision) " · Configurada pelo operador da instalação." }
            dl class="console-facts" {
                (fact("Provedor", &policy.issuer))
                (fact("Cliente", &policy.client_id))
                @if let Some(org) = &policy.organization { (fact("Organização", org)) }
                @if let Some(claim) = &policy.admission_claim {
                    div { dt { "Quem pode entrar" } dd { code { (claim) } " contém " (policy.admission_values.join(" ou ")) } }
                } @else { (fact("Quem pode entrar", "Registro legado, com admissão pelo provedor.")) }
                @if let Some(claim) = &policy.role_claim {
                    (fact("Atributo de papel", claim))
                    @if !policy.admin_roles.is_empty() { (fact("Administrador", &policy.admin_roles.join(", "))) }
                    @if !policy.auditor_roles.is_empty() { (fact("Auditor", &policy.auditor_roles.join(", "))) }
                }
                (fact("Login comum", if policy.login_requires_mfa { "MFA comprovado pelo SSO" } else { "Sessão válida do SSO" }))
                @if policy.privileged_requires_mfa {
                    div { dt { "Acesso administrativo e de auditoria" } dd { "MFA com validade de até " (policy.max_age_seconds) " segundos" } }
                } @else {
                    (fact("Acesso administrativo e de auditoria", "Sessão SSO ativa com papel atribuído pelo provedor"))
                }
                @if policy.accepted_acr.is_empty() {
                    (fact("MFA para uso de certificados", "Sem classes de autenticação configuradas"))
                } @else {
                    (fact("Classes de autenticação aceitas para MFA", &policy.accepted_acr.join(", ")))
                }
            }
            p {
                "O arquivo de política fica no cofre. O operador o confere com "
                code { "sinete check-policy" } " e o ativa com " code { "sinete activate-policy" } "."
            }
        }
    }
}

fn fact(label: &str, value: &str) -> Markup {
    html! { div { dt { (label) } dd { (value) } } }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "test code; a failed fixture must fail its test"
)]
mod tests {
    use super::*;

    fn facts() -> PolicyFacts {
        PolicyFacts {
            revision: 4,
            issuer: "https://idp.example.test".to_owned(),
            client_id: "sinete".to_owned(),
            organization: Some("Example Org".to_owned()),
            admission_claim: Some("roles".to_owned()),
            admission_values: vec!["sinete-access".to_owned(), "sinete-guest".to_owned()],
            role_claim: Some("groups".to_owned()),
            admin_roles: vec!["sinete-admin".to_owned()],
            auditor_roles: vec!["sinete-audit".to_owned(), "sinete-read".to_owned()],
            login_requires_mfa: false,
            privileged_requires_mfa: true,
            accepted_acr: vec!["urn:example:mfa".to_owned()],
            max_age_seconds: 300,
        }
    }

    #[test]
    fn the_panel_shows_every_fact_and_points_at_the_operator_commands() {
        let html = panel(&facts()).into_string();
        for shown in [
            "Revisão ativa 4",
            "https://idp.example.test",
            "sinete",
            "Example Org",
            "<code>roles</code> contém sinete-access ou sinete-guest",
            "<dt>Atributo de papel</dt><dd>groups</dd>",
            "<dt>Administrador</dt><dd>sinete-admin</dd>",
            "<dt>Auditor</dt><dd>sinete-audit, sinete-read</dd>",
            "Sessão válida do SSO",
            "MFA com validade de até 300 segundos",
            "urn:example:mfa",
            "sinete check-policy",
            "sinete activate-policy",
        ] {
            assert!(html.contains(shown), "{shown}");
        }
    }

    #[test]
    fn the_panel_escapes_what_the_vault_sends() {
        let hostile = "<script>alert(1)</script>\"'&";
        let policy = PolicyFacts {
            issuer: hostile.to_owned(),
            client_id: hostile.to_owned(),
            organization: Some(hostile.to_owned()),
            admission_claim: Some(hostile.to_owned()),
            admission_values: vec![hostile.to_owned()],
            role_claim: Some(hostile.to_owned()),
            admin_roles: vec![hostile.to_owned()],
            auditor_roles: vec![hostile.to_owned()],
            accepted_acr: vec![hostile.to_owned()],
            ..facts()
        };
        let html = panel(&policy).into_string();
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    #[test]
    fn a_legacy_policy_without_an_admission_rule_or_roles_still_renders() {
        let policy = PolicyFacts {
            organization: None,
            admission_claim: None,
            admission_values: Vec::new(),
            role_claim: None,
            admin_roles: Vec::new(),
            auditor_roles: Vec::new(),
            privileged_requires_mfa: false,
            accepted_acr: Vec::new(),
            ..facts()
        };
        let html = panel(&policy).into_string();
        assert!(html.contains("Registro legado, com admissão pelo provedor."));
        assert!(html.contains("Sessão SSO ativa com papel atribuído pelo provedor"));
        assert!(html.contains("Sem classes de autenticação configuradas"));
        assert!(!html.contains("Atributo de papel"));
    }
}
