//! Read-only view of the OIDC registration serving this installation.

use axum::{
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use maud::{Markup, html};

use crate::{
    auth::{AuthError, CookieKind},
    http::{ConsoleState, require_admin, required_cookie},
    oidc::PolicySummary,
    ui::{WorkspacePage, workspace},
};

pub(crate) async fn index(
    State(state): ConsoleState,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let _ = required_cookie(&state.origin, &headers, CookieKind::Session)?;
    let client = state.oidc.as_ref().ok_or(AuthError::Forbidden)?;
    let mut tx = state.pool.begin().await?;
    let admin = require_admin(&state, &headers, &mut tx).await?;
    let revision: i64 =
        sqlx::query_scalar("SELECT revision FROM custody.sso_policy WHERE singleton")
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(workspace(
        &admin,
        WorkspacePage::SsoPolicy,
        &panel(revision, &client.policy_summary()),
    )
    .into_response())
}

fn panel(revision: i64, policy: &PolicySummary<'_>) -> Markup {
    html! {
        section class="console-card console-card--wide" {
            h2 { "Acesso pela conta corporativa" }
            p { "Revisão ativa " (revision) " · Configurada pelo operador da instalação." }
            dl class="console-facts" {
                (fact("Provedor", policy.issuer))
                (fact("Cliente", policy.client_id))
                @if let Some(org) = policy.organization { (fact("Organização", org)) }
                @if let Some(claim) = policy.admission_claim {
                    div { dt { "Quem pode entrar" } dd { code { (claim) } " contém " (policy.admission_values.join(" ou ")) } }
                } @else { (fact("Quem pode entrar", "Registro legado, com admissão pelo provedor.")) }
                @if let Some(claim) = policy.role_claim {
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
        }
    }
}

fn fact(label: &str, value: &str) -> Markup {
    html! { div { dt { (label) } dd { (value) } } }
}
