//! Read-only view of the SSO registration serving this installation.
//!
//! The policy file belongs to the Vault, which reads it and talks to the
//! identity provider; the console holds no copy of it and shows only the active
//! revision the database records.

use axum::{
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use maud::{Markup, html};

use crate::{
    auth::AuthError,
    http::{ConsoleState, require_admin, required_cookie},
    ui::{WorkspacePage, workspace},
};

pub(crate) async fn index(
    State(state): ConsoleState,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let _ = required_cookie(&state.origin, &headers)?;
    let admin = require_admin(&state, &headers).await?;
    let revision: i64 =
        sqlx::query_scalar("SELECT revision FROM custody.sso_policy WHERE singleton")
            .fetch_one(&state.pool)
            .await?;
    Ok(workspace(&admin, WorkspacePage::SsoPolicy, &panel(revision)).into_response())
}

fn panel(revision: i64) -> Markup {
    html! {
        section class="console-card console-card--wide" {
            h2 { "Acesso pela conta corporativa" }
            p { "Revisão ativa " (revision) " · Configurada pelo operador da instalação." }
            p {
                "O provedor, as regras de admissão e os papéis ficam no arquivo de política do cofre. "
                "O operador confere o arquivo com " code { "sinete check-policy" }
                " e o ativa com " code { "sinete activate-policy" } "."
            }
        }
    }
}
