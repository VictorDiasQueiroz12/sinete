//! The `/devices` page: the signed-in browser's pairing and device management.
//!
//! The page is read-only here. Its forms post to the Vault (`POST /devices`),
//! which answers with a `303` back to this page and a notice; the pairing
//! endpoints the agent calls (`/agent/pair/start`, `/agent/pair/token`) are the
//! Vault's too. The devices listed come from the Vault's devices endpoint
//! (`docs/protocol/internal-devices-v1.md`).

use std::sync::Arc;

use axum::{
    Router,
    extract::{RawQuery, State},
    http::HeaderMap,
    routing::get,
};
use maud::{Markup, html};

use crate::{
    auth::AuthError,
    http::{Console, ConsoleState, read_session},
    store::Session,
    ui::{self, WorkspacePage},
};

/// The signed-in browser's pairing and device management page.
pub(crate) const PATH: &str = "/devices";

pub(crate) fn routes() -> Router<Arc<Console>> {
    Router::new().route(PATH, get(index))
}

const NOTICE_APPROVED: &str = "Pareamento autorizado. Volte ao agente para concluir.";
const NOTICE_REVOKED: &str = "Acesso do dispositivo revogado.";
const NOTICE_INVALID: &str = "Código inválido ou expirado.";

/// The notice the Vault's `303` after a form names
/// (`docs/protocol/internal-devices-v1.md`). Unknown keys are ignored. The
/// query carries nothing else: no code, no pairing.
fn page_notice(query: Option<&str>) -> Option<&'static str> {
    let mut notice = None;
    for (name, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match (&*name, &*value) {
            ("notice", "approved") => notice = Some(NOTICE_APPROVED),
            ("notice", "revoked") => notice = Some(NOTICE_REVOKED),
            ("notice", "invalid") => notice = Some(NOTICE_INVALID),
            _ => {}
        }
    }
    notice
}

async fn index(
    State(state): ConsoleState,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Markup, AuthError> {
    let session = read_session(&state, &headers)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    let proof = state
        .origin
        .cookie_hash(&headers)
        .ok_or(AuthError::Unauthorized)?;
    let list = state
        .sessions
        .devices(&proof)
        .await?
        .ok_or(AuthError::Unauthorized)?;
    let mut devices = list.devices;
    devices.extend(list.pending);
    devices.sort();
    devices.dedup();
    Ok(render(&session, &devices, page_notice(query.as_deref())))
}

fn render(session: &Session, devices: &[String], notice: Option<&str>) -> Markup {
    ui::workspace(
        session,
        WorkspacePage::Devices,
        &html! {
            @if let Some(notice) = notice {
                p role="status" { (notice) }
            }
            section class="console-card" {
                h2 { "Parear agente" }
                p { "Digite o código que aparece no agente do seu computador." }
                form method="post" action=(PATH) {
                    input type="hidden" name="action" value="review";
                    input type="hidden" name="session_id" value=(session.id);
                    label for="pair-code" { "Código de pareamento" }
                    input id="pair-code" name="code" placeholder="XXXXX-XXXXX"
                        required maxlength="11" autocomplete="off" spellcheck="false";
                    button type="submit" class="primary-action" { "Ver dispositivo" }
                }
            }
            section class="console-card" {
                h2 { "Dispositivos autorizados" }
                @if devices.is_empty() {
                    p { "Nenhum agente autorizado nesta conta." }
                } @else {
                    ul {
                        @for device in devices {
                            li {
                                code { (device) }
                                form method="post" action=(PATH) {
                                    input type="hidden" name="action" value="revoke";
                                    input type="hidden" name="session_id" value=(session.id);
                                    input type="hidden" name="device_id" value=(device);
                                    button type="submit" class="secondary-action" { "Revogar acesso" }
                                }
                            }
                        }
                    }
                }
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    #[test]
    fn the_page_query_carries_a_notice_and_never_a_code() {
        assert_eq!(page_notice(Some("notice=approved")), Some(NOTICE_APPROVED));
        assert_eq!(page_notice(Some("notice=revoked")), Some(NOTICE_REVOKED));
        assert_eq!(page_notice(Some("notice=invalid")), Some(NOTICE_INVALID));
        assert_eq!(page_notice(Some("notice=other")), None);
        assert_eq!(page_notice(Some("review=ABCDE-FGHJK")), None);
        assert_eq!(page_notice(None), None);
        // Without a pairing to review, the page has no confirmation form, so a
        // link cannot carry one.
        let session = Session {
            issuer: String::new(),
            id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            organization_id: Uuid::now_v7(),
            is_admin: false,
            is_auditor: false,
            oidc_registration: None,
            oidc_admin_issued_at: None,
            oidc_auditor_issued_at: None,
            expires_at: 0,
            oidc_privileged_until: None,
            display_name: String::new(),
            organization_name: String::new(),
        };
        let page = render(&session, &[], page_notice(Some("review=ABCDE-FGHJK")));
        let page = page.into_string();
        assert!(!page.contains("Confirmar dispositivo"));
        assert!(!page.contains("value=\"approve\""));
        assert!(!page.contains("ABCDE-FGHJK"));
    }
}
