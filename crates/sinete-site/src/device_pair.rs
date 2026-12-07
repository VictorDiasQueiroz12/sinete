//! The `/devices` page: the signed-in browser's pairing and device management.
//!
//! The page is read-only here. Its forms post to the Vault (`POST /devices`),
//! which answers with a `303` back to this page and a notice; the pairing
//! endpoints the agent calls (`/agent/pair/start`, `/agent/pair/token`) are the
//! Vault's too. The devices listed come from the Vault's devices endpoint
//! (`docs/protocol/internal-devices.md`).
//!
//! An administrator also sees the organization's computers: the ones waiting
//! for release, each with a "Liberar" button, and the released ones, each with
//! "Revogar". The Vault fills those lists only for an administrator and refuses
//! the forms of anyone else; the page also draws them only when the Vault says
//! the session is an administrator's. No script: every button is a form.

use std::sync::Arc;

use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::routing::get;
use maud::{Markup, html};

use crate::auth::AuthError;
use crate::http::{self, Console, ConsoleState};
use crate::session_source::OrgDevice;
use crate::store::Session;
use crate::ui;
use crate::ui::WorkspacePage;

/// The signed-in browser's pairing and device management page.
pub(crate) const PATH: &str = "/devices";

pub(crate) fn routes() -> Router<Arc<Console>> {
    Router::new().route(PATH, get(index))
}

const NOTICE_APPROVED: &str = "Pareamento autorizado. Volte ao agente para concluir.";
const NOTICE_REVOKED: &str = "Acesso do dispositivo revogado.";
const NOTICE_REVOKED_OWN: &str =
    "Seu acesso a este computador foi encerrado. Só um administrador o revoga para todos.";
const NOTICE_RELEASED: &str = "Computador liberado. Ele já pode abrir o portal.";
const NOTICE_INVALID: &str = "Código inválido ou expirado.";

/// The notice the Vault's `303` after a form names
/// (`docs/protocol/internal-devices.md`). Unknown keys are ignored. The
/// query carries nothing else: no code, no pairing.
fn page_notice(query: Option<&str>) -> Option<&'static str> {
    let mut notice = None;
    for (name, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match (&*name, &*value) {
            ("notice", "approved") => notice = Some(NOTICE_APPROVED),
            ("notice", "revoked") => notice = Some(NOTICE_REVOKED),
            ("notice", "revoked_own") => notice = Some(NOTICE_REVOKED_OWN),
            ("notice", "released") => notice = Some(NOTICE_RELEASED),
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
    let session = http::read_session(&state, &headers)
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
    // The lists are the administrator's. The Vault leaves them empty for anyone
    // else; this keeps them out of the page even if it ever did not.
    let (waiting, released): (&[OrgDevice], &[OrgDevice]) = if list.administrator {
        (list.waiting.as_slice(), list.released.as_slice())
    } else {
        (&[], &[])
    };
    Ok(render(
        &session,
        &devices,
        list.administrator,
        waiting,
        released,
        page_notice(query.as_deref()),
    ))
}

/// Writes Unix seconds as `YYYY-MM-DD HH:MM` in UTC (proleptic Gregorian,
/// days-from-civil inverse by Howard Hinnant). Out-of-range input answers "-".
fn utc_text(seconds: i64) -> String {
    const LIMIT: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z
    if !(0..=LIMIT).contains(&seconds) {
        return "-".to_owned();
    }
    let days = seconds.div_euclid(86_400) + 719_468;
    let rest = seconds.rem_euclid(86_400);
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}",
        rest / 3_600,
        rest % 3_600 / 60
    )
}

/// One table of the administrator's computers. `action` is the form's action
/// (`release` or `revoke`), `button` its label and `time_label` the heading of
/// the time column.
fn organization_table(
    session: &Session,
    caption: &str,
    time_label: &str,
    action: &str,
    button: &str,
    rows: &[OrgDevice],
) -> Markup {
    html! {
        table class="console-table" role="table" aria-label=(caption) {
            thead role="rowgroup" {
                tr role="row" {
                    th role="columnheader" scope="col" { "Computador" }
                    th role="columnheader" scope="col" { "Sistema" }
                    th role="columnheader" scope="col" { "Endereço (visto pelo servidor)" }
                    th role="columnheader" scope="col" { (time_label) }
                    th role="columnheader" scope="col" { "Confirmado por" }
                    th role="columnheader" scope="col" { "Ação" }
                }
            }
            tbody role="rowgroup" {
                @for device in rows {
                    tr role="row" {
                        th role="rowheader" scope="row" {
                            (device.name)
                            " "
                            code { (device.device_id) }
                        }
                        td role="cell" { (device.os) }
                        td role="cell" { (device.remote_addr.as_deref().unwrap_or("-")) }
                        td role="cell" { (utc_text(device.at)) " UTC" }
                        td role="cell" { (device.confirmed_by) }
                        td role="cell" {
                            form method="post" action=(PATH) {
                                input type="hidden" name="action" value=(action);
                                input type="hidden" name="session_id" value=(session.id);
                                input type="hidden" name="device_id" value=(device.device_id);
                                button type="submit" class="table-action"
                                    aria-label=(format!("{button} {}", device.name)) { (button) }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn render(
    session: &Session,
    devices: &[String],
    administrator: bool,
    waiting: &[OrgDevice],
    released: &[OrgDevice],
    notice: Option<&str>,
) -> Markup {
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
            @if administrator {
                section class="console-card console-card--wide" aria-label="Computadores aguardando liberação" {
                    h2 { "Aguardando liberação" }
                    @if waiting.is_empty() {
                        p { "Nenhum computador aguardando liberação." }
                    } @else {
                        p {
                            "Estes computadores foram pareados com um código e ainda não abrem portais. "
                            "Libere só os que você reconhece."
                        }
                        (organization_table(session, "Computadores aguardando liberação",
                            "Pareado em", "release", "Liberar", waiting))
                    }
                }
                section class="console-card console-card--wide" aria-label="Computadores liberados" {
                    h2 { "Computadores liberados" }
                    @if released.is_empty() {
                        p { "Nenhum computador liberado." }
                    } @else {
                        (organization_table(session, "Computadores liberados",
                            "Liberado em", "revoke", "Revogar", released))
                    }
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
        assert_eq!(
            page_notice(Some("notice=revoked_own")),
            Some(NOTICE_REVOKED_OWN)
        );
        assert_eq!(page_notice(Some("notice=released")), Some(NOTICE_RELEASED));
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
            expires_at: 0,
            oidc_privileged_until: None,
            display_name: String::new(),
            organization_name: String::new(),
        };
        let page = render(
            &session,
            &[],
            false,
            &[],
            &[],
            page_notice(Some("review=ABCDE-FGHJK")),
        );
        let page = page.into_string();
        assert!(!page.contains("Confirmar dispositivo"));
        assert!(!page.contains("value=\"approve\""));
        assert!(!page.contains("ABCDE-FGHJK"));
    }
    fn session(is_admin: bool) -> Session {
        Session {
            issuer: String::new(),
            id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            organization_id: Uuid::now_v7(),
            is_admin,
            is_auditor: false,
            oidc_registration: None,
            expires_at: 0,
            oidc_privileged_until: None,
            display_name: String::new(),
            organization_name: String::new(),
        }
    }

    fn computer(id: &str, name: &str) -> OrgDevice {
        OrgDevice {
            device_id: id.to_owned(),
            name: name.to_owned(),
            os: "Windows 11".to_owned(),
            remote_addr: Some("203.0.113.9".to_owned()),
            at: 1_796_601_600,
            confirmed_by: "Maria".to_owned(),
        }
    }

    #[test]
    fn utc_text_is_the_calendar_date_in_utc() {
        assert_eq!(utc_text(0), "1970-01-01 00:00");
        assert_eq!(utc_text(1_796_601_600), "2026-12-07 00:00");
        assert_eq!(utc_text(951_825_599), "2000-02-29 11:59");
        assert_eq!(utc_text(-1), "-");
        assert_eq!(utc_text(i64::MAX), "-");
    }

    #[test]
    fn administrator_sees_the_waiting_and_released_lists_with_their_buttons() {
        let session = session(true);
        let waiting = [computer("waitingid", "MARIA-PC")];
        let released = [computer("releasedid", "JOAO-PC")];
        let page = render(&session, &[], true, &waiting, &released, None).into_string();
        assert!(page.contains("Aguardando liberação"));
        assert!(page.contains("MARIA-PC"));
        assert!(page.contains("Windows 11"));
        assert!(page.contains("203.0.113.9"));
        assert!(page.contains("2026-12-07 00:00 UTC"));
        assert!(page.contains("Maria"));
        assert!(page.contains("name=\"action\" value=\"release\""));
        assert!(page.contains("value=\"waitingid\""));
        assert!(page.contains("name=\"action\" value=\"revoke\""));
        assert!(page.contains("value=\"releasedid\""));
        assert!(page.contains(&format!("value=\"{}\"", session.id)));
        // No inline script: the layout loads the console script from `/assets/` only.
        assert!(!page.contains("<script>"));
    }

    #[test]
    fn release_list_shows_only_unreleased_devices() {
        let session = session(true);
        let waiting = [computer("waitingid", "MARIA-PC")];
        let released = [computer("releasedid", "JOAO-PC")];
        let page = render(&session, &[], true, &waiting, &released, None).into_string();
        // The release form exists for the waiting computer only.
        assert_eq!(page.matches("value=\"release\"").count(), 1);
        let release_form = page.split("value=\"release\"").nth(1).unwrap_or_default();
        let release_form = release_form.split("</form>").next().unwrap_or_default();
        assert!(release_form.contains("waitingid"));
        assert!(!release_form.contains("releasedid"));
        // Nothing waits: no release form, and the page says so.
        let page = render(&session, &[], true, &[], &released, None).into_string();
        assert!(!page.contains("value=\"release\""));
        assert!(page.contains("Nenhum computador aguardando liberação."));
    }

    #[test]
    fn a_non_administrator_page_has_no_release_or_organization_controls() {
        let session = session(false);
        // Even handed lists, the page the handler builds for a non-administrator
        // passes empty ones; the markup also keys on the flag alone.
        let page = render(&session, &["PC-1".to_owned()], false, &[], &[], None).into_string();
        assert!(!page.contains("value=\"release\""));
        assert!(!page.contains("Aguardando liberação"));
        assert!(!page.contains("Computadores liberados"));
        assert!(!page.contains("Liberar"));
        // Their own computer keeps its own revoke, which the Vault limits to
        // their own sessions.
        assert!(page.contains("value=\"PC-1\""));
    }

    #[test]
    fn the_computer_names_are_escaped() {
        let session = session(true);
        let hostile = [computer("id1", "<img src=x onerror=alert(1)>\"")];
        let page = render(&session, &[], true, &hostile, &[], None).into_string();
        assert!(!page.contains("<img"));
        assert!(page.contains("&lt;img src=x onerror=alert(1)&gt;&quot;"));
    }

    #[test]
    fn no_pairing_in_any_link() {
        let session = session(true);
        let waiting = [computer("waitingid", "MARIA-PC")];
        let page = render(&session, &[], true, &waiting, &[], None).into_string();
        // Every action is a POST form; the page links nowhere with a query, so
        // no code or pairing id can travel in an address.
        assert!(!page.contains("href=\"/devices?"));
        assert!(!page.contains("pair_id"));
        assert!(!page.contains("pair="));
        assert!(!page.contains("code="));
        assert_eq!(page.matches("<form method=\"post\"").count(), 2);
    }
}
