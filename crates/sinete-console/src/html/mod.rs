//! Server-rendered pages (Maud).
//!
//! Everything is escaped by default. Raw HTML exists only in [`trusted`].
//! No inline `<script>`, `<style>`, `style=` or `on*=` attributes: the CSP
//! would block them, and tests check that none is emitted.

pub(crate) mod trusted;

use maud::{Markup, html};
use time::format_description::well_known::Rfc3339;

use crate::assets;
use crate::history::{HistoryAction, HistoryEntry, HistoryFilter};
use crate::session::CsrfToken;

/// htmx configuration, read from `<meta name="htmx-config">`.
///
/// - `allowEval: false`: no `eval`/`Function` (`hx-on`, `js:` values, trigger
///   filters), so the CSP needs no `'unsafe-eval'`.
/// - `allowScriptTags: false`: swapped content never runs scripts.
/// - `includeIndicatorStyles: false`: htmx injects no `<style>` element.
/// - `historyCacheSize: 0`: no page snapshots (audit data) in
///   `localStorage`; history navigation re-fetches.
/// - `historyRestoreAsHxRequest: false`: a history miss loads the full page.
/// - `selfRequestsOnly: true`: requests only to our own origin.
pub const HTMX_CONFIG: &str = r#"{"allowEval":false,"allowScriptTags":false,"includeIndicatorStyles":false,"historyCacheSize":0,"refreshOnHistoryMiss":true,"historyRestoreAsHxRequest":false,"selfRequestsOnly":true}"#;

/// Name of the form field carrying the CSRF token in plain HTML forms.
pub const CSRF_FIELD: &str = "_csrf";

/// Section highlighted in the navigation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Nav {
    None,
    Dashboard,
    History,
}

/// What the layout needs to know about the request.
pub(crate) struct Page<'a> {
    pub(crate) title: &'a str,
    pub(crate) csrf: Option<&'a CsrfToken>,
    pub(crate) user: Option<&'a str>,
    pub(crate) nav: Nav,
}

fn csrf_input(csrf: &CsrfToken) -> Markup {
    html! { input type="hidden" name=(CSRF_FIELD) value=(csrf.expose()); }
}

/// The base layout: header with navigation, main, footer.
pub(crate) fn layout(page: &Page<'_>, content: &Markup) -> Markup {
    let hx_headers = page
        .csrf
        .map(|t| serde_json::json!({ "X-CSRF-Token": t.expose() }).to_string());
    let current = |nav: Nav| (page.nav == nav).then_some("page");
    html! {
        (trusted::DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="color-scheme" content="light dark";
                meta name="referrer" content="no-referrer";
                meta name="htmx-config" content=(HTMX_CONFIG);
                title { (page.title) " · Sinete" }
                link rel="stylesheet" href=(assets::stylesheet().path());
                script src=(assets::htmx().path()) defer {}
            }
            body hx-headers=[hx_headers] {
                a.skip href="#main" { "Skip to content" }
                header.site {
                    nav aria-label="Main" {
                        a.brand href="/" { "Sinete" }
                        @if let Some(user) = page.user {
                            ul {
                                li { a href="/" aria-current=[current(Nav::Dashboard)] { "Dashboard" } }
                                li { a href="/history" aria-current=[current(Nav::History)] { "History" } }
                            }
                            span.muted { (user) }
                            @if let Some(csrf) = page.csrf {
                                form method="post" action="/logout" {
                                    (csrf_input(csrf))
                                    button.link type="submit" { "Sign out" }
                                }
                            }
                        }
                    }
                }
                main #main { (content) }
                footer.site {
                    p { "Sinete " (env!("CARGO_PKG_VERSION")) " · AGPL-3.0-only" }
                }
            }
        }
    }
}

/// Login page: e-mail and password, plus a passkey button (not yet wired).
pub(crate) fn login(csrf: &CsrfToken, email: &str, error: Option<&str>) -> Markup {
    let content = html! {
        section.card.auth aria-labelledby="login-title" {
            h1 #login-title { "Sign in" }
            @if let Some(error) = error {
                p.alert role="alert" { (error) }
            }
            form method="post" action="/login" {
                (csrf_input(csrf))
                label for="email" { "E-mail" }
                input #email type="email" name="email" value=(email)
                    autocomplete="username" required maxlength="254";
                label for="password" { "Password" }
                input #password type="password" name="password"
                    autocomplete="current-password" required maxlength="1024";
                button.primary type="submit" { "Continue" }
            }
            p.divider { "or" }
            button.passkey #passkey type="button" disabled aria-describedby="passkey-note" {
                "Sign in with a passkey"
            }
            p.muted #passkey-note { "Passkey sign-in is coming soon." }
        }
    };
    layout(
        &Page {
            title: "Sign in",
            csrf: Some(csrf),
            user: None,
            nav: Nav::None,
        },
        &content,
    )
}

/// Second-factor page shown after the password was accepted.
pub(crate) fn second_factor(csrf: &CsrfToken, error: Option<&str>) -> Markup {
    let content = html! {
        section.card.auth aria-labelledby="mfa-title" {
            h1 #mfa-title { "Second factor" }
            p.muted { "Enter the code from your authenticator app." }
            @if let Some(error) = error {
                p.alert role="alert" { (error) }
            }
            form method="post" action="/login/second-factor" {
                (csrf_input(csrf))
                label for="code" { "Code" }
                input #code type="text" name="code" inputmode="numeric"
                    autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required;
                button.primary type="submit" { "Verify" }
            }
            form method="post" action="/logout" {
                (csrf_input(csrf))
                button.link type="submit" { "Cancel" }
            }
        }
    };
    layout(
        &Page {
            title: "Second factor",
            csrf: Some(csrf),
            user: None,
            nav: Nav::None,
        },
        &content,
    )
}

/// Dashboard shell.
pub(crate) fn dashboard(csrf: &CsrfToken, user: &str) -> Markup {
    let content = html! {
        h1 { "Dashboard" }
        div.grid {
            section.card {
                h2.muted { "Certificates" }
                p.stat { "—" }
            }
            section.card {
                h2.muted { "Pending approvals" }
                p.stat { "—" }
            }
            section.card {
                h2.muted { "Recent activity" }
                p { a href="/history" { "Open the history" } }
            }
        }
    };
    layout(
        &Page {
            title: "Dashboard",
            csrf: Some(csrf),
            user: Some(user),
            nav: Nav::Dashboard,
        },
        &content,
    )
}

/// Only the `<tr>` rows of the history table: the HTMX partial.
pub(crate) fn history_rows(entries: &[HistoryEntry]) -> Markup {
    html! {
        @for e in entries {
            tr {
                td.time { (e.at.format(&Rfc3339).unwrap_or_default()) }
                td { (e.actor) }
                td { (e.action.label()) }
                td { (e.certificate) }
                td { (e.detail) }
            }
        }
        @if entries.is_empty() {
            tr { td colspan="5" { "No matching events." } }
        }
    }
}

/// Full history page. The filter form works without JavaScript (plain GET);
/// with htmx it swaps only `#history-rows` and pushes the URL.
pub(crate) fn history(
    csrf: &CsrfToken,
    user: &str,
    filter: &HistoryFilter,
    entries: &[HistoryEntry],
) -> Markup {
    let content = html! {
        h1 { "History" }
        form.filters role="search" method="get" action="/history"
            hx-get="/history" hx-target="#history-rows" hx-swap="innerHTML"
            hx-push-url="true"
            hx-trigger="input changed delay:300ms from:#q, change from:#action, submit" {
            div {
                label for="q" { "Search" }
                input #q type="search" name="q" value=(filter.text) maxlength="200"
                    placeholder="User, certificate or detail";
            }
            div {
                label for="action" { "Action" }
                select #action name="action" {
                    option value="" selected[filter.action.is_none()] { "All" }
                    @for a in HistoryAction::ALL {
                        option value=(a.slug()) selected[filter.action == Some(a)] { (a.label()) }
                    }
                }
            }
            button type="submit" { "Filter" }
        }
        div.table-wrap {
            table {
                thead {
                    tr {
                        th scope="col" { "When" }
                        th scope="col" { "Who" }
                        th scope="col" { "Action" }
                        th scope="col" { "Certificate" }
                        th scope="col" { "Detail" }
                    }
                }
                tbody #history-rows aria-live="polite" { (history_rows(entries)) }
            }
        }
    };
    layout(
        &Page {
            title: "History",
            csrf: Some(csrf),
            user: Some(user),
            nav: Nav::History,
        },
        &content,
    )
}

/// Generic error page; `message` must not reveal why a check failed.
pub(crate) fn error(title: &str, message: &str) -> Markup {
    let content = html! {
        section.card.auth {
            h1 { (title) }
            p { (message) }
            p { a href="/" { "Back to the console" } }
        }
    };
    layout(
        &Page {
            title,
            csrf: None,
            user: None,
            nav: Nav::None,
        },
        &content,
    )
}
