//! Server-rendered pages (Maud).
//!
//! Everything is escaped by default. Raw HTML exists only in [`trusted`].
//! No inline `<script>`, `<style>`, `style=` or `on*=` attributes: the CSP
//! would block them, and tests check that none is emitted. All styling is
//! in `assets/console.css`; values that depend on data (bar heights,
//! timeline positions) are SVG geometry attributes, not styles.
//!
//! Copy comes from [`crate::text`].

pub(crate) mod account;
pub(crate) mod actions;
pub(crate) mod approvals;
pub(crate) mod auth;
pub(crate) mod certificates;
pub(crate) mod downloads;
pub(crate) mod history;
pub(crate) mod icons;
pub(crate) mod overview;
pub(crate) mod replay;
pub(crate) mod rules;
pub(crate) mod trusted;

use maud::{Markup, html};

use crate::assets;
use crate::history::Outcome;
use crate::overview::Shell;
use crate::session::CsrfToken;
use crate::text;

pub(crate) use auth::login;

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
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Nav {
    Overview,
    History,
    Sessions,
    Certificates,
    Rules,
    Approvals,
    Downloads,
    Account,
}

/// The signed-in user and what the sidebar shows on every console page.
pub(crate) struct Chrome<'a> {
    pub(crate) csrf: &'a CsrfToken,
    pub(crate) user_name: &'a str,
    pub(crate) user_email: &'a str,
    pub(crate) shell: &'a Shell,
    pub(crate) pending_approvals: usize,
}

pub(crate) fn csrf_input(csrf: &CsrfToken) -> Markup {
    html! { input type="hidden" name=(CSRF_FIELD) value=(csrf.expose()); }
}

fn head(title: &str, referrer: &str) -> Markup {
    html! {
        head {
            meta charset="utf-8";
            meta name="viewport" content="width=device-width, initial-scale=1";
            meta name="color-scheme" content="light";
            meta name="referrer" content=(referrer);
            meta name="htmx-config" content=(HTMX_CONFIG);
            title { (title) (text::TITLE_SUFFIX) }
            link rel="icon" type="image/svg+xml" href=(assets::favicon().path());
            link rel="preload" href=(assets::geist().path()) as="font" type="font/woff2" crossorigin="anonymous";
            link rel="stylesheet" href=(assets::stylesheet().path());
            script src=(assets::htmx().path()) defer {}
            script src=(assets::passkey_script().path()) defer {}
        }
    }
}

fn hx_headers(csrf: Option<&CsrfToken>) -> Option<String> {
    csrf.map(|t| serde_json::json!({ "X-CSRF-Token": t.expose() }).to_string())
}

/// Sign-in and error pages contain only navigation, including OIDC errors
/// that may have a callback query in the browser's address bar.
pub(crate) fn bare(title: &str, content: &Markup) -> Markup {
    html! {
        (trusted::DOCTYPE)
        html lang=(text::LANG) {
            (head(title, "no-referrer"))
            body.auth {
                a.skip href="#main" { (text::SKIP_TO_CONTENT) }
                main #main { (content) }
            }
        }
    }
}

/// Console pages: ink sidebar with navigation, then the content.
pub(crate) fn console(
    title: &str,
    chrome: &Chrome<'_>,
    nav: Option<Nav>,
    content: &Markup,
) -> Markup {
    html! {
        (trusted::DOCTYPE)
        html lang=(text::LANG) {
            (head(title, "same-origin"))
            body hx-headers=[hx_headers(Some(chrome.csrf))] class="app" {
                a.skip href="#main" { (text::SKIP_TO_CONTENT) }
                div.shell {
                    (sidebar(chrome, nav))
                    main #main .main { (content) }
                }
            }
        }
    }
}

fn sidebar(chrome: &Chrome<'_>, nav: Option<Nav>) -> Markup {
    let current = |item: Nav| (nav == Some(item)).then_some("page");
    let link = |item: Nav, href: &str, label: &str, icon: Markup, badge: usize| {
        html! {
            li {
                a.nav-link href=(href) aria-current=[current(item)] {
                    (icon)
                    span.nav-label { (label) }
                    @if badge > 0 {
                        span.nav-badge {
                            span aria-hidden="true" { (badge) }
                            span.sr-only { (text::pending_badge(badge)) }
                        }
                    }
                }
            }
        }
    };
    let soon = |label: &str, icon: Markup| {
        html! {
            li {
                span.nav-link.is-soon aria-disabled="true" {
                    (icon)
                    span.nav-label { (label) }
                    span.nav-soon { (text::NAV_SOON) }
                }
            }
        }
    };
    html! {
        aside.sidebar {
            a.brand href="/" {
                (icons::mark(true, 28))
                span.wordmark { "sinete" }
                span.sr-only { " · " (text::NAV_OVERVIEW) }
            }
            @if let Some(org) = &chrome.shell.organization {
                div.org {
                    span.org-label { (text::ORGANIZATION) }
                    span.org-name { (org) }
                }
            }
            nav.nav aria-label=(text::NAV_LABEL) {
                ul {
                    (link(Nav::Overview, "/", text::NAV_OVERVIEW, icons::overview(18), 0))
                    (link(Nav::History, "/history", text::NAV_HISTORY, icons::history(18), 0))
                    (link(Nav::Sessions, "/sessions", text::NAV_SESSIONS, icons::sessions(18), 0))
                    (link(Nav::Certificates, "/certificates", text::NAV_CERTIFICATES, icons::certificates(18), 0))
                    (link(Nav::Rules, "/rules", text::NAV_RULES, icons::rules(18), 0))
                    (link(Nav::Approvals, "/approvals", text::NAV_APPROVALS, icons::approvals(18), chrome.pending_approvals))
                    (link(Nav::Downloads, "/downloads", text::NAV_DOWNLOADS, icons::download(18), 0))
                    (soon(text::NAV_PEOPLE, icons::people(18)))
                    (soon(text::NAV_SETTINGS, icons::settings(18)))
                }
            }
            div.sidebar-foot {
                @if let Some(ledger) = &chrome.shell.ledger {
                    div.ledger {
                        span.ledger-title {
                            span.dot.dot-ok[ledger.intact].dot-bad[!ledger.intact] aria-hidden="true" {}
                            (if ledger.intact { text::LEDGER_INTACT } else { text::LEDGER_BROKEN })
                        }
                        span.ledger-line { (text::ledger_line(ledger.seq, &text::hm(ledger.checkpoint))) }
                    }
                }
                div.me {
                    (avatar(chrome.user_name, ""))
                    a.me-text href="/account" title=(text::NAV_ACCOUNT) {
                        span.me-name { (chrome.user_name) }
                        span.me-sub { (chrome.user_email) }
                    }
                    form.me-out method="post" action="/logout" {
                        (csrf_input(chrome.csrf))
                        button.icon-btn type="submit" aria-label=(text::SIGN_OUT) title=(text::SIGN_OUT) {
                            (icons::sign_out(18))
                        }
                    }
                }
                p.version { (text::PRODUCT) " " (env!("CARGO_PKG_VERSION")) " · " (text::LICENSE) }
            }
        }
    }
}

/// Status colours of pills.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tone {
    Ok,
    Bad,
    Warn,
    Neutral,
}

impl Tone {
    fn class(self) -> &'static str {
        match self {
            Self::Ok => "pill pill-ok",
            Self::Bad => "pill pill-bad",
            Self::Warn => "pill pill-warn",
            Self::Neutral => "pill pill-neutral",
        }
    }
}

pub(crate) fn pill(tone: Tone, label: &str) -> Markup {
    html! { span class=(tone.class()) { (label) } }
}

pub(crate) fn outcome_pill(outcome: Outcome) -> Markup {
    match outcome {
        Outcome::Allowed => pill(Tone::Ok, text::OUTCOME_ALLOWED),
        Outcome::Blocked(reason) => pill(Tone::Bad, reason.label()),
        Outcome::Audit => pill(Tone::Neutral, text::OUTCOME_AUDIT),
    }
}

/// Up to two initials, upper case.
pub(crate) fn initials(name: &str) -> String {
    let words: Vec<&str> = name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let first = |w: &str| {
        w.chars()
            .next()
            .map(|c| c.to_uppercase().collect::<String>())
    };
    match words.as_slice() {
        [] => "?".to_owned(),
        [one] => one.chars().take(2).collect::<String>().to_uppercase(),
        [a, .., b] => format!(
            "{}{}",
            first(a).unwrap_or_default(),
            first(b).unwrap_or_default()
        ),
    }
}

/// A round avatar with initials; its colour is derived from the name. The
/// name itself is always shown next to it, so it is hidden from screen
/// readers.
pub(crate) fn avatar(name: &str, size_class: &str) -> Markup {
    // FNV-1a, so a person keeps the same colour everywhere.
    let mut hash: u32 = 0x811c_9dc5;
    for b in name.bytes() {
        hash = (hash ^ u32::from(b)).wrapping_mul(0x0100_0193);
    }
    let tone = hash % 6 + 1;
    let class = format!("av av-{tone} {size_class}");
    html! { span class=(class.trim_end()) aria-hidden="true" { (initials(name)) } }
}

/// Free text where `` `code` `` spans are shown in the monospace font.
pub(crate) fn rich(s: &str) -> Markup {
    html! {
        @for (i, part) in s.split('`').enumerate() {
            @if i % 2 == 1 { code.inline { (part) } } @else { (part) }
        }
    }
}

/// Page header: title, optional lead and actions.
pub(crate) fn page_head(title: &str, lead: Option<&str>, actions: &Markup) -> Markup {
    html! {
        header.page-head {
            div.page-head-text {
                h1.page-title { (title) }
                @if let Some(lead) = lead { p.lead { (lead) } }
            }
            div.actions { (actions) }
        }
    }
}

/// A button that posts a CSRF-protected form (for actions that change
/// state).
pub(crate) fn post_button(csrf: &CsrfToken, action: &str, class: &str, content: &Markup) -> Markup {
    html! {
        form.inline-form method="post" action=(action) {
            (csrf_input(csrf))
            button type="submit" class=(class) { (content) }
        }
    }
}

/// Generic error page; `message` must not reveal why a check failed.
pub(crate) fn error(title: &str, message: &str) -> Markup {
    let content = html! {
        div.center {
            a.center-brand href="/" { (icons::mark(false, 28)) span.wordmark { "sinete" } }
            section.card.card-pad.notice-card {
                h1.card-title { (title) }
                p.muted { (message) }
                p { a href="/" { (text::BACK_TO_CONSOLE) } }
            }
        }
    };
    bare(title, &content)
}

/// A page that moves the browser on to `next` (one of our own paths) with a
/// `<meta http-equiv="refresh">`, plus a link. Used after the OIDC callback:
/// the following request then starts on our origin, so the browser sends the
/// new `SameSite=Strict` session cookie, which a redirect from the
/// provider's cross-site navigation would not.
pub(crate) fn continue_to(next: &'static str) -> Markup {
    let content = html! {
        div.center {
            div.center-brand { (icons::mark(false, 28)) span.wordmark { "sinete" } }
            section.card.card-pad.notice-card {
                h1.card-title { (text::SSO_CONTINUE_TITLE) }
                p { a.btn.btn-primary href=(next) { (text::CONTINUE) } }
            }
        }
    };
    html! {
        (trusted::DOCTYPE)
        html lang=(text::LANG) {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="referrer" content="no-referrer";
                meta http-equiv="refresh" content=(format!("0;url={next}"));
                title { (text::SSO_CONTINUE_TITLE) (text::TITLE_SUFFIX) }
                link rel="stylesheet" href=(assets::stylesheet().path());
            }
            body class="auth" {
                main #main { (content) }
            }
        }
    }
}

/// The answer to a form whose action does not exist yet (501).
pub(crate) fn not_implemented(chrome: &Chrome<'_>, nav: Nav, back: &str) -> Markup {
    let content = html! {
        (page_head(text::NOT_IMPLEMENTED_TITLE, None, &html! {}))
        div.alert.alert-warn role="alert" {
            (icons::clock(18))
            span { (text::NOT_IMPLEMENTED_TEXT) }
        }
        p { a.btn.btn-ghost href=(back) { (text::BACK) } }
    };
    console(text::NOT_IMPLEMENTED_TITLE, chrome, Some(nav), &content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initials_from_names() {
        assert_eq!(initials("Maria Souza"), "MS");
        assert_eq!(initials("Ana Maria Lima"), "AL");
        assert_eq!(initials("ERP"), "ER");
        assert_eq!(initials("João Lima"), "JL");
        assert_eq!(initials(""), "?");
        assert_eq!(initials("<script>"), "SC");
    }

    #[test]
    fn rich_text_escapes_and_marks_code() {
        let html = rich("Abriu `<b>` e `x`").into_string();
        assert_eq!(
            html,
            "Abriu <code class=\"inline\">&lt;b&gt;</code> e <code class=\"inline\">x</code>"
        );
    }
}
