//! Pages answering actions: notices, the rule editor, the certificate
//! import form and the content-access result.

use maud::{Markup, html};

use super::{Chrome, Nav, console, csrf_input, icons, page_head};
use crate::text;

/// A titled message with a way back.
pub(crate) fn notice(
    chrome: &Chrome<'_>,
    nav: Nav,
    title: &str,
    message: &str,
    back: &str,
) -> Markup {
    let content = html! {
        (page_head(title, None, &html! {}))
        div.alert.alert-warn role="alert" {
            (icons::clock(18))
            span { (message) }
        }
        p { a.btn.btn-ghost href=(back) { (text::BACK) } }
    };
    console(title, chrome, Some(nav), &content)
}

/// The Cedar editor for a new rule (`rule_id` `None`) or a change.
pub(crate) fn rule_editor(
    chrome: &Chrome<'_>,
    rule_id: Option<&str>,
    cedar: &str,
    error: Option<&str>,
) -> Markup {
    let action = match rule_id {
        Some(id) => format!("/rules/{id}/proposals"),
        None => "/rules/new".to_owned(),
    };
    let title = rule_id.map_or_else(|| text::RULES_NEW.to_owned(), text::rule_proposal_title);
    let content = html! {
        (page_head(&title, Some(text::RULE_EDITOR_LEAD), &html! {}))
        @if let Some(error) = error {
            p.alert.alert-bad role="alert" { (error) }
        }
        form.card.card-pad.stack method="post" action=(action) {
            (csrf_input(chrome.csrf))
            @if rule_id.is_none() {
                div.field {
                    label for="rule_id" { (text::RULE_ID) }
                    input #rule_id .input type="text" name="rule_id" required maxlength="63"
                        pattern="[a-z0-9][a-z0-9-]*";
                }
            }
            div.field {
                label for="cedar" { (text::RULE_CEDAR_FIELD) }
                textarea #cedar .input.mono name="cedar" rows="16" required maxlength="32768" { (cedar) }
            }
            div.field {
                label for="note" { (text::RULE_NOTE) }
                input #note .input type="text" name="note" maxlength="300";
            }
            button.btn.btn-primary type="submit" { (text::RULE_PROPOSE) }
        }
    };
    console(&title, chrome, Some(Nav::Rules), &content)
}

/// The `.pfx` upload form. It posts `multipart/form-data` through htmx,
/// which sends the CSRF token in its header.
pub(crate) fn import_form(chrome: &Chrome<'_>, max_bytes: usize) -> Markup {
    let content = html! {
        (page_head(text::CERTS_IMPORT, Some(text::IMPORT_LEAD), &html! {}))
        form.card.card-pad.stack method="post" action="/certificates/import"
            enctype="multipart/form-data" hx-post="/certificates/import"
            hx-encoding="multipart/form-data" hx-target="#import-result" {
            (csrf_input(chrome.csrf))
            div.field {
                label for="pfx" { (text::IMPORT_FILE) }
                input #pfx .input type="file" name="pfx" accept=".pfx,.p12,application/x-pkcs12" required;
                span.small.muted { (text::import_limit(max_bytes)) }
            }
            div.field {
                label for="pfx-password" { (text::IMPORT_PASSWORD) }
                input #pfx-password .input type="password" name="password" autocomplete="off"
                    required maxlength="1024";
            }
            button.btn.btn-primary type="submit" { (icons::upload(16)) (text::IMPORT_SUBMIT) }
            div #import-result aria-live="polite" {}
        }
    };
    console(
        text::CERTS_IMPORT,
        chrome,
        Some(Nav::Certificates),
        &content,
    )
}

/// The fragment htmx swaps into `#import-result` when an upload is refused.
pub(crate) fn import_result(message: &str) -> Markup {
    html! { p.alert.alert-bad role="alert" { (message) } }
}

/// Content released after an approved request; the opening was recorded.
pub(crate) fn content_opened(chrome: &Chrome<'_>, nav: Nav, label: &str, back: &str) -> Markup {
    let content = html! {
        (page_head(text::ACCESS_OPEN_TITLE, None, &html! {}))
        section.card.card-pad.stack {
            p { strong { (label) } }
            p.muted { (text::ACCESS_OPEN_TEXT) }
            p { a.btn.btn-ghost href=(back) { (text::BACK) } }
        }
    };
    console(text::ACCESS_OPEN_TITLE, chrome, Some(nav), &content)
}
