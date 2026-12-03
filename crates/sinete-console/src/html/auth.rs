//! Sign-in and passkey approval controls.

use maud::{Markup, html};

use super::{bare, csrf_input, icons};
use crate::session::CsrfToken;
use crate::text;

/// What a passkey form needs (rendered as data attributes for
/// `assets/passkey.js`).
pub(crate) struct PasskeyForm {
    /// base64url challenge.
    pub(crate) challenge: String,
    /// RP ID.
    pub(crate) rp_id: String,
    /// base64url credential ids allowed (or, for registration, excluded).
    pub(crate) allow: Vec<String>,
}

/// A form that gets a passkey assertion and posts it to `action`.
pub(crate) fn passkey_get_form(
    csrf: &CsrfToken,
    action: &str,
    form: &PasskeyForm,
    button_class: &str,
    label: &Markup,
) -> Markup {
    html! {
        form.inline-form.passkey-form method="post" action=(action) data-passkey="get"
            data-challenge=(form.challenge) data-rp-id=(form.rp_id) data-allow=(form.allow.join(" ")) {
            (csrf_input(csrf))
            input type="hidden" name="credential_id" value="";
            input type="hidden" name="authenticator_data" value="";
            input type="hidden" name="client_data_json" value="";
            input type="hidden" name="signature" value="";
            input type="hidden" name="user_handle" value="";
            button type="submit" class=(button_class) { (label) }
            p.small.text-bad data-passkey-error hidden role="alert" { (text::PASSKEY_UNAVAILABLE) }
        }
    }
}

/// The console sign-in page with the organization's SSO.
pub(crate) fn login(organization: Option<&str>, sso: bool) -> Markup {
    let content = html! {
        div.split {
            section.hero aria-label=(text::PRODUCT) {
                div.hero-brand {
                    (icons::mark(true, 36))
                    span.wordmark.wordmark-lg { "sinete" }
                }
                div.hero-copy {
                    p.hero-title { (text::LOGIN_HEADLINE) }
                    p.hero-lead { (text::LOGIN_PITCH) }
                }
                ul.hero-points {
                    @for (title, detail) in text::LOGIN_POINTS {
                        li {
                            strong { (title) }
                            span { (detail) }
                        }
                    }
                }
            }
            section.split-panel aria-labelledby="login-title" {
                div.login-box {
                    header.stack-sm {
                        @if let Some(org) = organization {
                            span.eyebrow { (org) }
                        }
                        h1 #login-title .auth-title { (text::LOGIN_TITLE) }
                        p.lead { (text::LOGIN_LEAD) }
                    }
                    @if sso {
                        a #sso .btn.btn-primary.btn-lg.btn-block href="/login/oidc" {
                            (icons::company(20)) (text::LOGIN_SSO)
                        }
                    } @else {
                        p.alert.alert-bad role="alert" { (text::LOGIN_SSO_UNAVAILABLE) }
                    }
                }
            }
        }
    };
    bare(text::LOGIN_TITLE, &content)
}
