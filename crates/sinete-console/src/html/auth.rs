//! Sign-in and second factor (ADR 0006).

use maud::{Markup, html};

use super::{bare, csrf_input, icons};
use crate::session::CsrfToken;
use crate::text;

/// Login page: hero on ink, then passkey/SSO (not wired yet) and the
/// e-mail and password form.
pub(crate) fn login(
    csrf: &CsrfToken,
    organization: Option<&str>,
    email: &str,
    error: Option<&str>,
) -> Markup {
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
                    div.stack {
                        button #passkey .btn.btn-primary.btn-lg.btn-block type="button" disabled
                            aria-describedby="passkey-note" {
                            (icons::passkey(20)) (text::LOGIN_PASSKEY)
                        }
                        button #sso .btn.btn-ghost.btn-lg.btn-block type="button" disabled
                            aria-describedby="passkey-note" {
                            (icons::company(20)) (text::LOGIN_SSO)
                        }
                        p #passkey-note .small.muted { (text::LOGIN_SOON) }
                    }
                    p.divider { (text::LOGIN_OR_PASSWORD) }
                    @if let Some(error) = error {
                        p.alert.alert-bad role="alert" { (error) }
                    }
                    form.stack method="post" action="/login" {
                        (csrf_input(csrf))
                        div.field {
                            label for="email" { (text::EMAIL) }
                            input #email .input type="email" name="email" value=(email)
                                autocomplete="username" required maxlength="254";
                        }
                        div.field {
                            label for="password" { (text::PASSWORD) }
                            input #password .input type="password" name="password"
                                autocomplete="current-password" required maxlength="1024";
                        }
                        button.btn.btn-ghost.btn-lg.btn-block type="submit" { (text::CONTINUE) }
                        p.small.muted { (text::LOGIN_NEXT_STEP) }
                    }
                    div.secure-note {
                        span.text-ok { (icons::shield_check(18)) }
                        (text::LOGIN_SECURE)
                    }
                }
            }
        }
    };
    bare(text::LOGIN_TITLE, Some(csrf), "auth", &content)
}

/// What the second-factor page shows.
pub(crate) struct SecondFactorView<'a> {
    pub(crate) email: &'a str,
    /// Seconds left before the pending session expires.
    pub(crate) seconds_left: u64,
    pub(crate) max_attempts: u32,
    pub(crate) error: Option<&'a str>,
}

/// Second-factor page shown after the password was accepted.
pub(crate) fn second_factor(csrf: &CsrfToken, view: &SecondFactorView<'_>) -> Markup {
    let left = format!(
        "{:02}:{:02}",
        view.seconds_left / 60,
        view.seconds_left % 60
    );
    let content = html! {
        div.center {
            div.center-brand { (icons::mark(false, 28)) span.wordmark { "sinete" } }
            section.card.mfa-card aria-labelledby="mfa-title" {
                span.mfa-icon { (icons::fingerprint(32)) }
                header.stack-sm {
                    h1 #mfa-title .auth-title.auth-title-sm { (text::MFA_TITLE) }
                    p.lead {
                        (text::MFA_LEAD_BEFORE) strong { (view.email) } (text::MFA_LEAD_AFTER)
                    }
                }
                button #passkey .btn.btn-primary.btn-lg.btn-block type="button" disabled
                    aria-describedby="mfa-passkey-note" { (text::MFA_PASSKEY) }
                p #mfa-passkey-note .sr-only { (text::MFA_PASSKEY_SOON) }
                p.divider { (text::MFA_OR_CODE) }
                @if let Some(error) = view.error {
                    p.alert.alert-bad role="alert" { (error) }
                }
                form.stack method="post" action="/login/second-factor" {
                    (csrf_input(csrf))
                    div.field {
                        label for="code" { (text::MFA_CODE) }
                        input #code .code-input type="text" name="code" inputmode="numeric"
                            autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6"
                            required autofocus;
                    }
                    button.btn.btn-primary.btn-lg.btn-block type="submit" { (text::MFA_VERIFY) }
                }
                div.mfa-foot {
                    span { (text::MFA_EXPIRES) span.mono.strong { (left) } }
                    form method="post" action="/logout" {
                        (csrf_input(csrf))
                        button.link type="submit" { (text::MFA_BACK) }
                    }
                }
            }
            p.center-note { (text::mfa_attempts(view.max_attempts)) }
        }
    };
    bare(text::MFA_TITLE, Some(csrf), "auth", &content)
}
