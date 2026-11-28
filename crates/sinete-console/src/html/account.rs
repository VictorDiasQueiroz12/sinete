//! The account page (`/account`): passkeys, TOTP and sessions.

use maud::{Markup, html};

use super::auth::PasskeyForm;
use super::{Chrome, Nav, Tone, console, csrf_input, icons, page_head, pill, post_button};
use crate::auth::{StoredPasskey, TotpStatus};
use crate::text;

/// What the account page shows.
pub(crate) struct AccountView<'a> {
    pub(crate) passkeys: &'a [StoredPasskey],
    pub(crate) totp: TotpStatus,
    /// Registration challenge; `allow` holds the ids to exclude.
    pub(crate) register: &'a PasskeyForm,
    /// base64url `WebAuthn` user handle.
    pub(crate) user_handle: String,
    pub(crate) rp_name: &'a str,
    /// Whether the session is recent enough to change factors.
    pub(crate) fresh: bool,
}

/// `GET /account`.
pub(crate) fn page(chrome: &Chrome<'_>, view: &AccountView<'_>) -> Markup {
    let content = html! {
        (page_head(text::NAV_ACCOUNT, Some(text::ACCOUNT_LEAD), &html! {}))
        @if !view.fresh {
            div.alert.alert-warn role="alert" { (icons::clock(18)) span { (text::STALE_TEXT) } }
        }
        section.card.card-pad.stack aria-labelledby="passkeys-title" {
            h2 #passkeys-title .card-title { (text::ACCOUNT_PASSKEYS) }
            @if view.passkeys.is_empty() {
                p.muted { (text::ACCOUNT_NO_PASSKEYS) }
            } @else {
                ul.stack-sm {
                    @for p in view.passkeys {
                        li {
                            strong { (p.label) }
                            span.small.muted { " · " (text::passkey_added(&text::date(p.created_at))) }
                        }
                    }
                }
            }
            form.stack.passkey-form method="post" action="/account/passkeys" data-passkey="create"
                data-challenge=(view.register.challenge) data-rp-id=(view.register.rp_id)
                data-rp-name=(view.rp_name) data-user-id=(view.user_handle)
                data-user-name=(chrome.user_email) data-user-display=(chrome.user_name)
                data-exclude=(view.register.allow.join(" ")) {
                (csrf_input(chrome.csrf))
                input type="hidden" name="client_data_json" value="";
                input type="hidden" name="attestation_object" value="";
                div.field {
                    label for="passkey-label" { (text::PASSKEY_LABEL) }
                    input #passkey-label .input type="text" name="label" maxlength="100"
                        placeholder=(text::PASSKEY_DEFAULT_LABEL);
                }
                button.btn.btn-primary type="submit" disabled[!view.fresh] {
                    (icons::passkey(18)) (text::ACCOUNT_ADD_PASSKEY)
                }
                p.small.text-bad data-passkey-error hidden role="alert" { (text::PASSKEY_UNAVAILABLE) }
            }
        }
        section.card.card-pad.stack aria-labelledby="totp-title" {
            h2 #totp-title .card-title { (text::ACCOUNT_TOTP) }
            @match view.totp {
                TotpStatus::Active => (pill(Tone::Ok, text::TOTP_ACTIVE)),
                TotpStatus::Pending | TotpStatus::None => {
                    p.muted { (text::TOTP_NONE) }
                    @if view.fresh {
                        (post_button(chrome.csrf, "/account/totp", "btn btn-ghost", &html! { (text::TOTP_START) }))
                    }
                }
            }
        }
        section.card.card-pad.stack aria-labelledby="sessions-title" {
            h2 #sessions-title .card-title { (text::ACCOUNT_SESSIONS) }
            p.muted { (text::ACCOUNT_SESSIONS_LEAD) }
            (post_button(chrome.csrf, "/account/sessions/revoke", "btn btn-ghost", &html! { (text::ACCOUNT_REVOKE) }))
        }
    };
    console(text::NAV_ACCOUNT, chrome, Some(Nav::Account), &content)
}

/// The TOTP secret, shown once, with the confirmation form.
pub(crate) fn totp_enroll(
    chrome: &Chrome<'_>,
    secret: &str,
    uri: &str,
    error: Option<&str>,
) -> Markup {
    let content = html! {
        (page_head(text::ACCOUNT_TOTP, Some(text::TOTP_ENROLL_LEAD), &html! {}))
        section.card.card-pad.stack {
            dl.facts {
                div.fact { dt { (text::TOTP_SECRET) } dd.mono { (secret) } }
                div.fact { dt { (text::TOTP_URI) } dd.mono.small { (uri) } }
            }
            @if let Some(error) = error {
                p.alert.alert-bad role="alert" { (error) }
            }
            form.stack method="post" action="/account/totp/confirm" {
                (csrf_input(chrome.csrf))
                div.field {
                    label for="code" { (text::MFA_CODE) }
                    input #code .code-input type="text" name="code" inputmode="numeric"
                        autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required autofocus;
                }
                button.btn.btn-primary type="submit" { (text::MFA_VERIFY) }
            }
        }
    };
    console(text::ACCOUNT_TOTP, chrome, Some(Nav::Account), &content)
}
