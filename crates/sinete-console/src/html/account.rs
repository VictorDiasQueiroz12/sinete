//! The account page (`/account`): passkeys for approvals and sessions.

use maud::{Markup, html};

use super::auth::PasskeyForm;
use super::{Chrome, Nav, console, csrf_input, icons, page_head, post_button};
use crate::auth::StoredPasskey;
use crate::text;

/// What the account page shows.
pub(crate) struct AccountView<'a> {
    pub(crate) passkeys: &'a [StoredPasskey],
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
        section.card.card-pad.stack aria-labelledby="sessions-title" {
            h2 #sessions-title .card-title { (text::ACCOUNT_SESSIONS) }
            p.muted { (text::ACCOUNT_SESSIONS_LEAD) }
            (post_button(chrome.csrf, "/account/sessions/revoke", "btn btn-ghost", &html! { (text::ACCOUNT_REVOKE) }))
        }
    };
    console(text::NAV_ACCOUNT, chrome, Some(Nav::Account), &content)
}
