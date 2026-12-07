use serde::Deserialize;
use uuid::Uuid;

use crate::usage::confirmation::Confirmation;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Change {
    Add {
        certificate_id: Uuid,
        /// A user id, or `organization` for everyone admitted to it.
        user_id: String,
        application_id: String,
        #[serde(default)]
        confirmation: Confirmation,
    },
    SetConfirmation {
        draft_id: Uuid,
        current_confirmation: Confirmation,
        confirmation: Confirmation,
    },
    Remove {
        draft_id: Uuid,
    },
    Publish {
        draft_id: Uuid,
    },
    Withdraw {
        draft_id: Uuid,
    },
    /// Turns native use on (`on`) or off (`off`) for the organization.
    SetNativeUse {
        enabled: String,
        /// The setting's revision the page showed, 0 when it never was set.
        base_revision: String,
    },
    /// Gives native use of the certificate, or changes the confirmation of a
    /// live grant.
    GrantNative {
        certificate_id: Uuid,
        /// A user id, or `organization` for everyone admitted to it.
        user_id: String,
        #[serde(default)]
        confirmation: Confirmation,
    },
    WithdrawNative {
        certificate_id: Uuid,
        /// A user id, or `organization` for everyone admitted to it.
        user_id: String,
    },
    /// Converts the published portal rule behind a draft into a native grant.
    ConvertToNative {
        draft_id: Uuid,
    },
}
