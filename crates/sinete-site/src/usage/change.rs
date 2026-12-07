use serde::Deserialize;
use uuid::Uuid;

use crate::usage::confirmation::Confirmation;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Change {
    Add {
        certificate_id: Uuid,
        user_id: Uuid,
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
}
