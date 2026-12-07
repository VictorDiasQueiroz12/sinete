use sinete_core::change::PasskeyChange;
use sqlx::{Postgres, Transaction};

use crate::auth::AuthError;

/// What an approver needs to know about whose passkey a proposal is about,
/// read from the database (the signed bytes carry only identifiers).
pub(super) struct HolderFacts {
    pub(super) username: String,
    pub(super) display_name: String,
    pub(super) created_at: String,
    pub(super) aaguid: Vec<u8>,
    /// The stored key still hashes to the fingerprint the proposal signs.
    pub(super) key_matches: bool,
}

pub(super) async fn holder_facts(
    tx: &mut Transaction<'_, Postgres>,
    change: &PasskeyChange,
) -> Result<Option<HolderFacts>, AuthError> {
    let row: Option<(String, String, String, Vec<u8>, bool)> = sqlx::query_as(
        "SELECT u.username, u.display_name, c.created_at::text, c.aaguid,
                sha256(c.public_key_sec1) = $4
         FROM custody.console_users AS u
         CROSS JOIN public.console_webauthn_credentials AS c
         WHERE u.id = $1 AND u.organization_id = $2 AND c.credential_id = $3",
    )
    .bind(change.user_id)
    .bind(change.organization_id)
    .bind(&change.credential_id)
    .bind(change.public_key_sha256.as_slice())
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(
        |(username, display_name, created_at, aaguid, key_matches)| HolderFacts {
            username,
            display_name,
            created_at,
            aaguid,
            key_matches,
        },
    ))
}
