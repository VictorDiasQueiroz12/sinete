//! What the console keeps of a signed-in person for the pages and the audit
//! events it writes. The Vault owns sessions (`docs/protocol/internal-session-v1.md`);
//! the console never creates, rotates or deletes one.

use sinete_core::{
    audit::{AuditEvent, EventKind},
    id::ActorId,
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::auth::AuthError;

pub(crate) async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    event: &AuditEvent,
) -> Result<(), AuthError> {
    sinete_db::custody_ledger::append(tx, event)
        .await
        .map_err(|_| AuthError::Audit)?;
    Ok(())
}

pub(crate) fn user_event(kind: EventKind, user: Uuid, organization: Uuid) -> AuditEvent {
    AuditEvent::new(kind, ActorId::new(format!("user:{user}")))
        .with("organization_id", organization.to_string())
}

/// The session facts the Vault answers for a cookie hash.
pub(crate) struct Session {
    pub(crate) id: Uuid,
    pub(crate) user_id: Uuid,
    pub(crate) organization_id: Uuid,
    pub(crate) is_admin: bool,
    pub(crate) is_auditor: bool,
    pub(crate) oidc_registration: Option<Vec<u8>>,
    pub(crate) oidc_admin_issued_at: Option<i64>,
    pub(crate) oidc_auditor_issued_at: Option<i64>,
    pub(crate) expires_at: i64,
    pub(crate) oidc_privileged_until: Option<i64>,
    pub(crate) display_name: String,
    pub(crate) organization_name: String,
}

impl Session {
    pub(crate) fn can_read_history(&self) -> bool {
        self.is_admin || self.is_auditor
    }
}

/// The issuer of the identity behind `session`.
///
/// The console no longer reads the policy file, so it cannot name the issuer
/// itself. It takes it from the person's link: the one observed at the
/// session's privileged sign-in when there is one, otherwise the latest. An
/// installation has one issuer at a time, so a person has one link and the
/// choice is only a tie-break.
pub(crate) async fn session_issuer<'e>(
    db: impl sqlx::PgExecutor<'e>,
    session: &Session,
) -> Result<String, AuthError> {
    sqlx::query_scalar(
        "SELECT issuer FROM custody.console_oidc_links
         WHERE user_id = $1
         ORDER BY (last_oidc_issued_at IS NOT DISTINCT FROM $2) DESC,
                  last_oidc_issued_at DESC NULLS LAST, issuer
         LIMIT 1",
    )
    .bind(session.user_id)
    .bind(
        session
            .oidc_admin_issued_at
            .or(session.oidc_auditor_issued_at),
    )
    .fetch_optional(db)
    .await?
    .ok_or(AuthError::Unauthorized)
}
