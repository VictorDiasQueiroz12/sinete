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
    /// The issuer of the identity provider behind the session, as the Vault's
    /// answer names it: the configured client's issuer, never one the console
    /// picked from the person's link rows.
    pub(crate) issuer: String,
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
