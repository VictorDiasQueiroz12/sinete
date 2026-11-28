//! Administrator passkeys and applying quorum-approved changes.
//!
//! The vault verifies the approvals (`sinete_core::webauthn`) against
//! [`AdminStore::active_credentials`] and then calls [`apply_change`], which
//! does everything in one transaction:
//!
//! 1. moves every used credential's signature counter forward, failing if
//!    another request already used that counter or the credential was
//!    removed meanwhile;
//! 2. applies the effect (new policy version, revocation, credential added
//!    or removed);
//! 3. appends a `RuleChanged` event naming the change, its hash, the
//!    proposer and the approvers;
//! 4. records the change hash in `applied_changes` (primary key: a change
//!    is applied at most once);
//! 5. commits.

use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::change::{Change, ChangeKind, challenge_of};
use sinete_core::id::ActorId;
use sinete_core::webauthn::{AdminCredential, VerifiedApproval};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use crate::Db;
use crate::certificates::{CertificateError, CertificateRepo, hex};
use crate::ledger::LedgerStore;
use crate::policies::{PolicyStore, PolicyStoreError};

/// SQLSTATE of a unique violation.
const UNIQUE_VIOLATION: &str = "23505";

/// Why a change could not be applied. Nothing was changed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ChangeApplyError {
    /// A database or ledger error.
    #[error(transparent)]
    Db(#[from] crate::Error),
    /// The policy text is invalid or the base version is stale.
    #[error(transparent)]
    Policy(#[from] PolicyStoreError),
    /// Revocation failed (unknown or already revoked certificate).
    #[error(transparent)]
    Certificate(#[from] CertificateError),
    /// The change was already applied.
    #[error("change already applied")]
    AlreadyApplied,
    /// A credential's counter was used concurrently or it was removed.
    #[error("an approval is stale")]
    StaleApproval,
    /// The credential to add exists, or the one to remove does not.
    #[error("admin credential conflict")]
    CredentialConflict,
    /// Removing the credential would leave fewer administrators than the
    /// quorum needs.
    #[error("removal would break the approval quorum")]
    WouldBreakQuorum,
    /// The certificate id is not a UUID.
    #[error("invalid certificate id")]
    InvalidCertificateId,
}

impl From<sqlx::Error> for ChangeApplyError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(crate::Error::Sqlx(e))
    }
}

/// What applying a change produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppliedChange {
    /// The new policy version, for a policy change.
    pub policy_version: Option<u64>,
    /// Ledger sequence of the change event.
    pub ledger_seq: u64,
}

/// Reads and writes `admin_credentials`.
#[derive(Clone, Copy, Debug, Default)]
pub struct AdminStore;

impl AdminStore {
    /// The active credentials of `org`.
    ///
    /// # Errors
    ///
    /// A database error or a corrupt row.
    pub async fn active_credentials(
        &self,
        conn: &mut PgConnection,
        org: &str,
    ) -> Result<Vec<AdminCredential>, crate::Error> {
        let rows: Vec<(Vec<u8>, String, Vec<u8>, i64)> = sqlx::query_as(
            "SELECT credential_id, admin_id, public_key, sign_count FROM admin_credentials \
             WHERE org = $1 AND revoked_at IS NULL \
             ORDER BY credential_id",
        )
        .bind(org)
        .fetch_all(&mut *conn)
        .await?;
        rows.into_iter()
            .map(|(credential_id, admin_id, public_key, count)| {
                Ok(AdminCredential {
                    credential_id,
                    admin_id,
                    public_key,
                    sign_count: u32::try_from(count).map_err(|_| crate::Error::Corrupt {
                        seq: count,
                        column: "sign_count",
                    })?,
                })
            })
            .collect()
    }

    /// Registers a first administrator credential. **Owner role only**
    /// (`sinete init`): process roles cannot insert credentials except
    /// through an approved change.
    ///
    /// # Errors
    ///
    /// A database error (for example a duplicate credential id).
    pub async fn bootstrap(
        &self,
        conn: &mut PgConnection,
        org: &str,
        admin_id: &str,
        credential_id: &[u8],
        public_key: &[u8],
    ) -> Result<(), crate::Error> {
        sqlx::query(
            "INSERT INTO admin_credentials (credential_id, org, admin_id, public_key) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(credential_id)
        .bind(org)
        .bind(admin_id)
        .bind(public_key)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }
}

/// Applies a verified change. `encoded` must be the exact bytes the
/// approvals signed (their SHA-256 is the challenge), `approvals` the output
/// of `sinete_core::webauthn::verify_quorum`, and `quorum` the configured
/// number of distinct approvers (used to refuse removing a credential that
/// would make future changes impossible). See the [module docs](self).
///
/// # Errors
///
/// See [`ChangeApplyError`]; on error the transaction is rolled back.
pub async fn apply_change(
    db: &Db,
    ledger: &LedgerStore,
    change: &Change,
    encoded: &[u8],
    approvals: &[VerifiedApproval],
    quorum: usize,
) -> Result<AppliedChange, ChangeApplyError> {
    let hash = challenge_of(encoded);
    let actor = ActorId::new(change.proposed_by.clone());
    let mut tx = db.begin().await?;

    // Early, clear answer for a replay; the primary key below is what
    // actually guarantees it under concurrency.
    let seen: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM applied_changes WHERE change_sha256 = $1")
            .bind(&hash[..])
            .fetch_optional(&mut *tx)
            .await?;
    if seen.is_some() {
        return Err(ChangeApplyError::AlreadyApplied);
    }

    for a in approvals {
        let bumped = sqlx::query(
            "UPDATE admin_credentials SET sign_count = $3 \
             WHERE credential_id = $1 AND org = $2 AND revoked_at IS NULL \
               AND (sign_count < $3 OR (sign_count = 0 AND $3 = 0))",
        )
        .bind(&a.credential_id)
        .bind(&change.org)
        .bind(i64::from(a.sign_count))
        .execute(&mut *tx)
        .await?;
        if bumped.rows_affected() != 1 {
            return Err(ChangeApplyError::StaleApproval);
        }
    }

    let event = AuditEvent::new(EventKind::RuleChanged, actor.clone())
        .with("change", change.kind.name())
        .with("org", change.org.as_str())
        .with("change_sha256", hex(&hash))
        .with("proposed_by", change.proposed_by.as_str())
        .with("approved_by", approvers(approvals).join(","));
    let (event, policy_version) =
        apply_effect(&mut tx, ledger, change, &actor, &hash, quorum, event).await?;

    let receipt = ledger.append(&mut tx, &event).await?;
    let ledger_seq = i64::try_from(receipt.seq).map_err(|_| crate::Error::SeqOutOfRange)?;
    let recorded = sqlx::query(
        "INSERT INTO applied_changes \
             (change_sha256, org, kind, proposed_by, approved_by, change, ledger_seq) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&hash[..])
    .bind(&change.org)
    .bind(change.kind.name())
    .bind(&change.proposed_by)
    .bind(approvers(approvals))
    .bind(encoded)
    .bind(ledger_seq)
    .execute(&mut *tx)
    .await;
    match recorded {
        Ok(_) => {}
        Err(e)
            if e.as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .is_some_and(|c| c == UNIQUE_VIOLATION) =>
        {
            return Err(ChangeApplyError::AlreadyApplied);
        }
        Err(e) => return Err(e.into()),
    }
    tx.commit().await?;
    Ok(AppliedChange {
        policy_version,
        ledger_seq: receipt.seq,
    })
}

/// Step 2 of [`apply_change`]: the change's effect, inside `tx`. Returns the
/// change event with the effect's attributes added.
async fn apply_effect(
    tx: &mut Transaction<'_, Postgres>,
    ledger: &LedgerStore,
    change: &Change,
    actor: &ActorId,
    hash: &[u8; 32],
    quorum: usize,
    mut event: AuditEvent,
) -> Result<(AuditEvent, Option<u64>), ChangeApplyError> {
    let mut policy_version = None;
    match &change.kind {
        ChangeKind::PolicySet {
            base_version,
            policies,
        } => {
            let v = PolicyStore
                .insert(
                    tx,
                    &change.org,
                    policies,
                    &change.proposed_by,
                    Some(*base_version),
                    Some(hash),
                )
                .await?;
            policy_version = Some(v);
            event = event.with("policy_version", v.to_string());
        }
        ChangeKind::RevokeCertificate {
            certificate_id,
            reason,
        } => {
            let id = Uuid::parse_str(certificate_id)
                .map_err(|_| ChangeApplyError::InvalidCertificateId)?;
            // revoke_in records its own event; the change event below links
            // it to the approvals.
            CertificateRepo::new(ledger.clone())
                .revoke_in(tx, &change.org, id, actor, reason)
                .await?;
            event = event.with("certificate", certificate_id.as_str());
        }
        ChangeKind::AddAdminCredential {
            admin_id,
            credential_id,
            public_key,
        } => {
            let inserted = sqlx::query(
                "INSERT INTO admin_credentials (credential_id, org, admin_id, public_key) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT (credential_id) DO NOTHING",
            )
            .bind(credential_id)
            .bind(&change.org)
            .bind(admin_id)
            .bind(public_key)
            .execute(&mut **tx)
            .await?;
            if inserted.rows_affected() != 1 {
                return Err(ChangeApplyError::CredentialConflict);
            }
            event = event
                .with("admin", admin_id.as_str())
                .with("credential", hex(credential_id));
        }
        ChangeKind::RemoveAdminCredential { credential_id } => {
            let removed = sqlx::query(
                "UPDATE admin_credentials SET revoked_at = now() \
                 WHERE credential_id = $1 AND org = $2 AND revoked_at IS NULL",
            )
            .bind(credential_id)
            .bind(&change.org)
            .execute(&mut **tx)
            .await?;
            if removed.rows_affected() != 1 {
                return Err(ChangeApplyError::CredentialConflict);
            }
            let admins: i64 = sqlx::query_scalar(
                "SELECT count(DISTINCT admin_id) FROM admin_credentials \
                 WHERE org = $1 AND revoked_at IS NULL",
            )
            .bind(&change.org)
            .fetch_one(&mut **tx)
            .await?;
            if usize::try_from(admins).unwrap_or(0) < quorum.max(1) {
                return Err(ChangeApplyError::WouldBreakQuorum);
            }
            event = event.with("credential", hex(credential_id));
        }
    }

    Ok((event, policy_version))
}

/// Distinct approving admins, sorted.
fn approvers(approvals: &[VerifiedApproval]) -> Vec<String> {
    let mut admins: Vec<String> = approvals.iter().map(|a| a.admin_id.clone()).collect();
    admins.sort();
    admins.dedup();
    admins
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approvers_are_distinct_and_sorted() {
        let a = |id: &str| VerifiedApproval {
            admin_id: id.into(),
            credential_id: vec![1],
            sign_count: 0,
        };
        assert_eq!(
            approvers(&[a("bia"), a("ana"), a("bia")]),
            vec!["ana".to_owned(), "bia".to_owned()]
        );
    }
}
