//! Administrator passkeys and applying quorum-approved changes.
//!
//! The console builds a change (`sinete_core::change`), collects its
//! administrators' `WebAuthn` approvals and sends both to the vault
//! (`ApplySignedChange`). The vault verifies the approvals
//! (`sinete_core::webauthn`) against [`AdminStore::credentials`] (the
//! console's passkeys, read-only for the vault) and then calls
//! [`apply_change`], which does everything in one transaction:
//!
//! 1. refuses a change whose hash is already in `applied_changes`;
//! 2. applies the effect: a `rule.set` inserts the next rule version and the
//!    policy set version made of the newest version of every rule; a
//!    `certificate.import` seals the key with the current KEK and inserts
//!    the certificate;
//! 3. appends a `RuleChanged` event naming the change, its hash, the
//!    proposal, the proposer and the approvers;
//! 4. records the change hash in `applied_changes` (primary key: a change
//!    is applied at most once);
//! 5. commits.

use secrecy::SecretString;
use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::change::{A1UsageChange, ApprovedChange, ChangeKind, PasskeyChange};
use sinete_core::id::ActorId;
use sinete_core::policy::{self, PolicyError};
use sinete_core::webauthn::{AdminCredential, VerifiedApproval};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use crate::Db;
use crate::certificates::{CertificateError, CertificateRepo, ImportRequest, ImportSealer, hex};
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
    /// The new policy set is invalid.
    #[error(transparent)]
    Policy(#[from] PolicyStoreError),
    /// The rule is invalid on its own (syntax, schema, `@id` names).
    #[error("invalid rule: {0}")]
    InvalidRule(PolicyError),
    /// The rule moved on since the administrators reviewed it.
    #[error("rule is at version {current}, the change is based on {base}")]
    StaleRule {
        /// Current version of the rule (0: it does not exist).
        current: u64,
        /// Version the change is based on.
        base: u64,
    },
    /// The requested custody grant no longer refers to an applicable scope or revision.
    #[error("custody certificate usage scope or revision changed")]
    StaleA1Usage,
    /// The passkey change no longer applies: the credential or its key is not
    /// what was approved, someone involved is no longer a quorum member, or
    /// the credential is already in the requested state.
    #[error("passkey no longer matches the approved change")]
    StalePasskey,
    /// The import failed (bad file or password, duplicate, sealed KEK).
    #[error(transparent)]
    Certificate(#[from] CertificateError),
    /// The change was already applied.
    #[error("change already applied")]
    AlreadyApplied,
    /// The console applies this kind itself (`content.access`).
    #[error("change kind not applied by the vault")]
    NotForVault,
}

impl From<sqlx::Error> for ChangeApplyError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(crate::Error::Sqlx(e))
    }
}

/// What applying a change produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedChange {
    /// The new policy set version or the activated custody usage revision.
    pub policy_version: Option<u64>,
    /// The new certificate id, for a `certificate.import`.
    pub certificate_id: Option<String>,
    /// Ledger sequence of the change event.
    pub ledger_seq: u64,
}

/// Reads the console's passkeys for the vault.
#[derive(Clone, Copy, Debug, Default)]
pub struct AdminStore;

impl AdminStore {
    /// Passkeys whose approvals count for `org`: the **counting** passkeys
    /// (`counts`, see below) of enabled users of `org` who are **local**
    /// members of an admin group of `org`. A passkey registered through a
    /// session does not count until an applied `custody.passkey.enrol`
    /// change or `sinete quorum-member` marks it, so a session alone cannot
    /// manufacture an approval. Memberships synced from an identity provider (`source = 'sso'`) do
    /// not count, so a compromised identity provider cannot grant itself
    /// approval power.
    ///
    /// `sign_count` is returned as 0: the console checks and stores the
    /// counter when an administrator approves, possibly long before the
    /// change reaches the vault and with later approvals in between, so the
    /// vault cannot compare against it. A replay is impossible anyway: the
    /// challenge is the hash of a change carrying a unique proposal id, and
    /// `applied_changes` accepts each hash once.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn credentials(
        &self,
        conn: &mut PgConnection,
        org: &str,
    ) -> Result<Vec<AdminCredential>, crate::Error> {
        let rows: Vec<(Vec<u8>, String, Vec<u8>)> = sqlx::query_as(
            "SELECT DISTINCT c.credential_id, c.user_id, c.public_key_sec1 \
             FROM console_webauthn_credentials c \
             JOIN console_users u ON u.id = c.user_id \
             JOIN console_group_members m ON m.user_id = u.id AND m.source = 'local' \
             JOIN console_groups g ON g.id = m.group_id \
             WHERE c.counts AND u.enabled AND u.org_id = $1 AND g.admin AND g.org_id = $1 \
             ORDER BY c.credential_id",
        )
        .bind(org)
        .fetch_all(&mut *conn)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(credential_id, admin_id, public_key)| AdminCredential {
                credential_id,
                admin_id,
                public_key,
                sign_count: 0,
            })
            .collect())
    }
}

/// A rule at its newest version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleVersion {
    /// Rule id.
    pub rule_id: String,
    /// Its newest version.
    pub version: u64,
    /// Its Cedar text.
    pub cedar: String,
}

/// Reads `policy_rules`.
#[derive(Clone, Copy, Debug, Default)]
pub struct RuleStore;

impl RuleStore {
    /// The newest version of every rule of `org`, ordered by rule id.
    ///
    /// # Errors
    ///
    /// A database error or a corrupt row.
    pub async fn current(
        &self,
        conn: &mut PgConnection,
        org: &str,
    ) -> Result<Vec<RuleVersion>, crate::Error> {
        let rows: Vec<(String, i64, String)> = sqlx::query_as(
            "SELECT DISTINCT ON (rule_id) rule_id, version, cedar FROM policy_rules \
             WHERE org = $1 ORDER BY rule_id, version DESC",
        )
        .bind(org)
        .fetch_all(&mut *conn)
        .await?;
        let mut rules = rows
            .into_iter()
            .map(|(rule_id, version, cedar)| {
                Ok(RuleVersion {
                    rule_id,
                    version: u64::try_from(version).map_err(|_| crate::Error::Corrupt {
                        seq: version,
                        column: "policy_rules.version",
                    })?,
                    cedar,
                })
            })
            .collect::<Result<Vec<_>, crate::Error>>()?;
        rules.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
        Ok(rules)
    }
}

/// The policy set made of `rules`: their texts in rule id order (bytewise).
#[must_use]
pub fn compose(rules: &[RuleVersion]) -> String {
    let mut sorted: Vec<&RuleVersion> = rules.iter().collect();
    sorted.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
    let mut out = String::new();
    for r in sorted {
        out.push_str("// rule ");
        out.push_str(&r.rule_id);
        out.push_str(" v");
        out.push_str(&r.version.to_string());
        out.push('\n');
        out.push_str(r.cedar.trim_end());
        out.push_str("\n\n");
    }
    out
}

/// Applies a verified change for `org`. `hash` is the SHA-256 of the exact
/// bytes the approvals signed, `approvals` the output of
/// `sinete_core::webauthn::verify_quorum`, and `sealer` parses and seals an
/// imported certificate (called only for a `certificate.import`, after the
/// replay check, inside the transaction).
/// See the [module docs](self).
///
/// A passkey removal is checked against one required approval; use
/// [`apply_change_with_quorum`] to pass the configured number.
///
/// # Errors
///
/// See [`ChangeApplyError`]; on error the transaction is rolled back.
pub async fn apply_change(
    db: &Db,
    ledger: &LedgerStore,
    sealer: &dyn ImportSealer,
    org: &str,
    change: &ApprovedChange,
    hash: &[u8; 32],
    approvals: &[VerifiedApproval],
) -> Result<AppliedChange, ChangeApplyError> {
    apply_change_with_quorum(db, ledger, sealer, org, change, hash, approvals, 1).await
}

/// As [`apply_change`], with the number of approvals the organization
/// requires (`required`, at least 1). A passkey removal is refused when it
/// would leave fewer distinct members with a counting passkey than that.
///
/// # Errors
///
/// See [`ChangeApplyError`]; on error the transaction is rolled back.
#[allow(clippy::too_many_arguments)]
pub async fn apply_change_with_quorum(
    db: &Db,
    ledger: &LedgerStore,
    sealer: &dyn ImportSealer,
    org: &str,
    change: &ApprovedChange,
    hash: &[u8; 32],
    approvals: &[VerifiedApproval],
    required: usize,
) -> Result<AppliedChange, ChangeApplyError> {
    if matches!(change.kind, ChangeKind::ContentAccess { .. }) {
        return Err(ChangeApplyError::NotForVault);
    }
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

    let event = AuditEvent::new(EventKind::RuleChanged, actor.clone())
        .with("change", change.kind.name())
        .with("org", org)
        .with("change_sha256", hex(hash))
        .with("proposal", change.proposal_id.as_str())
        .with("proposed_by", change.proposed_by.as_str())
        .with("approved_by", approvers(approvals).join(","));
    let (event, mut applied) = apply_effect(
        &mut tx, ledger, sealer, org, change, &actor, hash, approvals, required, event,
    )
    .await?;

    let receipt = ledger.append(&mut tx, &event).await?;
    let ledger_seq = i64::try_from(receipt.seq).map_err(|_| crate::Error::SeqOutOfRange)?;
    let recorded = sqlx::query(
        "INSERT INTO applied_changes \
             (change_sha256, org, kind, proposal_id, proposed_by, approved_by, ledger_seq) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&hash[..])
    .bind(org)
    .bind(change.kind.name())
    .bind(&change.proposal_id)
    .bind(&change.proposed_by)
    .bind(approvers(approvals))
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
    applied.ledger_seq = receipt.seq;
    Ok(applied)
}

/// Step 2 of [`apply_change`]: the change's effect, inside `tx`. Returns the
/// change event with the effect's attributes added.
#[allow(clippy::too_many_arguments)]
#[expect(
    clippy::too_many_lines,
    reason = "one linear sequence of checks and writes, clearer unsplit"
)]
async fn apply_effect(
    tx: &mut Transaction<'_, Postgres>,
    ledger: &LedgerStore,
    sealer: &dyn ImportSealer,
    org: &str,
    change: &ApprovedChange,
    actor: &ActorId,
    hash: &[u8; 32],
    approvals: &[VerifiedApproval],
    required: usize,
    mut event: AuditEvent,
) -> Result<(AuditEvent, AppliedChange), ChangeApplyError> {
    let mut applied = AppliedChange {
        policy_version: None,
        certificate_id: None,
        ledger_seq: 0,
    };
    match &change.kind {
        ChangeKind::RuleSet {
            rule_id,
            cedar,
            base_version,
        } => {
            policy::validate_rule(rule_id, cedar).map_err(ChangeApplyError::InvalidRule)?;
            // Serializes rule and policy changes per organization until
            // commit (PolicyStore::insert takes the same lock again).
            sqlx::query(
                "SELECT pg_advisory_xact_lock(hashtextextended('sinete_policies:' || $1, 0))",
            )
            .bind(org)
            .execute(&mut **tx)
            .await?;
            let mut rules = RuleStore.current(tx, org).await?;
            let current = rules
                .iter()
                .find(|r| r.rule_id == *rule_id)
                .map_or(0, |r| r.version);
            if current != *base_version {
                return Err(ChangeApplyError::StaleRule {
                    current,
                    base: *base_version,
                });
            }
            let version = current.checked_add(1).ok_or(crate::Error::SeqOutOfRange)?;
            rules.retain(|r| r.rule_id != *rule_id);
            rules.push(RuleVersion {
                rule_id: rule_id.clone(),
                version,
                cedar: cedar.clone(),
            });
            let policies = compose(&rules);
            let policy_version = PolicyStore
                .insert(tx, org, &policies, &change.proposed_by, None, Some(hash))
                .await?;
            sqlx::query(
                "INSERT INTO policy_rules \
                     (org, rule_id, version, cedar, policy_version, created_by, change_sha256) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(org)
            .bind(rule_id)
            .bind(i64::try_from(version).map_err(|_| crate::Error::SeqOutOfRange)?)
            .bind(cedar)
            .bind(i64::try_from(policy_version).map_err(|_| crate::Error::SeqOutOfRange)?)
            .bind(&change.proposed_by)
            .bind(&hash[..])
            .execute(&mut **tx)
            .await?;
            applied.policy_version = Some(policy_version);
            event = event
                .with("rule", rule_id.as_str())
                .with("rule_version", version.to_string())
                .with("policy_version", policy_version.to_string());
        }
        ChangeKind::CertificateImport {
            pfx,
            password,
            file_name,
        } => {
            let password = SecretString::from(password.as_str());
            let certificate = sealer.seal_import(pfx, &password)?;
            // import_pkcs12_in records its own event; the change event
            // links it to the approvals.
            let receipt = CertificateRepo::new(ledger.clone())
                .import_pkcs12_in(
                    tx,
                    &ImportRequest {
                        org,
                        groups: &[],
                        certificate: &certificate,
                        actor,
                    },
                )
                .await?;
            let id = receipt.id.to_string();
            event = event
                .with("certificate", id.as_str())
                .with("file_name", file_name.as_str());
            applied.certificate_id = Some(id);
        }
        ChangeKind::ContentAccess { .. } => return Err(ChangeApplyError::NotForVault),
        ChangeKind::CustodyA1Usage(grant) => {
            let revision = apply_a1_usage_grant(tx, org, grant, change, hash, approvals).await?;
            applied.policy_version = Some(revision);
            event = a1_usage_event(event, grant, revision);
        }
        ChangeKind::PasskeyEnrol(passkey) | ChangeKind::PasskeyRemove(passkey) => {
            let enrol = matches!(change.kind, ChangeKind::PasskeyEnrol(_));
            apply_passkey_change(tx, org, passkey, enrol, change, approvals, required).await?;
            event = passkey_event(event, passkey, enrol);
        }
    }
    Ok((event, applied))
}

fn passkey_event(event: AuditEvent, passkey: &PasskeyChange, enrol: bool) -> AuditEvent {
    event
        .with(
            "action",
            if enrol {
                "vault.passkey.enrolled"
            } else {
                "vault.passkey.removed"
            },
        )
        .with("organization_id", passkey.organization_id.to_string())
        .with("user_id", passkey.user_id.to_string())
        .with("credential_id", hex(&passkey.credential_id))
        .with("public_key_sha256", hex(&passkey.public_key_sha256))
}

/// Sets or clears `counts` through `custody.apply_passkey_change`, a definer
/// function only the Vault role may call: no application role has `UPDATE`
/// on the column. The function re-checks the people and the key.
async fn apply_passkey_change(
    tx: &mut Transaction<'_, Postgres>,
    workspace_org: &str,
    passkey: &PasskeyChange,
    enrol: bool,
    change: &ApprovedChange,
    approvals: &[VerifiedApproval],
    required: usize,
) -> Result<(), ChangeApplyError> {
    let required = i32::try_from(required).map_err(|_| ChangeApplyError::StalePasskey)?;
    let applied: Option<bool> = sqlx::query_scalar(
        "SELECT custody.apply_passkey_change($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(workspace_org)
    .bind(passkey.organization_id)
    .bind(passkey.user_id)
    .bind(&passkey.credential_id)
    .bind(passkey.public_key_sha256.as_slice())
    .bind(enrol)
    .bind(&change.proposed_by)
    .bind(approvers(approvals))
    .bind(required)
    .fetch_one(&mut **tx)
    .await?;
    if applied == Some(true) {
        Ok(())
    } else {
        Err(ChangeApplyError::StalePasskey)
    }
}

fn a1_usage_event(event: AuditEvent, grant: &A1UsageChange, revision: u64) -> AuditEvent {
    let action = if grant.active {
        "vault.a1_usage.published"
    } else {
        "vault.a1_usage.withdrawn"
    };
    event
        .with("action", action)
        .with("organization_id", grant.organization_id.to_string())
        .with("certificate_id", grant.certificate_id.to_string())
        .with("version_id", grant.version_id.to_string())
        .with("user_id", grant.user_id.to_string())
        .with("application_id", grant.application_id.as_str())
        .with("confirmation", grant.confirmation.name())
        .with("revision", revision.to_string())
}

async fn apply_a1_usage_grant(
    tx: &mut Transaction<'_, Postgres>,
    workspace_org: &str,
    grant: &A1UsageChange,
    change: &ApprovedChange,
    hash: &[u8; 32],
    approvals: &[VerifiedApproval],
) -> Result<u64, ChangeApplyError> {
    let base_revision =
        i64::try_from(grant.base_revision).map_err(|_| ChangeApplyError::StaleA1Usage)?;
    let proposal_id =
        Uuid::parse_str(&change.proposal_id).map_err(|_| ChangeApplyError::StaleA1Usage)?;
    let revision: Option<i64> = sqlx::query_scalar(
        "SELECT custody.apply_a1_usage_grant($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(workspace_org)
    .bind(grant.organization_id)
    .bind(grant.user_id)
    .bind(grant.certificate_id)
    .bind(grant.version_id)
    .bind(&grant.application_id)
    .bind(grant.confirmation.name())
    .bind(grant.active)
    .bind(base_revision)
    .bind(proposal_id)
    .bind(hash.as_slice())
    .bind(&change.proposed_by)
    .bind(approvers(approvals))
    .fetch_one(&mut **tx)
    .await?;
    revision
        .and_then(|number| u64::try_from(number).ok())
        .ok_or(ChangeApplyError::StaleA1Usage)
}

fn approvers(approvals: &[VerifiedApproval]) -> Vec<String> {
    let mut ids: Vec<String> = approvals.iter().map(|a| a.admin_id.clone()).collect();
    ids.sort();
    ids.dedup();
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_orders_rules_and_validates() {
        let rules = vec![
            RuleVersion {
                rule_id: "b".into(),
                version: 2,
                cedar: r#"@id("b") forbid(principal, action, resource);"#.into(),
            },
            RuleVersion {
                rule_id: "a".into(),
                version: 1,
                cedar: r#"@id("a") permit(principal, action, resource);"#.into(),
            },
        ];
        let text = compose(&rules);
        assert!(text.find("@id(\"a\")").unwrap() < text.find("@id(\"b\")").unwrap());
        let engine = sinete_core::policy::PolicyEngine::new(&text).unwrap();
        assert_eq!(engine.len(), 2);
        assert_eq!(compose(&[]), "");
    }
}
