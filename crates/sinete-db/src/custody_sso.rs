//! Active policy and session registrations for the browser custody console.

use aws_lc_rs::digest::{Context, SHA256};
use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::id::ActorId;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::custody_ledger;

/// An error reading, activating or enforcing a custody SSO policy.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The caller based its activation on a policy that has already changed.
    #[error("the custody SSO policy revision has changed")]
    Conflict,
    /// The configured policy or process registration is not active.
    #[error("the configured custody SSO policy is not active")]
    Inactive,
    /// The proposed origin or organization differs from the installation record.
    #[error("the custody SSO policy must use the installed console origin and organization name")]
    InstallationMismatch,
    /// Bootstrap cannot replace an existing policy or pending identity.
    #[error(
        "bootstrap did not change the database: restore the prepared policy and subject, or use policy-status and an explicit activate-policy"
    )]
    AlreadyPrepared,
    /// Initial identity changes only apply before the first verified login.
    #[error(
        "the initial administrator cannot be changed on an installed organization; omit --initial-admin-subject"
    )]
    AlreadyInstalled,
    /// The initial binding is missing, or a different policy may change which identity it names.
    #[error(
        "activating SSO before installation requires --initial-admin-subject when the binding is missing or the policy changes"
    )]
    PendingBindingRequired,
    /// The revision counter has reached the end of its range.
    #[error("the custody SSO policy revision cannot advance")]
    Exhausted,
    /// The schema is missing, or a Postgres operation failed.
    #[error("the custody SSO policy database operation failed")]
    Storage,
    /// Applying the revision could not be recorded in the ledger.
    #[error("the custody SSO policy audit write failed")]
    Audit,
}

/// Returns the current revision number without modifying the installation.
///
/// # Errors
///
/// Returns an error if the policy table or its singleton row is unavailable.
pub async fn active_revision(pool: &PgPool) -> Result<i64, Error> {
    sqlx::query_scalar("SELECT revision FROM custody.sso_policy WHERE singleton")
        .fetch_one(pool)
        .await
        .map_err(database_error)
}

/// Resolves the supplied configuration to the registration for this revision.
///
/// A current process must keep this binding for its lifetime. Resolving it
/// again serving a request would silently rebind an old process after a
/// rollback to equal policy contents.
///
/// # Errors
///
/// Returns an error if the policy is unavailable or the fingerprint is not
/// active. Until the operator runs `activate-policy`, the active revision is 0
/// and no fingerprint is active, so there is no login.
pub async fn binding(pool: &PgPool, fingerprint: &[u8; 32]) -> Result<[u8; 32], Error> {
    let (stored, registration) = sqlx::query_as::<_, (Option<Vec<u8>>, Option<Vec<u8>>)>(
        "SELECT fingerprint, registration FROM custody.sso_policy WHERE singleton",
    )
    .fetch_one(pool)
    .await
    .map_err(database_error)?;

    if stored.as_deref() != Some(fingerprint.as_slice()) {
        return Err(Error::Inactive);
    }
    registration
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::Storage)
}

/// Checks and locks the active registration until the console operation ends.
///
/// Call before locking the installation, user or session. This serializes
/// session and pending-login writes against the operator's policy activation.
///
/// # Errors
///
/// Returns an error if the registration is no longer active or the policy
/// cannot be locked.
pub async fn require_current(
    tx: &mut Transaction<'_, Postgres>,
    registration: &[u8],
) -> Result<(), Error> {
    let active: Option<bool> = sqlx::query_scalar("SELECT custody.sso_policy_lock($1)")
        .bind(registration)
        .fetch_one(&mut **tx)
        .await
        .map_err(database_error)?;
    if active == Some(true) {
        Ok(())
    } else {
        Err(Error::Inactive)
    }
}

/// Activates the supplied fingerprint with the schema-owner credentials.
///
/// The expected revision is an optimistic concurrency check. Each successful
/// activation issues a new registration, revokes existing custody sessions,
/// their A1 grants, and pending logins, and records the action atomically.
/// Reusing the prior fingerprint after rollback creates another registration.
/// An initialized installation retains its exact public origin and organization
/// name. Pass the values used to construct the supplied fingerprint. Before
/// installation, use [`update_policy`] to bind the administrator on activation
/// unless the same policy already has a pending binding.
///
/// # Errors
///
/// Returns an error if the revision is stale, the origin or organization does
/// not match the installation, an initial binding is required, the transaction
/// fails, or the audit write fails. No activation is committed before
/// revocations and audit succeed.
pub async fn activate(
    pool: &PgPool,
    fingerprint: &[u8; 32],
    origin: &str,
    organization_name: &str,
    expected_revision: i64,
    operator: &ActorId,
) -> Result<i64, Error> {
    update_policy(
        pool,
        fingerprint,
        origin,
        organization_name,
        PolicyUpdate::Activate {
            expected_revision,
            administrator: None,
        },
        operator,
    )
    .await
}

/// Explicit initial administrator binding, taken from the configured issuer
/// and the operator's exact subject for that client.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InitialAdmin<'a> {
    /// Exact issuer from the validated policy.
    pub issuer: &'a str,
    /// Stable OIDC subject, not email or display name.
    pub subject: &'a str,
}

/// Which policy write the operator requested.
pub enum PolicyUpdate<'a> {
    /// Set the first policy and its administrator once, or check a retry.
    Prepare(InitialAdmin<'a>),
    /// Explicitly advance the revision, optionally correcting the pending binding.
    Activate {
        /// Revision observed by the operator.
        expected_revision: i64,
        /// A replacement binding, only before the organization is verified.
        administrator: Option<InitialAdmin<'a>>,
    },
}

/// Prepares the initial policy or explicitly advances it.
///
/// A successful preparation retry returns the current revision without any
/// writes. A policy change and any pending binding change commit with audit.
///
/// # Errors
/// Returns an error on a conflicting input, unavailable database or failed audit.
pub async fn update_policy(
    pool: &PgPool,
    fingerprint: &[u8; 32],
    origin: &str,
    organization_name: &str,
    update: PolicyUpdate<'_>,
    operator: &ActorId,
) -> Result<i64, Error> {
    let mut tx = pool.begin().await.map_err(database_error)?;
    let (current, stored): (i64, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT revision, fingerprint FROM custody.sso_policy WHERE singleton FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(database_error)?;
    let (organization, issuer, subject): (Option<Uuid>, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT organization_id, bootstrap_issuer, bootstrap_subject
             FROM custody.console_installation WHERE singleton FOR UPDATE",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(database_error)?;
    verify_installation(&mut tx, organization, origin, organization_name).await?;
    let existing = issuer
        .as_deref()
        .zip(subject.as_deref())
        .map(|(issuer, subject)| InitialAdmin { issuer, subject });
    let plan = update.plan(
        current,
        stored.as_deref() == Some(fingerprint.as_slice()),
        organization.is_some(),
        existing,
    )?;
    let UpdatePlan::Write(administrator) = plan else {
        tx.commit().await.map_err(database_error)?;
        return Ok(current);
    };
    if let Some(admin) = administrator {
        sqlx::query(
            "UPDATE custody.console_installation SET bootstrap_issuer = $1, bootstrap_subject = $2
             WHERE singleton",
        )
        .bind(admin.issuer)
        .bind(admin.subject)
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
    }
    let revision = current.checked_add(1).ok_or(Error::Exhausted)?;
    let mut hash = Context::new(&SHA256);
    // A fixed hash input, not a version: active registrations were hashed with it.
    hash.update(b"sinete.custody.sso-registration.v1\0");
    hash.update(&revision.to_be_bytes());
    hash.update(fingerprint);
    let registration = hash.finish();
    sqlx::query(
        "UPDATE custody.sso_policy SET revision = $1, fingerprint = $2, registration = $3
         WHERE singleton",
    )
    .bind(revision)
    .bind(fingerprint.as_slice())
    .bind(registration.as_ref())
    .execute(&mut *tx)
    .await
    .map_err(database_error)?;

    // Match the session-first order of logout and disablement. Deleting a
    // session also deletes its attached pending logins and A1 grants.
    sqlx::query("DELETE FROM custody.console_sessions")
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
    sqlx::query("DELETE FROM custody.console_oidc_pending")
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;

    let mut event = AuditEvent::new(EventKind::RuleChanged, operator.clone())
        .with("action", "console.sso_policy.activated")
        .with("revision", revision.to_string())
        .with("previous_revision", current.to_string());
    if let Some(organization) = organization {
        event = event.with("organization_id", organization.to_string());
    }
    if let Some(admin) = administrator {
        event = event
            .with("initial_admin_issuer", admin.issuer)
            .with("initial_admin_subject", admin.subject);
    }
    custody_ledger::append(&mut tx, &event)
        .await
        .map_err(|_| Error::Audit)?;
    tx.commit().await.map_err(database_error)?;
    Ok(revision)
}

enum UpdatePlan<'a> {
    Unchanged,
    Write(Option<InitialAdmin<'a>>),
}

impl<'a> PolicyUpdate<'a> {
    fn plan(
        self,
        revision: i64,
        same_policy: bool,
        installed: bool,
        pending: Option<InitialAdmin<'_>>,
    ) -> Result<UpdatePlan<'a>, Error> {
        match self {
            Self::Prepare(admin) if revision != 0 => {
                if same_policy && (installed || pending == Some(admin)) {
                    Ok(UpdatePlan::Unchanged)
                } else {
                    Err(Error::AlreadyPrepared)
                }
            }
            Self::Prepare(_) if installed => Err(Error::AlreadyInstalled),
            Self::Prepare(admin) => Ok(UpdatePlan::Write(Some(admin))),
            Self::Activate {
                expected_revision, ..
            } if revision != expected_revision => Err(Error::Conflict),
            Self::Activate {
                administrator: Some(_),
                ..
            } if installed => Err(Error::AlreadyInstalled),
            Self::Activate {
                administrator: None,
                ..
            } if !installed && (pending.is_none() || !same_policy) => {
                Err(Error::PendingBindingRequired)
            }
            Self::Activate { administrator, .. } => Ok(UpdatePlan::Write(administrator)),
        }
    }
}

async fn verify_installation(
    tx: &mut Transaction<'_, Postgres>,
    organization: Option<Uuid>,
    origin: &str,
    organization_name: &str,
) -> Result<(), Error> {
    if let Some(organization) = organization {
        let matches_installation: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM custody.console_organizations
             WHERE id = $1 AND origin = $2 AND name = $3
             FOR SHARE",
        )
        .bind(organization)
        .bind(origin)
        .bind(organization_name)
        .fetch_optional(&mut **tx)
        .await
        .map_err(database_error)?;
        if matches_installation.is_none() {
            return Err(Error::InstallationMismatch);
        }
    }
    Ok(())
}

fn database_error(error: sqlx::Error) -> Error {
    match error {
        sqlx::Error::Database(db) if db.code().as_deref() == Some("55P03") => Error::Conflict,
        _ => Error::Storage,
    }
}
