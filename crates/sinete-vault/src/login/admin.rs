//! Administration the Vault owns after login moved into it (plan 0003, slice L7).
//!
//! - `require_admin` and `disable_user`: the checks and the write behind
//!   `POST /admin/users/{id}/disable`, ported from the console's `require_admin`
//!   and `store::disable_user`. The caller runs both in one transaction, so the
//!   disablement, the deleted sessions and the ledger event commit together or
//!   not at all.
//! - [`check_policy`] and [`activate_policy`]: the operator commands of the same
//!   names, ported from `sinete-site` so the `sinete` binary no longer needs the
//!   console for them. They read the top-level `public_origin`, `[login]` and
//!   `[unsafe]` of `sinete.toml` (see [`PolicyInputs::from_installation`]).
//!   `check_policy` also compares the mounted policy with the active revision
//!   when it is given the database.

use std::path::PathBuf;

use sinete_core::audit::EventKind;
use sinete_core::id::ActorId;
use sinete_db::custody_sso;
use sinete_keys::a1::LoginPendingKey;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::fetch::FetchGuard;
use super::oidc::{self, OidcClient, OidcError, OidcFiles, Origin};
use super::{LoginError, session, store};
use crate::Installation;

/// Why an administrator action was refused or failed. The variants carry no
/// data: a database error can echo key values.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AdminError {
    /// No live session, or the session is not valid for this origin and
    /// registration.
    #[error("unauthorized")]
    Unauthorized,
    /// The session holds no administrator role, or the action is not allowed
    /// (disabling oneself).
    #[error("forbidden")]
    Forbidden,
    /// The account could hold the administrator role after a fresh MFA
    /// confirmation, but the session does not hold it now.
    #[error("recent confirmation required")]
    AssuranceRequired,
    /// The user does not exist in the administrator's organization, or is
    /// already disabled.
    #[error("conflicting login state")]
    Conflict,
    /// The SSO registration is no longer the active one.
    #[error("inactive custody SSO registration")]
    InactivePolicy,
    /// The audit event could not be linked into the ledger.
    #[error("login audit write failed")]
    Audit,
    /// The database failed or refused the statement.
    #[error("login storage failed")]
    Storage,
}

impl From<LoginError> for AdminError {
    fn from(error: LoginError) -> Self {
        match error {
            LoginError::Unauthorized => Self::Unauthorized,
            LoginError::InactivePolicy => Self::InactivePolicy,
            LoginError::Conflict => Self::Conflict,
            LoginError::Audit => Self::Audit,
            _ => Self::Storage,
        }
    }
}

impl From<sqlx::Error> for AdminError {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}

/// The administrator behind the session cookie that hashes to `hash`, for
/// `origin`.
///
/// Locks, in this order and until the transaction ends, the active policy row,
/// the user and the session, the way the console's `require_admin` does, so a
/// policy activation, a role observation or a logout cannot interleave with
/// what the caller writes next in `tx`. The role counts only while the
/// account's last observation still grants it and the lease has not ended
/// ([`session::access`]).
///
/// # Errors
/// [`AdminError::InactivePolicy`] when the client's registration is not the
/// active one; [`AdminError::Unauthorized`] when no live session matches;
/// [`AdminError::AssuranceRequired`] when only a fresh confirmation would make
/// the session an administrator; [`AdminError::Forbidden`] otherwise.
pub(crate) async fn require_admin(
    tx: &mut Transaction<'_, Postgres>,
    client: &OidcClient,
    origin: &str,
    hash: &[u8],
) -> Result<store::Session, AdminError> {
    store::require_current(tx, client.registration()).await?;
    let session = store::session_by_hash(&mut **tx, origin, hash, true)
        .await?
        .ok_or(AdminError::Unauthorized)?;
    let (session, _local) = session::access(&mut **tx, client, session)
        .await?
        .ok_or(AdminError::Unauthorized)?;
    if session.is_admin {
        Ok(session)
    } else if session::eligible(&mut **tx, client, &session, true).await? {
        Err(AdminError::AssuranceRequired)
    } else {
        Err(AdminError::Forbidden)
    }
}

/// Disables the user `id` of the administrator's organization, deletes that
/// user's sessions and links the event into the ledger, all in `tx`.
///
/// The console's copy also revoked the open enrollment grants the user had
/// issued. Those belong to the local login, which the Vault does not serve.
///
/// # Errors
/// [`AdminError::Forbidden`] when `id` is the administrator's own account;
/// [`AdminError::Conflict`] when no enabled user of the administrator's
/// organization has that id; [`AdminError::Audit`] when the ledger append
/// fails, in which case the caller must roll back.
pub(crate) async fn disable_user(
    tx: &mut Transaction<'_, Postgres>,
    actor: &store::Session,
    id: Uuid,
) -> Result<(), AdminError> {
    if id == actor.user_id {
        return Err(AdminError::Forbidden);
    }
    let disabled = sqlx::query(
        "UPDATE custody.console_users SET disabled_at = clock_timestamp()
         WHERE id = $1 AND organization_id = $2 AND disabled_at IS NULL",
    )
    .bind(id)
    .bind(actor.organization_id)
    .execute(&mut **tx)
    .await?;
    if disabled.rows_affected() != 1 {
        return Err(AdminError::Conflict);
    }
    sqlx::query("DELETE FROM custody.console_sessions WHERE user_id = $1")
        .bind(id)
        .execute(&mut **tx)
        .await?;
    store::audit(
        tx,
        &store::user_event(EventKind::RuleChanged, actor.user_id, actor.organization_id)
            .with("action", "console.user.disabled")
            .with("user_id", id.to_string()),
    )
    .await?;
    Ok(())
}

/// Where the operator commands find the policy file and the public origin,
/// and how they reach the identity provider.
#[derive(Clone, Debug)]
pub struct PolicyInputs {
    /// The policy file (`login.policy_file`).
    policy: PathBuf,
    /// The CA bundle for the identity provider (`login.ca_file`).
    ca: Option<PathBuf>,
    /// Applies the installation's `unsafe.private_idp_addresses` setting.
    fetch: FetchGuard,
    /// The installation's public origin (`public_origin`).
    origin: String,
}

/// Why a policy command failed. The messages are fixed categories: they carry
/// nothing of the policy file, the provider's answer or a secret.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// The origin is not a canonical HTTPS origin.
    #[error("public_origin is not a valid login origin")]
    Origin,
    /// `public_origin` is not set.
    #[error("public_origin is required")]
    OriginMissing,
    /// No policy file is configured.
    #[error("the [login] table with policy_file is required")]
    NotConfigured,
    /// The operator name or the expected revision is not acceptable.
    #[error("invalid operator name or revision")]
    Input,
    /// The subject is not a valid nonempty OIDC subject.
    #[error(
        "--initial-admin-subject must be the exact nonempty OIDC subject for this client (up to 255 ASCII characters, no spaces or controls)"
    )]
    InitialSubject,
    /// The policy file or the provider's discovery was refused.
    #[error("{0}")]
    Provider(String),
    /// The installation's revision is not the one the operator expected.
    #[error("the custody SSO policy revision has changed; read policy-status before retrying")]
    Conflict,
    /// The mounted policy is valid but is not the installation's active
    /// revision, so a Vault started with it serves no login.
    #[error("the mounted policy is not the active revision")]
    NotActive,
    /// The origin or organization differs from the installation record.
    #[error("the custody SSO policy must use the installed public origin and organization name")]
    InstallationMismatch,
    /// The activation could not be recorded in the ledger.
    #[error("the custody SSO policy audit write failed")]
    Audit,
    /// The database failed.
    #[error("the custody SSO policy database operation failed")]
    Storage,
    /// Preparation or pending identity correction was refused.
    #[error(transparent)]
    Bootstrap(custody_sso::Error),
}

impl From<OidcError> for PolicyError {
    fn from(error: OidcError) -> Self {
        // The display of an `OidcError` is one of its fixed categories.
        Self::Provider(error.to_string())
    }
}

impl From<custody_sso::Error> for PolicyError {
    fn from(error: custody_sso::Error) -> Self {
        match error {
            custody_sso::Error::Conflict => Self::Conflict,
            custody_sso::Error::Inactive => Self::NotActive,
            custody_sso::Error::InstallationMismatch => Self::InstallationMismatch,
            custody_sso::Error::Audit => Self::Audit,
            custody_sso::Error::AlreadyPrepared
            | custody_sso::Error::AlreadyInstalled
            | custody_sso::Error::PendingBindingRequired => Self::Bootstrap(error),
            _ => Self::Storage,
        }
    }
}

impl PolicyInputs {
    /// The inputs of the installation's top-level settings.
    ///
    /// # Errors
    ///
    /// [`PolicyError::OriginMissing`] without `public_origin` and
    /// [`PolicyError::NotConfigured`] without `[login]`.
    pub fn from_installation(installation: &Installation) -> Result<Self, PolicyError> {
        let origin = installation
            .public_origin
            .clone()
            .ok_or(PolicyError::OriginMissing)?;
        let login = installation
            .login
            .as_ref()
            .ok_or(PolicyError::NotConfigured)?;
        Ok(Self {
            policy: login.policy_file.clone(),
            ca: login.ca_file.clone(),
            fetch: FetchGuard::new(installation.private_idp_addresses),
            origin,
        })
    }

    #[cfg(all(test, sinete_db_tests))]
    pub(crate) fn with_test_fetch(mut self, fetch: FetchGuard) -> Self {
        self.fetch = fetch;
        self
    }

    async fn client(&self) -> Result<OidcClient, PolicyError> {
        let files = OidcFiles {
            policy: self.policy.clone(),
            ca: self.ca.clone(),
        };
        let origin = Origin::parse(&self.origin).map_err(|_| PolicyError::Origin)?;
        // Neither command seals a login, so the key is one nothing can reopen.
        let key = LoginPendingKey::ephemeral().map_err(|_| PolicyError::Storage)?;
        Ok(oidc::configured(&files, &origin, key, &self.fetch).await?)
    }
}

/// What `check-policy` found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyCheck {
    /// The file and the provider are valid. No database was given, so the
    /// policy was not compared with the active revision.
    Valid,
    /// The file and the provider are valid, and the mounted policy is the
    /// installation's active revision, which is this one.
    Active {
        /// The active revision number.
        revision: i64,
    },
}

/// Checks the mounted policy file and the provider's metadata for the public
/// origin, without modifying the installation (`check-policy`). Given the
/// database, it also compares the policy's registration with the active
/// revision, the comparison the Vault makes when it starts.
///
/// # Errors
/// An invalid origin, policy file or provider; with `database`,
/// [`PolicyError::NotActive`] when the mounted policy is not the active
/// revision, and a storage error when the revision cannot be read.
pub async fn check_policy(
    inputs: &PolicyInputs,
    database: Option<&PgPool>,
) -> Result<PolicyCheck, PolicyError> {
    let client = inputs.client().await?;
    let Some(pool) = database else {
        return Ok(PolicyCheck::Valid);
    };
    let fingerprint: &[u8; 32] = client
        .registration()
        .try_into()
        .map_err(|_| PolicyError::Storage)?;
    let revision = active_revision_of(pool, fingerprint).await?;
    Ok(PolicyCheck::Active { revision })
}

/// The active revision number, when the policy whose registration computes to
/// `fingerprint` is that revision.
async fn active_revision_of(pool: &PgPool, fingerprint: &[u8; 32]) -> Result<i64, PolicyError> {
    let revision = custody_sso::active_revision(pool).await?;
    // Even revision zero needs an activation.
    custody_sso::binding(pool, fingerprint).await?;
    Ok(revision)
}

/// The schema owner's intent for a policy write.
pub enum PolicyAction<'a> {
    /// Prepare a new installation without replacing an active policy.
    Prepare {
        /// Exact `sub` of the administrator for the configured OIDC client.
        subject: &'a str,
    },
    /// Deliberately advance the active revision.
    Activate {
        /// Revision obtained from `policy-status`.
        expected_revision: i64,
        /// Explicitly bind or correct the first administrator, before first login.
        subject: Option<&'a str>,
    },
}

/// Writes the mounted policy under the schema owner's authority after
/// verifying discovery, without granting a session or passkey.
///
/// Returns the new revision.
///
/// # Errors
/// An invalid operator name, revision, origin, policy file or provider; a
/// revision that changed; an origin or organization that differs from the
/// installation's; a failed ledger append.
pub async fn write_policy(
    inputs: &PolicyInputs,
    pool: &PgPool,
    action: PolicyAction<'_>,
    operator: &str,
) -> Result<i64, PolicyError> {
    let subject = match action {
        PolicyAction::Prepare { subject } => Some(subject),
        PolicyAction::Activate {
            expected_revision,
            subject,
        } if expected_revision >= 0 => subject,
        PolicyAction::Activate { .. } => return Err(PolicyError::Input),
    };
    if !valid_name(operator) {
        return Err(PolicyError::Input);
    }
    if subject.is_some_and(|s| {
        s.is_empty()
            || s.len() > 255
            || !s.is_ascii()
            || s.chars().any(char::is_whitespace)
            || s.chars().any(char::is_control)
    }) {
        return Err(PolicyError::InitialSubject);
    }
    let client = inputs.client().await?;
    let admin = client.admin_policy();
    let binding = |subject| custody_sso::InitialAdmin {
        issuer: client.issuer(),
        subject,
    };
    let update = match action {
        PolicyAction::Prepare { subject } => custody_sso::PolicyUpdate::Prepare(binding(subject)),
        PolicyAction::Activate {
            expected_revision,
            subject,
        } => custody_sso::PolicyUpdate::Activate {
            expected_revision,
            administrator: subject.map(binding),
        },
    };
    let fingerprint: &[u8; 32] = client
        .registration()
        .try_into()
        .map_err(|_| PolicyError::Storage)?;
    Ok(custody_sso::update_policy(
        pool,
        fingerprint,
        &inputs.origin,
        &admin.organization,
        update,
        &ActorId::new(format!("operator:{operator}")),
    )
    .await?)
}

/// The operator name rule of the console's `validate_name`: no surrounding
/// whitespace, 1 to 120 characters, no control characters.
fn valid_name(value: &str) -> bool {
    value.trim() == value
        && (1..=120).contains(&value.chars().count())
        && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_names_follow_the_console_rule() {
        assert!(valid_name("ana"));
        assert!(valid_name(&"a".repeat(120)));
        assert!(!valid_name(""));
        assert!(!valid_name(" ana"));
        assert!(!valid_name("ana "));
        assert!(!valid_name("an\na"));
        assert!(!valid_name(&"a".repeat(121)));
    }

    #[test]
    fn the_inputs_come_only_from_the_top_level_settings() {
        let installation = Installation {
            public_origin: Some("https://sinete.example.test".into()),
            login: Some(crate::LoginConfig {
                policy_file: "/etc/sinete/policy.toml".into(),
                ca_file: Some("/etc/sinete/ca.pem".into()),
            }),
            private_idp_addresses: true,
            ..Installation::default()
        };
        let inputs = PolicyInputs::from_installation(&installation).unwrap();
        assert_eq!(inputs.policy, PathBuf::from("/etc/sinete/policy.toml"));
        assert_eq!(inputs.ca, Some(PathBuf::from("/etc/sinete/ca.pem")));
        assert_eq!(inputs.origin, "https://sinete.example.test");

        let no_login = Installation {
            login: None,
            ..installation.clone()
        };
        assert!(matches!(
            PolicyInputs::from_installation(&no_login),
            Err(PolicyError::NotConfigured)
        ));
        let no_origin = Installation {
            public_origin: None,
            ..installation
        };
        assert!(matches!(
            PolicyInputs::from_installation(&no_origin),
            Err(PolicyError::OriginMissing)
        ));
        assert!(PolicyError::NotConfigured.to_string().contains("[login]"));
        assert!(
            PolicyError::OriginMissing
                .to_string()
                .contains("public_origin")
        );
    }

    #[test]
    fn database_errors_map_without_carrying_data() {
        assert!(matches!(
            AdminError::from(LoginError::Audit),
            AdminError::Audit
        ));
        assert!(matches!(
            AdminError::from(LoginError::Random),
            AdminError::Storage
        ));
        assert!(matches!(
            PolicyError::from(custody_sso::Error::Conflict),
            PolicyError::Conflict
        ));
        assert!(matches!(
            PolicyError::from(custody_sso::Error::Exhausted),
            PolicyError::Storage
        ));
        // An inactive registration is told apart from a storage failure: the
        // operator needs to know the file is fine and the revision is not.
        assert!(matches!(
            PolicyError::from(custody_sso::Error::Inactive),
            PolicyError::NotActive
        ));
        assert_eq!(
            PolicyError::NotActive.to_string(),
            "the mounted policy is not the active revision"
        );
    }
}

/// The comparison `check-policy` makes against the database.
#[cfg(all(test, sinete_db_tests))]
mod active_tests {
    use super::*;

    const ACTIVE: [u8; 32] = [3; 32];
    const OTHER: [u8; 32] = [4; 32];

    async fn activate(pool: &PgPool, revision: i64) {
        sqlx::query(
            "UPDATE custody.sso_policy SET revision = $2, fingerprint = $1, registration = $1
             WHERE singleton",
        )
        .bind(&ACTIVE[..])
        .bind(revision)
        .execute(pool)
        .await
        .unwrap();
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn the_mounted_policy_is_the_active_one_only_when_its_fingerprint_is(pool: PgPool) {
        activate(&pool, 3).await;
        assert_eq!(active_revision_of(&pool, &ACTIVE).await.unwrap(), 3);
        assert!(matches!(
            active_revision_of(&pool, &OTHER).await,
            Err(PolicyError::NotActive)
        ));
        // The same file on a later revision still matches, and says which.
        activate(&pool, 4).await;
        assert_eq!(active_revision_of(&pool, &ACTIVE).await.unwrap(), 4);
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn an_installation_without_an_activation_has_no_active_policy(pool: PgPool) {
        // Revision zero: no policy was ever activated.
        assert!(matches!(
            active_revision_of(&pool, &ACTIVE).await,
            Err(PolicyError::NotActive)
        ));
    }
}
