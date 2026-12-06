//! Administration the Vault owns after login moved into it (plan 0003, slice L7).
//!
//! - `require_admin` and `disable_user`: the checks and the write behind
//!   `POST /admin/users/{id}/disable`, ported from the console's `require_admin`
//!   and `store::disable_user`. The caller runs both in one transaction, so the
//!   disablement, the deleted sessions and the ledger event commit together or
//!   not at all.
//! - [`check_policy`] and [`activate_policy`]: the operator commands of the same
//!   names, ported from `sinete-site` so the `sinete` binary no longer needs the
//!   console for them. `check_policy` also compares the mounted policy with the
//!   active revision when it is given the database.

use std::{ffi::OsString, path::PathBuf};

use sinete_core::{audit::EventKind, id::ActorId};
use sinete_db::custody_sso;
use sinete_keys::a1::LoginPendingKey;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::{
    LoginError,
    fetch::FetchGuard,
    oidc::{OidcClient, OidcError, OidcFiles, Origin, configured},
    session, store,
};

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

/// Variable naming the Vault's policy file.
const VAULT_POLICY_ENV: &str = "SINETE_VAULT_OIDC_CONFIG";
/// Variable naming the Vault's identity-provider CA bundle.
const VAULT_CA_ENV: &str = "SINETE_VAULT_OIDC_CA_FILE";

/// Where the operator commands find the policy file and how they reach the
/// identity provider.
#[derive(Clone, Debug, Default)]
pub struct PolicyInputs {
    /// The policy file from the settings file (`custody.oidc_config_file`). When
    /// `None`, `SINETE_VAULT_OIDC_CONFIG` names it.
    pub policy: Option<PathBuf>,
    /// The CA bundle from the settings file (`custody.oidc_ca_file`). When
    /// `None`, `SINETE_VAULT_OIDC_CA_FILE` names it.
    pub ca: Option<PathBuf>,
    /// Whether loopback and private addresses may host the provider
    /// (`custody.allow_private_addresses`).
    pub allow_private_addresses: bool,
}

/// Why a policy command failed. The messages are fixed categories: they carry
/// nothing of the policy file, the provider's answer or a secret.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// The origin is not a canonical HTTPS origin.
    #[error("the console origin is not a valid login origin")]
    Origin,
    /// No policy file is configured.
    #[error("no OIDC policy file is configured")]
    NotConfigured,
    /// The operator name or the expected revision is not acceptable.
    #[error("invalid operator name or revision")]
    Input,
    /// The policy file or the provider's discovery was refused.
    #[error("{0}")]
    Provider(String),
    /// A legacy policy file that turns login off.
    #[error("the policy file does not enable login")]
    Disabled,
    /// The policy maps no administrator role.
    #[error("the policy file maps no administrator role")]
    NoAdministrator,
    /// The installation's revision is not the one the operator expected.
    #[error("the custody SSO policy revision has changed")]
    Conflict,
    /// The mounted policy is valid but is not the installation's active
    /// revision, so a Vault started with it serves no login.
    #[error("the mounted policy is not the active revision")]
    NotActive,
    /// The origin or organization differs from the installation record.
    #[error("the custody SSO policy must use the installed console origin and organization name")]
    InstallationMismatch,
    /// The activation could not be recorded in the ledger.
    #[error("the custody SSO policy audit write failed")]
    Audit,
    /// The database failed.
    #[error("the custody SSO policy database operation failed")]
    Storage,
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
            _ => Self::Storage,
        }
    }
}

impl PolicyInputs {
    fn files(&self) -> Result<OidcFiles, PolicyError> {
        self.files_with(process_env)
    }

    /// As [`files`](Self::files) with the environment passed in. A setting of
    /// the file wins over a variable, and an empty
    /// variable counts as unset.
    fn files_with(&self, env: impl Fn(&str) -> Option<OsString>) -> Result<OidcFiles, PolicyError> {
        let first = |name: &str| {
            env(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        let policy = self
            .policy
            .clone()
            .or_else(|| first(VAULT_POLICY_ENV))
            .ok_or(PolicyError::NotConfigured)?;
        let ca = self.ca.clone().or_else(|| first(VAULT_CA_ENV));
        Ok(OidcFiles { policy, ca })
    }

    async fn client(&self, origin: &str) -> Result<OidcClient, PolicyError> {
        let files = self.files()?;
        let origin = Origin::parse(origin).map_err(|_| PolicyError::Origin)?;
        // Neither command seals a login, so the key is one nothing can reopen.
        let key = LoginPendingKey::ephemeral().map_err(|_| PolicyError::Storage)?;
        let fetch = FetchGuard::new(self.allow_private_addresses);
        configured(&files, &origin, true, key, &fetch)
            .await?
            .ok_or(PolicyError::Disabled)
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

/// Checks the mounted policy file and the provider's metadata for `origin`,
/// without modifying the installation (`check-policy`). Given the
/// database, it also compares the policy's registration with the active
/// revision, the comparison the Vault makes when it starts.
///
/// # Errors
/// An invalid origin, policy file or provider; with `database`,
/// [`PolicyError::NotActive`] when the mounted policy is not the active
/// revision, and a storage error when the revision cannot be read.
pub async fn check_policy(
    inputs: &PolicyInputs,
    origin: &str,
    database: Option<&PgPool>,
) -> Result<PolicyCheck, PolicyError> {
    let client = inputs.client(origin).await?;
    let Some(pool) = database else {
        return Ok(PolicyCheck::Valid);
    };
    let fingerprint: &[u8; 32] = client
        .registration()
        .try_into()
        .map_err(|_| PolicyError::Storage)?;
    let revision = active_revision_of(pool, fingerprint, client.is_versioned()).await?;
    Ok(PolicyCheck::Active { revision })
}

/// The active revision number, when the policy whose registration computes to
/// `fingerprint` is that revision.
async fn active_revision_of(
    pool: &PgPool,
    fingerprint: &[u8; 32],
    versioned: bool,
) -> Result<i64, PolicyError> {
    let revision = custody_sso::active_revision(pool).await?;
    custody_sso::binding(pool, fingerprint, versioned).await?;
    Ok(revision)
}

/// Activates the mounted policy under the schema owner's authority
/// (`activate-policy`): in one transaction it checks `expected_revision`,
/// records the registration, deletes every browser session and pending login
/// and links the `console.sso_policy.activated` event into the ledger.
///
/// Returns the new revision.
///
/// # Errors
/// An invalid operator name, revision, origin, policy file or provider; a
/// revision that changed; an origin or organization that differs from the
/// installation's; a failed ledger append.
pub async fn activate_policy(
    inputs: &PolicyInputs,
    origin: &str,
    pool: &PgPool,
    expected_revision: i64,
    operator: &str,
) -> Result<i64, PolicyError> {
    if !valid_name(operator) || expected_revision < 0 {
        return Err(PolicyError::Input);
    }
    let client = inputs.client(origin).await?;
    let admin = client.admin_policy().ok_or(PolicyError::NoAdministrator)?;
    let fingerprint: &[u8; 32] = client
        .registration()
        .try_into()
        .map_err(|_| PolicyError::Storage)?;
    Ok(custody_sso::activate(
        pool,
        fingerprint,
        origin,
        &admin.organization,
        expected_revision,
        &ActorId::new(format!("operator:{operator}")),
    )
    .await?)
}

/// The process environment, as [`PolicyInputs::files_with`] reads it.
fn process_env(name: &str) -> Option<OsString> {
    std::env::var_os(name)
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

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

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
    fn files_prefer_the_settings_then_the_vault_variables() {
        let inputs = PolicyInputs::default();
        let both = env(&[
            (VAULT_POLICY_ENV, "/vault/policy.toml"),
            (VAULT_CA_ENV, "/vault/ca.pem"),
        ]);
        let files = inputs.files_with(both).unwrap();
        assert_eq!(files.policy, PathBuf::from("/vault/policy.toml"));
        assert_eq!(files.ca, Some(PathBuf::from("/vault/ca.pem")));

        let policy_only = env(&[(VAULT_POLICY_ENV, "/vault/policy.toml")]);
        let files = inputs.files_with(policy_only).unwrap();
        assert_eq!(files.ca, None);

        let configured = PolicyInputs {
            policy: Some(PathBuf::from("/settings/policy.toml")),
            ca: Some(PathBuf::from("/settings/ca.pem")),
            allow_private_addresses: false,
        };
        let files = configured
            .files_with(env(&[(VAULT_POLICY_ENV, "/vault/policy.toml")]))
            .unwrap();
        assert_eq!(files.policy, PathBuf::from("/settings/policy.toml"));
        assert_eq!(files.ca, Some(PathBuf::from("/settings/ca.pem")));
    }

    #[test]
    fn an_empty_variable_is_unset_and_no_file_is_an_error() {
        let inputs = PolicyInputs::default();
        assert!(matches!(
            inputs.files_with(env(&[(VAULT_POLICY_ENV, "")])),
            Err(PolicyError::NotConfigured)
        ));
        let files = inputs
            .files_with(env(&[(VAULT_POLICY_ENV, "/vault/policy.toml")]))
            .unwrap();
        assert_eq!(files.policy, PathBuf::from("/vault/policy.toml"));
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
        assert_eq!(active_revision_of(&pool, &ACTIVE, true).await.unwrap(), 3);
        assert!(matches!(
            active_revision_of(&pool, &OTHER, true).await,
            Err(PolicyError::NotActive)
        ));
        // The same file on a later revision still matches, and says which.
        activate(&pool, 4).await;
        assert_eq!(active_revision_of(&pool, &ACTIVE, true).await.unwrap(), 4);
    }

    #[sqlx::test(migrator = "sinete_db::MIGRATOR")]
    async fn an_installation_without_an_activation_has_no_active_versioned_policy(pool: PgPool) {
        // Revision zero: a versioned policy was never activated, and only a
        // legacy one is served.
        assert!(matches!(
            active_revision_of(&pool, &ACTIVE, true).await,
            Err(PolicyError::NotActive)
        ));
        assert_eq!(active_revision_of(&pool, &ACTIVE, false).await.unwrap(), 0);
    }
}
