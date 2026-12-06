//! Administration the Vault owns after login moved into it (plan 0003, slice L7).
//!
//! - [`require_admin`] and [`disable_user`]: the checks and the write behind
//!   `POST /admin/users/{id}/disable`, ported from the console's `require_admin`
//!   and `store::disable_user`. The caller runs both in one transaction, so the
//!   disablement, the deleted sessions and the ledger event commit together or
//!   not at all.
//! - [`check_policy`] and [`activate_policy`]: the operator commands of the same
//!   names, ported from `sinete-site` so the `sinete` binary no longer needs the
//!   console for them. The command lines are unchanged.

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
/// The console's variables, which the operator's jobs still set until the
/// console stops reading them (plan 0003, section 4.6).
const CONSOLE_POLICY_ENV: &str = "SINETE_CONSOLE_OIDC_CONFIG";
const CONSOLE_CA_ENV: &str = "SINETE_CONSOLE_OIDC_CA_FILE";

/// Where the operator commands find the policy file and how they reach the
/// identity provider.
#[derive(Clone, Debug, Default)]
pub struct PolicyInputs {
    /// The policy file from the settings file (`custody.oidc_config_file`). When
    /// `None`, `SINETE_VAULT_OIDC_CONFIG` and then `SINETE_CONSOLE_OIDC_CONFIG`
    /// name it.
    pub policy: Option<PathBuf>,
    /// The CA bundle from the settings file (`custody.oidc_ca_file`). When
    /// `None`, `SINETE_VAULT_OIDC_CA_FILE` and then
    /// `SINETE_CONSOLE_OIDC_CA_FILE` name it.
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
    /// the file wins over a variable, the Vault's variable over the console's,
    /// and an empty variable counts as unset.
    fn files_with(&self, env: impl Fn(&str) -> Option<OsString>) -> Result<OidcFiles, PolicyError> {
        let first = |names: [&str; 2]| {
            names
                .into_iter()
                .filter_map(&env)
                .find(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        let policy = self
            .policy
            .clone()
            .or_else(|| first([VAULT_POLICY_ENV, CONSOLE_POLICY_ENV]))
            .ok_or(PolicyError::NotConfigured)?;
        let ca = self
            .ca
            .clone()
            .or_else(|| first([VAULT_CA_ENV, CONSOLE_CA_ENV]));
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

/// Checks the mounted policy file and the provider's metadata for `origin`,
/// without modifying the installation (`check-policy`).
///
/// # Errors
/// An invalid origin, policy file or provider.
pub async fn check_policy(inputs: &PolicyInputs, origin: &str) -> Result<(), PolicyError> {
    inputs.client(origin).await.map(|_| ())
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
    fn files_prefer_the_settings_then_the_vault_variables_then_the_consoles() {
        let inputs = PolicyInputs::default();
        let both = env(&[
            (VAULT_POLICY_ENV, "/vault/policy.toml"),
            (CONSOLE_POLICY_ENV, "/console/policy.toml"),
            (CONSOLE_CA_ENV, "/console/ca.pem"),
        ]);
        let files = inputs.files_with(both).unwrap();
        assert_eq!(files.policy, PathBuf::from("/vault/policy.toml"));
        assert_eq!(files.ca, Some(PathBuf::from("/console/ca.pem")));

        let console_only = env(&[(CONSOLE_POLICY_ENV, "/console/policy.toml")]);
        let files = inputs.files_with(console_only).unwrap();
        assert_eq!(files.policy, PathBuf::from("/console/policy.toml"));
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
            .files_with(env(&[
                (VAULT_POLICY_ENV, ""),
                (CONSOLE_POLICY_ENV, "/console/policy.toml"),
            ]))
            .unwrap();
        assert_eq!(files.policy, PathBuf::from("/console/policy.toml"));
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
    }
}
