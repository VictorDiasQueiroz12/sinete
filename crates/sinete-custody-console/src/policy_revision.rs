use sinete_core::id::ActorId;
use sinete_db::custody_sso::{self, Error};
use sqlx::{PgPool, Postgres, Transaction};

use crate::{
    auth::{AuthError, validate_name},
    oidc::OidcClient,
};

pub(crate) async fn binding(pool: &PgPool, client: &OidcClient) -> Result<[u8; 32], AuthError> {
    custody_sso::binding(pool, fingerprint(client)?, client.is_versioned())
        .await
        .map_err(|error| match error {
            Error::Inactive => AuthError::InactiveSsoPolicy,
            other => other.into(),
        })
}

pub(crate) async fn require_current(
    tx: &mut Transaction<'_, Postgres>,
    binding: &[u8],
) -> Result<(), AuthError> {
    custody_sso::require_current(tx, binding)
        .await
        .map_err(AuthError::from)
}

pub(crate) async fn active_revision(pool: &PgPool) -> Result<i64, AuthError> {
    custody_sso::active_revision(pool)
        .await
        .map_err(AuthError::from)
}

pub(crate) async fn activate(
    pool: &PgPool,
    client: &OidcClient,
    origin: &str,
    expected_revision: i64,
    operator: &str,
) -> Result<i64, AuthError> {
    validate_name(operator)?;
    if expected_revision < 0 {
        return Err(AuthError::Input);
    }
    let admin = client.admin_policy().ok_or(AuthError::RequiredSso)?;
    custody_sso::activate(
        pool,
        fingerprint(client)?,
        origin,
        &admin.organization,
        expected_revision,
        &ActorId::new(format!("operator:{operator}")),
    )
    .await
    .map_err(AuthError::from)
}

fn fingerprint(client: &OidcClient) -> Result<&[u8; 32], AuthError> {
    client
        .registration()
        .try_into()
        .map_err(|_| AuthError::Data)
}

impl From<Error> for AuthError {
    fn from(error: Error) -> Self {
        match error {
            Error::Conflict => AuthError::Conflict,
            Error::Inactive => AuthError::Unauthorized,
            Error::InstallationMismatch => AuthError::SsoInstallationMismatch,
            Error::Audit => AuthError::Audit,
            _ => AuthError::Storage,
        }
    }
}
