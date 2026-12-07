//! Signature allowances per person and certificate and per person and device.
//!
//! Both allowances are charged together in the signing transaction (plan 0006,
//! decision H6). A refusal is recorded without charging either allowance.

use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::shared::{Failure, unavailable};

/// Signatures one person may make per minute per certificate or computer.
pub(super) const SIGNATURES_PER_MINUTE: i32 = 60;
/// Signatures one person may make per UTC day per certificate or computer.
pub(super) const SIGNATURES_PER_DAY: i32 = 2_000;
/// Charges both allowances, or returns the seconds until the exhausted windows reset.
pub(super) async fn spend(
    tx: &mut Transaction<'_, Postgres>,
    organization: Uuid,
    user: Uuid,
    device: &str,
    certificate: Uuid,
) -> Result<Option<u32>, Failure> {
    let wait: i32 = sqlx::query_scalar("SELECT custody.native_use_spend($1, $2, $3, $4, $5, $6)")
        .bind(organization)
        .bind(user)
        .bind(device)
        .bind(certificate)
        .bind(SIGNATURES_PER_MINUTE)
        .bind(SIGNATURES_PER_DAY)
        .fetch_one(&mut **tx)
        .await
        .map_err(unavailable)?;
    let wait = u32::try_from(wait).map_err(unavailable)?;
    Ok((wait > 0).then_some(wait))
}

/// Charges the address budget shared by both native routes. The empty key
/// groups requests for which the gateway supplied no usable client address.
pub(in crate::custody) async fn spend_address(db: &PgPool, address: &str) -> Result<bool, Failure> {
    sqlx::query_scalar("SELECT custody.native_http_spend('address', $1)")
        .bind(address)
        .fetch_one(db)
        .await
        .map_err(unavailable)
}

/// Charges the shared device budget after the session and proof check out.
pub(super) async fn spend_device(
    tx: &mut Transaction<'_, Postgres>,
    device: &str,
) -> Result<bool, Failure> {
    sqlx::query_scalar("SELECT custody.native_http_spend('device', $1)")
        .bind(device)
        .fetch_one(&mut **tx)
        .await
        .map_err(unavailable)
}
