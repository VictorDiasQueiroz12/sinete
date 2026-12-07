//! The signing budget of a person on a computer (plan 0006, decision H6).
//!
//! At most [`SIGNATURES_PER_MINUTE`] a minute and [`SIGNATURES_PER_DAY`] a day
//! (both UTC), counted per person and device by
//! `custody.native_use_spend` in the transaction that signs. A signature the
//! budget does not cover is a denial recorded in the ledger, and a signature
//! that is not made (the transaction rolls back) spends nothing.

use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::shared::{Failure, unavailable};

/// Signatures one person may make per minute on one computer.
pub(super) const SIGNATURES_PER_MINUTE: i32 = 60;
/// Signatures one person may make per day (UTC) on one computer.
pub(super) const SIGNATURES_PER_DAY: i32 = 2_000;
/// Spends one signature of the person's budget on `device`. `false`, with
/// nothing spent, when the minute or the day is used up.
pub(super) async fn spend(
    tx: &mut Transaction<'_, Postgres>,
    organization: Uuid,
    user: Uuid,
    device: &str,
) -> Result<bool, Failure> {
    sqlx::query_scalar("SELECT custody.native_use_spend($1, $2, $3, $4, $5)")
        .bind(organization)
        .bind(user)
        .bind(device)
        .bind(SIGNATURES_PER_MINUTE)
        .bind(SIGNATURES_PER_DAY)
        .fetch_one(&mut **tx)
        .await
        .map_err(unavailable)
}
