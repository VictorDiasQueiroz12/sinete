//! Deleting expired browser sessions and pending logins (plan 0003, slice L7).
//!
//! The console's loop did this every 60 seconds and also deleted expired
//! ceremonies of the local login, a table nothing writes any more. The Vault
//! runs the same period for the two tables it owns. Several replicas may run
//! the loop: a transaction-scoped advisory lock lets one of them prune per
//! round and the others skip it, so they never queue behind each other's
//! deletes.

use std::time::Duration;

use sqlx::PgPool;
use tokio::time::{self, MissedTickBehavior};

use super::LoginError;

/// Time between rounds, the console's.
pub(crate) const PRUNE_PERIOD: Duration = Duration::from_secs(60);

/// Key of the advisory lock one replica holds while it prunes. Fixed: every
/// replica must use the same one. The value is arbitrary and only has to differ
/// from other advisory locks of the database.
pub(crate) const PRUNE_LOCK: i64 = 0x5349_4e45_5445_0001;

/// What one round did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Round {
    /// Another replica holds the lock; nothing was deleted here.
    Skipped,
    /// This replica pruned.
    Pruned {
        /// Expired sessions deleted.
        sessions: u64,
        /// Expired pending logins deleted.
        pending: u64,
    },
}

/// Deletes the sessions and pending logins whose time has passed, unless
/// another replica is doing it now.
///
/// # Errors
/// Storage errors; nothing is deleted then.
pub(crate) async fn prune_once(pool: &PgPool) -> Result<Round, LoginError> {
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(PRUNE_LOCK)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(Round::Skipped);
    }
    // Pending logins first: they may point at a session that goes next.
    let pending = sqlx::query(
        "DELETE FROM custody.console_oidc_pending WHERE expires_at <= clock_timestamp()",
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let sessions =
        sqlx::query("DELETE FROM custody.console_sessions WHERE expires_at <= clock_timestamp()")
            .execute(&mut *tx)
            .await?
            .rows_affected();
    // The proof nonces and signature counters of the native routes that no live
    // request can need any more.
    sqlx::query("SELECT custody.prune_native_use()")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Round::Pruned { sessions, pending })
}

/// Prunes every `period` until the task is dropped. A failed round is logged
/// with a fixed message and the loop goes on.
pub(crate) async fn run(pool: PgPool, period: Duration) {
    let mut ticks = time::interval(period);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        match prune_once(&pool).await {
            Ok(Round::Pruned { sessions, pending }) if sessions + pending > 0 => {
                tracing::debug!(sessions, pending, "pruned expired login state");
            }
            Ok(_) => {}
            Err(_) => tracing::warn!("unable to prune expired login state"),
        }
    }
}
