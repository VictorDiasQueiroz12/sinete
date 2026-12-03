//! Session-level Postgres advisory locks, to give each background task one
//! owner across all console replicas.
//!
//! A lock is held by the database session (connection) that took it, until
//! [`unlock`] or until the connection closes. A task therefore keeps one
//! dedicated connection for its lifetime and takes the lock on it with
//! [`try_lock`]; if the process dies, the connection drops and another
//! replica takes over.
//!
//! Keys are `(class, hashtext(name))`: the class separates task kinds and
//! the name selects the instance (a destination or a chain). Two names whose
//! 32-bit hashes collide would share one owner; with the handful of
//! configured destinations that is negligible, and it only delays, never
//! corrupts, because every task also guards its writes (cursor
//! compare-and-set, unique checkpoint ranges).

use sqlx::PgConnection;

use crate::Error;

/// What a lock protects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LockClass {
    /// The exporter of one OTLP destination.
    Exporter,
    /// The checkpointer of one chain.
    Checkpointer,
    /// The content uploader (one per deployment).
    ContentUploader,
}

impl LockClass {
    const fn key(self) -> i32 {
        // "SN" (Sinete) in the high bytes, the class in the low byte.
        match self {
            Self::Exporter => 0x534e_0001,
            Self::Checkpointer => 0x534e_0002,
            Self::ContentUploader => 0x534e_0003,
        }
    }
}

/// Tries to take the lock for `(class, name)` on this session. Returns
/// `false` immediately if another session holds it.
///
/// # Errors
///
/// A database error.
pub async fn try_lock(
    conn: &mut PgConnection,
    class: LockClass,
    name: &str,
) -> Result<bool, Error> {
    Ok(
        sqlx::query_scalar("SELECT pg_try_advisory_lock($1::int4, hashtext($2))")
            .bind(class.key())
            .bind(name)
            .fetch_one(&mut *conn)
            .await?,
    )
}

/// Releases a lock taken with [`try_lock`] on this session. Returns whether
/// it was held.
///
/// # Errors
///
/// A database error.
pub async fn unlock(conn: &mut PgConnection, class: LockClass, name: &str) -> Result<bool, Error> {
    Ok(
        sqlx::query_scalar("SELECT pg_advisory_unlock($1::int4, hashtext($2))")
            .bind(class.key())
            .bind(name)
            .fetch_one(&mut *conn)
            .await?,
    )
}
