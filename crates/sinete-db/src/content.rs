//! Encrypted session content waiting for upload (`content_staging`).
//!
//! The uploader claims due rows with a lease instead of holding row locks
//! across the network call (which would hit the idle-in-transaction
//! timeout): [`ContentStore::claim`] bumps `attempts` and pushes
//! `next_attempt_at` forward by the lease in one statement, using
//! `FOR UPDATE SKIP LOCKED` so concurrent uploaders never claim the same
//! row. After a confirmed PUT the row is deleted with
//! [`ContentStore::delete`]; after a failure [`ContentStore::retry_after`]
//! sets the backoff. If the uploader dies, the lease expires and the row is
//! claimed again. Uploading the same object twice is harmless (same key,
//! same bytes; Object Lock keeps both versions).

use std::fmt;
use std::time::Duration;

use sqlx::PgConnection;
use uuid::Uuid;

use crate::Error;

/// One staged object. The ciphertext is encrypted by the edge; `Debug`
/// shows only the id, key, size and attempts.
#[derive(Clone)]
pub struct StagedContent {
    /// Row id.
    pub id: Uuid,
    /// The S3 object key.
    pub object_key: String,
    /// The encrypted content.
    pub ciphertext: Vec<u8>,
    /// SHA-256 of `ciphertext`, recorded by the edge.
    pub ciphertext_sha256: [u8; 32],
    /// Attempts so far, including this claim.
    pub attempts: u32,
}

impl fmt::Debug for StagedContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedContent")
            .field("id", &self.id)
            .field("object_key", &self.object_key)
            .field("len", &self.ciphertext.len())
            .field("attempts", &self.attempts)
            .finish_non_exhaustive()
    }
}

type Row = (Uuid, String, Vec<u8>, Vec<u8>, i32);

/// Access to `content_staging` for the console.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContentStore;

impl ContentStore {
    /// Claims up to `limit` due rows for `lease`. See the [module docs](self).
    ///
    /// # Errors
    ///
    /// A database error, or [`Error::Corrupt`] for a row whose digest is not
    /// 32 bytes (the schema forbids it).
    pub async fn claim(
        &self,
        conn: &mut PgConnection,
        limit: u32,
        lease: Duration,
    ) -> Result<Vec<StagedContent>, Error> {
        let rows: Vec<Row> = sqlx::query_as(
            "UPDATE content_staging AS s \
             SET attempts = LEAST(s.attempts, 2147483646) + 1, \
                 next_attempt_at = now() + make_interval(secs => $2) \
             FROM ( \
                 SELECT id FROM content_staging \
                 WHERE next_attempt_at <= now() \
                 ORDER BY next_attempt_at \
                 LIMIT $1 \
                 FOR UPDATE SKIP LOCKED \
             ) AS due \
             WHERE s.id = due.id \
             RETURNING s.id, s.object_key, s.ciphertext, s.ciphertext_sha256, s.attempts",
        )
        .bind(i64::from(limit))
        .bind(lease.as_secs_f64())
        .fetch_all(&mut *conn)
        .await?;
        rows.into_iter()
            .map(|(id, object_key, ciphertext, sha, attempts)| {
                Ok(StagedContent {
                    id,
                    object_key,
                    ciphertext,
                    ciphertext_sha256: <[u8; 32]>::try_from(sha).map_err(|_| Error::Corrupt {
                        seq: 0,
                        column: "ciphertext_sha256",
                    })?,
                    attempts: u32::try_from(attempts).unwrap_or(0),
                })
            })
            .collect()
    }

    /// Deletes a row after its object was confirmed stored. Returns whether
    /// it existed.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn delete(&self, conn: &mut PgConnection, id: Uuid) -> Result<bool, Error> {
        let done = sqlx::query("DELETE FROM content_staging WHERE id = $1")
            .bind(id)
            .execute(&mut *conn)
            .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Makes a row due again after `delay`.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn retry_after(
        &self,
        conn: &mut PgConnection,
        id: Uuid,
        delay: Duration,
    ) -> Result<(), Error> {
        sqlx::query(
            "UPDATE content_staging SET next_attempt_at = now() + make_interval(secs => $2) \
             WHERE id = $1",
        )
        .bind(id)
        .bind(delay.as_secs_f64())
        .execute(&mut *conn)
        .await?;
        Ok(())
    }
}
