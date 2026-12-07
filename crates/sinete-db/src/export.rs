//! The export outbox and per-destination cursors (`export_outbox`,
//! `export_cursors`), read by the console's OTLP exporter.
//!
//! Each destination has one cursor per chain: the last `seq` the collector
//! acknowledged. The exporter reads outbox rows after the cursor (joined
//! with the ledger entry), sends them, and only then moves the cursor with
//! [`ExportStore::advance`], a compare-and-set, so a second exporter that
//! somehow runs for the same destination cannot move it backwards or skip
//! entries.
//!
//! Ordering: appends to a chain hold the head row lock until commit, so
//! entries become visible in `seq` order and reading `seq > cursor` never
//! skips an entry that commits later.
//!
//! Rows returned by [`ExportStore::fetch`] carry event payloads, so
//! [`ExportRow`] implements neither `Debug` nor `Serialize`.

use sinete_core::id::EventId;
use sinete_core::ledger::Hash;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Error;
use crate::checkpoint;

/// One ledger entry waiting for export to a destination.
pub struct ExportRow {
    /// The chain.
    pub chain: String,
    /// Position in the chain.
    pub seq: u64,
    /// The event id.
    pub event_id: EventId,
    /// The event kind name, as stored.
    pub kind: String,
    /// Hash of the previous entry.
    pub prev_hash: Hash,
    /// Hash of this entry.
    pub hash: Hash,
    /// Canonical event bytes (decode with `sinete_core::audit::decode`).
    pub payload: Vec<u8>,
    /// When the entry was stored (informational, not hashed).
    pub recorded_at: OffsetDateTime,
}

type Row = (i64, Uuid, String, Vec<u8>, Vec<u8>, Vec<u8>, OffsetDateTime);

/// Outbox reads and the cursor of one destination on one chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportStore {
    destination: String,
    chain: String,
}

impl ExportStore {
    /// The store for `destination` (`^[a-z0-9][a-z0-9_.-]{0,62}$`, checked
    /// by the database) on `chain`.
    #[must_use]
    pub fn new(destination: impl Into<String>, chain: impl Into<String>) -> Self {
        Self {
            destination: destination.into(),
            chain: chain.into(),
        }
    }

    /// The destination name.
    #[must_use]
    pub fn destination(&self) -> &str {
        &self.destination
    }

    /// The chain.
    #[must_use]
    pub fn chain(&self) -> &str {
        &self.chain
    }

    /// Creates the cursor at 0 if it does not exist yet, and returns its
    /// current value.
    ///
    /// # Errors
    ///
    /// A database error (also for an invalid destination name or an
    /// unknown chain).
    pub async fn ensure_cursor(&self, conn: &mut PgConnection) -> Result<u64, Error> {
        sqlx::query(
            "INSERT INTO export_cursors (destination, chain) VALUES ($1, $2) \
             ON CONFLICT (destination, chain) DO NOTHING",
        )
        .bind(&self.destination)
        .bind(&self.chain)
        .execute(&mut *conn)
        .await?;
        self.cursor(conn).await
    }

    /// The cursor: the last acknowledged `seq` (0 if none yet).
    ///
    /// # Errors
    ///
    /// A database error, or [`Error::UnknownChain`] if the cursor does not
    /// exist (call [`ExportStore::ensure_cursor`] first).
    pub async fn cursor(&self, conn: &mut PgConnection) -> Result<u64, Error> {
        let last: Option<i64> = sqlx::query_scalar(
            "SELECT last_seq FROM export_cursors WHERE destination = $1 AND chain = $2",
        )
        .bind(&self.destination)
        .bind(&self.chain)
        .fetch_optional(&mut *conn)
        .await?;
        checkpoint::to_u64(last.ok_or_else(|| Error::UnknownChain(self.chain.clone()))?)
    }

    /// Up to `limit` outbox entries with `seq > after`, in order.
    ///
    /// # Errors
    ///
    /// A database error or a corrupt row.
    pub async fn fetch(
        &self,
        conn: &mut PgConnection,
        after: u64,
        limit: u32,
    ) -> Result<Vec<ExportRow>, Error> {
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT e.seq, e.event_id, e.kind, e.prev_hash, e.hash, e.payload, e.recorded_at \
             FROM export_outbox o \
             JOIN ledger_entries e ON e.chain = o.chain AND e.seq = o.seq \
             WHERE o.chain = $1 AND o.seq > $2 \
             ORDER BY o.seq \
             LIMIT $3",
        )
        .bind(&self.chain)
        .bind(checkpoint::to_i64(after)?)
        .bind(i64::from(limit))
        .fetch_all(&mut *conn)
        .await?;
        rows.into_iter()
            .map(|(seq, id, kind, prev, hash, payload, recorded_at)| {
                Ok(ExportRow {
                    chain: self.chain.clone(),
                    seq: checkpoint::to_u64(seq)?,
                    event_id: EventId::from_uuid(id),
                    kind,
                    prev_hash: checkpoint::to_hash(seq, "prev_hash", prev)?,
                    hash: checkpoint::to_hash(seq, "hash", hash)?,
                    payload,
                    recorded_at,
                })
            })
            .collect()
    }

    /// Moves the cursor from `expected` to `to`. Returns `false`, changing
    /// nothing, if the cursor is no longer at `expected` (another writer
    /// moved it) or `to` is not ahead of it.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn advance(
        &self,
        conn: &mut PgConnection,
        expected: u64,
        to: u64,
    ) -> Result<bool, Error> {
        if to <= expected {
            return Ok(false);
        }
        let done = sqlx::query(
            "UPDATE export_cursors SET last_seq = $4, updated_at = now() \
             WHERE destination = $1 AND chain = $2 AND last_seq = $3",
        )
        .bind(&self.destination)
        .bind(&self.chain)
        .bind(checkpoint::to_i64(expected)?)
        .bind(checkpoint::to_i64(to)?)
        .execute(&mut *conn)
        .await?;
        Ok(done.rows_affected() == 1)
    }
}

/// Deletes outbox rows of `chain` that every one of `destinations` has
/// acknowledged. Does nothing if `destinations` is empty or one of them has
/// no cursor yet. Returns the number of rows deleted.
///
/// The outbox is a queue: this never touches `ledger_entries`.
///
/// # Errors
///
/// A database error.
pub async fn prune_outbox(
    conn: &mut PgConnection,
    chain: &str,
    destinations: &[String],
) -> Result<u64, Error> {
    let mut destinations = destinations.to_vec();
    destinations.sort();
    destinations.dedup();
    if destinations.is_empty() {
        return Ok(0);
    }
    let done = sqlx::query(
        "WITH acked AS ( \
             SELECT CASE WHEN count(*) = cardinality($2::text[]) THEN min(last_seq) END AS seq \
             FROM export_cursors \
             WHERE chain = $1 AND destination = ANY($2::text[]) \
         ) \
         DELETE FROM export_outbox o USING acked \
         WHERE o.chain = $1 AND o.seq <= acked.seq",
    )
    .bind(chain)
    .bind(&destinations)
    .execute(&mut *conn)
    .await?;
    Ok(done.rows_affected())
}
