//! The ledger store: audit events linked into the chain, in Postgres.
//!
//! [`LedgerStore::append`] runs inside the caller's transaction:
//!
//! 1. lock the chain head row (`SELECT ... FOR UPDATE`),
//! 2. link the event after it with [`sinete_core::ledger::link`],
//! 3. insert the entry into `ledger_entries`,
//! 4. queue it in `export_outbox`,
//! 5. move the head.
//!
//! Nothing is visible to anyone until the caller commits, and if the commit
//! fails the entry, the outbox row and the head move are all gone: the
//! caller must then not perform the action (no signature, no forwarded
//! request). The head lock is held until commit or rollback, so appends are
//! serialized per chain and the chain is gapless by construction.
//!
//! # Throughput and batching
//!
//! Because the head lock lives until commit, a chain sustains roughly one
//! appending transaction per commit latency (with a synchronous replica, one
//! network round trip plus a WAL flush). Two things keep that acceptable
//! without a separate service:
//!
//! - Call `append` as late as possible in the transaction, right before
//!   commit, so the lock is held only for the commit itself.
//! - [`LedgerStore::append_all`] links many events under one lock with one
//!   insert per table, for actions that record several events.
//!
//! The next step, if measurements require it, is group commit: a single
//! appender task per process that takes events from many concurrent requests,
//! appends them in one transaction, commits once and then releases every
//! waiting request. Each request's action still happens only after the
//! commit that contains its event, so the guarantee is unchanged; only the
//! "same transaction as the action's other writes" property is relaxed for
//! actions that have no other writes. The fallback recorded in ADR 0002 is
//! one chain per organization ([`LedgerStore::for_chain`]).
//!
//! Callers using `REPEATABLE READ` or `SERIALIZABLE` transactions get a
//! serialization failure (SQLSTATE `40001`) when another append committed
//! first, and must retry the whole transaction. The default `READ COMMITTED`
//! simply waits for the lock.

use sinete_core::audit::AuditEvent;
use sinete_core::id::EventId;
use sinete_core::ledger::{self, Entry, Hash, Head};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use crate::Error;

/// Rows read per query while verifying.
const VERIFY_PAGE: i64 = 1000;

/// `seq, event_id, prev_hash, hash, payload` as read from `ledger_entries`.
type EntryRow = (i64, Uuid, Vec<u8>, Vec<u8>, Vec<u8>);

/// Proof that an event was linked into the chain, returned by an append.
///
/// It holds no event data, so it can be logged and returned to callers. It
/// is only final once the transaction commits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// Position of the entry in its chain.
    pub seq: u64,
    /// The event id.
    pub event_id: EventId,
    /// Hash of the previous entry.
    pub prev: Hash,
    /// Hash of this entry.
    pub hash: Hash,
}

/// Reads and writes one ledger chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerStore {
    chain: String,
}

impl LedgerStore {
    /// Name of the chain created by the migrations.
    pub const MAIN: &'static str = "main";

    /// The store for the main chain.
    #[must_use]
    pub fn main() -> Self {
        Self::for_chain(Self::MAIN)
    }

    /// The store for another chain. Its head row must have been created by
    /// a migration; appending to an unknown chain fails with
    /// [`Error::UnknownChain`].
    #[must_use]
    pub fn for_chain(chain: impl Into<String>) -> Self {
        Self {
            chain: chain.into(),
        }
    }

    /// The chain name.
    #[must_use]
    pub fn chain(&self) -> &str {
        &self.chain
    }

    /// The current head, without locking it.
    ///
    /// # Errors
    ///
    /// Returns an error if the chain does not exist or the query fails.
    pub async fn head(&self, conn: &mut PgConnection) -> Result<Head, Error> {
        let row: Option<(i64, Vec<u8>)> =
            sqlx::query_as("SELECT seq, hash FROM ledger_head WHERE chain = $1")
                .bind(&self.chain)
                .fetch_optional(&mut *conn)
                .await?;
        self.head_from_row(row)
    }

    /// Links `event` into the chain inside `tx` and returns its receipt.
    ///
    /// The caller commits `tx`; until then the event is not recorded and the
    /// chain head stays locked. See the [module docs](self).
    ///
    /// # Errors
    ///
    /// Returns an error if the chain does not exist or a statement fails.
    /// The transaction should then be rolled back and the action not
    /// performed.
    pub async fn append(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        event: &AuditEvent,
    ) -> Result<Receipt, Error> {
        let mut receipts = self.append_all(tx, std::slice::from_ref(event)).await?;
        // append_all returns exactly one receipt per event.
        receipts.pop().ok_or(Error::SeqOutOfRange)
    }

    /// Links `events`, in order, into the chain inside `tx`, under a single
    /// head lock and with one insert per table. Returns one receipt per
    /// event. An empty slice does nothing and takes no lock.
    ///
    /// # Errors
    ///
    /// As [`LedgerStore::append`].
    pub async fn append_all(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        events: &[AuditEvent],
    ) -> Result<Vec<Receipt>, Error> {
        if events.is_empty() {
            return Ok(Vec::new());
        }
        let conn: &mut PgConnection = tx;

        let row: Option<(i64, Vec<u8>)> =
            sqlx::query_as("SELECT seq, hash FROM ledger_head WHERE chain = $1 FOR UPDATE")
                .bind(&self.chain)
                .fetch_optional(&mut *conn)
                .await?;
        let mut head = self.head_from_row(row)?;

        let mut entries = Vec::with_capacity(events.len());
        for event in events {
            if head.seq >= i64::MAX.unsigned_abs() {
                return Err(Error::SeqOutOfRange);
            }
            let entry = ledger::link(head, event);
            head = entry.head();
            entries.push(entry);
        }

        let seqs = entries
            .iter()
            .map(|e| to_i64(e.seq))
            .collect::<Result<Vec<i64>, Error>>()?;
        let ids: Vec<Uuid> = entries.iter().map(|e| *e.id.as_uuid()).collect();
        let kinds: Vec<&str> = events.iter().map(|e| e.kind().name()).collect();
        let prevs: Vec<&[u8]> = entries.iter().map(|e| &e.prev.0[..]).collect();
        let hashes: Vec<&[u8]> = entries.iter().map(|e| &e.hash.0[..]).collect();
        let payloads: Vec<&[u8]> = entries.iter().map(Entry::payload).collect();

        sqlx::query(
            "INSERT INTO ledger_entries (chain, seq, event_id, kind, prev_hash, hash, payload) \
             SELECT $1, t.seq, t.event_id, t.kind, t.prev_hash, t.hash, t.payload \
             FROM UNNEST($2::bigint[], $3::uuid[], $4::text[], $5::bytea[], $6::bytea[], $7::bytea[]) \
                  AS t (seq, event_id, kind, prev_hash, hash, payload)",
        )
        .bind(&self.chain)
        .bind(&seqs)
        .bind(&ids)
        .bind(&kinds)
        .bind(&prevs)
        .bind(&hashes)
        .bind(&payloads)
        .execute(&mut *conn)
        .await?;

        sqlx::query(
            "INSERT INTO export_outbox (chain, seq) \
             SELECT $1, t.seq FROM UNNEST($2::bigint[]) AS t (seq)",
        )
        .bind(&self.chain)
        .bind(&seqs)
        .execute(&mut *conn)
        .await?;

        let moved = sqlx::query(
            "UPDATE ledger_head SET seq = $2, hash = $3, updated_at = now() WHERE chain = $1",
        )
        .bind(&self.chain)
        .bind(to_i64(head.seq)?)
        .bind(&head.hash.0[..])
        .execute(&mut *conn)
        .await?;
        if moved.rows_affected() != 1 {
            return Err(Error::UnknownChain(self.chain.clone()));
        }

        Ok(entries
            .iter()
            .map(|e| Receipt {
                seq: e.seq,
                event_id: e.id,
                prev: e.prev,
                hash: e.hash,
            })
            .collect())
    }

    /// Reads the entries after `from` up to and including `through` and
    /// verifies them with [`sinete_core::ledger::verify`]. Returns the head
    /// at `through`.
    ///
    /// `from` must be trusted: [`Head::EMPTY`] to verify from the start, or
    /// a head taken from a stamped checkpoint. Entries are read in pages, so
    /// memory use does not grow with the range.
    ///
    /// Needs `SELECT` on `ledger_entries` (the console role).
    ///
    /// # Errors
    ///
    /// [`Error::Verify`] on a gap, broken link or modified entry,
    /// [`Error::Truncated`] if entries before `through` are missing at the
    /// end, or a database error.
    pub async fn verify_range(
        &self,
        conn: &mut PgConnection,
        from: Head,
        through: u64,
    ) -> Result<Head, Error> {
        let mut head = from;
        let last = to_i64(through)?;
        while head.seq < through {
            let rows: Vec<EntryRow> = sqlx::query_as(
                "SELECT seq, event_id, prev_hash, hash, payload FROM ledger_entries \
                 WHERE chain = $1 AND seq > $2 AND seq <= $3 \
                 ORDER BY seq \
                 LIMIT $4",
            )
            .bind(&self.chain)
            .bind(to_i64(head.seq)?)
            .bind(last)
            .bind(VERIFY_PAGE)
            .fetch_all(&mut *conn)
            .await?;
            if rows.is_empty() {
                return Err(Error::Truncated {
                    expected: through,
                    found: head.seq,
                });
            }
            let entries = rows
                .into_iter()
                .map(entry_from_row)
                .collect::<Result<Vec<Entry>, Error>>()?;
            head = ledger::verify(head, &entries)?;
        }
        Ok(head)
    }

    fn head_from_row(&self, row: Option<(i64, Vec<u8>)>) -> Result<Head, Error> {
        let (seq, hash) = row.ok_or_else(|| Error::UnknownChain(self.chain.clone()))?;
        Ok(Head {
            seq: u64::try_from(seq).map_err(|_| Error::Corrupt { seq, column: "seq" })?,
            hash: to_hash(seq, "hash", hash)?,
        })
    }
}

fn entry_from_row(row: EntryRow) -> Result<Entry, Error> {
    let (seq, id, prev, hash, payload) = row;
    Ok(Entry::from_stored(
        u64::try_from(seq).map_err(|_| Error::Corrupt { seq, column: "seq" })?,
        EventId::from_uuid(id),
        to_hash(seq, "prev_hash", prev)?,
        to_hash(seq, "hash", hash)?,
        payload,
    ))
}

fn to_hash(seq: i64, column: &'static str, bytes: Vec<u8>) -> Result<Hash, Error> {
    <[u8; 32]>::try_from(bytes)
        .map(Hash)
        .map_err(|_| Error::Corrupt { seq, column })
}

fn to_i64(seq: u64) -> Result<i64, Error> {
    i64::try_from(seq).map_err(|_| Error::SeqOutOfRange)
}
