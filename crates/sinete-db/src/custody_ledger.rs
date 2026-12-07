//! Transactional custody writes and integrity verification for the shared main audit chain.

use sinete_core::audit::AuditEvent;
use sinete_core::ledger;
pub use sinete_core::ledger::Head;
use sinete_core::ledger::{Hash, VerifyError};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// An error writing or verifying the audit ledger.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The event is already in the chain.
    #[error("the audit event is already in the ledger")]
    DuplicateEvent,
    /// The singleton head could not be read.
    #[error("the ledger head is missing")]
    MissingHead,
    /// The sequence cannot be represented in a Postgres `bigint`.
    #[error("the ledger sequence cannot advance")]
    SequenceExhausted,
    /// A stored sequence is outside its allowed range.
    #[error("invalid stored ledger sequence {0}")]
    InvalidSequence(i64),
    /// A stored hash does not contain 32 bytes.
    #[error("invalid stored ledger hash length at sequence {0}")]
    InvalidHash(u64),
    /// The verified chain ends at a different head than the stored head.
    #[error("the verified ledger head differs from the stored head")]
    HeadMismatch,
    /// A stored entry failed verification.
    #[error(transparent)]
    Verify(#[from] VerifyError),
    /// Postgres rejected an operation. Only the SQLSTATE is retained.
    #[error("ledger database operation failed (SQLSTATE {0})")]
    DatabaseSqlState(String),
    /// A database operation failed without a SQLSTATE.
    #[error("ledger database operation failed")]
    Database,
}

/// Writes an event while holding the chain head lock in `tx`.
///
/// The caller commits the audited action and the ledger entry together.
///
/// # Errors
///
/// Returns an error on a duplicate event, an invalid head or a database
/// failure. Roll back the audited action if appending fails.
pub async fn append(tx: &mut Transaction<'_, Postgres>, event: &AuditEvent) -> Result<Head, Error> {
    let row = sqlx::query_as("SELECT seq, hash FROM custody.ledger_lock_head()")
        .fetch_optional(&mut **tx)
        .await
        .map_err(database_error)?;
    let head = decode_head(row)?;
    let entry = ledger::link(head, event);
    let seq = i64::try_from(entry.seq).map_err(|_| Error::SequenceExhausted)?;

    sqlx::query("SELECT custody.ledger_append($1, $2, $3, $4, $5)")
        .bind(seq)
        .bind(Uuid::from_bytes(*entry.id.as_bytes()))
        .bind(entry.prev.0.as_slice())
        .bind(entry.hash.0.as_slice())
        .bind(entry.payload())
        .execute(&mut **tx)
        .await
        .map_err(database_error)?;

    Ok(entry.head())
}

/// Verifies the stored entries and head in one read-only snapshot.
///
/// # Errors
///
/// Returns an error if entries or the head are missing or inconsistent, or if
/// a database operation fails.
pub async fn verify(pool: &PgPool) -> Result<Head, Error> {
    let mut tx = pool.begin().await.map_err(database_error)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;

    let row = sqlx::query_as("SELECT seq, hash FROM public.ledger_head WHERE chain = 'main'")
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_error)?;
    let stored_head = decode_head(row)?;

    let mut head = Head::EMPTY;
    let mut first_seq = i64::MIN;
    loop {
        let rows: Vec<StoredEntry> = sqlx::query_as(
            "SELECT seq, event_id, prev_hash AS prev, hash, payload FROM public.ledger_entries \
             WHERE chain = 'main' AND seq >= $1 ORDER BY seq LIMIT 256",
        )
        .bind(first_seq)
        .fetch_all(&mut *tx)
        .await
        .map_err(database_error)?;
        let Some(last) = rows.last() else {
            break;
        };
        let next = last.seq.checked_add(1);
        for row in rows {
            let seq = u64::try_from(row.seq).map_err(|_| Error::InvalidSequence(row.seq))?;
            let stored = Head {
                seq,
                hash: decode_hash(seq, row.hash)?,
            };
            let prev = decode_hash(seq, row.prev)?;
            head = ledger::verify_entry(head, stored, prev, row.event_id.as_bytes(), &row.payload)?;
        }
        let Some(next) = next else {
            break;
        };
        first_seq = next;
    }

    if head != stored_head {
        return Err(Error::HeadMismatch);
    }
    tx.commit().await.map_err(database_error)?;
    Ok(head)
}

#[derive(sqlx::FromRow)]
struct StoredEntry {
    seq: i64,
    event_id: Uuid,
    prev: Vec<u8>,
    hash: Vec<u8>,
    payload: Vec<u8>,
}

fn decode_head(row: Option<(i64, Vec<u8>)>) -> Result<Head, Error> {
    let (seq, hash) = row.ok_or(Error::MissingHead)?;
    let seq = u64::try_from(seq).map_err(|_| Error::InvalidSequence(seq))?;
    Ok(Head {
        seq,
        hash: decode_hash(seq, hash)?,
    })
}

fn decode_hash(seq: u64, bytes: Vec<u8>) -> Result<Hash, Error> {
    bytes
        .try_into()
        .map(Hash)
        .map_err(|_| Error::InvalidHash(seq))
}

fn database_error(error: sqlx::Error) -> Error {
    // PostgreSQL can include the failing row, including the payload, in its
    // error detail. Keep only the SQLSTATE outside the storage boundary.
    let sqlx::Error::Database(db) = error else {
        return Error::Database;
    };
    if db.is_unique_violation() && db.constraint() == Some("ledger_entries_event_id_key") {
        return Error::DuplicateEvent;
    }
    db.code().map_or(Error::Database, |code| {
        Error::DatabaseSqlState(code.into_owned())
    })
}
