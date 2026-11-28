//! Ledger checkpoints in Postgres (`ledger_checkpoints`,
//! `ledger_checkpoint_uploads`), and paged reads of ledger entries for the
//! checkpointer and the verifier.
//!
//! The rules (contiguous ranges, agreement with the stored chain,
//! insert-only) are enforced by the migration
//! `20261128010000_ledger_checkpoints.sql`; this module only reads and
//! inserts. Needs the console role.

use sinete_core::id::EventId;
use sinete_core::ledger::{Entry, Hash};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Error;

/// A checkpoint as stored. Holds hashes and signatures only, no event data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredCheckpoint {
    /// The chain.
    pub chain: String,
    /// First entry covered.
    pub from_seq: u64,
    /// Last entry covered.
    pub to_seq: u64,
    /// Chain hash of entry `from_seq - 1` (genesis for the first).
    pub prev_hash: Hash,
    /// Chain hash of entry `to_seq`.
    pub head_hash: Hash,
    /// RFC 6962 root over the entry hashes `from_seq..=to_seq`.
    pub merkle_root: Hash,
    /// Which signing key signed the statement.
    pub key_id: String,
    /// The signature (ECDSA, ASN.1 DER).
    pub signature: Vec<u8>,
    /// The RFC 3161 token (CMS `ContentInfo`, DER).
    pub tsa_token: Vec<u8>,
    /// The token's stamped time.
    pub tsa_time: OffsetDateTime,
    /// When the row was inserted.
    pub created_at: OffsetDateTime,
}

/// A checkpoint to insert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewCheckpoint {
    /// First entry covered.
    pub from_seq: u64,
    /// Last entry covered.
    pub to_seq: u64,
    /// Chain hash of entry `from_seq - 1`.
    pub prev_hash: Hash,
    /// Chain hash of entry `to_seq`.
    pub head_hash: Hash,
    /// Merkle root over the range.
    pub merkle_root: Hash,
    /// Signing key id.
    pub key_id: String,
    /// Signature over the statement.
    pub signature: Vec<u8>,
    /// RFC 3161 token.
    pub tsa_token: Vec<u8>,
    /// The token's stamped time.
    pub tsa_time: OffsetDateTime,
}

type CheckpointRow = (
    String,
    i64,
    i64,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    String,
    Vec<u8>,
    Vec<u8>,
    OffsetDateTime,
    OffsetDateTime,
);

const COLUMNS: &str = "chain, from_seq, to_seq, prev_hash, head_hash, merkle_root, key_id, \
                       signature, tsa_token, tsa_time, created_at";

/// `seq, event_id, prev_hash, hash, payload`.
type EntryRow = (i64, Uuid, Vec<u8>, Vec<u8>, Vec<u8>);

/// Checkpoints and entry reads for one chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointStore {
    chain: String,
}

impl CheckpointStore {
    /// The store for `chain`.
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

    /// The checkpoint with the highest `to_seq`, if any.
    ///
    /// # Errors
    ///
    /// A database error or a corrupt row.
    pub async fn last(&self, conn: &mut PgConnection) -> Result<Option<StoredCheckpoint>, Error> {
        let row: Option<CheckpointRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM ledger_checkpoints WHERE chain = $1 \
             ORDER BY to_seq DESC LIMIT 1"
        )))
        .bind(&self.chain)
        .fetch_optional(&mut *conn)
        .await?;
        row.map(from_row).transpose()
    }

    /// Up to `limit` checkpoints with `to_seq >= min_to_seq`, in order.
    ///
    /// # Errors
    ///
    /// A database error or a corrupt row.
    pub async fn list(
        &self,
        conn: &mut PgConnection,
        min_to_seq: u64,
        limit: u32,
    ) -> Result<Vec<StoredCheckpoint>, Error> {
        let rows: Vec<CheckpointRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM ledger_checkpoints WHERE chain = $1 AND to_seq >= $2 \
             ORDER BY to_seq LIMIT $3"
        )))
        .bind(&self.chain)
        .bind(to_i64(min_to_seq)?)
        .bind(i64::from(limit))
        .fetch_all(&mut *conn)
        .await?;
        rows.into_iter().map(from_row).collect()
    }

    /// The checkpoint that starts at `from_seq`, if any.
    ///
    /// # Errors
    ///
    /// A database error or a corrupt row.
    pub async fn starting_at(
        &self,
        conn: &mut PgConnection,
        from_seq: u64,
    ) -> Result<Option<StoredCheckpoint>, Error> {
        let row: Option<CheckpointRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM ledger_checkpoints WHERE chain = $1 AND from_seq = $2"
        )))
        .bind(&self.chain)
        .bind(to_i64(from_seq)?)
        .fetch_optional(&mut *conn)
        .await?;
        row.map(from_row).transpose()
    }

    /// Inserts a checkpoint. The trigger rejects a range that does not start
    /// right after the previous checkpoint or does not match the chain, and
    /// a concurrent duplicate fails on the unique range.
    ///
    /// # Errors
    ///
    /// A database error (SQLSTATE `23001` for a rejected range, `23505` for
    /// a duplicate).
    pub async fn insert(&self, conn: &mut PgConnection, cp: &NewCheckpoint) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO ledger_checkpoints \
             (chain, from_seq, to_seq, prev_hash, head_hash, merkle_root, key_id, signature, \
              tsa_token, tsa_time) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(&self.chain)
        .bind(to_i64(cp.from_seq)?)
        .bind(to_i64(cp.to_seq)?)
        .bind(&cp.prev_hash.0[..])
        .bind(&cp.head_hash.0[..])
        .bind(&cp.merkle_root.0[..])
        .bind(&cp.key_id)
        .bind(&cp.signature)
        .bind(&cp.tsa_token)
        .bind(cp.tsa_time)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// Up to `limit` checkpoints whose S3 copy is not confirmed yet, oldest
    /// first.
    ///
    /// # Errors
    ///
    /// A database error or a corrupt row.
    pub async fn pending_uploads(
        &self,
        conn: &mut PgConnection,
        limit: u32,
    ) -> Result<Vec<StoredCheckpoint>, Error> {
        let rows: Vec<CheckpointRow> = sqlx::query_as(
            "SELECT c.chain, c.from_seq, c.to_seq, c.prev_hash, c.head_hash, c.merkle_root, \
                    c.key_id, c.signature, c.tsa_token, c.tsa_time, c.created_at \
             FROM ledger_checkpoints c \
             LEFT JOIN ledger_checkpoint_uploads u USING (chain, to_seq) \
             WHERE c.chain = $1 AND u.to_seq IS NULL \
             ORDER BY c.to_seq LIMIT $2",
        )
        .bind(&self.chain)
        .bind(i64::from(limit))
        .fetch_all(&mut *conn)
        .await?;
        rows.into_iter().map(from_row).collect()
    }

    /// Records that the checkpoint ending at `to_seq` is stored in S3 under
    /// `object_key`. Recording it twice is not an error.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn mark_uploaded(
        &self,
        conn: &mut PgConnection,
        to_seq: u64,
        object_key: &str,
        version_id: Option<&str>,
    ) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO ledger_checkpoint_uploads (chain, to_seq, object_key, version_id) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (chain, to_seq) DO NOTHING",
        )
        .bind(&self.chain)
        .bind(to_i64(to_seq)?)
        .bind(object_key)
        .bind(version_id)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// Up to `limit` entries with `after < seq <= through`, in order, as
    /// stored (nothing verified yet; pass them to
    /// [`sinete_core::ledger::verify`]).
    ///
    /// # Errors
    ///
    /// A database error or a corrupt row.
    pub async fn entries(
        &self,
        conn: &mut PgConnection,
        after: u64,
        through: u64,
        limit: u32,
    ) -> Result<Vec<Entry>, Error> {
        let rows: Vec<EntryRow> = sqlx::query_as(
            "SELECT seq, event_id, prev_hash, hash, payload FROM ledger_entries \
             WHERE chain = $1 AND seq > $2 AND seq <= $3 ORDER BY seq LIMIT $4",
        )
        .bind(&self.chain)
        .bind(to_i64(after)?)
        .bind(to_i64(through)?)
        .bind(i64::from(limit))
        .fetch_all(&mut *conn)
        .await?;
        rows.into_iter()
            .map(|(seq, id, prev, hash, payload)| {
                Ok(Entry::from_stored(
                    to_u64(seq)?,
                    EventId::from_uuid(id),
                    to_hash(seq, "prev_hash", prev)?,
                    to_hash(seq, "hash", hash)?,
                    payload,
                ))
            })
            .collect()
    }
}

fn from_row(row: CheckpointRow) -> Result<StoredCheckpoint, Error> {
    let (chain, from, to, prev, head, root, key_id, signature, tsa_token, tsa_time, created_at) =
        row;
    Ok(StoredCheckpoint {
        chain,
        from_seq: to_u64(from)?,
        to_seq: to_u64(to)?,
        prev_hash: to_hash(to, "prev_hash", prev)?,
        head_hash: to_hash(to, "head_hash", head)?,
        merkle_root: to_hash(to, "merkle_root", root)?,
        key_id,
        signature,
        tsa_token,
        tsa_time,
        created_at,
    })
}

pub(crate) fn to_hash(seq: i64, column: &'static str, bytes: Vec<u8>) -> Result<Hash, Error> {
    <[u8; 32]>::try_from(bytes)
        .map(Hash)
        .map_err(|_| Error::Corrupt { seq, column })
}

pub(crate) fn to_i64(seq: u64) -> Result<i64, Error> {
    i64::try_from(seq).map_err(|_| Error::SeqOutOfRange)
}

pub(crate) fn to_u64(seq: i64) -> Result<u64, Error> {
    u64::try_from(seq).map_err(|_| Error::Corrupt { seq, column: "seq" })
}
