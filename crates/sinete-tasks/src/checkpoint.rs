//! Ledger checkpoints: every few minutes, close a Merkle tree over the new
//! entries, sign it, stamp it with the TSA, store it and copy it to S3.
//!
//! # What a checkpoint commits to
//!
//! The *statement* ([`statement`]) is:
//!
//! ```text
//! "sinete.checkpoint.v1"
//! u64 BE len(chain) || chain
//! u64 BE from_seq || u64 BE to_seq
//! prev_hash (32)   chain hash of entry from_seq - 1, genesis for 1
//! head_hash (32)   chain hash of entry to_seq
//! merkle_root (32) RFC 6962 root over the entry hashes from_seq..=to_seq
//! ```
//!
//! The checkpoint signature (ECDSA P-256) is over the statement, and the
//! RFC 3161 token's message imprint is `SHA-256(statement)` (the
//! "checkpoint digest", [`statement_digest`]). Because `prev_hash` is
//! inside the statement, consecutive checkpoints chain to each other
//! through the ledger itself.
//!
//! # The task
//!
//! [`Checkpointer::run`] takes an advisory lock per chain (one owner across
//! replicas), refuses to start if the bucket does not report Object Lock,
//! and then on every tick: reads the entries after the last checkpoint (at
//! most `max_entries`), verifies them as a chain from the last checkpoint's
//! head (it never signs a root over a broken chain), builds the tree, signs,
//! stamps and verifies the token, inserts the row, and uploads
//! [`CheckpointRecord`] as JSON to S3 with Object Lock. Uploads that failed
//! are retried on later ticks until `ledger_checkpoint_uploads` records
//! them.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sinete_core::ledger::{self, Hash, Head};
use sinete_core::merkle;
use sinete_core::tsa::{self, TimeStampRequest, TsaTrust};
use sinete_db::Db;
use sinete_db::checkpoint::{CheckpointStore, NewCheckpoint, StoredCheckpoint};
use sinete_db::ledger::LedgerStore;
use sinete_db::lock::LockClass;
use sqlx::PgConnection;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::TaskError;
use crate::s3::S3Client;
use crate::signer::CheckpointSigner;
use crate::tsa_client::TsaClient;

// A fixed hash input, not a version: uploaded checkpoints are signed over it.
const STATEMENT_DOMAIN: &[u8] = b"sinete.checkpoint.v1";

/// The fields a checkpoint signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Statement<'a> {
    /// The chain.
    pub chain: &'a str,
    /// First entry covered.
    pub from_seq: u64,
    /// Last entry covered.
    pub to_seq: u64,
    /// Chain hash before the range.
    pub prev_hash: &'a Hash,
    /// Chain hash at the end of the range.
    pub head_hash: &'a Hash,
    /// Merkle root over the range.
    pub merkle_root: &'a Hash,
}

/// The statement bytes (see the [module docs](self)).
#[must_use]
pub fn statement(s: &Statement<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(STATEMENT_DOMAIN.len() + s.chain.len() + 120);
    out.extend_from_slice(STATEMENT_DOMAIN);
    out.extend_from_slice(&(s.chain.len() as u64).to_be_bytes());
    out.extend_from_slice(s.chain.as_bytes());
    out.extend_from_slice(&s.from_seq.to_be_bytes());
    out.extend_from_slice(&s.to_seq.to_be_bytes());
    out.extend_from_slice(&s.prev_hash.0);
    out.extend_from_slice(&s.head_hash.0);
    out.extend_from_slice(&s.merkle_root.0);
    out
}

/// `SHA-256(statement)`: what the TSA stamps.
#[must_use]
pub fn statement_digest(s: &Statement<'_>) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, &statement(s)).as_ref());
    out
}

/// A checkpoint in its portable form: the S3 copy and the bundle line.
/// Hashes are lowercase hex, binary fields standard base64.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointRecord {
    /// Format marker, [`CheckpointRecord::FORMAT`].
    pub format: String,
    /// The chain.
    pub chain: String,
    /// First entry covered.
    pub from_seq: u64,
    /// Last entry covered.
    pub to_seq: u64,
    /// Chain hash of entry `from_seq - 1`.
    pub prev_hash: String,
    /// Chain hash of entry `to_seq`.
    pub head_hash: String,
    /// Merkle root.
    pub merkle_root: String,
    /// Signing key id.
    pub key_id: String,
    /// ECDSA signature over the statement (DER, base64).
    pub signature: String,
    /// RFC 3161 token (DER, base64).
    pub tsa_token: String,
    /// The token's time (RFC 3339), informational.
    pub tsa_time: String,
}

/// A record decoded into binary fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// The chain.
    pub chain: String,
    /// First entry covered.
    pub from_seq: u64,
    /// Last entry covered.
    pub to_seq: u64,
    /// Chain hash before the range.
    pub prev_hash: Hash,
    /// Chain hash at the end.
    pub head_hash: Hash,
    /// Merkle root.
    pub merkle_root: Hash,
    /// Signing key id.
    pub key_id: String,
    /// Signature.
    pub signature: Vec<u8>,
    /// RFC 3161 token.
    pub tsa_token: Vec<u8>,
}

impl Checkpoint {
    /// The signed fields.
    #[must_use]
    pub fn statement(&self) -> Statement<'_> {
        Statement {
            chain: &self.chain,
            from_seq: self.from_seq,
            to_seq: self.to_seq,
            prev_hash: &self.prev_hash,
            head_hash: &self.head_hash,
            merkle_root: &self.merkle_root,
        }
    }
}

impl From<StoredCheckpoint> for Checkpoint {
    fn from(c: StoredCheckpoint) -> Self {
        Self {
            chain: c.chain,
            from_seq: c.from_seq,
            to_seq: c.to_seq,
            prev_hash: c.prev_hash,
            head_hash: c.head_hash,
            merkle_root: c.merkle_root,
            key_id: c.key_id,
            signature: c.signature,
            tsa_token: c.tsa_token,
        }
    }
}

impl CheckpointRecord {
    /// Current format.
    pub const FORMAT: &'static str = "sinete.checkpoint/1";

    /// The portable form of a stored checkpoint.
    #[must_use]
    pub fn from_stored(c: &StoredCheckpoint) -> Self {
        Self {
            format: Self::FORMAT.to_owned(),
            chain: c.chain.clone(),
            from_seq: c.from_seq,
            to_seq: c.to_seq,
            prev_hash: c.prev_hash.to_hex(),
            head_hash: c.head_hash.to_hex(),
            merkle_root: c.merkle_root.to_hex(),
            key_id: c.key_id.clone(),
            signature: B64.encode(&c.signature),
            tsa_token: B64.encode(&c.tsa_token),
            tsa_time: c.tsa_time.format(&Rfc3339).unwrap_or_default(),
        }
    }

    /// Decodes hex and base64 fields.
    ///
    /// # Errors
    ///
    /// [`TaskError::Format`] on a wrong format marker or bad encoding.
    pub fn decode(&self) -> Result<Checkpoint, TaskError> {
        if self.format != Self::FORMAT {
            return Err(TaskError::Format("unknown checkpoint format"));
        }
        Ok(Checkpoint {
            chain: self.chain.clone(),
            from_seq: self.from_seq,
            to_seq: self.to_seq,
            prev_hash: parse_hash(&self.prev_hash)?,
            head_hash: parse_hash(&self.head_hash)?,
            merkle_root: parse_hash(&self.merkle_root)?,
            key_id: self.key_id.clone(),
            signature: B64
                .decode(&self.signature)
                .map_err(|_| TaskError::Format("signature"))?,
            tsa_token: B64
                .decode(&self.tsa_token)
                .map_err(|_| TaskError::Format("tsa_token"))?,
        })
    }
}

/// Parses 64 lowercase or uppercase hex digits.
///
/// # Errors
///
/// [`TaskError::Format`] otherwise.
pub fn parse_hash(s: &str) -> Result<Hash, TaskError> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return Err(TaskError::Format("hash length"));
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        let h = (b[2 * i] as char).to_digit(16);
        let l = (b[2 * i + 1] as char).to_digit(16);
        match (h, l) {
            (Some(h), Some(l)) => *o = u8::try_from(h * 16 + l).unwrap_or(0),
            _ => return Err(TaskError::Format("hash digits")),
        }
    }
    Ok(Hash(out))
}

/// Settings for the [`Checkpointer`].
#[derive(Clone, Debug)]
pub struct CheckpointerConfig {
    /// The chain to checkpoint (`main` by default).
    pub chain: String,
    /// Time between ticks.
    pub interval: Duration,
    /// Most entries in one checkpoint; a backlog becomes several.
    pub max_entries: u32,
    /// Entries read per query.
    pub page: u32,
    /// S3 key prefix; objects are `{prefix}/{chain}/{to_seq:020}.json`.
    pub s3_prefix: String,
    /// Object Lock retention of the S3 copies.
    pub retention: Duration,
    /// Which TSA certificates are trusted.
    pub tsa_trust: TsaTrust,
}

impl CheckpointerConfig {
    /// Defaults for `chain`: 10 minute interval, 100 000 entries per
    /// checkpoint, 1 000 per page, prefix `checkpoints`, and the given
    /// retention and TSA trust.
    #[must_use]
    pub fn new(chain: impl Into<String>, retention: Duration, tsa_trust: TsaTrust) -> Self {
        Self {
            chain: chain.into(),
            interval: Duration::from_secs(600),
            max_entries: 100_000,
            page: 1_000,
            s3_prefix: "checkpoints".to_owned(),
            retention,
            tsa_trust,
        }
    }
}

/// The checkpoint task. See the [module docs](self).
pub struct Checkpointer {
    db: Db,
    signer: Arc<dyn CheckpointSigner>,
    tsa: Arc<dyn TsaClient>,
    s3: S3Client,
    config: CheckpointerConfig,
}

impl Checkpointer {
    /// A checkpointer for `config.chain`.
    #[must_use]
    pub fn new(
        db: Db,
        signer: Arc<dyn CheckpointSigner>,
        tsa: Arc<dyn TsaClient>,
        s3: S3Client,
        config: CheckpointerConfig,
    ) -> Self {
        Self {
            db,
            signer,
            tsa,
            s3,
            config,
        }
    }

    /// Runs until `shutdown` resolves. Returns early only if the bucket does
    /// not have Object Lock enabled; every other failure is logged and
    /// retried on the next tick.
    ///
    /// # Errors
    ///
    /// [`TaskError::ObjectLockDisabled`], or a failure to check it.
    pub async fn run(self, shutdown: impl Future<Output = ()> + Send) -> Result<(), TaskError> {
        if !self.s3.object_lock_enabled().await? {
            return Err(TaskError::ObjectLockDisabled);
        }
        let chain = self.config.chain.clone();
        let interval = self.config.interval;
        let db = self.db.clone();
        crate::owned_loop(
            &db,
            LockClass::Checkpointer,
            &chain,
            interval,
            shutdown,
            &self,
        )
        .await
    }

    /// Creates at most one checkpoint for the entries after the last one.
    /// Returns it, or `None` if there is nothing new. The caller must hold
    /// the checkpointer lock (or accept that a concurrent duplicate fails).
    ///
    /// # Errors
    ///
    /// Database, chain verification, signing or TSA failures; nothing is
    /// stored then.
    pub async fn checkpoint_once(
        &self,
        conn: &mut PgConnection,
    ) -> Result<Option<StoredCheckpoint>, TaskError> {
        let store = CheckpointStore::for_chain(&self.config.chain);
        let start = match store.last(conn).await? {
            Some(c) => Head {
                seq: c.to_seq,
                hash: c.head_hash,
            },
            None => Head::EMPTY,
        };
        let head = LedgerStore::for_chain(&self.config.chain)
            .head(conn)
            .await?;
        if head.seq <= start.seq {
            return Ok(None);
        }
        let through = head.seq.min(
            start
                .seq
                .saturating_add(u64::from(self.config.max_entries.max(1))),
        );

        let mut leaves = Vec::new();
        let mut at = start;
        while at.seq < through {
            let entries = store
                .entries(conn, at.seq, through, self.config.page.max(1))
                .await?;
            if entries.is_empty() {
                return Err(TaskError::Truncated {
                    expected: through,
                    found: at.seq,
                });
            }
            at = ledger::verify(at, &entries)?;
            leaves.extend(entries.iter().map(|e| merkle::leaf_hash(&e.hash)));
        }
        let root = merkle::root(&leaves);
        let st = Statement {
            chain: &self.config.chain,
            from_seq: start.seq + 1,
            to_seq: at.seq,
            prev_hash: &start.hash,
            head_hash: &at.hash,
            merkle_root: &root,
        };
        let signature = self.signer.sign(&statement(&st)).await?;
        let req = TimeStampRequest::new(statement_digest(&st))?;
        let resp = self.tsa.timestamp(req.to_der()?).await?;
        let stamped = tsa::verify_response(&resp, &req, &self.config.tsa_trust)?;
        let tsa_time = OffsetDateTime::from_unix_timestamp(stamped.gen_time.unix_seconds)
            .map_err(|_| TaskError::Format("TSA time out of range"))?
            + Duration::from_nanos(u64::from(stamped.gen_time.nanos));
        let new = NewCheckpoint {
            from_seq: st.from_seq,
            to_seq: st.to_seq,
            prev_hash: start.hash,
            head_hash: at.hash,
            merkle_root: root,
            key_id: self.signer.key_id().to_owned(),
            signature,
            tsa_token: stamped.token,
            tsa_time,
        };
        store.insert(conn, &new).await?;
        tracing::info!(
            chain = %self.config.chain,
            from_seq = new.from_seq,
            to_seq = new.to_seq,
            "ledger checkpoint stored"
        );
        let stored = store
            .starting_at(conn, new.from_seq)
            .await?
            .ok_or(TaskError::Format("checkpoint vanished after insert"))?;
        Ok(Some(stored))
    }

    /// Uploads checkpoints whose S3 copy is not recorded yet.
    ///
    /// # Errors
    ///
    /// The first database or S3 failure; later checkpoints wait for the
    /// next call.
    pub async fn upload_pending(&self, conn: &mut PgConnection) -> Result<(), TaskError> {
        let store = CheckpointStore::for_chain(&self.config.chain);
        for cp in store.pending_uploads(conn, 100).await? {
            let key = format!(
                "{}/{}/{:020}.json",
                self.config.s3_prefix.trim_end_matches('/'),
                cp.chain,
                cp.to_seq
            );
            let body = serde_json::to_vec_pretty(&CheckpointRecord::from_stored(&cp))
                .map_err(|_| TaskError::Format("checkpoint JSON"))?;
            let mut sha = [0u8; 32];
            sha.copy_from_slice(digest::digest(&digest::SHA256, &body).as_ref());
            let out = self
                .s3
                .put_locked(
                    &key,
                    Bytes::from(body),
                    &sha,
                    "application/json",
                    OffsetDateTime::now_utc() + self.config.retention,
                )
                .await?;
            store
                .mark_uploaded(conn, cp.to_seq, &key, out.version_id.as_deref())
                .await?;
        }
        Ok(())
    }
}

impl crate::Tick for Checkpointer {
    async fn tick(&self, conn: &mut PgConnection) -> Result<(), TaskError> {
        while self.checkpoint_once(conn).await?.is_some() {}
        self.upload_pending(conn).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_is_unambiguous_and_binds_every_field() {
        let h = Hash([1; 32]);
        let base = Statement {
            chain: "main",
            from_seq: 1,
            to_seq: 5,
            prev_hash: &Hash::GENESIS,
            head_hash: &h,
            merkle_root: &h,
        };
        let s = statement(&base);
        let other_chain = Statement {
            chain: "mai",
            ..base
        };
        let other_range = Statement { to_seq: 6, ..base };
        let other_root = Statement {
            merkle_root: &Hash([2; 32]),
            ..base
        };
        for o in [other_chain, other_range, other_root] {
            assert_ne!(statement(&o), s);
            assert_ne!(statement_digest(&o), statement_digest(&base));
        }
    }

    #[test]
    fn record_round_trips_and_rejects_bad_input() {
        let stored = StoredCheckpoint {
            chain: "main".into(),
            from_seq: 1,
            to_seq: 2,
            prev_hash: Hash::GENESIS,
            head_hash: Hash([0xab; 32]),
            merkle_root: Hash([0xcd; 32]),
            key_id: "k".into(),
            signature: vec![1, 2, 3],
            tsa_token: vec![4, 5],
            tsa_time: OffsetDateTime::UNIX_EPOCH,
            created_at: OffsetDateTime::UNIX_EPOCH,
        };
        let rec = CheckpointRecord::from_stored(&stored);
        let json = serde_json::to_string(&rec).unwrap();
        let back: CheckpointRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back.decode().unwrap(), Checkpoint::from(stored));
        let mut bad = back.clone();
        bad.head_hash.pop();
        assert!(bad.decode().is_err());
        let mut bad = back;
        bad.format = "x".into();
        assert!(bad.decode().is_err());
        assert!(
            serde_json::from_str::<CheckpointRecord>(
                &json.replace("\"chain\"", "\"x\":1,\"chain\"")
            )
            .is_err()
        );
    }
}
