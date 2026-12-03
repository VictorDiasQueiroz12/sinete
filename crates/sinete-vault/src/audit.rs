//! Where the vault commits its audit events.
//!
//! The vault returns a signature only after [`AuditSink::commit`] succeeds.
//! [`PostgresAuditSink`] links the event into the Postgres ledger
//! (`sinete-db`) and commits it; [`InMemoryAuditSink`] is for tests and
//! development.

use std::future::Future;
use std::sync::Mutex;

use sinete_core::audit::{AuditEvent, EventKind};
use sinete_core::ledger::{self, Entry, Head, VerifyError};

/// The event could not be committed. The action it records must not happen.
#[derive(Debug, thiserror::Error)]
#[error("audit ledger unavailable")]
pub struct AuditError;

/// Durable, ordered storage for audit events.
pub trait AuditSink: Send + Sync + 'static {
    /// Links `event` into the ledger and commits it. Returns the ledger
    /// sequence number once the event is durable.
    fn commit(&self, event: AuditEvent) -> impl Future<Output = Result<u64, AuditError>> + Send;
}

impl<T: AuditSink> AuditSink for std::sync::Arc<T> {
    fn commit(&self, event: AuditEvent) -> impl Future<Output = Result<u64, AuditError>> + Send {
        T::commit(self, event)
    }
}

struct Chain {
    head: Head,
    entries: Vec<Entry>,
    kinds: Vec<EventKind>,
}

/// **Tests and development only.** A ledger chain in process memory.
pub struct InMemoryAuditSink {
    chain: Mutex<Chain>,
}

impl Default for InMemoryAuditSink {
    fn default() -> Self {
        Self {
            chain: Mutex::new(Chain {
                head: Head::EMPTY,
                entries: Vec::new(),
                kinds: Vec::new(),
            }),
        }
    }
}

impl InMemoryAuditSink {
    /// An empty chain.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Kinds of the committed events, in order. Kinds are not sensitive.
    #[must_use]
    pub fn kinds(&self) -> Vec<EventKind> {
        self.chain
            .lock()
            .map(|c| c.kinds.clone())
            .unwrap_or_default()
    }

    /// Verifies the whole chain and returns its head.
    ///
    /// # Errors
    ///
    /// The first broken link, gap or modified entry.
    pub fn verify(&self) -> Result<Head, VerifyError> {
        match self.chain.lock() {
            Ok(c) => ledger::verify(Head::EMPTY, &c.entries),
            Err(_) => Err(VerifyError::BrokenLink { seq: 0 }),
        }
    }
}

impl AuditSink for InMemoryAuditSink {
    fn commit(&self, event: AuditEvent) -> impl Future<Output = Result<u64, AuditError>> + Send {
        let result = self.chain.lock().map_err(|_| AuditError).map(|mut chain| {
            let entry = ledger::link(chain.head, &event);
            chain.head = entry.head();
            chain.kinds.push(event.kind());
            chain.entries.push(entry);
            chain.head.seq
        });
        std::future::ready(result)
    }
}

/// The production sink: links each event into the Postgres ledger and
/// commits it before returning, using the vault's own database role.
pub struct PostgresAuditSink {
    db: sinete_db::Db,
    ledger: sinete_db::ledger::LedgerStore,
}

impl PostgresAuditSink {
    /// A sink writing to the main chain through `db`.
    #[must_use]
    pub fn new(db: sinete_db::Db) -> Self {
        Self {
            db,
            ledger: sinete_db::ledger::LedgerStore::main(),
        }
    }

    async fn append(&self, event: &AuditEvent) -> Result<u64, sinete_db::Error> {
        let mut tx = self.db.begin().await?;
        let receipt = self.ledger.append(&mut tx, event).await?;
        tx.commit().await?;
        Ok(receipt.seq)
    }
}

impl AuditSink for PostgresAuditSink {
    async fn commit(&self, event: AuditEvent) -> Result<u64, AuditError> {
        let kind = event.kind();
        self.append(&event).await.map_err(|error| {
            // The event itself is never logged, only its kind.
            tracing::error!(?kind, %error, "cannot commit audit event");
            AuditError
        })
    }
}
