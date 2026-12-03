use sinete_core::ledger::VerifyError;

/// Errors from the database layer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The database rejected a statement or could not be reached.
    #[error("database error")]
    Sqlx(#[from] sqlx::Error),
    /// Running the migrations failed.
    #[error("migration failed")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    /// The legacy migration journal does not match version 8 of browser custody.
    #[error("legacy browser custody schema is incompatible; upgrade it to version 8 first")]
    UnknownCustodySchema,
    /// The configured chain has no head row.
    #[error("ledger chain {0} does not exist")]
    UnknownChain(String),
    /// A sequence number does not fit in a Postgres `bigint`.
    #[error("ledger sequence number out of range")]
    SeqOutOfRange,
    /// A stored row has a value that cannot be valid (for example a hash
    /// that is not 32 bytes). The schema forbids this, so it means the
    /// database was altered outside Sinete.
    #[error("ledger row {seq} has an invalid {column}")]
    Corrupt {
        /// Sequence number of the row.
        seq: i64,
        /// The offending column.
        column: &'static str,
    },
    /// The stored chain does not verify.
    #[error("ledger verification failed")]
    Verify(#[from] VerifyError),
    /// The range ended before the requested sequence number: entries at the
    /// end are missing.
    #[error("ledger ends at {found} but {expected} was requested")]
    Truncated {
        /// Sequence number the range should have reached.
        expected: u64,
        /// Last sequence number actually found.
        found: u64,
    },
}
