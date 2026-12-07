/// Why a task step failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TaskError {
    /// Database failure.
    #[error(transparent)]
    Db(#[from] sinete_db::Error),
    /// S3 failure.
    #[error(transparent)]
    S3(#[from] crate::s3::S3Error),
    /// HTTP failure.
    #[error(transparent)]
    Http(#[from] crate::http::HttpError),
    /// The TSA could not be reached.
    #[error(transparent)]
    TsaClient(#[from] crate::tsa_client::TsaClientError),
    /// The TSA response did not verify.
    #[error("time-stamp rejected: {0}")]
    Tsa(#[from] sinete_core::tsa::TsaError),
    /// Signing the checkpoint failed.
    #[error(transparent)]
    Sign(#[from] crate::signer::SignError),
    /// The stored chain does not verify; no checkpoint is made over it.
    #[error("ledger chain does not verify: {0}")]
    Chain(#[from] sinete_core::ledger::VerifyError),
    /// Entries before the head are missing.
    #[error("ledger ends at {found} but {expected} was expected")]
    Truncated {
        /// Expected last sequence number.
        expected: u64,
        /// Last one found.
        found: u64,
    },
    /// The bucket does not report Object Lock enabled; the task refuses to
    /// run.
    #[error("S3 bucket does not have Object Lock enabled")]
    ObjectLockDisabled,
    /// The OTLP collector refused the batch.
    #[error("OTLP collector answered {status}")]
    Otlp {
        /// HTTP status, or 200 with rejected records.
        status: u16,
    },
    /// Invalid data or configuration.
    #[error("invalid data: {0}")]
    Format(&'static str),
    /// Reading or writing a bundle failed.
    #[error("bundle I/O: {0}")]
    Io(#[from] std::io::Error),
}
