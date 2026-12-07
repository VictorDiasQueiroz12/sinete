use crate::http::HttpError;
use crate::s3::sigv4;

/// Why an S3 call failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum S3Error {
    /// Transport failure.
    #[error(transparent)]
    Http(#[from] HttpError),
    /// Signing failed.
    #[error(transparent)]
    Sign(#[from] sigv4::SigV4Error),
    /// S3 answered with an error status.
    #[error("S3 returned {status} {code}")]
    Status {
        /// HTTP status.
        status: u16,
        /// The S3 error code (`<Code>`), if any.
        code: String,
    },
    /// S3 stored a different checksum than we sent.
    #[error("S3 checksum does not match the uploaded content")]
    ChecksumMismatch,
    /// The configuration cannot form a valid request.
    #[error("invalid S3 configuration: {0}")]
    Config(&'static str),
}
