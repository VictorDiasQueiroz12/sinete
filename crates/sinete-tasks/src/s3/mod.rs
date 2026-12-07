//! A minimal S3 client: `PutObject` with Object Lock in compliance mode and
//! `GetObjectLockConfiguration`, signed with [`sigv4`] over [`HttpClient`](crate::http::HttpClient).
//!
//! Every PUT carries:
//!
//! - `x-amz-object-lock-mode: COMPLIANCE` and
//!   `x-amz-object-lock-retain-until-date`, so not even the bucket owner can
//!   delete or overwrite the version before that date;
//! - `x-amz-content-sha256` (signed) and `x-amz-checksum-sha256`, so S3
//!   rejects a body that changed in transit (S3 requires an integrity
//!   checksum on Object Lock uploads).
//!
//! The PUT counts as confirmed only on a 2xx response; if S3 echoes a
//! SHA-256 checksum, it must equal ours.

mod client;
mod config;
mod error;
pub mod sigv4;

pub use self::client::{PutOutcome, S3Client};
pub use self::config::S3Config;
pub use self::error::S3Error;
pub use self::sigv4::Credentials;
