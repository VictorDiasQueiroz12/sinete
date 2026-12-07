//! Background tasks of the Sinete console process.
//!
//! - [`upload::ContentUploader`] moves encrypted session content from
//!   `content_staging` to S3 with Object Lock.
//! - [`checkpoint::Checkpointer`] closes signed, RFC 3161-stamped Merkle
//!   checkpoints over the ledger and copies them to S3.
//! - [`export::Exporter`] sends ledger entries to an OpenTelemetry collector
//!   (OTLP/HTTP, protobuf), one task per destination.
//! - [`verify`] re-verifies chain, checkpoints and timestamps, from the
//!   database or from an exported [`bundle`] (`sinete ledger verify`).
//!
//! Each long-running task takes a Postgres advisory lock
//! ([`sinete_db::lock`]) on a dedicated connection, so with several console
//! replicas exactly one runs each task; the others wait and take over if the
//! owner's connection drops.
//!
//! Transport: [`http::HttpClient`] (hyper + rustls on aws-lc-rs), with
//! [`s3`] (`SigV4`) and [`tsa_client`] on top. Nothing here logs audit data:
//! logs carry sequence numbers, counts and error kinds only.

pub mod backoff;
mod box_future;
pub mod bundle;
pub mod checkpoint;
#[cfg(all(test, sinete_tasks_db_tests))]
mod db_tests;
mod error;
pub mod export;
pub mod http;
pub mod mask;
#[cfg(test)]
mod net_tests;
pub mod otlp;
pub mod s3;
pub mod signer;
#[cfg(test)]
mod testing;
mod tick;
pub mod tsa_client;
pub mod upload;
pub mod verify;

pub use self::box_future::BoxFuture;
pub use self::error::TaskError;
pub(crate) use self::tick::{Tick, owned_loop};
