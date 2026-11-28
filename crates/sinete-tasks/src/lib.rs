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
pub mod bundle;
pub mod checkpoint;
#[cfg(all(test, sinete_tasks_db_tests))]
mod db_tests;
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
pub mod tsa_client;
pub mod upload;
pub mod verify;

use std::future::Future;
use std::pin::{Pin, pin};
use std::time::Duration;

use sinete_db::Db;
use sinete_db::lock::{self, LockClass};
use sqlx::{Connection as _, PgConnection};

/// A boxed, sendable future (for the object-safe traits).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Why a task step failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TaskError {
    /// Database failure.
    #[error(transparent)]
    Db(#[from] sinete_db::Error),
    /// S3 failure.
    #[error(transparent)]
    S3(#[from] s3::S3Error),
    /// HTTP failure.
    #[error(transparent)]
    Http(#[from] http::HttpError),
    /// The TSA could not be reached.
    #[error(transparent)]
    TsaClient(#[from] tsa_client::TsaClientError),
    /// The TSA response did not verify.
    #[error("time-stamp rejected: {0}")]
    Tsa(#[from] sinete_core::tsa::TsaError),
    /// Signing the checkpoint failed.
    #[error(transparent)]
    Sign(#[from] signer::SignError),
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

/// One step of a periodic task, run while holding the task's lock.
pub(crate) trait Tick: Sync {
    /// Does one round of work on the lock-holding connection.
    fn tick(&self, conn: &mut PgConnection) -> impl Future<Output = Result<(), TaskError>> + Send;
}

/// Runs `task.tick` every `interval` while holding the advisory lock
/// `(class, name)` on a dedicated connection, until `shutdown`.
///
/// The connection is detached from the pool: dropping it closes the
/// session and so releases the lock (a pooled connection would keep the
/// lock while serving other queries). Errors are logged and retried on the
/// next tick; a database error replaces the connection.
pub(crate) async fn owned_loop<T: Tick>(
    db: &Db,
    class: LockClass,
    name: &str,
    interval: Duration,
    shutdown: impl Future<Output = ()> + Send,
    task: &T,
) -> Result<(), TaskError> {
    let mut shutdown = pin!(shutdown);
    let mut ticker = tokio::time::interval(interval.max(Duration::from_millis(10)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut conn: Option<PgConnection> = None;
    let mut owner = false;
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            _ = ticker.tick() => {}
        }
        let c = match conn.as_mut() {
            Some(c) => c,
            None => match db.pool().acquire().await {
                Ok(c) => {
                    owner = false;
                    conn.insert(c.detach())
                }
                Err(e) => {
                    tracing::warn!(task = ?class, name, error = %e, "no database connection");
                    continue;
                }
            },
        };
        if !owner {
            match lock::try_lock(c, class, name).await {
                Ok(true) => {
                    owner = true;
                    tracing::info!(task = ?class, name, "task lock acquired");
                }
                Ok(false) => continue,
                Err(e) => {
                    tracing::warn!(task = ?class, name, error = %e, "cannot take task lock");
                    conn = None;
                    continue;
                }
            }
        }
        let result = tokio::select! {
            () = &mut shutdown => break,
            r = task.tick(c) => r,
        };
        if let Err(e) = result {
            tracing::warn!(task = ?class, name, error = %e, "task step failed");
            if matches!(e, TaskError::Db(_)) {
                conn = None;
                owner = false;
            }
        }
    }
    if let Some(mut c) = conn {
        if owner {
            let _ = lock::unlock(&mut c, class, name).await;
        }
        let _ = c.close().await;
    }
    Ok(())
}
