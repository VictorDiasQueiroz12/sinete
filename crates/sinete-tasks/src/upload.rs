//! Moves encrypted session content from `content_staging` to S3.
//!
//! For each claimed row ([`sinete_db::content::ContentStore::claim`]):
//!
//! 1. check that the ciphertext still hashes to the recorded SHA-256 (a row
//!    altered in the database is never uploaded or deleted; it is retried
//!    with backoff and reported, so an operator can look at it);
//! 2. PUT it with Object Lock (compliance) until now + retention;
//! 3. delete the staging row only after S3 confirmed the PUT.
//!
//! A failed PUT pushes the row back with exponential backoff. The task
//! refuses to start if the bucket does not report Object Lock enabled.

use std::future::Future;
use std::time::Duration;

use aws_lc_rs::digest;
use bytes::Bytes;
use sinete_db::Db;
use sinete_db::content::ContentStore;
use sinete_db::lock::LockClass;
use sqlx::PgConnection;
use time::OffsetDateTime;

use crate::TaskError;
use crate::backoff::Backoff;
use crate::s3::S3Client;

/// Settings for the [`ContentUploader`].
#[derive(Clone, Debug)]
pub struct UploaderConfig {
    /// Time between polls when idle.
    pub interval: Duration,
    /// Rows claimed per round (each held in memory during the upload).
    pub batch: u32,
    /// How long a claim is reserved before another uploader may retry it.
    /// Must exceed the HTTP timeout.
    pub lease: Duration,
    /// Object Lock retention of uploaded content.
    pub retention: Duration,
    /// Retry delays after failures.
    pub backoff: Backoff,
    /// `Content-Type` of uploaded objects.
    pub content_type: String,
}

impl UploaderConfig {
    /// Defaults: poll every 5 s, 8 rows per round, 5 minute lease, the given
    /// retention, backoff from 1 s to 5 minutes.
    #[must_use]
    pub fn new(retention: Duration) -> Self {
        Self {
            interval: Duration::from_secs(5),
            batch: 8,
            lease: Duration::from_secs(300),
            retention,
            backoff: Backoff::default(),
            content_type: "application/octet-stream".to_owned(),
        }
    }
}

/// What one round did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UploadRound {
    /// Rows uploaded and removed from staging.
    pub uploaded: u32,
    /// Rows that failed and will be retried.
    pub failed: u32,
}

/// The content upload task.
#[derive(Clone, Debug)]
pub struct ContentUploader {
    db: Db,
    s3: S3Client,
    config: UploaderConfig,
}

impl ContentUploader {
    /// An uploader writing to `s3`.
    #[must_use]
    pub fn new(db: Db, s3: S3Client, config: UploaderConfig) -> Self {
        Self { db, s3, config }
    }

    /// Checks Object Lock, then uploads until `shutdown`.
    ///
    /// # Errors
    ///
    /// [`TaskError::ObjectLockDisabled`] if the bucket lacks Object Lock, or
    /// a failure to check it. Other failures are logged and retried.
    pub async fn run(self, shutdown: impl Future<Output = ()> + Send) -> Result<(), TaskError> {
        self.ensure_object_lock().await?;
        let interval = self.config.interval;
        crate::owned_loop(
            &self.db,
            LockClass::ContentUploader,
            "content",
            interval,
            shutdown,
            &self,
        )
        .await
    }

    /// Fails unless the bucket reports Object Lock enabled.
    ///
    /// # Errors
    ///
    /// [`TaskError::ObjectLockDisabled`] or an S3 failure.
    pub async fn ensure_object_lock(&self) -> Result<(), TaskError> {
        if self.s3.object_lock_enabled().await? {
            Ok(())
        } else {
            Err(TaskError::ObjectLockDisabled)
        }
    }

    /// Claims one batch and uploads it.
    ///
    /// # Errors
    ///
    /// A database failure (individual upload failures are counted, not
    /// returned).
    pub async fn upload_once(&self, conn: &mut PgConnection) -> Result<UploadRound, TaskError> {
        let store = ContentStore;
        let claimed = store
            .claim(conn, self.config.batch.max(1), self.config.lease)
            .await?;
        let mut round = UploadRound::default();
        for item in claimed {
            let actual = digest::digest(&digest::SHA256, &item.ciphertext);
            let result = if actual.as_ref() == item.ciphertext_sha256.as_slice() {
                self.s3
                    .put_locked(
                        &item.object_key,
                        Bytes::from(item.ciphertext),
                        &item.ciphertext_sha256,
                        &self.config.content_type,
                        OffsetDateTime::now_utc() + self.config.retention,
                    )
                    .await
                    .map_err(TaskError::from)
            } else {
                Err(TaskError::Format(
                    "staged content does not match its SHA-256",
                ))
            };
            match result {
                Ok(_) => {
                    store.delete(conn, item.id).await?;
                    round.uploaded += 1;
                }
                Err(e) => {
                    tracing::warn!(
                        id = %item.id,
                        attempts = item.attempts,
                        error = %e,
                        "content upload failed"
                    );
                    store
                        .retry_after(conn, item.id, self.config.backoff.delay(item.attempts))
                        .await?;
                    round.failed += 1;
                }
            }
        }
        Ok(round)
    }
}

impl crate::Tick for ContentUploader {
    async fn tick(&self, conn: &mut PgConnection) -> Result<(), TaskError> {
        // Keep going while full batches come back, then wait for the tick.
        loop {
            let round = self.upload_once(conn).await?;
            if round.uploaded + round.failed < self.config.batch.max(1) || round.failed > 0 {
                return Ok(());
            }
        }
    }
}
