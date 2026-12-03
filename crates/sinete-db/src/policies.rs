//! Versioned Cedar policy sets per organization, and their change
//! notifications.
//!
//! - [`PolicyStore::insert`] validates the text against the Cedar schema in
//!   Rust ([`sinete_core::policy::PolicyEngine::new`]) and only then inserts
//!   the next version, under a per-organization advisory lock.
//! - [`PolicyStore::load_latest_valid`] returns the newest version that
//!   still validates (a schema change may invalidate old text), as a ready
//!   [`PolicyEngine`].
//! - [`PolicyListener`] listens on [`CHANNEL`]; every insert notifies it on
//!   commit (trigger in the migration).

use aws_lc_rs::digest;
use sinete_core::policy::{PolicyEngine, PolicyError};
use sqlx::postgres::PgListener;
use sqlx::{PgConnection, Postgres, Transaction};

use crate::Db;

/// The `LISTEN/NOTIFY` channel of policy changes. Payload: `<org>:<version>`.
pub const CHANNEL: &str = "sinete_policies";

/// Versions read per query while looking for the newest valid one.
const LOAD_PAGE: i64 = 16;

/// Errors from the policy store.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PolicyStoreError {
    /// A database error.
    #[error(transparent)]
    Db(#[from] crate::Error),
    /// The policy text does not validate; nothing was inserted.
    #[error("invalid policy set: {0}")]
    Invalid(#[from] PolicyError),
    /// The current version is not the one the change was based on.
    #[error("policy version is {current}, change was based on {base}")]
    Conflict {
        /// Version in the database.
        current: u64,
        /// Version the change expected.
        base: u64,
    },
    /// A stored version number is out of range.
    #[error("policy version out of range")]
    Corrupt,
}

impl From<sqlx::Error> for PolicyStoreError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(crate::Error::Sqlx(e))
    }
}

/// A stored, validated policy version.
#[derive(Debug)]
pub struct LoadedPolicies {
    /// Organization.
    pub org: String,
    /// Version number.
    pub version: u64,
    /// The validated engine.
    pub engine: PolicyEngine,
    /// Newer versions that no longer validate and were skipped.
    pub skipped_invalid: Vec<u64>,
}

/// Reads and writes `policy_sets`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PolicyStore;

impl PolicyStore {
    /// The newest version number of `org` (0 if none).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn current_version(
        &self,
        conn: &mut PgConnection,
        org: &str,
    ) -> Result<u64, PolicyStoreError> {
        let v: i64 =
            sqlx::query_scalar("SELECT coalesce(max(version), 0) FROM policy_sets WHERE org = $1")
                .bind(org)
                .fetch_one(&mut *conn)
                .await?;
        u64::try_from(v).map_err(|_| PolicyStoreError::Corrupt)
    }

    /// Validates `policies` and inserts them as the next version of `org`
    /// inside `tx`. If `base_version` is given, the current version must be
    /// exactly that (compare-and-set). Returns the new version. The caller
    /// records the change in the ledger and commits; listeners are notified
    /// on commit.
    ///
    /// # Errors
    ///
    /// [`PolicyStoreError::Invalid`] before touching the database,
    /// [`PolicyStoreError::Conflict`], or a database error.
    pub async fn insert(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        org: &str,
        policies: &str,
        created_by: &str,
        base_version: Option<u64>,
        change_sha256: Option<&[u8; 32]>,
    ) -> Result<u64, PolicyStoreError> {
        PolicyEngine::new(policies)?;
        // Serializes inserts per organization until commit.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('sinete_policies:' || $1, 0))")
            .bind(org)
            .execute(&mut **tx)
            .await?;
        let current = self.current_version(tx, org).await?;
        if let Some(base) = base_version
            && base != current
        {
            return Err(PolicyStoreError::Conflict { current, base });
        }
        let next = current.checked_add(1).ok_or(PolicyStoreError::Corrupt)?;
        let next_i64 = i64::try_from(next).map_err(|_| PolicyStoreError::Corrupt)?;
        let sha = digest::digest(&digest::SHA256, policies.as_bytes());
        sqlx::query(
            "INSERT INTO policy_sets (org, version, policies, sha256, created_by, change_sha256) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(org)
        .bind(next_i64)
        .bind(policies)
        .bind(sha.as_ref())
        .bind(created_by)
        .bind(change_sha256.map(<[u8; 32]>::as_slice))
        .execute(&mut **tx)
        .await?;
        Ok(next)
    }

    /// The newest version of `org` that validates, or `None` if `org` has
    /// no valid version (the vault then denies everything).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn load_latest_valid(
        &self,
        conn: &mut PgConnection,
        org: &str,
    ) -> Result<Option<LoadedPolicies>, PolicyStoreError> {
        let mut skipped = Vec::new();
        let mut below = i64::MAX;
        loop {
            let rows: Vec<(i64, String)> = sqlx::query_as(
                "SELECT version, policies FROM policy_sets \
                 WHERE org = $1 AND version < $2 \
                 ORDER BY version DESC \
                 LIMIT $3",
            )
            .bind(org)
            .bind(below)
            .bind(LOAD_PAGE)
            .fetch_all(&mut *conn)
            .await?;
            if rows.is_empty() {
                return Ok(None);
            }
            for (version, text) in rows {
                below = version;
                let version = u64::try_from(version).map_err(|_| PolicyStoreError::Corrupt)?;
                match PolicyEngine::new(&text) {
                    Ok(engine) => {
                        return Ok(Some(LoadedPolicies {
                            org: org.to_owned(),
                            version,
                            engine,
                            skipped_invalid: skipped,
                        }));
                    }
                    Err(_) => skipped.push(version),
                }
            }
        }
    }
}

/// What a [`PolicyListener`] saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyNotice {
    /// A new version of `org` was committed.
    Changed {
        /// Organization.
        org: String,
        /// The new version, when the payload carried a valid one.
        version: Option<u64>,
    },
    /// The connection was lost and re-established: notifications may have
    /// been missed, so reload.
    Reconnected,
}

/// Listens on [`CHANNEL`].
pub struct PolicyListener {
    listener: PgListener,
}

impl std::fmt::Debug for PolicyListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyListener").finish_non_exhaustive()
    }
}

impl PolicyListener {
    /// Connects with a connection from `db`'s pool settings and listens.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn connect(db: &Db) -> Result<Self, PolicyStoreError> {
        let mut listener = PgListener::connect_with(db.pool()).await?;
        listener.listen(CHANNEL).await?;
        Ok(Self { listener })
    }

    /// Waits for the next notice. After [`PolicyNotice::Reconnected`] the
    /// next call reconnects and listens again.
    ///
    /// # Errors
    ///
    /// The reconnection failed; call again after a delay.
    pub async fn next(&mut self) -> Result<PolicyNotice, PolicyStoreError> {
        match self.listener.try_recv().await? {
            Some(n) => Ok(parse_payload(n.payload())),
            None => Ok(PolicyNotice::Reconnected),
        }
    }
}

fn parse_payload(payload: &str) -> PolicyNotice {
    match payload.rsplit_once(':') {
        Some((org, v)) => PolicyNotice::Changed {
            org: org.to_owned(),
            version: v.parse().ok(),
        },
        None => PolicyNotice::Changed {
            org: payload.to_owned(),
            version: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payloads_parse() {
        assert_eq!(
            parse_payload("acme:7"),
            PolicyNotice::Changed {
                org: "acme".into(),
                version: Some(7)
            }
        );
        assert_eq!(
            parse_payload("acme"),
            PolicyNotice::Changed {
                org: "acme".into(),
                version: None
            }
        );
    }
}
