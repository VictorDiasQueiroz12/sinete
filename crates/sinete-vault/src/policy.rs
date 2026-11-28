//! The policies the vault evaluates, replaceable at runtime.
//!
//! [`PolicyHandle`] holds the current [`PolicyEngine`] and its version.
//! Until a version is loaded it holds an empty engine, which denies
//! everything. [`run_reloader`] loads the newest valid version of the
//! organization at startup and again on every `sinete_policies`
//! notification (and after a lost connection, since notifications may have
//! been missed).

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use sinete_core::policy::{PolicyEngine, PolicyError};
use sinete_db::Db;
use sinete_db::policies::{PolicyListener, PolicyNotice, PolicyStore, PolicyStoreError};

/// The current policies. Deny-all until loaded.
#[derive(Debug)]
pub struct PolicyHandle {
    current: RwLock<(u64, Arc<PolicyEngine>)>,
    loaded: AtomicBool,
}

impl PolicyHandle {
    /// A handle that denies everything until a version is loaded.
    ///
    /// # Errors
    ///
    /// Only if the built-in schema does not parse (a bug).
    pub fn deny_all() -> Result<Self, PolicyError> {
        Ok(Self {
            current: RwLock::new((0, Arc::new(PolicyEngine::new("")?))),
            loaded: AtomicBool::new(false),
        })
    }

    /// A handle with `engine` as `version`, already loaded (tests, or a
    /// deployment that ships policies in configuration).
    #[must_use]
    pub fn fixed(version: u64, engine: PolicyEngine) -> Self {
        Self {
            current: RwLock::new((version, Arc::new(engine))),
            loaded: AtomicBool::new(true),
        }
    }

    /// The engine to evaluate with. A poisoned lock yields `None`, which
    /// callers treat as deny.
    #[must_use]
    pub fn engine(&self) -> Option<Arc<PolicyEngine>> {
        self.current.read().ok().map(|c| Arc::clone(&c.1))
    }

    /// The loaded version (0 before any).
    #[must_use]
    pub fn version(&self) -> u64 {
        self.current.read().map_or(0, |c| c.0)
    }

    /// Whether the initial load completed (even if the organization has no
    /// policies yet).
    #[must_use]
    pub fn is_loaded(&self) -> bool {
        self.loaded.load(Ordering::Acquire)
    }

    /// Installs `engine` as `version` unless a newer or equal version is
    /// already loaded. Returns whether it was installed.
    pub fn install(&self, version: u64, engine: PolicyEngine) -> bool {
        let installed = match self.current.write() {
            Ok(mut c) if version > c.0 => {
                *c = (version, Arc::new(engine));
                true
            }
            _ => false,
        };
        self.loaded.store(true, Ordering::Release);
        installed
    }

    /// Marks the initial load as done when the organization has no valid
    /// version (everything stays denied).
    pub fn mark_loaded(&self) {
        self.loaded.store(true, Ordering::Release);
    }
}

/// Loads the newest valid version of `org` into `handle`.
///
/// # Errors
///
/// A database error; the handle is unchanged.
pub async fn reload(db: &Db, org: &str, handle: &PolicyHandle) -> Result<(), PolicyStoreError> {
    let mut conn = db
        .pool()
        .acquire()
        .await
        .map_err(|e| PolicyStoreError::Db(e.into()))?;
    let Some(loaded) = PolicyStore.load_latest_valid(&mut conn, org).await? else {
        tracing::warn!("no valid policy version: every use is denied");
        handle.mark_loaded();
        return Ok(());
    };
    if !loaded.skipped_invalid.is_empty() {
        tracing::warn!(
            skipped = ?loaded.skipped_invalid,
            version = loaded.version,
            "newer policy versions no longer validate; using an older one"
        );
    }
    if handle.install(loaded.version, loaded.engine) {
        tracing::info!(version = loaded.version, "policies loaded");
    }
    Ok(())
}

/// Follows policy changes of `org` until `shutdown` resolves: listen,
/// reload, then reload on every notification for `org` or reconnection.
/// Connection failures are retried with backoff (1 s to 30 s).
pub async fn run_reloader(
    db: Db,
    org: String,
    handle: Arc<PolicyHandle>,
    shutdown: impl Future<Output = ()> + Send,
) {
    let mut shutdown = std::pin::pin!(shutdown);
    let mut backoff = Duration::from_secs(1);
    loop {
        let session = async {
            let mut listener = PolicyListener::connect(&db).await.map_err(|e| {
                tracing::warn!(error = %e, "cannot listen for policy changes");
            })?;
            reload(&db, &org, &handle).await.map_err(|e| {
                tracing::warn!(error = %e, "cannot load policies");
            })?;
            loop {
                match listener.next().await {
                    Ok(PolicyNotice::Changed { org: changed, .. }) if changed == org => {
                        let _ = reload(&db, &org, &handle).await;
                    }
                    Ok(PolicyNotice::Changed { .. }) => {}
                    Ok(PolicyNotice::Reconnected) => {
                        let _ = reload(&db, &org, &handle).await;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "policy listener lost");
                        return Err::<(), ()>(());
                    }
                }
            }
        };
        tokio::select! {
            () = &mut shutdown => return,
            _ = session => {}
        }
        tokio::select! {
            () = &mut shutdown => return,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use sinete_core::policy::EXAMPLE_POLICIES;

    use super::*;

    #[test]
    fn only_newer_versions_replace() {
        let handle = PolicyHandle::deny_all().unwrap();
        assert!(!handle.is_loaded());
        assert!(handle.engine().unwrap().is_empty());
        assert!(handle.install(2, PolicyEngine::new(EXAMPLE_POLICIES).unwrap()));
        assert!(handle.is_loaded());
        assert!(!handle.install(1, PolicyEngine::new("").unwrap()));
        assert!(!handle.install(2, PolicyEngine::new("").unwrap()));
        assert_eq!(handle.version(), 2);
        assert!(!handle.engine().unwrap().is_empty());
    }
}
