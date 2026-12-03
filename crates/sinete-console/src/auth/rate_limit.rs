//! Login rate limiting.
//!
//! The trait is what the login flows depend on. The Postgres limiter in
//! [`crate::postgres`] is shared by every console replica and records each
//! failure in the ledger in the same transaction; [`InMemoryRateLimiter`] is
//! per process only.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sinete_core::audit::{AuditEvent, EventKind};

use crate::store::{BoxFuture, StoreError};

/// Decides whether another login attempt may be made for a key (the
/// normalized e-mail). Keys are personal data: never log them.
pub trait LoginRateLimiter: Send + Sync {
    /// Whether an attempt for `key` is allowed now.
    fn allow<'a>(&'a self, key: &'a str) -> BoxFuture<'a, bool>;
    /// Records a failed attempt for `key`, and `event` (the failed login) in
    /// the same transaction. An error means the failure could not be
    /// recorded: the caller answers with an error, not a retry prompt.
    fn record_failure<'a>(
        &'a self,
        key: &'a str,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    /// Records a successful first factor for `key`.
    fn record_success<'a>(&'a self, key: &'a str) -> BoxFuture<'a, ()>;
}

/// Fixed-window failure counter kept in memory.
pub struct InMemoryRateLimiter {
    max_failures: u32,
    window: Duration,
    failures: Mutex<HashMap<String, (u32, Instant)>>,
    recorded: Mutex<Vec<EventKind>>,
}

impl Default for InMemoryRateLimiter {
    /// Five failures per fifteen minutes.
    fn default() -> Self {
        Self::new(5, Duration::from_mins(15))
    }
}

impl InMemoryRateLimiter {
    /// Allows `max_failures` failed attempts per key in each `window`.
    #[must_use]
    pub fn new(max_failures: u32, window: Duration) -> Self {
        Self {
            max_failures,
            window,
            failures: Mutex::new(HashMap::new()),
            recorded: Mutex::new(Vec::new()),
        }
    }

    /// Kinds of the events recorded so far.
    ///
    /// # Errors
    ///
    /// Fails if the lock was poisoned.
    pub fn recorded(&self) -> Result<Vec<EventKind>, StoreError> {
        Ok(self
            .recorded
            .lock()
            .map_err(|_| StoreError::poisoned())?
            .clone())
    }

    /// Fails closed: a poisoned lock denies the attempt.
    fn allowed(&self, key: &str) -> bool {
        let Ok(mut map) = self.failures.lock() else {
            return false;
        };
        let now = Instant::now();
        map.retain(|_, (_, start)| now.duration_since(*start) < self.window);
        map.get(key).is_none_or(|(n, _)| *n < self.max_failures)
    }

    fn failed(&self, key: &str, event: &AuditEvent) -> Result<(), StoreError> {
        let mut map = self.failures.lock().map_err(|_| StoreError::poisoned())?;
        let entry = map.entry(key.to_owned()).or_insert((0, Instant::now()));
        entry.0 = entry.0.saturating_add(1);
        self.recorded
            .lock()
            .map_err(|_| StoreError::poisoned())?
            .push(event.kind());
        Ok(())
    }

    fn succeeded(&self, key: &str) {
        if let Ok(mut map) = self.failures.lock() {
            map.remove(key);
        }
    }
}

impl LoginRateLimiter for InMemoryRateLimiter {
    fn allow<'a>(&'a self, key: &'a str) -> BoxFuture<'a, bool> {
        let allowed = self.allowed(key);
        Box::pin(async move { allowed })
    }

    fn record_failure<'a>(
        &'a self,
        key: &'a str,
        event: AuditEvent,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let r = self.failed(key, &event);
        Box::pin(async move { r })
    }

    fn record_success<'a>(&'a self, key: &'a str) -> BoxFuture<'a, ()> {
        self.succeeded(key);
        Box::pin(async {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sinete_core::id::ActorId;

    fn ev() -> AuditEvent {
        AuditEvent::new(EventKind::ConsoleLogin, ActorId::new("anonymous"))
    }

    #[tokio::test]
    async fn blocks_after_max_failures_and_resets_on_success() {
        let l = InMemoryRateLimiter::new(2, Duration::from_secs(60));
        assert!(l.allow("a").await);
        l.record_failure("a", ev()).await.unwrap();
        l.record_failure("a", ev()).await.unwrap();
        assert!(!l.allow("a").await);
        assert!(l.allow("b").await);
        l.record_success("a").await;
        assert!(l.allow("a").await);
    }
}
