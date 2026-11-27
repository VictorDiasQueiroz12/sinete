//! Login rate limiting.
//!
//! Placeholder: the trait is what the login flow depends on; a shared,
//! Postgres-backed limiter (per account and per client network) comes with
//! `sinete-db`. [`InMemoryRateLimiter`] is per process only.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::store::BoxFuture;

/// Decides whether another login attempt may be made for a key (the
/// normalized e-mail). Keys are personal data: never log them.
pub trait LoginRateLimiter: Send + Sync {
    /// Whether an attempt for `key` is allowed now.
    fn allow<'a>(&'a self, key: &'a str) -> BoxFuture<'a, bool>;
    /// Records a failed attempt for `key`.
    fn record_failure<'a>(&'a self, key: &'a str) -> BoxFuture<'a, ()>;
    /// Records a successful first factor for `key`.
    fn record_success<'a>(&'a self, key: &'a str) -> BoxFuture<'a, ()>;
}

/// Fixed-window failure counter kept in memory.
pub struct InMemoryRateLimiter {
    max_failures: u32,
    window: Duration,
    failures: Mutex<HashMap<String, (u32, Instant)>>,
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
        }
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

    fn failed(&self, key: &str) {
        if let Ok(mut map) = self.failures.lock() {
            let entry = map.entry(key.to_owned()).or_insert((0, Instant::now()));
            entry.0 = entry.0.saturating_add(1);
        }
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

    fn record_failure<'a>(&'a self, key: &'a str) -> BoxFuture<'a, ()> {
        self.failed(key);
        Box::pin(async {})
    }

    fn record_success<'a>(&'a self, key: &'a str) -> BoxFuture<'a, ()> {
        self.succeeded(key);
        Box::pin(async {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocks_after_max_failures_and_resets_on_success() {
        let l = InMemoryRateLimiter::new(2, Duration::from_secs(60));
        assert!(l.allow("a").await);
        l.record_failure("a").await;
        l.record_failure("a").await;
        assert!(!l.allow("a").await);
        assert!(l.allow("b").await);
        l.record_success("a").await;
        assert!(l.allow("a").await);
    }
}
