//! Bounded waits for things the tests cannot be told about: a child
//! process ending, a directory disappearing.

use std::time::Duration;

use tokio::time::{self, Instant};

/// How long a test waits for anything on a slow runner.
pub const PATIENCE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(25);

/// Polls `check` until it holds. Panics, naming `what`, after
/// [`PATIENCE`].
pub async fn until(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        time::sleep(POLL).await;
    }
}

/// Awaits `future`, panicking, naming `what`, after [`PATIENCE`].
pub async fn bounded<T>(what: &str, future: impl Future<Output = T>) -> T {
    time::timeout(PATIENCE, future)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}
