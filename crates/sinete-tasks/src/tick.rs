use std::future::Future;
use std::pin::pin;
use std::time::Duration;

use sinete_db::Db;
use sinete_db::lock::{self, LockClass};
use sqlx::{Connection as _, PgConnection};

use crate::TaskError;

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
