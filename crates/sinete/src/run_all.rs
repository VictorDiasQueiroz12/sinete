use std::path::Path;

use anyhow::{Context, Result, bail};
use tokio::process::Command;

use crate::shutdown;

/// Starts the vault and edge, and the console when `[console]` is configured,
/// and stops all of them as soon as one exits or a shutdown signal arrives.
///
/// Children are stopped by `kill_on_drop` (SIGKILL). That is safe because no
/// process keeps state outside Postgres and S3, and every audit write is a
/// committed transaction. Forwarding SIGTERM for a graceful drain comes with
/// the edge's long-lived connections in phase 2.
pub(super) async fn run_all(config: Option<&Path>, console_configured: bool) -> Result<()> {
    let exe = std::env::current_exe().context("cannot find own executable")?;
    let mut names = vec!["vault", "edge"];
    if console_configured {
        names.push("console");
    } else {
        tracing::info!("console is not configured (no [console] section); not starting it");
    }
    let mut children = Vec::new();
    for name in names {
        let mut command = Command::new(&exe);
        if let Some(config) = config {
            command.arg("--config").arg(config);
        }
        let child = command
            .arg(name)
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("cannot start {name}"))?;
        tracing::info!(process = name, pid = child.id(), "started");
        children.push((name, child));
    }

    let first_exit = async {
        let waits = children
            .iter_mut()
            .map(|(name, child)| Box::pin(async move { (*name, child.wait().await) }));
        futures_select_all(waits).await
    };

    tokio::select! {
        (name, status) = first_exit => {
            bail!("process {name} exited ({status:?}); stopping the others");
        }
        () = shutdown::shutdown_signal() => {
            tracing::info!("shutdown requested");
            Ok(())
        }
    }
}

/// Resolves with the first future to finish. Small local version of
/// `futures::future::select_all`, to avoid a dependency for one call.
async fn futures_select_all<F, T>(futures: impl IntoIterator<Item = std::pin::Pin<Box<F>>>) -> T
where
    F: std::future::Future<Output = T> + ?Sized,
{
    let mut futures: Vec<_> = futures.into_iter().collect();
    std::future::poll_fn(move |cx| {
        for f in &mut futures {
            if let std::task::Poll::Ready(v) = f.as_mut().poll(cx) {
                return std::task::Poll::Ready(v);
            }
        }
        std::task::Poll::Pending
    })
    .await
}
