use std::future::Future;
use std::io;
use std::path::Path;
use std::time::Duration;

use sinete_packs::packs::{ApplicationPack, PackError};
use tokio::net::TcpListener;

use crate::config;
use crate::config::Config;
use crate::proxy::Proxy;
use crate::routes;
use crate::{EdgeDeps, EdgeError};

/// The edge process.
#[derive(Debug)]
pub struct EdgeServer;

impl EdgeServer {
    /// Runs the health endpoints and, if `[edge.proxy]` is configured, the
    /// proxy with `deps`, until `shutdown` resolves.
    ///
    /// # Errors
    ///
    /// Fails if the proxy configuration is invalid, an address cannot be
    /// bound, or a server stops with an I/O error.
    pub async fn serve(
        config: Config,
        deps: EdgeDeps,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), EdgeError> {
        let Some(proxy_config) = config.proxy.as_ref() else {
            return Ok(run(config, shutdown).await?);
        };
        let proxy = Proxy::from_config(proxy_config, deps.proxy)?
            .sign_timeout(Duration::from_millis(config.vault.sign_timeout_ms))
            .build();
        Ok(run_with_proxy(config, proxy, shutdown).await?)
    }
}

/// Runs the health endpoints only, until `shutdown` resolves.
///
/// Refuses to start if `[edge.proxy]` is configured: a proxy needs the
/// vault and the ledger, so use [`EdgeServer::serve`].
///
/// # Errors
///
/// Fails if the proxy is configured, the application pack is invalid, the
/// listen address cannot be bound, or the server stops with an I/O error.
pub async fn run(
    config: Config,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    if config.proxy.is_some() {
        return Err(std::io::Error::other(
            "[edge.proxy] is configured, but the vault signer and the ledger recorder \
             were not provided; use EdgeServer::serve",
        ));
    }
    if let Some(path) = &config.application_pack {
        load_application_pack(path)?;
    }
    let listener = TcpListener::bind(config.listen).await?;
    tracing::info!(process = "edge", listen = %listener.local_addr()?, "listening");
    axum::serve(listener, routes::router())
        .with_graceful_shutdown(shutdown)
        .await
}

/// Runs the health endpoints and `proxy` until `shutdown` resolves.
///
/// The proxy listens on `config.proxy.listen`, or the default proxy address
/// if `config.proxy` is absent.
///
/// # Errors
///
/// Fails if the application pack is invalid, an address cannot be bound,
/// or a server stops with an I/O error.
pub async fn run_with_proxy(
    config: Config,
    proxy: Proxy,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let proxy = match &config.application_pack {
        Some(path) => proxy.with_application_pack(load_application_pack(path)?),
        None => proxy,
    };
    let proxy_addr = config.proxy.as_ref().map_or_else(
        || std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, config::DEFAULT_PROXY_PORT)),
        |p| p.listen,
    );
    let health = TcpListener::bind(config.listen).await?;
    let proxy_listener = TcpListener::bind(proxy_addr).await?;
    tracing::info!(
        process = "edge",
        listen = %health.local_addr()?,
        proxy = %proxy_listener.local_addr()?,
        "listening"
    );
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown.await;
        let _ = tx.send(true);
    });
    let stopped = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|stop| *stop).await;
    };
    let health = axum::serve(health, routes::router()).with_graceful_shutdown(stopped(rx.clone()));
    let proxy = proxy.serve(proxy_listener, stopped(rx));
    let (a, b) = tokio::join!(health.into_future(), proxy);
    a.and(b)
}

fn load_application_pack(path: &Path) -> io::Result<ApplicationPack> {
    ApplicationPack::load(path).map_err(|error| match error {
        PackError::Io { source, .. } => {
            io::Error::new(source.kind(), "could not read the application allowlist")
        }
        PackError::TooLarge => io::Error::new(
            io::ErrorKind::InvalidData,
            "application allowlist is too large",
        ),
        _ => io::Error::new(
            io::ErrorKind::InvalidData,
            "application allowlist is invalid",
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn application_allowlist_is_validated_before_listening() {
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            application_pack: Some(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))),
            ..Config::default()
        };
        let error = run(config, async {}).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "could not read the application allowlist"
        );
    }

    #[tokio::test]
    async fn refuses_to_start_a_proxy_without_vault() {
        let config: Config = toml::from_str(
            r#"
            listen = "127.0.0.1:0"
            [proxy]
            ca = { cert = "ca.pem", key = "ca.key" }
            client_auth = { kind = "insecure_dev", device_id = "dev" }
            "#,
        )
        .unwrap();
        assert!(run(config, async {}).await.is_err());
    }
}
