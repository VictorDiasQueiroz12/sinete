//! The Sinete edge (Borda): the only process exposed to PCs and portals. TLS
//! proxy, token relay and the signing API. It never holds certificate keys.
//!
//! Modules:
//!
//! - [`config`]: the `[edge]` table of `sinete.toml`.
//! - [`apps`]: portal host to application resolution (exact hosts only),
//!   and observation mode.
//! - [`packs`]: country packs (`packs/*/pack.toml`) loaded into the apps.
//! - [`identity`]: device mTLS and session tokens on the proxy listener.
//! - [`ca`]: the company CA that mints leaf certificates for portal hosts.
//! - [`signer`]: remote signing of TLS client handshakes by the vault.
//! - [`grpc`]: the production signer, over the vault's gRPC service.
//! - [`recorder`]: recording of every session and request.
//! - [`content`]: encryption of recorded bodies.
//! - [`ledger`]: the production recorder (ledger + `content_staging`).
//! - [`proxy`]: the `CONNECT` proxy that ties them together.
//!
//! [`EdgeServer::serve`] runs the process with its production parts
//! ([`EdgeDeps::production`]).

pub mod apps;
pub mod ca;
pub mod config;
pub mod content;
pub mod grpc;
pub mod identity;
pub mod ledger;
pub mod packs;
pub mod proxy;
pub mod recorder;
pub mod signer;

use std::future::Future;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::{Router, http::StatusCode, routing::get};
use sinete_core::crypto::KekProvider;
use tokio::net::TcpListener;
use tonic::client::GrpcService;
use tonic::codegen::{Body, Bytes, StdError};

pub use config::{Config, DEFAULT_PORT};
pub use packs::ApplicationPack;

use grpc::{GrpcRemoteSigner, PemDirectoryChains, VaultClientOptions};
use ledger::PostgresRecorder;
use packs::PackError;
use proxy::{Proxy, ProxyDeps, ProxyError};

/// HTTP routes of the process.
pub fn router() -> Router {
    Router::new()
        .route("/livez", get(|| async { StatusCode::OK }))
        .route("/readyz", get(|| async { StatusCode::OK }))
}

/// Errors starting or running the edge.
#[derive(Debug, thiserror::Error)]
pub enum EdgeError {
    /// The proxy configuration is invalid.
    #[error("proxy: {0}")]
    Proxy(#[from] ProxyError),
    /// `[edge.vault] certificate_chains` is required with the proxy.
    #[error("[edge.vault] certificate_chains is required when [edge.proxy] is configured")]
    MissingCertificateChains,
    /// A listener failed.
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
}

/// The production parts of the edge.
#[derive(Clone, Debug)]
pub struct EdgeDeps {
    /// Vault signer, session verifier and recorder for the proxy.
    pub proxy: ProxyDeps,
}

impl EdgeDeps {
    /// The production parts:
    ///
    /// - `vault`: a transport to the vault's gRPC service, typically a
    ///   `tonic::transport::Channel` already configured with the edge's
    ///   mTLS identity and the vault's CA;
    /// - `db`: a pool connected as the `sinete_edge` role
    ///   (`sinete_db::Process::Edge`);
    /// - `audit_kek`: the audit KEK provider that wraps the per-session
    ///   content keys (not the certificates' KEK).
    ///
    /// The vault is both the [`proxy::ProxyDeps::signer`] and the
    /// [`proxy::ProxyDeps::sessions`] verifier.
    ///
    /// # Errors
    ///
    /// [`EdgeError::MissingCertificateChains`] if the proxy is configured
    /// without `[edge.vault] certificate_chains`.
    pub fn production<T>(
        vault: T,
        db: sinete_db::Db,
        audit_kek: Arc<dyn KekProvider>,
        config: &Config,
    ) -> Result<Self, EdgeError>
    where
        T: GrpcService<tonic::body::Body> + Clone + Send + Sync + 'static,
        T::Future: Send,
        T::Error: Into<StdError>,
        T::ResponseBody: Body<Data = Bytes> + Send + 'static,
        <T::ResponseBody as Body>::Error: Into<StdError> + Send,
    {
        let chains = match (&config.vault.certificate_chains, &config.proxy) {
            (Some(dir), _) => PemDirectoryChains::new(dir.clone()),
            (None, Some(_)) => return Err(EdgeError::MissingCertificateChains),
            (None, None) => PemDirectoryChains::new(std::path::PathBuf::new()),
        };
        let signer = Arc::new(GrpcRemoteSigner::new(
            vault,
            Arc::new(chains),
            VaultClientOptions::from(&config.vault),
        ));
        Ok(Self {
            proxy: ProxyDeps {
                signer: Arc::clone(&signer) as _,
                sessions: signer,
                recorder: Arc::new(PostgresRecorder::postgres(db, audit_kek)),
            },
        })
    }
}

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
    axum::serve(listener, router())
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
    let health = axum::serve(health, router()).with_graceful_shutdown(stopped(rx.clone()));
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
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_endpoints_answer_ok() {
        for path in ["/livez", "/readyz"] {
            let res = router()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{path}");
        }
    }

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
