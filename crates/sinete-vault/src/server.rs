//! The vault process: gRPC over mTLS plus the health endpoints.
//!
//! [`VaultServer::serve`] binds two listeners:
//!
//! - `grpc_listen`: TLS 1.3 with a mandatory client certificate from the
//!   internal CA ([`sinete_core::pki`]). Each RPC path is allowed only for
//!   some peer identities ([`authorize`]): the edge signs and lists, the
//!   console lists and applies approved changes, the operator runs
//!   `VaultAdmin`. Anything else is `PERMISSION_DENIED`, before the service
//!   sees the request.
//! - `listen`: plain HTTP `/livez` (always 200) and `/readyz` (503 while the
//!   KEK is sealed or the policies are not loaded yet).
//!
//! Background tasks: the policy reloader (`LISTEN sinete_policies`) and the
//! leaf certificate reloader (re-reads the cert files so a rotated leaf is
//! served without a restart).

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use secrecy::SecretString;
use sinete_core::pki::{self, Identity, LeafCertificate, RotatingCert};
use sinete_core::webauthn::RelyingParty;
use sinete_db::{Db, DbConfig, Process, Tls};
use time::{OffsetDateTime, UtcOffset};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;
use tonic::Status;
use tower::ServiceExt as _;
use zeroize::Zeroizing;

use crate::admin::{AdminService, CertificateAdmin};
use crate::audit::{AuditSink, PostgresAuditSink};
use crate::changes::{ApprovalSettings, ChangeStore};
use crate::config::{Config, ConfigError};
use crate::custody::agent::CustodySigner;
use crate::pg::{PostgresAdmin, PostgresCertificateStore, PostgresChangeStore};
use crate::policy::{PolicyHandle, run_reloader};
use crate::service::{Clock, GeoIp, Parts, SystemClock, UnknownGeoIp, VaultService};
use crate::session::SessionVerifier;
use crate::store::CertificateStore;
use sinete_keys::kek::{KekError, KekSlot};

/// Most simultaneous mTLS connections.
const MAX_CONNECTIONS: usize = 1024;
/// A TLS handshake must finish within this.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long open connections get to finish after shutdown.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Why the vault could not start or stopped.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ServeError {
    /// Bad configuration.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// A listener could not be bound, or the server failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// TLS material is invalid.
    #[error(transparent)]
    Pki(#[from] pki::PkiError),
    /// The KEK file is invalid.
    #[error(transparent)]
    Kek(#[from] KekError),
    /// The database is unreachable.
    #[error(transparent)]
    Db(#[from] sinete_db::Error),
    /// The built-in policy schema failed to load (a bug).
    #[error("policy engine unavailable")]
    Policy,
}

/// The vault's own certificate and the CA it trusts.
pub struct TlsMaterial {
    /// Internal CA certificate.
    pub ca: CertificateDer<'static>,
    /// The vault's leaf, replaceable while serving.
    pub cert: Arc<RotatingCert>,
    /// Leaf files to re-read periodically (`chain`, `key`), if any.
    pub reload_from: Option<(PathBuf, PathBuf)>,
}

impl std::fmt::Debug for TlsMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsMaterial")
            .field("reload_from", &self.reload_from)
            .finish_non_exhaustive()
    }
}

impl TlsMaterial {
    /// Loads the CA certificate and the vault's leaf from PEM files. The
    /// leaf must carry the vault identity.
    ///
    /// # Errors
    ///
    /// Unreadable or invalid files.
    pub fn from_files(ca: &Path, cert: &Path, key: &Path) -> Result<Self, ServeError> {
        let ca_pem = read(ca)?;
        let ca = CertificateDer::from_pem_slice(ca_pem.as_bytes())
            .map_err(|_| pki::PkiError::InvalidMaterial("CA certificate"))?;
        let leaf = load_leaf(cert, key)?;
        if leaf.identity() != Identity::Vault {
            return Err(pki::PkiError::InvalidMaterial("leaf is not the vault's").into());
        }
        Ok(Self {
            ca,
            cert: RotatingCert::new(&leaf)?,
            reload_from: Some((cert.to_owned(), key.to_owned())),
        })
    }
}

fn read(path: &Path) -> Result<String, ConfigError> {
    std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_owned(),
        source,
    })
}

fn load_leaf(cert: &Path, key: &Path) -> Result<LeafCertificate, ServeError> {
    let chain = read(cert)?;
    let key = Zeroizing::new(read(key)?);
    Ok(LeafCertificate::from_pem(
        &chain,
        &SecretString::from(key.as_str()),
    )?)
}

/// Everything the running vault uses. Build it with
/// [`VaultDeps::production`], or by hand for tests.
pub struct VaultDeps<S, A, V, C, B> {
    /// Certificate catalog.
    pub store: S,
    /// Audit ledger, shared by both services.
    pub audit: Arc<A>,
    /// Session verification.
    pub sessions: V,
    /// Admin passkeys and change application.
    pub changes: C,
    /// Import, revocation and rewrap for `VaultAdmin`.
    pub admin: B,
    /// The KEK, sealed until unsealed.
    pub kek: Arc<KekSlot>,
    /// The current policies.
    pub policy: Arc<PolicyHandle>,
    /// Where to reload policies from (`None`: keep `policy` as is).
    pub policy_source: Option<Db>,
    /// Clock.
    pub clock: Arc<dyn Clock>,
    /// Source address to country.
    pub geoip: Arc<dyn GeoIp>,
    /// mTLS material.
    pub tls: TlsMaterial,
}

/// The production dependency set.
pub type ProductionDeps<V> =
    VaultDeps<PostgresCertificateStore, PostgresAuditSink, V, PostgresChangeStore, PostgresAdmin>;

impl<V: SessionVerifier> ProductionDeps<V> {
    /// Connects to Postgres with the vault role, reads the sealed KEK file
    /// (the vault starts sealed) and the TLS files. Policies are loaded by
    /// the reloader once serving starts.
    ///
    /// # Errors
    ///
    /// Missing settings, unreadable files or an unreachable database.
    pub async fn production(config: &Config, sessions: V) -> Result<Self, ServeError> {
        config.validate()?;
        let tls = if config.database.disable_tls_for_local_dev {
            Tls::DisabledForLocalDev
        } else {
            Tls::VerifyFull {
                root_cert: config.database.ca_cert.clone(),
            }
        };
        let db = Db::connect(
            &DbConfig::new(config.database_url()?, Process::Vault)
                .with_tls(tls)
                .with_max_connections(config.database.max_connections),
        )
        .await?;
        let kek = Arc::new(if config.custody_rpc_only {
            KekSlot::unconfigured()
        } else {
            let path = config
                .kek
                .sealed_file
                .as_ref()
                .ok_or(ConfigError::Missing("kek.sealed_file"))?;
            KekSlot::from_file(path)?
        });
        let tls = TlsMaterial::from_files(
            config
                .tls
                .ca_cert
                .as_deref()
                .ok_or(ConfigError::Missing("tls.ca_cert"))?,
            config
                .tls
                .cert
                .as_deref()
                .ok_or(ConfigError::Missing("tls.cert"))?,
            config
                .tls
                .key
                .as_deref()
                .ok_or(ConfigError::Missing("tls.key"))?,
        )?;
        let org = config.organization.clone();
        Ok(VaultDeps {
            store: PostgresCertificateStore::new(db.clone(), org.clone()),
            audit: Arc::new(PostgresAuditSink::new(db.clone())),
            sessions,
            changes: PostgresChangeStore::new(db.clone(), org.clone()),
            admin: PostgresAdmin::new(db.clone(), org),
            kek,
            policy: Arc::new(PolicyHandle::deny_all().map_err(|_| ServeError::Policy)?),
            policy_source: Some(db),
            clock: Arc::new(SystemClock),
            geoip: Arc::new(UnknownGeoIp),
            tls,
        })
    }
}

/// Which service a request goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// `sinete.v1.Vault`.
    Vault,
    /// `sinete.v1.VaultAdmin`.
    Admin,
}

/// Peer identities allowed to call each RPC. Unknown paths and identities
/// are refused.
///
/// # Errors
///
/// `PERMISSION_DENIED` for an identity not allowed on the path,
/// `UNIMPLEMENTED` for an unknown path.
pub fn authorize(path: &str, peer: Identity) -> Result<Target, Status> {
    use Identity::{Console, Edge, Operator};
    let (target, allowed): (Target, &[Identity]) = match path {
        "/sinete.v1.Vault/Sign" => (Target::Vault, &[Edge]),
        "/sinete.v1.Vault/ListAllowedCertificates" => (Target::Vault, &[Edge, Console]),
        "/sinete.v1.Vault/ApplySignedChange" => (Target::Vault, &[Console]),
        p if p.starts_with("/sinete.v1.VaultAdmin/") => (Target::Admin, &[Operator]),
        _ => return Err(Status::unimplemented("unknown method")),
    };
    if allowed.contains(&peer) {
        Ok(target)
    } else {
        Err(Status::permission_denied("peer not allowed"))
    }
}

/// Health routes: `/livez` always 200, `/readyz` 200 only when unsealed
/// and policies are loaded.
pub fn health_router(kek: Arc<KekSlot>, policy: Arc<PolicyHandle>) -> Router {
    Router::new()
        .route("/livez", get(|| async { StatusCode::OK }))
        .route(
            "/readyz",
            get(move || {
                let ready = !kek.is_sealed() && policy.is_loaded();
                async move {
                    if ready {
                        StatusCode::OK
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                }
            }),
        )
}

/// The bound listeners of a vault process.
#[derive(Debug)]
pub struct VaultServer {
    config: Config,
    grpc: TcpListener,
    health: TcpListener,
}

impl VaultServer {
    /// Binds the listeners from `config`.
    ///
    /// # Errors
    ///
    /// Invalid configuration or an address that cannot be bound.
    pub async fn bind(config: Config) -> Result<Self, ServeError> {
        config.validate()?;
        let grpc = TcpListener::bind(config.grpc_listen).await?;
        let health = TcpListener::bind(config.listen).await?;
        Ok(Self {
            config,
            grpc,
            health,
        })
    }

    /// The bound gRPC address.
    ///
    /// # Errors
    ///
    /// The socket has no local address.
    pub fn grpc_addr(&self) -> std::io::Result<SocketAddr> {
        self.grpc.local_addr()
    }

    /// The bound health address.
    ///
    /// # Errors
    ///
    /// The socket has no local address.
    pub fn health_addr(&self) -> std::io::Result<SocketAddr> {
        self.health.local_addr()
    }

    /// Binds and serves until `shutdown` resolves.
    ///
    /// # Errors
    ///
    /// See [`VaultServer::bind`] and [`VaultServer::run`].
    pub async fn serve<S, A, V, C, B>(
        config: Config,
        deps: VaultDeps<S, A, V, C, B>,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), ServeError>
    where
        S: CertificateStore,
        A: AuditSink,
        V: SessionVerifier,
        C: ChangeStore,
        B: CertificateAdmin,
    {
        Self::bind(config).await?.run(deps, shutdown).await
    }

    /// Serves until `shutdown` resolves, then drains connections.
    ///
    /// One linear startup sequence; the per-connection work is in
    /// `handle_connection`.
    /// # Errors
    ///
    /// The TLS configuration is invalid or a listener fails.
    pub async fn run<S, A, V, C, B>(
        self,
        deps: VaultDeps<S, A, V, C, B>,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), ServeError>
    where
        S: CertificateStore,
        A: AuditSink,
        V: SessionVerifier,
        C: ChangeStore,
        B: CertificateAdmin,
    {
        self.run_with_custody(deps, None, shutdown).await
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn run_with_custody<S, A, V, C, B>(
        self,
        deps: VaultDeps<S, A, V, C, B>,
        custody_signer: Option<CustodySigner>,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), ServeError>
    where
        S: CertificateStore,
        A: AuditSink,
        V: SessionVerifier,
        C: ChangeStore,
        B: CertificateAdmin,
    {
        let config = self.config;
        let (stop_tx, stop_rx) = watch::channel(false);
        tokio::spawn(async move {
            shutdown.await;
            let _ = stop_tx.send(true);
        });
        let stopped = move || {
            let mut rx = stop_rx.clone();
            async move {
                let _ = rx.wait_for(|s| *s).await;
            }
        };

        let utc_offset = UtcOffset::from_whole_seconds(i32::from(config.utc_offset_minutes) * 60)
            .map_err(|_| ConfigError::Invalid("utc_offset_minutes"))?;
        let approvals = ApprovalSettings {
            org: config.organization.clone(),
            rp: RelyingParty {
                id: config.approvals.rp_id.clone(),
                origins: config.approvals.origins.clone(),
            },
            required: config.approvals.required,
        };

        if !config.custody_rpc_only
            && let Some(db) = deps.policy_source.clone()
        {
            tokio::spawn(run_reloader(
                db,
                config.organization.clone(),
                Arc::clone(&deps.policy),
                stopped(),
            ));
        }
        if let Some((cert, key)) = deps.tls.reload_from.clone() {
            tokio::spawn(reload_leaf(
                cert,
                key,
                Arc::clone(&deps.tls.cert),
                Duration::from_secs(config.tls.reload_interval_seconds),
                stopped(),
            ));
        }

        let routes = if config.custody_rpc_only {
            if custody_signer.is_none() {
                return Err(ConfigError::Missing("custody").into());
            }
            crate::router()
        } else {
            health_router(Arc::clone(&deps.kek), Arc::clone(&deps.policy))
        };
        let health = axum::serve(self.health, routes).with_graceful_shutdown(stopped());
        let health = tokio::spawn(async move { health.await });

        let tls = pki::server_config(
            &deps.tls.ca,
            Arc::clone(&deps.tls.cert),
            if config.custody_rpc_only {
                &[Identity::Edge, Identity::Console]
            } else {
                &[Identity::Edge, Identity::Console, Identity::Operator]
            },
        )?;
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let admin = AdminService::new(deps.admin, Arc::clone(&deps.audit), Arc::clone(&deps.kek))
            .into_server();
        let vault = VaultService::new(Parts {
            store: deps.store,
            audit: deps.audit,
            sessions: deps.sessions,
            changes: deps.changes,
            approvals,
            policy: deps.policy,
            kek: deps.kek,
            clock: deps.clock,
            geoip: deps.geoip,
            utc_offset,
        })
        .with_custody(custody_signer, config.custody_rpc_only)
        .into_server();

        tracing::info!(
            process = "vault",
            grpc = %self.grpc.local_addr()?,
            "listening (mTLS)"
        );
        let graceful = GracefulShutdown::new();
        let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut stop = std::pin::pin!(stopped());
        loop {
            let accepted = tokio::select! {
                () = &mut stop => break,
                accepted = self.grpc.accept() => accepted,
            };
            let Ok((tcp, remote)) = accepted else {
                tracing::warn!("accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                tracing::warn!("too many connections; refused");
                continue;
            };
            let acceptor = acceptor.clone();
            let vault = vault.clone();
            let admin = admin.clone();
            let watcher = graceful.watcher();
            tokio::spawn(async move {
                let _permit = permit;
                handle_connection(tcp, remote, acceptor, vault, admin, watcher).await;
            });
        }
        drop(self.grpc);
        if tokio::time::timeout(DRAIN_TIMEOUT, graceful.shutdown())
            .await
            .is_err()
        {
            tracing::warn!("connections still open after the drain timeout");
        }
        match health.await {
            Ok(result) => result?,
            Err(_) => return Err(std::io::Error::other("health server panicked").into()),
        }
        Ok(())
    }
}

/// One mTLS connection: handshake (bounded), peer identity, then HTTP/2
/// with per-RPC authorization until the peer or the drain closes it.
async fn handle_connection<V, A>(
    tcp: tokio::net::TcpStream,
    remote: SocketAddr,
    acceptor: TlsAcceptor,
    vault: V,
    admin: A,
    watcher: hyper_util::server::graceful::Watcher,
) where
    V: tower::Service<
            http::Request<Incoming>,
            Response = http::Response<tonic::body::Body>,
            Error = Infallible,
        > + Clone
        + Send
        + 'static,
    V::Future: Send,
    A: tower::Service<
            http::Request<Incoming>,
            Response = http::Response<tonic::body::Body>,
            Error = Infallible,
        > + Clone
        + Send
        + 'static,
    A::Future: Send,
{
    let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => {
            tracing::info!(%remote, error = %e, "mTLS handshake refused");
            return;
        }
        Err(_) => return,
    };
    let Some(peer) = pki::peer_identity(tls.get_ref().1.peer_certificates()) else {
        return;
    };
    let service = hyper::service::service_fn(move |mut req: http::Request<Incoming>| {
        let vault = vault.clone();
        let admin = admin.clone();
        async move {
            let response = match authorize(req.uri().path(), peer) {
                Ok(Target::Vault) => {
                    req.extensions_mut().insert(peer);
                    vault.oneshot(req).await
                }
                Ok(Target::Admin) => admin.oneshot(req).await,
                Err(status) => {
                    tracing::warn!(%peer, path = req.uri().path(), "RPC refused");
                    Ok(status.into_http())
                }
            };
            Ok::<_, Infallible>(response.unwrap_or_else(|e| match e {}))
        }
    });
    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .max_concurrent_streams(256)
        .keep_alive_interval(Duration::from_secs(30));
    let conn = builder.serve_connection(TokioIo::new(tls), service);
    if let Err(e) = watcher.watch(conn).await {
        tracing::debug!(error = %e, "connection closed with error");
    }
}

/// Re-reads the leaf files every `interval`, installs a changed leaf and
/// warns when the served leaf needs rotation.
async fn reload_leaf(
    cert: PathBuf,
    key: PathBuf,
    holder: Arc<RotatingCert>,
    interval: Duration,
    stop: impl Future<Output = ()> + Send,
) {
    let mut stop = std::pin::pin!(stop);
    let mut last: Option<OffsetDateTime> = None;
    loop {
        match load_leaf(&cert, &key) {
            Ok(leaf) if leaf.identity() == Identity::Vault => {
                let now = OffsetDateTime::now_utc();
                if last != Some(leaf.not_after()) {
                    if leaf.not_after() > now && holder.replace(&leaf).is_ok() {
                        if last.is_some() {
                            tracing::info!(not_after = %leaf.not_after(), "vault leaf reloaded");
                        }
                        last = Some(leaf.not_after());
                    } else {
                        tracing::error!("vault leaf on disk is expired or unusable");
                    }
                }
                if leaf.needs_rotation(now) {
                    tracing::warn!(not_after = %leaf.not_after(), "vault leaf needs rotation");
                }
            }
            Ok(_) => tracing::error!("leaf on disk is not the vault's; keeping the current one"),
            Err(e) => tracing::error!(error = %e, "cannot reload the vault leaf"),
        }
        tokio::select! {
            () = &mut stop => return,
            () = tokio::time::sleep(interval) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpcs_are_allowed_only_for_their_peers() {
        use Identity::{Console, Edge, Operator, Vault};
        let sign = "/sinete.v1.Vault/Sign";
        assert_eq!(authorize(sign, Edge).unwrap(), Target::Vault);
        for peer in [Console, Operator, Vault] {
            assert_eq!(
                authorize(sign, peer).unwrap_err().code(),
                tonic::Code::PermissionDenied
            );
        }
        let apply = "/sinete.v1.Vault/ApplySignedChange";
        assert!(authorize(apply, Console).is_ok());
        assert!(authorize(apply, Edge).is_err());
        let unseal = "/sinete.v1.VaultAdmin/Unseal";
        assert_eq!(authorize(unseal, Operator).unwrap(), Target::Admin);
        for peer in [Console, Edge, Vault] {
            assert!(authorize(unseal, peer).is_err());
        }
        assert_eq!(
            authorize("/grpc.reflection.v1.ServerReflection/X", Operator)
                .unwrap_err()
                .code(),
            tonic::Code::Unimplemented
        );
    }
}
