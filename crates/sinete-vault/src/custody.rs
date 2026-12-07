pub(crate) mod agent;
mod health;
mod http;
mod login_admin_http;
mod login_http;
mod login_pairing_http;
mod login_passkeys_http;
mod store;
mod tls;

use std::fs;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::http::HeaderValue;
use secrecy::SecretString;
use serde::Deserialize;
use sinete_db::{DbConfig, Process, Tls};
use sqlx::ConnectOptions as _;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use login_http::LoginSlot;
use sinete_keys::a1::LocalA1Vault;

use crate::ConfigError;
use crate::Installation;
use crate::login::oidc::OidcFiles;

/// Connections in the custody database pool unless configured otherwise.
const DEFAULT_DATABASE_MAX_CONNECTIONS: u32 = 10;
/// The largest accepted `database_max_connections`.
pub(crate) const MAX_DATABASE_MAX_CONNECTIONS: u32 = 100;

fn default_database_max_connections() -> u32 {
    DEFAULT_DATABASE_MAX_CONNECTIONS
}

/// Configuration for the vault's staged A1 import and removal listener, which
/// serves the installation's one public origin behind the gateway.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyConfig {
    /// Address for isolated HTTPS. With gRPC disabled, defaults to `vault.listen`.
    pub listen: Option<SocketAddr>,
    /// Optional HTTP endpoint for private orchestrator probes in gateway mode.
    /// This listener exposes only liveness and readiness.
    pub health_listen: Option<SocketAddr>,
    /// Private file containing the vault runtime's Postgres connection URL.
    pub database_url_file: PathBuf,
    /// CA certificate of the Postgres server. Defaults to system roots.
    pub database_ca_cert: Option<PathBuf>,
    /// Private mount containing this vault's 32-byte wrapping key.
    pub kek_path: PathBuf,
    /// Stable identifier for the provisioned wrapping key.
    pub kek_id: Uuid,
    /// PEM chain for this listener, with the leaf first.
    pub cert_path: PathBuf,
    /// PEM private key for this listener's certificate.
    pub key_path: PathBuf,
    /// PEM trust anchors for the gateway and console client certificates.
    /// The listener requires mTLS on every connection.
    pub gateway_client_ca: PathBuf,
    /// Exact application and host allowlist shared with the edge. Applies to
    /// custody signing over internal gRPC. Defaults to the shipped Brazil pack.
    pub application_pack: Option<PathBuf>,
    /// Pack applications the Vault signs for over internal gRPC, normally the
    /// same list the Edge and the console use. Defaults to every confirmed or
    /// active application in the pack. Every id must be in the pack, and none
    /// may repeat.
    pub application_ids: Option<Vec<String>>,
    /// Connections in the custody database pool, 1 to 100. Defaults to 10, the
    /// size of the Vault's other pool. Every page the console shows costs one
    /// session lookup on this pool once the console reads sessions from the
    /// Vault, so size it for that load (not measured yet).
    #[serde(default = "default_database_max_connections")]
    pub database_max_connections: u32,
    /// The top-level settings, copied in by [`crate::run`]. Never read from
    /// the `[vault.custody]` table.
    #[serde(skip)]
    pub installation: Installation,
}

impl CustodyConfig {
    /// The outbound-fetch policy the login code applies to identity-provider
    /// requests, from `unsafe.private_idp_addresses`.
    #[must_use]
    pub(crate) fn fetch_guard(&self) -> crate::login::fetch::FetchGuard {
        crate::login::fetch::FetchGuard::new(self.installation.private_idp_addresses)
    }

    /// The OIDC inputs, from the top-level `[login]` table; none, no login.
    fn oidc_files(&self) -> Option<OidcFiles> {
        self.installation.login.as_ref().map(|login| OidcFiles {
            policy: login.policy_file.clone(),
            ca: login.ca_file.clone(),
        })
    }
}

/// How many browser login requests may hold a database connection at once:
/// half the pool, at least one, so the console's session lookups always find
/// connections left.
fn browser_permits(max_connections: u32) -> usize {
    usize::try_from(max_connections / 2).map_or(1, |half| half.max(1))
}

/// How many approval verifications from the console may hold a database
/// connection at once: a quarter of the pool, at least one, so the browser
/// routes (half the pool) and the console's session lookups keep connections.
fn approval_permits(max_connections: u32) -> usize {
    usize::try_from(max_connections / 4).map_or(1, |quarter| quarter.max(1))
}

/// The custody database pool's settings.
fn pool_options(config: &CustodyConfig) -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(config.database_max_connections)
        .acquire_timeout(Duration::from_secs(3))
}

struct Custody {
    db: PgPool,
    vault: Arc<LocalA1Vault>,
    /// The installation's public origin, as the `Origin` header value every
    /// browser write must carry.
    origin: HeaderValue,
    agent_mode: bool,
    in_flight: Arc<Semaphore>,
    /// Login, when the operator configured an OIDC policy file. Empty until the
    /// client is built and its registration is the active one.
    login: Option<Arc<LoginSlot>>,
    /// Permits for the browser login routes, half the pool: see
    /// [`browser_permits`].
    login_permits: Arc<Semaphore>,
    /// Permits for the console's approval endpoint, separate from the browser
    /// routes': see [`approval_permits`].
    approval_permits: Arc<Semaphore>,
}

pub(super) struct Storage {
    db: PgPool,
    vault: Arc<LocalA1Vault>,
}

impl Storage {
    pub(super) async fn open(config: &CustodyConfig) -> io::Result<Self> {
        if !(1..=MAX_DATABASE_MAX_CONNECTIONS).contains(&config.database_max_connections) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid custody database_max_connections",
            ));
        }
        let pool = pool_options(config);
        let config = config.clone();
        let (options, vault) = tokio::task::spawn_blocking(move || {
            let url = Zeroizing::new(
                fs::read_to_string(config.database_url_file)
                    .map_err(|_| io::Error::other("unable to read custody database URL file"))?,
            );
            let database_tls = if config.installation.database_tls_disabled {
                Tls::DisabledForLocalDev
            } else {
                Tls::VerifyFull {
                    root_cert: config.database_ca_cert,
                }
            };
            let options = DbConfig::new(SecretString::from(url.trim()), Process::Vault)
                .with_tls(database_tls)
                .with_statement_timeout(Duration::from_secs(10))
                .connect_options()
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid custody database URL")
                })?
                .options([
                    ("search_path", "pg_catalog,custody"),
                    ("lock_timeout", "3s"),
                ])
                .disable_statement_logging();
            let vault = LocalA1Vault::from_mounted_kek(config.kek_id, &config.kek_path)
                .map_err(|error| io::Error::other(error.to_string()))?;
            Ok::<_, io::Error>((options, vault))
        })
        .await
        .map_err(|_| io::Error::other("unable to load custody configuration"))??;
        let db = pool
            .connect_with(options)
            .await
            .map_err(|_| io::Error::other("unable to connect to custody database"))?;
        store::establish_kek(&db, &vault)
            .await
            .map_err(io::Error::other)?;
        Ok(Self {
            db,
            vault: Arc::new(vault),
        })
    }
}

/// Parses the canonical HTTPS origin of the installation: scheme, host and an
/// optional non-default port, nothing else.
pub(crate) fn parse_origin(value: &str) -> io::Result<Url> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid custody HTTPS origin");
    let url = Url::parse(value).map_err(|_| invalid())?;
    if url.scheme() != "https"
        || url.origin().ascii_serialization() != value
        || url.port() == Some(0)
    {
        return Err(invalid());
    }
    Ok(url)
}

pub(super) async fn serve(
    address: SocketAddr,
    config: CustodyConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let storage = Storage::open(&config).await?;
    serve_intake(address, config, storage, false, shutdown).await
}

pub(super) async fn serve_with_storage(
    address: SocketAddr,
    config: CustodyConfig,
    storage: Storage,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    serve_intake(address, config, storage, true, shutdown).await
}

async fn serve_intake(
    address: SocketAddr,
    config: CustodyConfig,
    storage: Storage,
    agent_mode: bool,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let health_address = config.health_listen;
    let oidc_files = config.oidc_files();
    let fetch = config.fetch_guard();
    let login_permits = Arc::new(Semaphore::new(browser_permits(
        config.database_max_connections,
    )));
    let console_permits = Arc::new(Semaphore::new(approval_permits(
        config.database_max_connections,
    )));
    let public_origin = config.installation.public_origin.clone().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            ConfigError::PublicOriginMissing.to_string(),
        )
    })?;
    parse_origin(&public_origin)?;
    if let Some(files) = &oidc_files {
        // A permanent mistake in the login inputs stops the Vault here instead
        // of being retried for as long as it runs.
        crate::login::oidc::preflight(files)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    }
    let origin = HeaderValue::from_str(&public_origin)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid public origin"))?;
    let tls = tokio::task::spawn_blocking(move || {
        tls::load(
            &config.cert_path,
            &config.key_path,
            &config.gateway_client_ca,
        )
    })
    .await
    .map_err(|_| io::Error::other("unable to load custody configuration"))??;
    let Storage { db, vault } = storage;
    if !store::ready(&db, &vault, agent_mode).await.unwrap_or(false) {
        return Err(io::Error::other(
            "custody database schema or permissions are not ready",
        ));
    }
    let probe_vault = Arc::clone(&vault);
    let login_enabled = oidc_files.is_some();
    let login = oidc_files.as_ref().map(|_| Arc::new(LoginSlot::default()));
    let setup = login_http::Setup {
        slot: login.clone(),
        files: oidc_files,
        origin: public_origin,
        pending_key: vault.login_pending_key(),
        fetch,
    };
    let app = http::router(Arc::new(Custody {
        db: db.clone(),
        vault,
        origin,
        agent_mode,
        in_flight: Arc::new(Semaphore::new(2)),
        login,
        login_permits,
        approval_permits: console_permits,
    }));
    let listener = TcpListener::bind(address).await?;
    let serving = tls::serve(listener, tls, app, shutdown);
    let cleanup = async {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            if store::prune(&db).await.is_err() {
                tracing::warn!("unable to prune expired custody grants");
            }
        }
    };
    tokio::select! {
        result = serving => result,
        result = health::serve(health_address, db.clone(), probe_vault, agent_mode) => result,
        () = cleanup => Ok(()),
        () = login_http::prepare(&setup, &db) => Ok(()),
        () = prune_login(db.clone(), login_enabled) => Ok(()),
    }
}

/// Prunes expired sessions and pending logins while login is configured; with
/// no policy file the Vault owns no live login rows and this never returns.
async fn prune_login(db: PgPool, enabled: bool) {
    if enabled {
        crate::login::prune::run(db, crate::login::prune::PRUNE_PERIOD).await;
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, sinete_db_tests))]
mod login_tests;

#[cfg(test)]
mod login_passkeys_tests;
