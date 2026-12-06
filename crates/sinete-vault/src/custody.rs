pub(crate) mod agent;
mod health;
mod http;
mod login_admin_http;
mod login_http;
mod login_pairing_http;
mod login_passkeys_http;
mod store;
mod tls;

use std::time::Duration;
use std::{ffi::OsString, fs, future::Future, io, net::SocketAddr, path::PathBuf, sync::Arc};

use axum::http::HeaderValue;
use secrecy::SecretString;
use serde::Deserialize;
use sinete_db::{DbConfig, Process, Tls};
use sqlx::{ConnectOptions as _, postgres::PgPoolOptions};
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::Zeroizing;

use sinete_keys::a1::LocalA1Vault;

use crate::login::oidc::OidcFiles;

const DISABLE_LOCAL_DB_TLS_ENV: &str = "SINETE_VAULT_CUSTODY_DB_DISABLE_TLS_FOR_LOCAL_DEV";
/// Names the OIDC policy file when `oidc_config_file` is not set. The Vault
/// never reads the console's `SINETE_CONSOLE_OIDC_*` variables.
const OIDC_CONFIG_ENV: &str = "SINETE_VAULT_OIDC_CONFIG";
/// Names the identity provider's CA bundle when `oidc_ca_file` is not set.
const OIDC_CA_ENV: &str = "SINETE_VAULT_OIDC_CA_FILE";
/// Connections in the custody database pool unless configured otherwise.
const DEFAULT_DATABASE_MAX_CONNECTIONS: u32 = 10;
/// The largest accepted `database_max_connections`.
pub(crate) const MAX_DATABASE_MAX_CONNECTIONS: u32 = 100;

fn default_database_max_connections() -> u32 {
    DEFAULT_DATABASE_MAX_CONNECTIONS
}

/// Configuration for the vault's staged A1 import and removal listener.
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
    /// Allow the lab to use a local Postgres server without TLS. The lab may
    /// also opt in through `SINETE_VAULT_CUSTODY_DB_DISABLE_TLS_FOR_LOCAL_DEV`.
    #[serde(default)]
    pub disable_database_tls_for_local_dev: bool,
    /// Private mount containing this vault's 32-byte wrapping key.
    pub kek_path: PathBuf,
    /// Stable identifier for the provisioned wrapping key.
    pub kek_id: Uuid,
    /// PEM chain for this listener, with the leaf first.
    pub cert_path: PathBuf,
    /// PEM private key for this listener's certificate.
    pub key_path: PathBuf,
    /// PEM trust anchors for the gateway and console client certificates.
    /// Enables shared-origin mode and requires mTLS on the entire listener.
    pub gateway_client_ca: Option<PathBuf>,
    /// Exact HTTPS origin of the console that authorizes A1 operations.
    pub console_origin: String,
    /// Public HTTPS origin that serves and receives the isolated A1 upload form.
    pub public_origin: String,
    /// Exact application and host allowlist shared with the edge. Applies to
    /// custody signing over internal gRPC. Defaults to the shipped Brazil pack.
    pub application_pack: Option<PathBuf>,
    /// Pack applications exposed by the Edge. Defaults to every confirmed or active application.
    pub application_ids: Option<Vec<String>>,
    /// Let the Vault's requests to the identity provider reach loopback and
    /// private addresses (10/8, 172.16/12, 192.168/16, CGNAT, IPv6 unique-local).
    /// Off by default and meant for the lab, whose provider runs on a local host.
    /// Link-local addresses (the metadata service) and the other refused ranges
    /// stay refused. This is a setting of the process, never of the policy file,
    /// the database or a tenant.
    #[serde(default)]
    pub allow_private_addresses: bool,
    /// Connections in the custody database pool, 1 to 100. Defaults to 10, the
    /// size of the Vault's other pool. Every page the console shows costs one
    /// session lookup on this pool once the console reads sessions from the
    /// Vault, so size it for that load (not measured yet).
    #[serde(default = "default_database_max_connections")]
    pub database_max_connections: u32,
    /// The OIDC policy file that enables login in the Vault. When it is absent
    /// (and `SINETE_VAULT_OIDC_CONFIG` is not set) the Vault serves no login
    /// route and answers `503` on the console's readiness endpoint. Login needs
    /// the single-origin gateway mode (`gateway_client_ca`).
    pub oidc_config_file: Option<PathBuf>,
    /// PEM bundle that is the only trust for the identity provider's TLS
    /// certificate. Falls back to `SINETE_VAULT_OIDC_CA_FILE`; without either,
    /// the system roots apply.
    pub oidc_ca_file: Option<PathBuf>,
}

impl CustodyConfig {
    /// The outbound-fetch policy the login code applies to identity-provider
    /// requests, from [`allow_private_addresses`](Self::allow_private_addresses).
    #[must_use]
    pub(crate) fn fetch_guard(&self) -> crate::login::fetch::FetchGuard {
        crate::login::fetch::FetchGuard::new(self.allow_private_addresses)
    }

    /// The OIDC inputs: the settings of this file, else the Vault's own
    /// environment variables.
    fn oidc_files(&self) -> Option<OidcFiles> {
        oidc_files_from(
            self,
            std::env::var_os(OIDC_CONFIG_ENV),
            std::env::var_os(OIDC_CA_ENV),
        )
    }
}

/// [`CustodyConfig::oidc_files`] with the environment passed in. A setting of
/// the file wins over its variable; an empty variable counts as unset.
fn oidc_files_from(
    config: &CustodyConfig,
    policy_from_env: Option<OsString>,
    ca_from_env: Option<OsString>,
) -> Option<OidcFiles> {
    let from_env = |value: Option<OsString>| value.filter(|value| !value.is_empty());
    let policy = config
        .oidc_config_file
        .clone()
        .or_else(|| from_env(policy_from_env).map(PathBuf::from))?;
    let ca = config
        .oidc_ca_file
        .clone()
        .or_else(|| from_env(ca_from_env).map(PathBuf::from));
    Some(OidcFiles { policy, ca })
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
    db: sqlx::PgPool,
    vault: Arc<LocalA1Vault>,
    console_origin: HeaderValue,
    vault_origin: HeaderValue,
    gateway_mode: bool,
    agent_mode: bool,
    in_flight: Arc<Semaphore>,
    /// Login, when the operator configured an OIDC policy file. Empty until the
    /// client is built and its registration is the active one.
    login: Option<Arc<login_http::LoginSlot>>,
    /// Permits for the browser login routes, half the pool: see
    /// [`browser_permits`].
    login_permits: Arc<Semaphore>,
    /// Permits for the console's approval endpoint, separate from the browser
    /// routes': see [`approval_permits`].
    approval_permits: Arc<Semaphore>,
}

pub(super) struct Storage {
    db: sqlx::PgPool,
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
            let disable_tls = config.disable_database_tls_for_local_dev
                || std::env::var(DISABLE_LOCAL_DB_TLS_ENV).is_ok_and(|value| value == "true");
            let database_tls = if disable_tls {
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

fn parse_origin(value: &str) -> io::Result<url::Url> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid custody HTTPS origin");
    let url = url::Url::parse(value).map_err(|_| invalid())?;
    if url.scheme() != "https"
        || url.origin().ascii_serialization() != value
        || url.port() == Some(0)
    {
        return Err(invalid());
    }
    Ok(url)
}

fn validate_origins(console: &str, public: &str, gateway_mode: bool) -> io::Result<()> {
    let console_url = parse_origin(console)?;
    let public_url = parse_origin(public)?;
    if gateway_mode && console != public {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the custody gateway requires matching console and public origins",
        ))
    } else if !gateway_mode && console_url.host() == public_url.host() {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vault and console require distinct hostnames",
        ))
    } else {
        Ok(())
    }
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
    let gateway_mode = config.gateway_client_ca.is_some();
    let health_address = config.health_listen;
    let oidc_files = config.oidc_files();
    let fetch = config.fetch_guard();
    let login_permits = Arc::new(Semaphore::new(browser_permits(
        config.database_max_connections,
    )));
    let console_permits = Arc::new(Semaphore::new(approval_permits(
        config.database_max_connections,
    )));
    if oidc_files.is_some() && !gateway_mode {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "login in the Vault requires the single-origin gateway",
        ));
    }
    if health_address.is_some() && !gateway_mode {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "separate custody probes require gateway mode",
        ));
    }
    validate_origins(&config.console_origin, &config.public_origin, gateway_mode)?;
    let console_origin = HeaderValue::from_str(&config.console_origin)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid console origin"))?;
    let vault_origin = HeaderValue::from_str(&config.public_origin)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid vault origin"))?;
    let tls = tokio::task::spawn_blocking(move || {
        tls::load(
            &config.cert_path,
            &config.key_path,
            config.gateway_client_ca.as_deref(),
        )
    })
    .await
    .map_err(|_| io::Error::other("unable to load custody configuration"))??;
    let Storage { db, vault } = storage;
    if gateway_mode && !store::ready(&db, &vault, agent_mode).await.unwrap_or(false) {
        return Err(io::Error::other(
            "custody database schema or permissions are not ready",
        ));
    }
    let probe_vault = Arc::clone(&vault);
    let login_enabled = oidc_files.is_some();
    let login = oidc_files
        .as_ref()
        .map(|_| Arc::new(login_http::LoginSlot::default()));
    let setup = login_http::Setup {
        slot: login.clone(),
        files: oidc_files,
        origin: config.console_origin.clone(),
        pending_key: vault.login_pending_key(),
        fetch,
    };
    let app = http::router(Arc::new(Custody {
        db: db.clone(),
        vault,
        console_origin,
        vault_origin,
        gateway_mode,
        agent_mode,
        in_flight: Arc::new(Semaphore::new(2)),
        login,
        login_permits,
        approval_permits: console_permits,
    }));
    let listener = tokio::net::TcpListener::bind(address).await?;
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
async fn prune_login(db: sqlx::PgPool, enabled: bool) {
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
