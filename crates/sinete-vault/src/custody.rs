pub(crate) mod agent;
mod health;
mod http;
mod store;
mod tls;

use std::time::Duration;
use std::{fs, future::Future, io, net::SocketAddr, path::PathBuf, sync::Arc};

use axum::http::HeaderValue;
use secrecy::SecretString;
use serde::Deserialize;
use sinete_db::{DbConfig, Process, Tls};
use sqlx::{ConnectOptions as _, postgres::PgPoolOptions};
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::Zeroizing;

use sinete_keys::a1::LocalA1Vault;

const DISABLE_LOCAL_DB_TLS_ENV: &str = "SINETE_VAULT_CUSTODY_DB_DISABLE_TLS_FOR_LOCAL_DEV";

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
}

impl CustodyConfig {
    /// The outbound-fetch policy the login code applies to identity-provider
    /// requests, from [`allow_private_addresses`](Self::allow_private_addresses).
    #[must_use]
    pub fn fetch_guard(&self) -> crate::login::fetch::FetchGuard {
        crate::login::fetch::FetchGuard::new(self.allow_private_addresses)
    }
}

struct Custody {
    db: sqlx::PgPool,
    vault: Arc<LocalA1Vault>,
    console_origin: HeaderValue,
    vault_origin: HeaderValue,
    gateway_mode: bool,
    agent_mode: bool,
    in_flight: Arc<Semaphore>,
}

pub(super) struct Storage {
    db: sqlx::PgPool,
    vault: Arc<LocalA1Vault>,
}

impl Storage {
    pub(super) async fn open(config: &CustodyConfig) -> io::Result<Self> {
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
        let db = PgPoolOptions::new()
            .max_connections(3)
            .acquire_timeout(Duration::from_secs(3))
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
    let app = http::router(Arc::new(Custody {
        db: db.clone(),
        vault,
        console_origin,
        vault_origin,
        gateway_mode,
        agent_mode,
        in_flight: Arc::new(Semaphore::new(2)),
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
    }
}

#[cfg(test)]
mod tests;
