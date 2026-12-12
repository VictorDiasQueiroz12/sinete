//! The custody database pool and the KEK mounted for it.

use std::fs;
use std::io;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use secrecy::SecretString;
use sinete_db::{DbConfig, Process, Tls};
use sqlx::ConnectOptions as _;
use sqlx::PgPool;
use zeroize::Zeroizing;

use sinete_keys::a1::LocalA1Vault;

use super::{CustodyConfig, MAX_DATABASE_MAX_CONNECTIONS, store};

pub(crate) struct Storage {
    pub(super) db: PgPool,
    pub(super) vault: Arc<LocalA1Vault>,
    /// Populated only after this replica builds and binds its OIDC client.
    pub(super) registration: Arc<OnceLock<[u8; 32]>>,
}

impl Storage {
    pub(crate) async fn open(config: &CustodyConfig) -> io::Result<Self> {
        if !(1..=MAX_DATABASE_MAX_CONNECTIONS).contains(&config.database_max_connections) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid custody database_max_connections",
            ));
        }
        let pool = super::pool_options(config);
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
            registration: Arc::new(OnceLock::new()),
        })
    }
}
