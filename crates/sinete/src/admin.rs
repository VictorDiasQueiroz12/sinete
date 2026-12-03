//! Operator commands and persistent console startup for the shared database.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::Args;
use rustls_pki_types::{CertificateDer, pem::PemObject};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sinete_core::crypto::LocalKekProvider;
use sinete_core::pki::{self, Identity, LeafCertificate, RotatingCert};
use sinete_db::{Db, DbConfig, Process, Tls};
use zeroize::Zeroizing;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum ConsoleConfig {
    Workspace(Box<sinete_console::Config>),
    Custody(sinete_custody_console::Config),
}

impl Default for ConsoleConfig {
    fn default() -> Self {
        Self::Workspace(Box::default())
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(super) struct DatabaseConfig {
    console_url_file: Option<PathBuf>,
    ca_file: Option<PathBuf>,
    disable_tls_for_local_dev: bool,
}

/// Material for the console's private data and its authenticated internal channel.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(
    clippy::struct_field_names,
    reason = "The configuration keys explicitly request file paths"
)]
pub(super) struct ConsoleServices {
    kek_file: PathBuf,
    ca_file: PathBuf,
    certificate_file: PathBuf,
    private_key_file: PathBuf,
}

#[derive(Args)]
pub(super) struct DatabaseArgs {
    /// File containing the authorized Postgres URL for this operation.
    #[arg(long, env = "SINETE_DATABASE_URL_FILE")]
    database_url_file: PathBuf,
    /// Optional PEM CA for verified Postgres TLS.
    #[arg(long)]
    database_ca_file: Option<PathBuf>,
    /// Only for a disposable or local Docker network without database TLS.
    #[arg(long)]
    disable_tls_for_local_dev: bool,
}

fn transport(disable: bool, ca: Option<PathBuf>) -> Tls {
    if disable {
        Tls::DisabledForLocalDev
    } else {
        Tls::VerifyFull { root_cert: ca }
    }
}

async fn open_db(path: &Path, process: Process, tls: Tls) -> Result<Db> {
    let uri = SecretString::from(
        tokio::fs::read_to_string(path)
            .await
            .context("cannot read database URL file")?,
    );
    let options = DbConfig::new(uri.expose_secret().trim().into(), process).with_tls(tls);
    let options = if process == Process::Migrate {
        options
            .with_statement_timeout(Duration::from_secs(600))
            .with_max_connections(1)
    } else {
        options
    };
    Db::connect(&options)
        .await
        .map_err(|_| anyhow!("cannot connect to the configured database"))
}

impl DatabaseArgs {
    async fn connect(&self, process: Process) -> Result<Db> {
        open_db(
            &self.database_url_file,
            process,
            transport(
                self.disable_tls_for_local_dev,
                self.database_ca_file.clone(),
            ),
        )
        .await
    }
}

pub(super) async fn migrate(args: &DatabaseArgs) -> Result<()> {
    let db = args.connect(Process::Migrate).await?;
    sinete_db::migrate_with_custody(db.pool())
        .await
        .context("unified database migration failed")?;
    tracing::info!("database schema is up to date");
    Ok(())
}

pub(super) async fn verify(args: &DatabaseArgs) -> Result<()> {
    let db = args.connect(Process::Console).await?;
    verify_db(&db).await
}

async fn verify_db(db: &Db) -> Result<()> {
    let head = sinete_db::custody_ledger::verify(db.pool())
        .await
        .context("ledger verification failed")?;
    tracing::info!(sequence = head.seq, hash = %head.hash.to_hex(), "ledger verified");
    Ok(())
}

impl DatabaseConfig {
    async fn console_db(&self) -> Result<Db> {
        let file = self
            .console_url_file
            .as_deref()
            .context("database.console_url_file is required")?;
        open_db(
            file,
            Process::Console,
            transport(self.disable_tls_for_local_dev, self.ca_file.clone()),
        )
        .await
    }
}

pub(super) async fn doctor(config: &ConsoleConfig, database: &DatabaseConfig) -> Result<()> {
    let db = match config {
        ConsoleConfig::Custody(config) => {
            let db = database.console_db().await?;
            let _router = sinete_custody_console::authenticated_router(config, db.pool().clone())
                .context("invalid console SSO configuration")?;
            db
        }
        ConsoleConfig::Workspace(config) => {
            let file = config
                .database_url_file
                .as_deref()
                .context("console.database_url_file is required")?;
            open_db(
                file,
                Process::Console,
                transport(
                    config.database_tls_disabled_for_local_dev,
                    config.database_ca_file.clone(),
                ),
            )
            .await?
        }
    };
    verify_db(&db).await
}

pub(super) async fn console(
    config: ConsoleConfig,
    database: &DatabaseConfig,
    services: Option<ConsoleServices>,
) -> Result<()> {
    match config {
        ConsoleConfig::Custody(config) => {
            let db = database.console_db().await?;
            sinete_custody_console::run_with_pool(
                config,
                db.pool().clone(),
                super::shutdown_signal(),
            )
            .await?;
        }
        ConsoleConfig::Workspace(config)
            if config.database_url_file.is_some()
                || config.oidc.is_some()
                || services.is_some() =>
        {
            let services = services
                .context("console_services is required with the persistent workspace console")?;
            let deps = services.connect(&config.vault_endpoint).await?;
            sinete_console::ConsoleServer::serve(*config, deps, super::shutdown_signal()).await?;
        }
        ConsoleConfig::Workspace(config) => {
            sinete_console::run(*config, super::shutdown_signal()).await?;
        }
    }
    Ok(())
}

impl ConsoleServices {
    async fn connect(&self, endpoint: &str) -> Result<sinete_console::ConsoleDeps> {
        let url = url::Url::parse(endpoint).context("invalid console vault endpoint")?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            bail!("console vault endpoint must be an HTTPS origin");
        }
        let host = url.host_str().context("vault endpoint host is required")?;
        let address = tokio::net::lookup_host((
            host.trim_matches(['[', ']']),
            url.port_or_known_default()
                .context("vault endpoint needs a port")?,
        ))
        .await?
        .next()
        .context("vault endpoint has no addresses")?;
        let ca = CertificateDer::from_pem_file(&self.ca_file)
            .map_err(|_| anyhow!("invalid internal CA"))?;
        let certificate = tokio::fs::read_to_string(&self.certificate_file)
            .await
            .context("cannot read console certificate")?;
        let private_key = SecretString::from(
            tokio::fs::read_to_string(&self.private_key_file)
                .await
                .context("cannot read console TLS key")?,
        );
        let leaf = LeafCertificate::from_pem(&certificate, &private_key)?;
        let tls = pki::client_config(&ca, RotatingCert::new(&leaf)?, Identity::Vault)?;
        let channel = sinete_vault::client::connect(address, Arc::new(tls)).await?;
        let secret = Zeroizing::new(
            tokio::fs::read(&self.kek_file)
                .await
                .context("cannot read console KEK")?,
        );
        let mut key = Zeroizing::new([0_u8; 32]);
        if key.len() != secret.len() {
            bail!("console KEK must contain 32 bytes");
        }
        key.copy_from_slice(secret.as_slice());
        Ok(sinete_console::ConsoleDeps {
            kek: Arc::new(LocalKekProvider::from_key("console", 1, &key)?),
            vault: Arc::new(sinete_console::vault::GrpcVault::new(channel)),
        })
    }
}
