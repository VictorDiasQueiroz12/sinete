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
    Custody(Box<sinete_custody_console::Config>),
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
    edge_url_file: Option<PathBuf>,
    ca_file: Option<PathBuf>,
    disable_tls_for_local_dev: bool,
}

/// Process-specific audit key and identity for the internal Vault channel.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(
    clippy::struct_field_names,
    reason = "The configuration keys explicitly request file paths"
)]
pub(super) struct ProcessServices {
    kek_file: Option<PathBuf>,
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

#[allow(
    clippy::print_stdout,
    reason = "The revision is CLI output for operators"
)]
pub(super) async fn policy_status(args: &DatabaseArgs) -> Result<()> {
    let db = args.connect(Process::Console).await?;
    println!(
        "{}",
        sinete_custody_console::active_policy_revision(db.pool()).await?
    );
    Ok(())
}

pub(super) fn custody(config: &ConsoleConfig) -> Result<&sinete_custody_console::Config> {
    match config {
        ConsoleConfig::Custody(config) => Ok(config),
        ConsoleConfig::Workspace(_) => bail!("a custody console configuration is required"),
    }
}

pub(super) async fn activate_policy(
    config: &ConsoleConfig,
    args: &DatabaseArgs,
    expected_revision: i64,
    operator: &str,
) -> Result<()> {
    let config = custody(config)?;
    let db = args.connect(Process::Migrate).await?;
    let revision =
        sinete_custody_console::activate_sso_policy(config, db.pool(), expected_revision, operator)
            .await?;
    tracing::info!(revision, "custody SSO policy activated");
    Ok(())
}

pub(super) async fn doctor(config: &ConsoleConfig, database: &DatabaseConfig) -> Result<()> {
    let db = match config {
        ConsoleConfig::Custody(config) => {
            let db = database.console_db().await?;
            let _router = sinete_custody_console::authenticated_router(config, db.pool().clone())
                .await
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
    services: Option<ProcessServices>,
) -> Result<()> {
    match config {
        ConsoleConfig::Custody(config) => {
            let db = database.console_db().await?;
            let vault: Option<Arc<dyn sinete_custody_console::vault::VaultClient>> =
                match (config.approval_vault_endpoint.as_deref(), services.as_ref()) {
                    (Some(endpoint), Some(identity)) => {
                        Some(Arc::new(sinete_custody_console::vault::GrpcVault::new(
                            identity.channel(endpoint).await?,
                        )))
                    }
                    (None, None) => None,
                    _ => bail!(
                        "configure console.approval_vault_endpoint and console_services together"
                    ),
                };
            sinete_custody_console::run_with_approvals(
                *config,
                db.pool().clone(),
                vault,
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

pub(super) async fn edge(
    config: sinete_portal::Config,
    database: &DatabaseConfig,
    services: Option<EdgeServices>,
) -> Result<()> {
    if config.proxy.is_none() {
        sinete_portal::run(config, super::shutdown_signal()).await?;
        return Ok(());
    }
    let services = services.context("edge_services is required when the Edge proxy is enabled")?;
    let db = open_db(
        database
            .edge_url_file
            .as_deref()
            .context("database.edge_url_file is required")?,
        Process::Edge,
        transport(database.disable_tls_for_local_dev, database.ca_file.clone()),
    )
    .await?;
    let channel = services.identity.channel(&services.vault_endpoint).await?;
    let kek = services.identity.kek("edge-audit").await?;
    let deps = sinete_portal::EdgeDeps::production(channel, db, kek, &config)?;
    sinete_portal::EdgeServer::serve(config, deps, super::shutdown_signal()).await?;
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EdgeServices {
    vault_endpoint: String,
    identity: ProcessServices,
}

pub(super) async fn quorum_member(
    database: &DatabaseArgs,
    issuer: &str,
    subject: &str,
    enabled: bool,
    operator: &str,
) -> Result<()> {
    if operator.is_empty()
        || operator.len() > 128
        || operator.trim() != operator
        || operator.chars().any(char::is_control)
    {
        bail!("invalid operator identifier");
    }
    let actor = sinete_core::id::ActorId::new(format!("operator:{operator}"));
    let db = database.connect(Process::Migrate).await?;
    let changed =
        sinete_db::custody_quorum::set_membership(db.pool(), issuer, subject, enabled, &actor)
            .await?;
    tracing::info!(changed, enabled, "Custody quorum membership checked");
    Ok(())
}

impl ProcessServices {
    async fn connect(&self, endpoint: &str) -> Result<sinete_console::ConsoleDeps> {
        Ok(sinete_console::ConsoleDeps {
            kek: self.kek("console").await?,
            vault: Arc::new(sinete_console::vault::GrpcVault::new(
                self.channel(endpoint).await?,
            )),
        })
    }

    async fn channel(&self, endpoint: &str) -> Result<sinete_vault::client::ReconnectableChannel> {
        let url = url::Url::parse(endpoint).context("invalid internal Vault endpoint")?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            bail!("internal Vault endpoint must be an HTTPS origin");
        }
        let host = url.host_str().context("vault endpoint host is required")?;
        let port = url
            .port_or_known_default()
            .context("vault endpoint needs a port")?;
        let ca = CertificateDer::from_pem_file(&self.ca_file)
            .map_err(|_| anyhow!("invalid internal CA"))?;
        let certificate = tokio::fs::read_to_string(&self.certificate_file)
            .await
            .context("cannot read internal certificate")?;
        let private_key = SecretString::from(
            tokio::fs::read_to_string(&self.private_key_file)
                .await
                .context("cannot read internal TLS key")?,
        );
        let leaf = LeafCertificate::from_pem(&certificate, &private_key)?;
        let tls = pki::client_config(&ca, RotatingCert::new(&leaf)?, Identity::Vault)?;
        Ok(sinete_vault::client::connect_endpoint(
            host.trim_matches(['[', ']']),
            port,
            Arc::new(tls),
        )
        .await?)
    }

    async fn kek(&self, id: &str) -> Result<Arc<LocalKekProvider>> {
        let secret = Zeroizing::new(
            tokio::fs::read(
                self.kek_file
                    .as_ref()
                    .context("the process audit KEK file is required")?,
            )
            .await
            .context("cannot read process KEK")?,
        );
        let mut key = Zeroizing::new([0_u8; 32]);
        if key.len() != secret.len() {
            bail!("process KEK must contain 32 bytes");
        }
        key.copy_from_slice(secret.as_slice());
        Ok(Arc::new(LocalKekProvider::from_key(id, 1, &key)?))
    }
}
