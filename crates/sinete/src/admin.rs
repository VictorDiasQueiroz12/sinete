//! Operator commands and persistent console startup for the shared database.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::Args;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sinete_core::change;
use sinete_core::pki::{self, Identity, LeafCertificate, RotatingCert};
use sinete_db::custody_quorum::Passkeys;
use sinete_db::{Db, DbConfig, Process, Tls};
use sinete_vault::login::admin::PolicyAction;

/// The databases the console and the edge connect to (`[database]`).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(super) struct DatabaseConfig {
    /// File with the console's Postgres URL.
    console_url_file: Option<PathBuf>,
    /// File with the edge's Postgres URL.
    edge_url_file: Option<PathBuf>,
    /// PEM CA of the Postgres server; system roots if unset.
    ca_file: Option<PathBuf>,
    /// `unsafe.database_tls_disabled`, copied in by the binary. Never read from
    /// the `[database]` table.
    #[serde(skip)]
    pub(super) tls_disabled: bool,
}

/// The console's identity on the internal Vault channel (`[console_services]`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(
    clippy::struct_field_names,
    reason = "The configuration keys explicitly request file paths"
)]
pub(super) struct ConsoleServices {
    /// PEM CA that signed the Vault's certificate.
    ca_file: PathBuf,
    /// PEM chain of the console's client certificate.
    certificate_file: PathBuf,
    /// PEM PKCS#8 key of the console's client certificate.
    private_key_file: PathBuf,
}

/// The edge's identity on the internal Vault channel
/// (`[edge_services.identity]`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(
    clippy::struct_field_names,
    reason = "The configuration keys explicitly request file paths"
)]
pub(super) struct EdgeIdentity {
    /// PEM CA that signed the Vault's certificate.
    ca_file: PathBuf,
    /// PEM chain of the edge's client certificate.
    certificate_file: PathBuf,
    /// PEM PKCS#8 key of the edge's client certificate.
    private_key_file: PathBuf,
}

#[derive(Args)]
pub(super) struct DatabaseArgs {
    /// File containing the authorized Postgres URL for this operation.
    #[arg(long)]
    database_url_file: PathBuf,
    /// Optional PEM CA for verified Postgres TLS.
    #[arg(long)]
    database_ca_file: Option<PathBuf>,
    /// Only for a disposable or local Docker network without database TLS.
    #[arg(long)]
    disable_tls_for_local_dev: bool,
}

/// Database access for `check-policy`, which needs none unless the operator
/// wants the mounted policy compared with the active revision. The flags are
/// those of the other policy commands.
#[derive(Args)]
pub(super) struct CheckPolicyArgs {
    /// File containing the authorized Postgres URL. With it, the command also
    /// checks that the mounted policy is the active revision.
    #[arg(long)]
    database_url_file: Option<PathBuf>,
    /// Optional PEM CA for verified Postgres TLS.
    #[arg(long)]
    database_ca_file: Option<PathBuf>,
    /// Only for a disposable or local Docker network without database TLS.
    #[arg(long)]
    disable_tls_for_local_dev: bool,
}

impl CheckPolicyArgs {
    /// The database access, or `None` when no URL file was given.
    fn database(&self) -> Result<Option<DatabaseArgs>> {
        match &self.database_url_file {
            Some(database_url_file) => Ok(Some(DatabaseArgs {
                database_url_file: database_url_file.clone(),
                database_ca_file: self.database_ca_file.clone(),
                disable_tls_for_local_dev: self.disable_tls_for_local_dev,
            })),
            None if self.database_ca_file.is_some() || self.disable_tls_for_local_dev => {
                bail!("--database-ca-file and --disable-tls-for-local-dev need --database-url-file")
            }
            None => Ok(None),
        }
    }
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
            transport(self.tls_disabled, self.ca_file.clone()),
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
        sinete_db::custody_sso::active_revision(db.pool()).await?
    );
    Ok(())
}

/// Keys without which the console cannot start, in the order an operator
/// should add them. `database` is `None` for commands that take the database
/// from their own arguments. `public_origin` reaches the console through
/// [`sinete_site::Config::origin`].
fn missing_console_keys(
    console: Option<&sinete_site::Config>,
    database: Option<&DatabaseConfig>,
) -> Vec<&'static str> {
    let mut missing = Vec::new();
    match console {
        None => missing.push("the [console] section"),
        Some(console) if console.origin.is_none() => missing.push("public_origin"),
        Some(_) => {}
    }
    if database.is_some_and(|database| database.console_url_file.is_none()) {
        missing.push("database.console_url_file");
    }
    missing
}

fn require_console_keys(
    console: Option<&sinete_site::Config>,
    database: Option<&DatabaseConfig>,
) -> Result<()> {
    let missing = missing_console_keys(console, database);
    if missing.is_empty() {
        return Ok(());
    }
    bail!(
        "the console is not configured: missing {}; see deploy/local-sso/console.toml for an example",
        missing.join(", ")
    )
}

#[allow(
    clippy::print_stdout,
    reason = "The outcome is CLI output for operators"
)]
/// `check-policy`: the policy file and the provider's discovery, for the
/// top-level `public_origin`, `[login]` and `[unsafe]`; with the database
/// options, also whether the policy is the active revision.
pub(super) async fn check_policy(
    vault: &sinete_vault::Config,
    args: &CheckPolicyArgs,
) -> Result<()> {
    use sinete_vault::login::admin::PolicyCheck;

    let inputs = sinete_vault::login::admin::PolicyInputs::from_installation(&vault.installation)?;
    let database = args.database()?;
    let db = match &database {
        Some(access) => Some(access.connect(Process::Vault).await?),
        None => None,
    };
    let check =
        sinete_vault::login::admin::check_policy(&inputs, db.as_ref().map(Db::pool)).await?;
    match check {
        PolicyCheck::Valid => println!(
            "the policy file and the provider are valid; give --database-url-file to check that it is the active revision"
        ),
        PolicyCheck::Active { revision } => println!(
            "the policy file and the provider are valid, and the mounted policy is the active revision {revision}"
        ),
    }
    Ok(())
}

#[derive(Args)]
pub(super) struct BootstrapArgs {
    #[command(flatten)]
    database: DatabaseArgs,
    /// The exact subject issued for the first administrator by this OIDC client.
    #[arg(long)]
    initial_admin_subject: String,
    /// Operator identifier recorded in the audit ledger.
    #[arg(long)]
    operator: String,
}

#[derive(Args)]
pub(super) struct ActivatePolicyArgs {
    #[command(flatten)]
    database: DatabaseArgs,
    /// Revision observed with policy-status.
    #[arg(long)]
    expected_revision: i64,
    /// Explicitly correct the initial administrator before first login.
    #[arg(long)]
    initial_admin_subject: Option<String>,
    /// Operator identifier recorded in the audit ledger.
    #[arg(long)]
    operator: String,
}

pub(super) async fn bootstrap(vault: &sinete_vault::Config, args: &BootstrapArgs) -> Result<()> {
    write_policy(
        vault,
        &args.database,
        PolicyAction::Prepare {
            subject: &args.initial_admin_subject,
        },
        &args.operator,
    )
    .await
}

pub(super) async fn activate_policy(
    vault: &sinete_vault::Config,
    args: &ActivatePolicyArgs,
) -> Result<()> {
    write_policy(
        vault,
        &args.database,
        PolicyAction::Activate {
            expected_revision: args.expected_revision,
            subject: args.initial_admin_subject.as_deref(),
        },
        &args.operator,
    )
    .await
}

async fn write_policy(
    vault: &sinete_vault::Config,
    args: &DatabaseArgs,
    action: PolicyAction<'_>,
    operator: &str,
) -> Result<()> {
    let inputs = sinete_vault::login::admin::PolicyInputs::from_installation(&vault.installation)
        .context(
        "configure public_origin and [login] as in the self-hosted installation guide",
    )?;
    let db = args.connect(Process::Migrate).await?;
    let preparing = matches!(action, PolicyAction::Prepare { .. });
    let revision = sinete_vault::login::admin::write_policy(
        &inputs,
        db.pool(),
        action,
        operator,
    )
    .await
    .context("could not write SSO policy; check migration status, policy inputs and the IdP using check-policy")?;
    if preparing {
        tracing::info!(
            revision,
            "SSO policy is prepared; if this is a new installation, verify administrator sign-in"
        );
    } else {
        tracing::info!(revision, "custody SSO policy activated");
    }
    Ok(())
}

pub(super) async fn doctor(
    config: Option<&sinete_site::Config>,
    database: &DatabaseConfig,
) -> Result<()> {
    require_console_keys(config, Some(database))?;
    let config = config.context("the console is not configured")?;
    let db = database.console_db().await?;
    // The policy file and the identity provider are the Vault's: `check-policy`
    // checks them. The console configuration is what this checks.
    let _router = sinete_site::authenticated_router(config, db.pool().clone())
        .context("invalid console configuration")?;
    verify_db(&db).await
}

pub(super) async fn console(
    config: Option<sinete_site::Config>,
    database: &DatabaseConfig,
    services: Option<ConsoleServices>,
) -> Result<()> {
    require_console_keys(config.as_ref(), Some(database))?;
    let config = config.context("the console is not configured")?;
    let db = database.console_db().await?;
    let vault: Option<Arc<dyn sinete_site::vault::VaultClient>> =
        match (config.approval_vault_endpoint.as_deref(), services.as_ref()) {
            (Some(endpoint), Some(identity)) => Some(Arc::new(sinete_site::vault::GrpcVault::new(
                channel(
                    endpoint,
                    &identity.ca_file,
                    &identity.certificate_file,
                    &identity.private_key_file,
                )
                .await?,
            ))),
            (None, None) => None,
            _ => bail!("configure console.approval_vault_endpoint and console_services together"),
        };
    sinete_site::run_with_approvals(config, db.pool().clone(), vault, super::shutdown_signal())
        .await?;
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
        transport(database.tls_disabled, database.ca_file.clone()),
    )
    .await?;
    let identity = &services.identity;
    let channel = channel(
        &services.vault_endpoint,
        &identity.ca_file,
        &identity.certificate_file,
        &identity.private_key_file,
    )
    .await?;
    let deps = sinete_portal::EdgeDeps::production(channel, db, &config)?;
    sinete_portal::EdgeServer::serve(config, deps, super::shutdown_signal()).await?;
    Ok(())
}

/// The edge's channel to the Vault (`[edge_services]`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EdgeServices {
    /// Origin of the Vault's gRPC listener, `https://host:7411`.
    vault_endpoint: String,
    /// The edge's identity on that channel.
    identity: EdgeIdentity,
}

/// What `sinete quorum-member` was asked to do.
pub(super) struct QuorumMember<'a> {
    pub(super) issuer: &'a str,
    pub(super) subject: &'a str,
    pub(super) enabled: bool,
    /// Credential ids in lowercase hex.
    pub(super) passkeys: &'a [String],
    pub(super) all_passkeys: bool,
    pub(super) operator: &'a str,
}

#[allow(
    clippy::print_stdout,
    reason = "The passkey list is CLI output for operators"
)]
pub(super) async fn quorum_member(
    database: &DatabaseArgs,
    request: QuorumMember<'_>,
) -> Result<()> {
    let QuorumMember {
        issuer,
        subject,
        enabled,
        passkeys,
        all_passkeys,
        operator,
    } = request;
    if operator.is_empty()
        || operator.len() > 128
        || operator.trim() != operator
        || operator.chars().any(char::is_control)
    {
        bail!("invalid operator identifier");
    }
    let marks = if all_passkeys {
        Passkeys::All
    } else if passkeys.is_empty() {
        Passkeys::None
    } else {
        let mut ids = Vec::with_capacity(passkeys.len());
        for text in passkeys {
            match change::unhex_lower(text) {
                Some(id) if (16..=1023).contains(&id.len()) => ids.push(id),
                _ => bail!(
                    "--passkey takes a credential id in lowercase hex, as this command prints it"
                ),
            }
        }
        Passkeys::Only(ids)
    };
    let actor = sinete_core::id::ActorId::new(format!("operator:{operator}"));
    let db = database.connect(Process::Migrate).await?;
    let report = sinete_db::custody_quorum::set_membership_with_passkeys(
        db.pool(),
        issuer,
        subject,
        enabled,
        &actor,
        &marks,
    )
    .await?;
    tracing::info!(
        changed = report.changed,
        enabled,
        "Custody quorum membership checked"
    );
    println!("passkeys of this account: {}", report.passkeys.len());
    for passkey in &report.passkeys {
        let state = match (passkey.marked, passkey.unmarked, passkey.counts) {
            (true, _, _) => "counts (marked by this run)",
            (_, true, _) => "does not count (unmarked by this run)",
            (_, _, true) => "counts",
            _ => "does not count",
        };
        println!(
            "  id={} key_sha256={} created_at={} aaguid={} {state}",
            change::hex_lower(&passkey.credential_id),
            change::hex_lower(&passkey.key_sha256),
            passkey.created_at,
            change::hex_lower(&passkey.aaguid),
        );
    }
    if enabled && matches!(marks, Passkeys::None) && report.passkeys.iter().any(|p| !p.counts) {
        println!("no passkey was marked; run again with --passkey <id> for each one you recognise");
    }
    Ok(())
}

/// Opens the mutual-TLS channel to the Vault at `endpoint`, an HTTPS origin.
async fn channel(
    endpoint: &str,
    ca_file: &Path,
    certificate_file: &Path,
    private_key_file: &Path,
) -> Result<sinete_vault::client::ReconnectableChannel> {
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
    let ca = CertificateDer::from_pem_file(ca_file).map_err(|_| anyhow!("invalid internal CA"))?;
    let certificate = tokio::fs::read_to_string(certificate_file)
        .await
        .context("cannot read internal certificate")?;
    let private_key = SecretString::from(
        tokio::fs::read_to_string(private_key_file)
            .await
            .context("cannot read internal TLS key")?,
    );
    let leaf = LeafCertificate::from_pem(&certificate, &private_key)?;
    let tls = pki::client_config(&ca, RotatingCert::new(&leaf)?, Identity::Vault)?;
    Ok(
        sinete_vault::client::connect_endpoint(host.trim_matches(['[', ']']), port, Arc::new(tls))
            .await?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_console_section_names_the_keys() {
        let error = require_console_keys(None, Some(&DatabaseConfig::default())).unwrap_err();
        let text = error.to_string();
        assert!(text.contains("[console] section"));
        assert!(text.contains("database.console_url_file"));
        assert!(!text.contains("console.origin"));
    }

    #[test]
    fn a_console_without_the_public_origin_names_it() {
        let console = sinete_site::Config::default();
        let database = DatabaseConfig {
            console_url_file: Some(PathBuf::from("/run/secrets/console_db_url")),
            ..DatabaseConfig::default()
        };
        let text = require_console_keys(Some(&console), Some(&database))
            .unwrap_err()
            .to_string();
        assert!(text.contains("public_origin"));
        assert!(!text.contains("console.origin"));
        assert!(!text.contains("database.console_url_file"));
    }

    #[test]
    fn complete_console_section_passes() {
        let console = sinete_site::Config {
            origin: Some("https://console.example.com".to_owned()),
            ..sinete_site::Config::default()
        };
        let database = DatabaseConfig {
            console_url_file: Some(PathBuf::from("/run/secrets/console_db_url")),
            ..DatabaseConfig::default()
        };
        assert!(require_console_keys(Some(&console), Some(&database)).is_ok());
    }

    #[tokio::test]
    async fn the_policy_commands_need_the_login_table_and_the_public_origin_not_the_console() {
        // No `[console]` table anywhere: only `public_origin` and `[login]`.
        let args = CheckPolicyArgs {
            database_url_file: None,
            database_ca_file: None,
            disable_tls_for_local_dev: false,
        };
        let none = sinete_vault::Config::default();
        let error = check_policy(&none, &args).await.unwrap_err().to_string();
        assert_eq!(error, "public_origin is required");

        let mut vault = sinete_vault::Config::default();
        vault.installation.public_origin = Some("https://sinete.example.test".to_owned());
        let error = check_policy(&vault, &args).await.unwrap_err().to_string();
        assert_eq!(error, "the [login] table with policy_file is required");
    }
}
