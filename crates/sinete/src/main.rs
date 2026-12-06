//! The `sinete` binary.
//!
//! One binary, one image. Each server process is a subcommand, and `sinete
//! all` runs them as separate child processes for the single-container mode
//! (the console only when `[console]` is configured).

mod admin;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde::Deserialize;
use tokio::process::Command;

#[derive(Parser)]
#[command(version, about = "Central vault for digital certificates")]
struct Cli {
    /// Configuration file. Missing file means secure defaults.
    #[arg(
        long,
        short,
        env = "SINETE_CONFIG",
        default_value = "sinete.toml",
        global = true
    )]
    config: PathBuf,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run vault and edge, and the console if configured, as separate child processes.
    All,
    /// Run the vault process (keys, policies, signing).
    Vault,
    /// Run the edge process (TLS proxy, token relay, signing API).
    Edge,
    /// Run the console process (SSO admin UI and client downloads). Requires a `[console]` section.
    Console,
    /// Compatibility with the former local enrollment command.
    #[command(hide = true)]
    Init {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Install or upgrade the unified database schema.
    Database {
        #[command(subcommand)]
        command: DatabaseCmd,
    },
    /// Check the configured database and primary ledger.
    Doctor,
    /// Validate the mounted Custody SSO policy and provider discovery. With database
    /// access, also check that the mounted policy is the active revision.
    CheckPolicy(admin::CheckPolicyArgs),
    /// Print the current Custody SSO revision.
    PolicyStatus(admin::DatabaseArgs),
    /// Activate the mounted policy and revoke previous Custody sessions atomically.
    ActivatePolicy {
        #[command(flatten)]
        database: admin::DatabaseArgs,
        /// Revision observed with policy-status.
        #[arg(long)]
        expected_revision: i64,
        /// Operator identifier recorded in the audit ledger.
        #[arg(long)]
        operator: String,
    },
    /// Enroll or revoke an admitted SSO administrator as a local rule approver.
    QuorumMember {
        #[command(flatten)]
        database: admin::DatabaseArgs,
        /// Exact OIDC issuer and stable subject of the administrator.
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        subject: String,
        /// Remove the existing membership and stop all of the account's
        /// passkeys counting.
        #[arg(long, conflicts_with_all = ["passkey", "all_passkeys"])]
        revoke: bool,
        /// Make this passkey count toward a quorum: its credential id in
        /// lowercase hex, as printed by a previous run. Repeat for several.
        /// Without `--passkey` or `--all-passkeys` no passkey is marked.
        #[arg(long = "passkey", value_name = "CREDENTIAL_ID")]
        passkey: Vec<String>,
        /// Make every passkey the account holds count toward a quorum.
        #[arg(long, conflicts_with = "passkey")]
        all_passkeys: bool,
        /// Operator identifier recorded in the audit ledger.
        #[arg(long)]
        operator: String,
    },
    /// Ledger tools.
    Ledger {
        #[command(subcommand)]
        command: LedgerCmd,
    },
}

#[derive(Subcommand)]
enum DatabaseCmd {
    /// Upgrade from the native SSO schema or apply pending main migrations.
    Migrate(admin::DatabaseArgs),
}

#[derive(Subcommand)]
enum LedgerCmd {
    /// Verify the primary audit hash chain and its stored head.
    Verify(admin::DatabaseArgs),
}

/// Contents of `sinete.toml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Config {
    vault: sinete_vault::Config,
    edge: sinete_portal::Config,
    console: Option<sinete_site::Config>,
    database: admin::DatabaseConfig,
    console_services: Option<admin::ProcessServices>,
    edge_services: Option<admin::EdgeServices>,
}

impl Config {
    fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                toml::from_str(&text).with_context(|| format!("invalid config {}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;

    match cli.command {
        Cmd::All => run_all(&cli.config, config.console.is_some()).await,
        Cmd::Vault => Ok(sinete_vault::run(config.vault, shutdown_signal()).await?),
        Cmd::Edge => admin::edge(config.edge, &config.database, config.edge_services).await,
        Cmd::Console => {
            admin::console(config.console, &config.database, config.console_services).await
        }
        Cmd::Init { .. } => bail!(
            "local administrator enrollment is disabled; configure OIDC and sign in through SSO"
        ),
        Cmd::PolicyStatus(args) => admin::policy_status(&args).await,
        Cmd::CheckPolicy(args) => {
            admin::check_policy(config.console.as_ref(), &config.vault, &args).await
        }
        Cmd::ActivatePolicy {
            database,
            expected_revision,
            operator,
        } => {
            admin::activate_policy(
                config.console.as_ref(),
                &config.vault,
                &database,
                expected_revision,
                &operator,
            )
            .await
        }
        Cmd::QuorumMember {
            database,
            issuer,
            subject,
            revoke,
            passkey,
            all_passkeys,
            operator,
        } => {
            admin::quorum_member(
                &database,
                admin::QuorumMember {
                    issuer: &issuer,
                    subject: &subject,
                    enabled: !revoke,
                    passkeys: &passkey,
                    all_passkeys,
                    operator: &operator,
                },
            )
            .await
        }
        Cmd::Doctor => admin::doctor(config.console.as_ref(), &config.database).await,
        Cmd::Database {
            command: DatabaseCmd::Migrate(args),
        } => admin::migrate(&args).await,
        Cmd::Ledger {
            command: LedgerCmd::Verify(args),
        } => admin::verify(&args).await,
    }
}

/// Starts the vault and edge, and the console when `[console]` is configured,
/// and stops all of them as soon as one exits or a shutdown signal arrives.
///
/// Children are stopped by `kill_on_drop` (SIGKILL). That is safe because no
/// process keeps state outside Postgres and S3, and every audit write is a
/// committed transaction. Forwarding SIGTERM for a graceful drain comes with
/// the edge's long-lived connections in phase 2.
async fn run_all(config: &Path, console_configured: bool) -> Result<()> {
    let exe = std::env::current_exe().context("cannot find own executable")?;
    let mut names = vec!["vault", "edge"];
    if console_configured {
        names.push("console");
    } else {
        tracing::info!("console is not configured (no [console] section); not starting it");
    }
    let mut children = Vec::new();
    for name in names {
        let child = Command::new(&exe)
            .arg("--config")
            .arg(config)
            .arg(name)
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("cannot start {name}"))?;
        tracing::info!(process = name, pid = child.id(), "started");
        children.push((name, child));
    }

    let first_exit = async {
        let waits = children
            .iter_mut()
            .map(|(name, child)| Box::pin(async move { (*name, child.wait().await) }));
        futures_select_all(waits).await
    };

    tokio::select! {
        (name, status) = first_exit => {
            bail!("process {name} exited ({status:?}); stopping the others");
        }
        () = shutdown_signal() => {
            tracing::info!("shutdown requested");
            Ok(())
        }
    }
}

/// Resolves with the first future to finish. Small local version of
/// `futures::future::select_all`, to avoid a dependency for one call.
async fn futures_select_all<F, T>(futures: impl IntoIterator<Item = std::pin::Pin<Box<F>>>) -> T
where
    F: std::future::Future<Output = T> + ?Sized,
{
    let mut futures: Vec<_> = futures.into_iter().collect();
    std::future::poll_fn(move |cx| {
        for f in &mut futures {
            if let std::task::Poll::Ready(v) = f.as_mut().poll(cx) {
                return std::task::Poll::Ready(v);
            }
        }
        std::task::Poll::Pending
    })
    .await
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %e, "cannot listen for Ctrl+C");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                tracing::error!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

/// Logs go to stderr. `SINETE_LOG_FORMAT=json` for containers, `RUST_LOG`
/// to filter. Audit events never go through here: see `sinete_core::audit`.
fn init_tracing() {
    use tracing_subscriber::{EnvFilter, fmt};
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let json = std::env::var("SINETE_LOG_FORMAT").is_ok_and(|v| v == "json");
    let builder = fmt().with_env_filter(filter).with_writer(std::io::stderr);
    if json {
        builder.json().init();
    } else {
        builder.init();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_is_well_formed() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn missing_config_uses_defaults() {
        let config = Config::load(Path::new("/nonexistent/sinete.toml")).unwrap();
        assert!(config.vault.listen.ip().is_loopback());
    }

    #[test]
    fn console_is_absent_unless_configured() {
        assert!(toml::from_str::<Config>("").unwrap().console.is_none());
        let configured =
            toml::from_str::<Config>("[console]\norigin = \"https://console.example.com\"\n")
                .unwrap();
        assert!(configured.console.is_some());
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let err = toml::from_str::<Config>("[vault]\nlisten = \"127.0.0.1:1\"\nlsiten = 1\n");
        assert!(err.is_err());
    }
}
