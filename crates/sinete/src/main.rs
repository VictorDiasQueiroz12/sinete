//! The `sinete` binary.
//!
//! One binary, one image. Each server process is a subcommand, and `sinete
//! all` runs them as separate child processes for the single-container mode
//! (the console only when `[console]` is configured).

mod admin;

mod settings;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use settings::Config;
use tokio::process::Command;

#[derive(Parser)]
#[command(version, about = "Central vault for digital certificates")]
struct Cli {
    /// Configuration file. Without this option and `SINETE_CONFIG`, `sinete.toml`
    /// in the working directory is read if it exists and secure defaults apply
    /// if it does not. A file named here must exist.
    #[arg(long, short, env = "SINETE_CONFIG", global = true)]
    config: Option<PathBuf>,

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

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing()?;
    let cli = Cli::parse();
    let config = Config::load(cli.config.as_deref())?;

    match cli.command {
        Cmd::All => {
            before_start(&config, Scope::All)?;
            run_all(cli.config.as_deref(), config.console.is_some()).await
        }
        Cmd::Vault => {
            before_start(&config, Scope::Vault)?;
            Ok(sinete_vault::run(config.vault, shutdown_signal()).await?)
        }
        Cmd::Edge => {
            before_start(&config, Scope::Edge)?;
            admin::edge(config.edge, &config.database, config.edge_services).await
        }
        Cmd::Console => {
            before_start(&config, Scope::Console)?;
            admin::console(config.console, &config.database, config.console_services).await
        }
        Cmd::PolicyStatus(args) => admin::policy_status(&args).await,
        Cmd::CheckPolicy(args) => admin::check_policy(&config.vault, &args).await,
        Cmd::ActivatePolicy {
            database,
            expected_revision,
            operator,
        } => admin::activate_policy(&config.vault, &database, expected_revision, &operator).await,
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

/// What a command does before it serves: the checks that span the file, then
/// one warning for each `[unsafe]` switch that its process reads. Returns the
/// warning lines it logged. Every arm of [`main`] that starts a process calls
/// it with the process's own scope, and a test fails when one does not.
fn before_start(config: &Config, scope: Scope) -> Result<Vec<String>> {
    config.check_listeners(scope)?;
    let lines = config.unsafe_warnings(scope);
    for line in &lines {
        tracing::warn!("{line}");
    }
    Ok(lines)
}

/// Starts the vault and edge, and the console when `[console]` is configured,
/// and stops all of them as soon as one exits or a shutdown signal arrives.
///
/// Children are stopped by `kill_on_drop` (SIGKILL). That is safe because no
/// process keeps state outside Postgres and S3, and every audit write is a
/// committed transaction. Forwarding SIGTERM for a graceful drain comes with
/// the edge's long-lived connections in phase 2.
async fn run_all(config: Option<&Path>, console_configured: bool) -> Result<()> {
    let exe = std::env::current_exe().context("cannot find own executable")?;
    let mut names = vec!["vault", "edge"];
    if console_configured {
        names.push("console");
    } else {
        tracing::info!("console is not configured (no [console] section); not starting it");
    }
    let mut children = Vec::new();
    for name in names {
        let mut command = Command::new(&exe);
        if let Some(config) = config {
            command.arg("--config").arg(config);
        }
        let child = command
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

/// How the processes write their logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogFormat {
    Text,
    Json,
}

impl LogFormat {
    /// The format `SINETE_LOG_FORMAT` names: `text` or `json`, `text` when the
    /// variable is not set. Anything else is an error.
    fn parse(value: Option<&str>) -> Result<Self> {
        match value {
            None | Some("text") => Ok(Self::Text),
            Some("json") => Ok(Self::Json),
            Some(_) => bail!("SINETE_LOG_FORMAT must be text or json"),
        }
    }
}

/// Logs go to stderr. `SINETE_LOG_FORMAT=json` for containers, `RUST_LOG`
/// to filter. Audit events never go through here: see `sinete_core::audit`.
fn init_tracing() -> Result<()> {
    use tracing_subscriber::{EnvFilter, fmt};
    let format = match std::env::var("SINETE_LOG_FORMAT") {
        Ok(value) => LogFormat::parse(Some(&value))?,
        Err(std::env::VarError::NotPresent) => LogFormat::Text,
        Err(std::env::VarError::NotUnicode(_)) => LogFormat::parse(Some(""))?,
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = fmt().with_env_filter(filter).with_writer(std::io::stderr);
    match format {
        LogFormat::Json => builder.json().init(),
        LogFormat::Text => builder.init(),
    }
    Ok(())
}

/// Which processes a command starts, for the checks that depend on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    All,
    Vault,
    Edge,
    Console,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_process_start_warns_only_about_the_switches_it_reads() {
        let config = Config::parse(
            "[unsafe]\ndatabase_tls_disabled = true\nprivate_idp_addresses = true\n[console]",
        )
        .unwrap();
        let lines = |scope| before_start(&config, scope).unwrap();
        let vault = lines(Scope::Vault);
        assert_eq!(vault.len(), 2, "{vault:?}");
        for scope in [Scope::Edge, Scope::Console] {
            let lines = lines(scope);
            assert_eq!(lines.len(), 1, "{scope:?}: {lines:?}");
            assert!(
                lines[0].contains("unsafe.database_tls_disabled"),
                "{lines:?}"
            );
        }
        // The parent of `sinete all` reads neither; each child warns for itself.
        assert!(lines(Scope::All).is_empty());
        let off = Config::parse("[console]").unwrap();
        assert!(before_start(&off, Scope::Vault).unwrap().is_empty());
    }

    #[test]
    fn every_arm_that_starts_a_process_calls_before_start_with_its_scope() {
        let source = include_str!("main.rs");
        let from = source.find("async fn main()").unwrap();
        let to = source
            .find("/// What a command does before it serves")
            .unwrap();
        let body = &source[from..to];
        for (arm, scope) in [
            ("Cmd::All =>", "Scope::All"),
            ("Cmd::Vault =>", "Scope::Vault"),
            ("Cmd::Edge =>", "Scope::Edge"),
            ("Cmd::Console =>", "Scope::Console"),
        ] {
            let start = body.find(arm).unwrap();
            let rest = &body[start + arm.len()..];
            let arm_body = &rest[..rest.find("Cmd::").unwrap_or(rest.len())];
            assert!(
                arm_body.contains(&format!("before_start(&config, {scope})")),
                "{arm} does not call before_start with {scope}"
            );
        }
    }

    #[test]
    fn cli_is_well_formed() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn the_log_format_is_text_or_json_and_nothing_else() {
        assert_eq!(LogFormat::parse(None).unwrap(), LogFormat::Text);
        assert_eq!(LogFormat::parse(Some("text")).unwrap(), LogFormat::Text);
        assert_eq!(LogFormat::parse(Some("json")).unwrap(), LogFormat::Json);
        for bad in ["", "JSON", "Text", "yaml", "json ", "1"] {
            let error = LogFormat::parse(Some(bad)).unwrap_err().to_string();
            assert_eq!(error, "SINETE_LOG_FORMAT must be text or json", "{bad:?}");
        }
    }

    #[test]
    fn the_config_option_has_no_default_so_that_an_explicit_missing_file_can_fail() {
        use clap::Parser as _;
        let cli = Cli::try_parse_from(["sinete", "doctor"]).unwrap();
        assert!(cli.config.is_none());
        let cli = Cli::try_parse_from(["sinete", "--config", "/x/sinete.toml", "doctor"]).unwrap();
        assert_eq!(cli.config, Some(PathBuf::from("/x/sinete.toml")));
    }

    #[test]
    fn the_hidden_init_command_is_gone() {
        use clap::Parser as _;
        assert!(Cli::try_parse_from(["sinete", "init"]).is_err());
    }
}
