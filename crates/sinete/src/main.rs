//! The `sinete` binary.
//!
//! One binary, one image. Each server process is a subcommand, and `sinete
//! all` runs them as separate child processes for the single-container mode
//! (the console only when `[console]` is configured).

mod admin;
mod cli;
mod logging;
mod run_all;
mod scope;
mod settings;
mod shutdown;

use anyhow::Result;
use clap::Parser;

use self::cli::{Cli, Cmd, DatabaseCmd, LedgerCmd};
use self::scope::Scope;
use self::settings::Config;
use self::shutdown::shutdown_signal;

#[tokio::main]
async fn main() -> Result<()> {
    logging::init_tracing()?;
    let cli = Cli::parse();
    let config = Config::load(cli.config.as_deref())?;

    match cli.command {
        Cmd::All => {
            scope::before_start(&config, Scope::All)?;
            run_all::run_all(cli.config.as_deref(), config.console.is_some()).await
        }
        Cmd::Vault => {
            scope::before_start(&config, Scope::Vault)?;
            Ok(sinete_vault::run(config.vault, shutdown::shutdown_signal()).await?)
        }
        Cmd::Edge => {
            scope::before_start(&config, Scope::Edge)?;
            admin::edge(config.edge, &config.database, config.edge_services).await
        }
        Cmd::Console => {
            scope::before_start(&config, Scope::Console)?;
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

#[cfg(test)]
mod tests {
    #[test]
    fn every_arm_that_starts_a_process_calls_before_start_with_its_scope() {
        let source = include_str!("main.rs");
        let from = source.find("async fn main()").unwrap();
        let to = source.find("#[cfg(test)]").unwrap();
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
}
