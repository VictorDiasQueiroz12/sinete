use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::admin;

#[derive(Parser)]
#[command(version, about = "Central vault for digital certificates")]
pub(super) struct Cli {
    /// Configuration file. Without this option and `SINETE_CONFIG`, `sinete.toml`
    /// in the working directory is read if it exists and secure defaults apply
    /// if it does not. A file named here must exist.
    #[arg(long, short, env = "SINETE_CONFIG", global = true)]
    pub(super) config: Option<PathBuf>,

    #[command(subcommand)]
    pub(super) command: Cmd,
}

#[derive(Subcommand)]
pub(super) enum Cmd {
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
    /// Prepare the first SSO policy and bind the initial admin. Safe to retry.
    Bootstrap(admin::BootstrapArgs),
    /// Activate the mounted policy and revoke previous Custody sessions atomically.
    ActivatePolicy(admin::ActivatePolicyArgs),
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
pub(super) enum DatabaseCmd {
    /// Upgrade from the native SSO schema or apply pending main migrations.
    Migrate(admin::DatabaseArgs),
}

#[derive(Subcommand)]
pub(super) enum LedgerCmd {
    /// Verify the primary audit hash chain and its stored head.
    Verify(admin::DatabaseArgs),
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
    fn the_config_option_has_no_default_so_that_an_explicit_missing_file_can_fail() {
        use clap::Parser as _;
        let cli = Cli::try_parse_from(["sinete", "doctor"]).unwrap();
        assert!(cli.config.is_none());
        let cli = Cli::try_parse_from(["sinete", "--config", "/x/sinete.toml", "doctor"]).unwrap();
        assert_eq!(cli.config, Some(PathBuf::from("/x/sinete.toml")));
    }

    #[test]
    fn bootstrap_requires_an_explicit_initial_subject() {
        let mut args = vec![
            "sinete",
            "bootstrap",
            "--operator",
            "ops",
            "--database-url-file",
            "/run/secrets/owner-url",
        ];
        assert!(Cli::try_parse_from(&args).is_err());
        args.push("--initial-admin-subject=administrator");
        assert!(matches!(
            Cli::try_parse_from(args).unwrap().command,
            Cmd::Bootstrap(_)
        ));
    }
}
