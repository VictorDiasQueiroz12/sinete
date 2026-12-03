use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgSslMode};
use sqlx::{Postgres, Transaction};

use crate::{Error, migrate_with_custody};

/// Which Sinete process is connecting. Sets the `application_name`, so
/// `pg_stat_activity` and the server logs show who holds a lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Process {
    /// `sinete vault`.
    Vault,
    /// `sinete edge`.
    Edge,
    /// `sinete console`.
    Console,
    /// Running migrations with the owner role.
    Migrate,
}

impl Process {
    /// The `application_name` reported to Postgres.
    #[must_use]
    pub const fn application_name(self) -> &'static str {
        match self {
            Self::Vault => "sinete-vault",
            Self::Edge => "sinete-edge",
            Self::Console => "sinete-console",
            Self::Migrate => "sinete-migrate",
        }
    }
}

/// Transport security for the database connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tls {
    /// TLS is required and the server certificate is verified against
    /// `root_cert` (or the system roots) and the host name. The default.
    VerifyFull {
        /// CA certificate (PEM) that signed the server certificate.
        root_cert: Option<PathBuf>,
    },
    /// No TLS at all. Only for a local development database on loopback or
    /// a private Docker network; must be chosen explicitly.
    DisabledForLocalDev,
}

impl Default for Tls {
    fn default() -> Self {
        Self::VerifyFull { root_cert: None }
    }
}

/// How to connect. Build with [`DbConfig::new`] and adjust with the `with_*`
/// methods; the defaults are the secure choice.
///
/// The `sslmode` in the URL is ignored: only [`DbConfig::with_tls`] can
/// change transport security, so a URL copied from somewhere else cannot
/// silently turn TLS off.
#[derive(Clone, Debug)]
pub struct DbConfig {
    url: SecretString,
    process: Process,
    tls: Tls,
    statement_timeout: Duration,
    idle_in_transaction_timeout: Duration,
    max_connections: u32,
    acquire_timeout: Duration,
}

impl DbConfig {
    /// Statement timeout used unless changed.
    pub const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(5);
    /// Idle-in-transaction timeout used unless changed. Short, because a
    /// transaction that appended to the ledger holds the chain head lock.
    pub const DEFAULT_IDLE_IN_TRANSACTION_TIMEOUT: Duration = Duration::from_secs(10);

    /// Configuration for `process` connecting to `url`, with secure defaults:
    /// verified TLS, 5 s statement timeout, 10 s idle-in-transaction timeout,
    /// at most 10 connections.
    #[must_use]
    pub fn new(url: SecretString, process: Process) -> Self {
        Self {
            url,
            process,
            tls: Tls::default(),
            statement_timeout: Self::DEFAULT_STATEMENT_TIMEOUT,
            idle_in_transaction_timeout: Self::DEFAULT_IDLE_IN_TRANSACTION_TIMEOUT,
            max_connections: 10,
            acquire_timeout: Duration::from_secs(5),
        }
    }

    /// Sets transport security.
    #[must_use]
    pub fn with_tls(mut self, tls: Tls) -> Self {
        self.tls = tls;
        self
    }

    /// Sets the statement timeout. Values under 1 ms are raised to 1 ms,
    /// because 0 would disable the timeout in Postgres.
    #[must_use]
    pub fn with_statement_timeout(mut self, timeout: Duration) -> Self {
        self.statement_timeout = timeout;
        self
    }

    /// Sets the idle-in-transaction timeout (same lower bound as the
    /// statement timeout).
    #[must_use]
    pub fn with_idle_in_transaction_timeout(mut self, timeout: Duration) -> Self {
        self.idle_in_transaction_timeout = timeout;
        self
    }

    /// Sets the pool size.
    #[must_use]
    pub fn with_max_connections(mut self, max: u32) -> Self {
        self.max_connections = max.max(1);
        self
    }

    /// Sets how long to wait for a free connection from the pool.
    #[must_use]
    pub fn with_acquire_timeout(mut self, timeout: Duration) -> Self {
        self.acquire_timeout = timeout;
        self
    }

    /// The connection options this configuration produces.
    ///
    /// # Errors
    ///
    /// Returns an error if the URL cannot be parsed.
    pub fn connect_options(&self) -> Result<PgConnectOptions, Error> {
        let mut options = PgConnectOptions::from_str(self.url.expose_secret())?
            .application_name(self.process.application_name())
            .options([
                ("statement_timeout", millis(self.statement_timeout)),
                (
                    "idle_in_transaction_session_timeout",
                    millis(self.idle_in_transaction_timeout),
                ),
            ]);
        options = match &self.tls {
            Tls::VerifyFull { root_cert } => {
                let options = options.ssl_mode(PgSslMode::VerifyFull);
                match root_cert {
                    Some(path) => options.ssl_root_cert(path),
                    None => options,
                }
            }
            Tls::DisabledForLocalDev => options.ssl_mode(PgSslMode::Disable),
        };
        Ok(options)
    }
}

/// Milliseconds, at least 1 (Postgres treats 0 as "no timeout").
fn millis(d: Duration) -> u128 {
    d.as_millis().max(1)
}

/// A connection pool for one Sinete process.
#[derive(Clone, Debug)]
pub struct Db {
    pool: PgPool,
}

impl Db {
    /// Connects with `config`. The pool connects eagerly once, so a wrong
    /// URL, password or certificate fails here rather than on first use.
    ///
    /// # Errors
    ///
    /// Returns an error if the URL is invalid or the database is unreachable.
    pub async fn connect(config: &DbConfig) -> Result<Self, Error> {
        let pool = PgPoolOptions::new()
            .max_connections(config.max_connections)
            .acquire_timeout(config.acquire_timeout)
            .connect_with(config.connect_options()?)
            .await?;
        Ok(Self { pool })
    }

    /// Wraps an existing pool (for tests).
    #[must_use]
    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The underlying pool.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Starts a transaction. Record the audit event with
    /// [`crate::ledger::LedgerStore::append`] in it, then commit; perform the
    /// action only after the commit succeeds.
    ///
    /// # Errors
    ///
    /// Returns an error if no connection is available.
    pub async fn begin(&self) -> Result<Transaction<'static, Postgres>, Error> {
        Ok(self.pool.begin().await?)
    }

    /// Applies pending migrations. Connect as the owner role
    /// ([`Process::Migrate`]); process roles lack the privileges, by design.
    ///
    /// # Errors
    ///
    /// Returns an error if a migration fails or was changed after it ran.
    pub async fn migrate(&self) -> Result<(), Error> {
        migrate_with_custody(&self.pool).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> DbConfig {
        DbConfig::new(
            SecretString::from("postgres://u:p@db.example:5432/sinete?sslmode=disable"),
            Process::Vault,
        )
    }

    #[test]
    fn tls_is_verified_by_default_even_if_the_url_disables_it() {
        let options = config().connect_options().unwrap();
        assert!(matches!(options.get_ssl_mode(), PgSslMode::VerifyFull));
    }

    #[test]
    fn tls_can_only_be_disabled_explicitly() {
        let options = config()
            .with_tls(Tls::DisabledForLocalDev)
            .connect_options()
            .unwrap();
        assert!(matches!(options.get_ssl_mode(), PgSslMode::Disable));
    }

    #[test]
    fn process_and_timeouts_are_sent() {
        let options = config()
            .with_statement_timeout(Duration::ZERO)
            .connect_options()
            .unwrap();
        assert_eq!(options.get_application_name(), Some("sinete-vault"));
        let startup = options.get_options().unwrap();
        assert!(startup.contains("statement_timeout=1 "), "{startup}");
        assert!(
            startup.contains("idle_in_transaction_session_timeout=10000"),
            "{startup}"
        );
    }

    #[test]
    fn debug_does_not_show_the_url() {
        let shown = format!("{:?}", config());
        assert!(!shown.contains("u:p@"), "{shown}");
    }
}
