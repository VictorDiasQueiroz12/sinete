//! The production console process: Postgres backends, the vault client,
//! OIDC, and periodic clean-up.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use sinete_core::crypto::KekProvider;
use sinete_db::console_store::ConsoleStore;
use sinete_db::{Db, DbConfig, Process, Tls};
use tokio::net::TcpListener;

use crate::app::{AppState, Services, router};
use crate::auth::PasswordHasher;
use crate::auth::oidc::OidcClient;
use crate::http_client::RustlsHttp;
use crate::postgres::PgConsole;
use crate::vault::VaultClient;
use crate::{Config, Error, assets};

/// How often expired sessions and OIDC state are deleted.
pub(crate) const PURGE_EVERY: Duration = Duration::from_mins(5);

/// What the binary hands the console besides its configuration.
pub struct ConsoleDeps {
    /// Seals TOTP secrets and `.pfx` proposals at rest. The console's own
    /// KEK, never the vault's.
    pub kek: Arc<dyn KekProvider>,
    /// The vault, for `ApplySignedChange`: usually
    /// `GrpcVault::new(channel)` with an mTLS `tonic::transport::Channel`
    /// to `config.vault_endpoint`.
    pub vault: Arc<dyn VaultClient>,
}

/// Runs the console.
#[derive(Debug, Clone, Copy)]
pub struct ConsoleServer;

async fn read_secret(path: &std::path::Path) -> Result<SecretString, Error> {
    let text = zeroize::Zeroizing::new(tokio::fs::read_to_string(path).await?);
    Ok(SecretString::from(text.trim().to_owned()))
}

impl ConsoleServer {
    /// Connects to Postgres and builds the production backends: the
    /// [`PgConsole`] (also returned, for tasks and bootstrapping) and the
    /// [`Services`] for [`AppState::new`].
    ///
    /// Migrations are not run here: they need the owner role.
    ///
    /// # Errors
    ///
    /// Fails if `database_url_file` is missing or unreadable, the database
    /// is unreachable, or OIDC is misconfigured.
    pub async fn connect(
        config: &Config,
        deps: ConsoleDeps,
    ) -> Result<(Services, Arc<PgConsole>), Error> {
        let path = config
            .database_url_file
            .as_deref()
            .ok_or(Error::Config("database_url_file is required"))?;
        let url = read_secret(path).await?;
        let tls = if config.database_tls_disabled_for_local_dev {
            Tls::DisabledForLocalDev
        } else {
            Tls::VerifyFull {
                root_cert: config.database_ca_file.clone(),
            }
        };
        let db_config = DbConfig::new(url, Process::Console)
            .with_tls(tls)
            .with_max_connections(config.database_max_connections);
        let db = Db::connect(&db_config).await?;

        let sso_org = config.oidc.as_ref().and_then(|o| o.organization.clone());
        if config.oidc.as_ref().is_some_and(|o| o.jit_provisioning) && sso_org.is_none() {
            return Err(Error::Config(
                "oidc.jit_provisioning needs oidc.organization",
            ));
        }
        let pg = Arc::new(PgConsole::new(
            ConsoleStore::new(db),
            deps.kek,
            config.session_policy(),
            config.login_max_failures,
            Duration::from_secs(config.login_window_secs),
            sso_org,
        ));

        let oidc = match &config.oidc {
            None => None,
            Some(o) => {
                let secret = match &o.client_secret_file {
                    Some(p) => Some(read_secret(p).await?),
                    None => None,
                };
                let http = Arc::new(RustlsHttp::new(o.ca_file.as_deref())?);
                Some(Arc::new(OidcClient::new(
                    o.clone(),
                    &config.public_origin,
                    secret,
                    http,
                )?))
            }
        };

        let services = Services {
            sessions: pg.clone(),
            users: pg.clone(),
            second_factor: pg.clone(),
            passkeys: pg.clone(),
            rate_limiter: pg.clone(),
            history: pg.clone(),
            overview: pg.clone(),
            approvals: pg.clone(),
            vault: deps.vault,
            oidc,
            password_hasher: PasswordHasher::recommended(),
            ..Services::in_memory()
        };
        Ok((services, pg))
    }

    /// Runs the production console until `shutdown` resolves.
    ///
    /// # Errors
    ///
    /// As [`ConsoleServer::connect`], plus a corrupt embedded asset, an
    /// invalid configuration, or a listen/serve I/O error.
    pub async fn serve(
        config: Config,
        deps: ConsoleDeps,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), Error> {
        assets::verify_integrity()?;
        let (services, pg) = Self::connect(&config, deps).await?;
        let state = AppState::new(&config, services)?;
        let purge = tokio::spawn(async move {
            let mut every = tokio::time::interval(PURGE_EVERY);
            loop {
                every.tick().await;
                if let Err(e) = pg.purge_expired().await {
                    tracing::warn!(error = %e, "session purge failed");
                }
            }
        });
        let listener = TcpListener::bind(config.listen).await?;
        tracing::info!(process = "console", listen = %listener.local_addr()?, "listening");
        let served = axum::serve(listener, router(state))
            .with_graceful_shutdown(shutdown)
            .await;
        purge.abort();
        Ok(served?)
    }
}
