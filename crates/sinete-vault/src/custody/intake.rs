//! Serving the custody HTTPS listener, its health listener and the background
//! jobs that run beside them.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::http::HeaderValue;
use sqlx::PgPool;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use super::login_http::LoginSlot;
use super::state::AgentState;
use super::{Custody, CustodyConfig, Storage, health, http, login_http, store, tls};
use crate::ConfigError;
use crate::login::device_ca::DeviceCa;
use crate::login::discovery::Discovery;

pub(crate) async fn serve(
    address: SocketAddr,
    config: CustodyConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let storage = Storage::open(&config).await?;
    serve_intake(address, config, storage, false, shutdown).await
}

pub(crate) async fn serve_with_storage(
    address: SocketAddr,
    config: CustodyConfig,
    storage: Storage,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    serve_intake(address, config, storage, true, shutdown).await
}

async fn serve_intake(
    address: SocketAddr,
    config: CustodyConfig,
    storage: Storage,
    agent_mode: bool,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let health_address = config.health_listen;
    let oidc_files = config.oidc_files();
    let fetch = config.fetch_guard();
    let login_permits = Arc::new(Semaphore::new(super::browser_permits(
        config.database_max_connections,
    )));
    let console_permits = Arc::new(Semaphore::new(super::approval_permits(
        config.database_max_connections,
    )));
    let public_origin = config.installation.public_origin.clone().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            ConfigError::PublicOriginMissing.to_string(),
        )
    })?;
    super::parse_origin(&public_origin)?;
    if let Some(files) = &oidc_files {
        // A permanent mistake in the login inputs stops the Vault here instead
        // of being retried for as long as it runs.
        crate::login::oidc::preflight(files)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    }
    let agent = load_agent(&config)?;
    let origin = HeaderValue::from_str(&public_origin)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid public origin"))?;
    let tls = tokio::task::spawn_blocking(move || {
        tls::load(
            &config.cert_path,
            &config.key_path,
            &config.gateway_client_ca,
        )
    })
    .await
    .map_err(|_| io::Error::other("unable to load custody configuration"))??;
    let Storage {
        db,
        vault,
        registration,
    } = storage;
    if !store::ready(&db, &vault, agent_mode).await.unwrap_or(false) {
        return Err(io::Error::other(
            "custody database schema or permissions are not ready; run sinete database migrate with the owner credential and check the Vault runtime grants",
        ));
    }
    let probe_vault = Arc::clone(&vault);
    let login_enabled = oidc_files.is_some();
    let login = oidc_files.as_ref().map(|_| Arc::new(LoginSlot::default()));
    let setup = login_http::Setup {
        slot: login.clone(),
        files: oidc_files,
        origin: public_origin,
        pending_key: vault.login_pending_key(),
        fetch,
    };
    let app = http::router(Arc::new(Custody {
        db: db.clone(),
        vault,
        origin,
        agent_mode,
        in_flight: Arc::new(Semaphore::new(2)),
        login,
        registration: Arc::clone(&registration),
        login_permits,
        approval_permits: console_permits,
        agent,
    }));
    let listener = TcpListener::bind(address).await?;
    let serving = tls::serve(listener, tls, app, shutdown);
    let cleanup = async {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            if store::prune(&db).await.is_err() {
                tracing::warn!("unable to prune expired custody grants");
            }
        }
    };
    tokio::select! {
        result = serving => result,
        result = health::serve(health_address, db.clone(), probe_vault, agent_mode) => result,
        () = cleanup => Ok(()),
        () = login_http::prepare(&setup, &db, &registration) => Ok(()),
        () = prune_login(db.clone(), login_enabled) => Ok(()),
    }
}

/// Reads the files of `[vault.agent]`. A file that is missing or wrong stops the
/// Vault here, with a message that names the setting and nothing of the file.
fn load_agent(config: &CustodyConfig) -> io::Result<Option<AgentState>> {
    let Some(agent) = &config.agent else {
        return Ok(None);
    };
    let invalid = |error: &dyn std::fmt::Display| {
        io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
    };
    Ok(Some(AgentState {
        ca: DeviceCa::load(
            &agent.device_ca_cert,
            &agent.device_ca_key,
            agent.device_ca_key_group_readable,
            time::OffsetDateTime::now_utc(),
        )
        .map_err(|error| invalid(&error))?,
        discovery: Discovery::load(agent).map_err(|error| invalid(&error))?,
    }))
}

/// Prunes expired sessions and pending logins while login is configured; with
/// no policy file the Vault owns no live login rows and this never returns.
async fn prune_login(db: PgPool, enabled: bool) {
    if enabled {
        crate::login::prune::run(db, crate::login::prune::PRUNE_PERIOD).await;
    } else {
        std::future::pending::<()>().await;
    }
}
