use std::future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use sqlx::PgPool;
use tokio::net::TcpListener;

use super::store;
use sinete_keys::a1::LocalA1Vault;

pub(super) async fn status(db: &PgPool, vault: &LocalA1Vault, agent_mode: bool) -> StatusCode {
    if matches!(store::ready(db, vault, agent_mode).await, Ok(true)) {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

#[derive(Clone)]
struct Probe {
    db: PgPool,
    vault: Arc<LocalA1Vault>,
    agent_mode: bool,
}

pub(super) async fn serve(
    address: Option<SocketAddr>,
    db: PgPool,
    vault: Arc<LocalA1Vault>,
    agent_mode: bool,
) -> io::Result<()> {
    let Some(address) = address else {
        return future::pending().await;
    };
    let router = Router::new()
        .route("/livez", get(|| async { StatusCode::OK }))
        .route(
            "/readyz",
            get(|State(probe): State<Probe>| async move {
                status(&probe.db, &probe.vault, probe.agent_mode).await
            }),
        )
        .with_state(Probe {
            db,
            vault,
            agent_mode,
        });
    axum::serve(TcpListener::bind(address).await?, router).await
}
