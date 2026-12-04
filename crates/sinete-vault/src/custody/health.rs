use std::{future::pending, io, net::SocketAddr};

use axum::{Router, extract::State, http::StatusCode, routing::get};
use sqlx::PgPool;
use tokio::net::TcpListener;

use super::store;

pub(super) async fn status(db: &PgPool) -> StatusCode {
    if matches!(store::ready(db).await, Ok(true)) {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

pub(super) async fn serve(address: Option<SocketAddr>, db: PgPool) -> io::Result<()> {
    let Some(address) = address else {
        return pending().await;
    };
    let router = Router::new()
        .route("/livez", get(|| async { StatusCode::OK }))
        .route(
            "/readyz",
            get(|State(db): State<PgPool>| async move { status(&db).await }),
        )
        .with_state(db);
    axum::serve(TcpListener::bind(address).await?, router).await
}
