//! The HTTP routes of a process with no custody or gRPC configured.

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;

/// Default port of the `vault` process (health endpoints).
pub const DEFAULT_PORT: u16 = 7401;

/// HTTP routes for the process with no custody or gRPC configured.
/// The full server uses [`crate::server::health_router`], whose `/readyz` reflects
/// the seal state.
pub fn router() -> Router {
    Router::new()
        .route("/livez", get(|| async { StatusCode::OK }))
        .route("/readyz", get(|| async { StatusCode::OK }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_endpoints_answer_ok() {
        for path in ["/livez", "/readyz"] {
            let res = router()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{path}");
        }
    }
}
