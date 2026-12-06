//! The console's client of the Vault's internal session, devices and ready
//! endpoints: what it sends, and how it reads every answer. A stub Vault stands
//! in for the real one; the Vault's own behaviour is tested in `sinete-vault`.
#![allow(
    clippy::unwrap_used,
    reason = "test code; the assertions never print cookies or hashes"
)]

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::Request,
    response::IntoResponse,
    routing::{get, post},
};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::{
    test_support::{
        ORIGIN, active, closed_address, cookie, lazy_pool, origin, registration, router_with,
        serve, sessions_at,
    },
    *,
};
use crate::{auth::proof_hash, custody_gateway::SESSION_PATH};

/// What the stub Vault answers and what it saw.
struct Stub {
    status: StatusCode,
    body: String,
    ready: StatusCode,
    delay: Duration,
    only_origin: Option<String>,
    seen: Mutex<Vec<Value>>,
}

impl Stub {
    fn answering(status: StatusCode, body: impl Into<String>) -> Self {
        Self {
            status,
            body: body.into(),
            ready: StatusCode::OK,
            delay: Duration::ZERO,
            only_origin: None,
            seen: Mutex::new(Vec::new()),
        }
    }
}

/// The request body of the contract. Any other field is refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StubRequest {
    proof: String,
    origin: String,
    kind: String,
}

async fn session_route(
    State(stub): State<Arc<Stub>>,
    Json(request): Json<StubRequest>,
) -> impl IntoResponse {
    let origin_matches = stub
        .only_origin
        .as_deref()
        .is_none_or(|only| request.origin == only);
    stub.seen.lock().unwrap().push(json!({
        "proof": request.proof,
        "origin": request.origin,
        "kind": request.kind,
    }));
    tokio::time::sleep(stub.delay).await;
    let body = if origin_matches {
        stub.body.clone()
    } else {
        json!({ "status": "none" }).to_string()
    };
    (
        stub.status,
        [(header::CONTENT_TYPE, "application/json")],
        body,
    )
}

async fn ready_route(State(stub): State<Arc<Stub>>) -> impl IntoResponse {
    tokio::time::sleep(stub.delay).await;
    (
        stub.ready,
        Json(json!({ "ready": stub.ready == StatusCode::OK })),
    )
}

async fn serve_stub(stub: &Arc<Stub>) -> SocketAddr {
    serve(
        Router::new()
            .route(SESSION_PATH, post(session_route))
            .route(READY_PATH, get(ready_route))
            .with_state(Arc::clone(stub)),
    )
    .await
}

async fn vault_router(stub: &Arc<Stub>, timeout: Duration) -> Router {
    let address = serve_stub(stub).await;
    router_with(lazy_pool(), sessions_at(address, timeout))
}

fn status_request(cookie: &str) -> Request<Body> {
    Request::get("/auth/session-status")
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn the_vault_is_sent_the_hash_origin_and_kind_and_never_the_cookie() {
    let stub = Arc::new(Stub::answering(
        StatusCode::OK,
        active(&registration(), true, false).to_string(),
    ));
    let app = vault_router(&stub, Duration::from_secs(5)).await;
    let (value, cookie) = cookie();
    let response = app.oneshot(status_request(&cookie)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    let status: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status["role"], "member");
    assert_eq!(status["may_elevate"], true);
    assert_eq!(status["can_reauth"], true);

    let seen = stub.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let expected = URL_SAFE_NO_PAD.encode(proof_hash(&value).unwrap());
    assert_eq!(seen[0]["proof"], expected.as_str());
    assert_eq!(seen[0]["origin"], ORIGIN);
    assert_eq!(seen[0]["kind"], "session");
    assert_eq!(seen[0].as_object().unwrap().len(), 3);
    assert!(!seen[0].to_string().contains(&value));
}

#[tokio::test]
async fn a_timeout_or_an_unavailable_vault_answers_503_and_never_signed_out() {
    let slow = Stub {
        delay: Duration::from_millis(700),
        ..Stub::answering(
            StatusCode::OK,
            active(&registration(), false, false).to_string(),
        )
    };
    let cases = [
        ("timeout", slow),
        (
            "unavailable",
            Stub::answering(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({ "error": "unavailable" }).to_string(),
            ),
        ),
        (
            "an old vault",
            Stub::answering(StatusCode::NOT_FOUND, String::new()),
        ),
        ("not json", Stub::answering(StatusCode::OK, "<html>")),
        (
            "active without a session",
            Stub::answering(StatusCode::OK, json!({ "status": "active" }).to_string()),
        ),
        (
            "an unknown status",
            Stub::answering(StatusCode::OK, json!({ "status": "maybe" }).to_string()),
        ),
    ];
    for (what, stub) in cases {
        let app = vault_router(&Arc::new(stub), Duration::from_millis(150)).await;
        let (_, cookie) = cookie();
        for path in ["/auth/session-status", "/downloads", "/"] {
            let request = Request::get(path)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "{what} {path}"
            );
        }
    }
}

#[tokio::test]
async fn a_vault_that_cannot_be_reached_answers_503() {
    let address = closed_address().await;
    let app = router_with(lazy_pool(), sessions_at(address, Duration::from_secs(1)));
    let (_, cookie) = cookie();
    let response = app.oneshot(status_request(&cookie)).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn an_oversized_answer_is_unavailable() {
    let stub = Arc::new(Stub::answering(StatusCode::OK, "x".repeat(MAX_ANSWER + 1)));
    let address = serve_stub(&stub).await;
    let result = sessions_at(address, Duration::from_secs(2))
        .lookup(&[0; 32], Kind::Session)
        .await;
    assert!(matches!(result, Err(AuthError::Unavailable)));
}

#[tokio::test]
async fn a_bad_request_is_a_server_error_not_a_signed_out_visitor() {
    let stub = Arc::new(Stub::answering(
        StatusCode::BAD_REQUEST,
        json!({ "error": "invalid_request" }).to_string(),
    ));
    let app = vault_router(&stub, Duration::from_secs(2)).await;
    let (_, cookie) = cookie();
    let response = app.oneshot(status_request(&cookie)).await.unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn the_none_answer_is_a_signed_out_visitor() {
    let stub = Arc::new(Stub::answering(
        StatusCode::OK,
        json!({ "status": "none" }).to_string(),
    ));
    let app = vault_router(&stub, Duration::from_secs(2)).await;
    let (_, cookie) = cookie();
    let response = app.clone().oneshot(status_request(&cookie)).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let request = Request::get("/downloads")
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // No cookie: the Vault is not asked at all.
    let before = stub.seen.lock().unwrap().len();
    let request = Request::get("/auth/session-status")
        .body(Body::empty())
        .unwrap();
    let app = vault_router(&stub, Duration::from_secs(2)).await;
    assert_eq!(
        app.oneshot(request).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(stub.seen.lock().unwrap().len(), before);
}

#[tokio::test]
async fn an_answer_for_a_different_origin_is_refused() {
    // The Vault only knows sessions of another console. It answers `none` for
    // the origin this console sends, and the console treats that as signed out.
    let stub = Arc::new(Stub {
        only_origin: Some("https://other.example.test".to_owned()),
        ..Stub::answering(
            StatusCode::OK,
            active(&registration(), false, false).to_string(),
        )
    });
    let app = vault_router(&stub, Duration::from_secs(2)).await;
    let (_, cookie) = cookie();
    let response = app.oneshot(status_request(&cookie)).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(stub.seen.lock().unwrap()[0]["origin"], ORIGIN);
}

#[tokio::test]
async fn an_answer_that_is_not_an_sso_session_is_refused() {
    // The Vault never returns a local session. If one arrived, the console has
    // no local login to accept it and treats the visitor as signed out.
    let local = {
        let mut reply = active(&registration(), false, false);
        reply["session"]["oidc_registration"] = Value::Null;
        reply["local"] = json!(true);
        reply
    };
    let without_registration = {
        let mut reply = active(&registration(), false, false);
        reply["session"]["oidc_registration"] = Value::Null;
        reply
    };
    for (what, reply) in [
        ("local", local),
        ("a session without a registration", without_registration),
    ] {
        let stub = Arc::new(Stub::answering(StatusCode::OK, reply.to_string()));
        let app = vault_router(&stub, Duration::from_secs(2)).await;
        let (_, cookie) = cookie();
        let response = app.oneshot(status_request(&cookie)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{what}");
    }
}

#[tokio::test]
async fn ready_is_true_only_for_a_200() {
    for (status, expected) in [
        (StatusCode::OK, true),
        (StatusCode::NOT_FOUND, false),
        (StatusCode::SERVICE_UNAVAILABLE, false),
        (StatusCode::BAD_GATEWAY, false),
    ] {
        let stub = Arc::new(Stub {
            ready: status,
            ..Stub::answering(StatusCode::OK, String::new())
        });
        let address = serve_stub(&stub).await;
        let sessions = sessions_at(address, Duration::from_secs(2));
        assert_eq!(sessions.ready().await, expected, "{status}");
    }
    let slow = Arc::new(Stub {
        delay: Duration::from_millis(700),
        ..Stub::answering(StatusCode::OK, String::new())
    });
    let address = serve_stub(&slow).await;
    assert!(
        !sessions_at(address, Duration::from_millis(150))
            .ready()
            .await
    );
    let closed = closed_address().await;
    assert!(!sessions_at(closed, Duration::from_secs(1)).ready().await);
}

#[test]
fn the_ready_probe_is_the_sibling_path_of_the_session_url() {
    let sessions = sessions_at(SocketAddr::from(([127, 0, 0, 1], 7445)), VAULT_TIMEOUT);
    assert_eq!(sessions.ready_url.path(), "/internal/login/v1/ready");
    assert_eq!(sessions.session_url.path(), "/internal/login/v1/session");
    assert_eq!(sessions.ready_url.port(), sessions.session_url.port());
}

#[test]
fn the_session_client_needs_a_custody_gateway() {
    assert!(matches!(
        VaultSessions::from_gateway(None, &origin()),
        Err(AuthError::CustodyGateway)
    ));
}

#[tokio::test]
async fn administrator_routes_follow_the_vault_decision() {
    for (what, reply, expected) in [
        (
            "none",
            json!({ "status": "none" }),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "member",
            active(&registration(), true, false),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let stub = Arc::new(Stub::answering(StatusCode::OK, reply.to_string()));
        let app = vault_router(&stub, Duration::from_secs(5)).await;
        let (_, cookie) = cookie();
        let request = Request::get("/admin/sso")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), expected, "{what}");
        assert_eq!(stub.seen.lock().unwrap()[0]["kind"], "admin", "{what}");
    }
    // A member who may confirm their identity again is asked to, not refused.
    let mut reply = active(&registration(), true, false);
    reply["may_elevate_admin"] = json!(true);
    let stub = Arc::new(Stub::answering(StatusCode::OK, reply.to_string()));
    let app = vault_router(&stub, Duration::from_secs(5)).await;
    let request = Request::get("/admin/sso")
        .header(header::COOKIE, cookie().1)
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response.headers()["x-sinete-auth-result"],
        "assurance-required"
    );
}

#[cfg(sinete_db_tests)]
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_console_is_ready_only_when_the_vault_probe_answers_200(pool: sqlx::PgPool) {
    for (ready, expected) in [
        (StatusCode::OK, StatusCode::OK),
        (StatusCode::NOT_FOUND, StatusCode::SERVICE_UNAVAILABLE),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        let stub = Arc::new(Stub {
            ready,
            ..Stub::answering(StatusCode::OK, String::new())
        });
        let address = serve_stub(&stub).await;
        let app = router_with(pool.clone(), sessions_at(address, Duration::from_secs(5)));
        let response = app
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "ready answered {ready}");
    }
}

/// A stub of the Vault's devices endpoint: records the request and answers
/// with `reply`.
async fn devices_stub(reply: Value) -> (SocketAddr, Arc<Mutex<Vec<Value>>>) {
    async fn route(
        State((reply, seen)): State<(Value, Arc<Mutex<Vec<Value>>>)>,
        Json(request): Json<Value>,
    ) -> impl IntoResponse {
        seen.lock().unwrap().push(request);
        Json(reply)
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    let address = serve(
        Router::new()
            .route(DEVICES_PATH, post(route))
            .with_state((reply, Arc::clone(&seen))),
    )
    .await;
    (address, seen)
}

#[tokio::test]
async fn the_devices_are_asked_with_the_hash_only_and_read_back() {
    let (address, seen) = devices_stub(json!({
        "status": "active",
        "devices": ["PC-1"],
        "pending": ["PC-2"],
        "added_later": true,
    }))
    .await;
    let sessions = sessions_at(address, Duration::from_secs(5));
    let list = sessions.devices(&[7; 32]).await.unwrap().unwrap();
    assert_eq!(list.devices, ["PC-1"]);
    assert_eq!(list.pending, ["PC-2"]);
    let sent = seen.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["proof"], URL_SAFE_NO_PAD.encode([7; 32]).as_str());
    assert_eq!(sent[0]["origin"], ORIGIN);
    assert_eq!(sent[0].as_object().unwrap().len(), 2);
}

#[tokio::test]
async fn no_session_and_a_failing_vault_are_not_the_same_for_devices() {
    let (address, _) = devices_stub(json!({ "status": "none" })).await;
    let sessions = sessions_at(address, Duration::from_secs(5));
    assert!(sessions.devices(&[7; 32]).await.unwrap().is_none());

    let closed = closed_address().await;
    let sessions = sessions_at(closed, Duration::from_secs(1));
    assert!(matches!(
        sessions.devices(&[7; 32]).await,
        Err(AuthError::Unavailable)
    ));
}

/// The page with the Vault source: a Vault that answers the session and
/// the devices endpoints, and the body of `GET /devices` + `query`.
async fn devices_page(query: &str) -> (StatusCode, String, Arc<Mutex<Vec<Value>>>) {
    let session = active(&registration(), false, false);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    let address = serve(
        Router::new()
            .route(
                SESSION_PATH,
                post(move || {
                    let session = session.clone();
                    async move { Json(session) }
                }),
            )
            .route(
                DEVICES_PATH,
                post(move |Json(request): Json<Value>| {
                    let record = Arc::clone(&record);
                    async move {
                        record.lock().unwrap().push(request);
                        Json(json!({
                            "status": "active",
                            "devices": ["PC-1"],
                            "pending": [],
                        }))
                    }
                }),
            ),
    )
    .await;
    let app = router_with(lazy_pool(), sessions_at(address, Duration::from_secs(5)));
    let (_, cookie) = cookie();
    let response = app
        .oneshot(
            Request::get(format!("/devices{query}"))
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned(), seen)
}

#[tokio::test]
async fn a_code_in_the_address_never_renders_a_confirmation() {
    // A link carrying a valid-looking pending code is only the page.
    let (status, body, seen) = devices_page("?review=ABCDE-FGHJK").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Dispositivos autorizados"));
    assert!(body.contains("PC-1"));
    assert!(!body.contains("Confirmar dispositivo"));
    assert!(!body.contains("value=\"approve\""));
    assert!(!body.contains("ABCDE-FGHJK"));
    // The Vault is not asked about the code.
    {
        let sent = seen.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].get("review_code").is_none());
    }

    // The notices the Vault's redirect names are worded; others are not.
    let (_, body, _) = devices_page("?notice=approved").await;
    assert!(body.contains("Pareamento autorizado"));
    let (_, body, _) = devices_page("?notice=anything").await;
    assert!(!body.contains("Pareamento autorizado"));
}
