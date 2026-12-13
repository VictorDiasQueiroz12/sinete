//! Router-level tests of the passkey routes and the internal approval route
//! (plan 0003, slice L8) that need no database: who may call them, and what the
//! guards refuse before a handler runs. The database behaviour is tested with the
//! logic in `login/approval.rs` and `login/passkeys.rs`.
#![allow(
    clippy::unwrap_used,
    reason = "test code; the assertions never print cookies, tokens or bodies"
)]

use std::fs;
use std::sync::Arc;

use aws_lc_rs::rand;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderValue, Request, StatusCode, header},
};
use axum_server::tls::TlsInfo;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rcgen::{CertificateParams, KeyPair};
use serde_json::{Value, json};
use sinete_keys::a1::LocalA1Vault;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::Semaphore;
use tower::ServiceExt as _;
use uuid::Uuid;

use super::{login_http::LoginSlot, login_passkeys_http::validate_approval, tests::TestMount, *};

const ORIGIN: &str = "https://console.example.test";
const APPROVAL: &str = "/internal/login/approval";
const START: &str = "/account/passkeys/start";
const FINISH: &str = "/account/passkeys";

fn peer(name: &str) -> Arc<TlsInfo> {
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut info = TlsInfo::default();
    info.peer_certificates.push(certificate.der().to_vec());
    Arc::new(info)
}

fn router(mount: &TestMount, with_login: bool) -> Router {
    router_with_permits(mount, with_login, 2)
}

fn router_with_permits(mount: &TestMount, with_login: bool, approval_permits: usize) -> Router {
    let kek = mount.0.join("kek");
    let mut bytes = [0_u8; 32];
    rand::fill(&mut bytes).unwrap();
    fs::write(&kek, bytes).unwrap();
    let db = PgPoolOptions::new()
        .connect_lazy("postgres://localhost/unused_in_passkey_router_tests")
        .unwrap();
    let state = Arc::new(Custody {
        db,
        vault: Arc::new(LocalA1Vault::from_mounted_kek(Uuid::now_v7(), &kek).unwrap()),
        origin: HeaderValue::from_static(ORIGIN),
        agent_mode: false,
        in_flight: Arc::new(Semaphore::new(2)),
        // An empty slot: login is configured but not built.
        login: with_login.then(|| Arc::new(LoginSlot::default())),
        registration: Arc::default(),
        login_permits: Arc::new(Semaphore::new(2)),
        approval_permits: Arc::new(Semaphore::new(approval_permits)),
        agent: None,
    });
    http::router(state)
}

fn random(len: usize) -> String {
    let mut bytes = vec![0_u8; len];
    rand::fill(&mut bytes).unwrap();
    URL_SAFE_NO_PAD.encode(bytes)
}

fn approval_body() -> Value {
    json!({
        "proof": random(32),
        "origin": ORIGIN,
        "challenge": random(32),
        "assertion": {
            "credential_id": random(32),
            "authenticator_data": random(37),
            "client_data_json": random(80),
            "signature": random(70),
            "user_handle": random(16),
        },
    })
}

async fn send(
    app: &Router,
    uri: &str,
    peer: Option<&Arc<TlsInfo>>,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, String) {
    let mut builder = Request::builder().method("POST").uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut request = builder.body(Body::from(body.to_owned())).unwrap();
    if let Some(peer) = peer {
        request.extensions_mut().insert(Arc::clone(peer));
    }
    let response = app.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, 1 << 20).await.unwrap();
    (parts.status, String::from_utf8_lossy(&bytes).into_owned())
}

const JSON: [(&str, &str); 1] = [("content-type", "application/json")];

#[tokio::test]
async fn the_approval_endpoint_answers_only_the_console_peer() {
    let mount = TestMount::new();
    let app = router(&mount, true);
    let body = approval_body().to_string();
    let (gateway, console) = (
        peer("sinete-custody-gateway"),
        peer("sinete-custody-console"),
    );
    for (who, expected) in [
        (Some(&gateway), StatusCode::FORBIDDEN),
        (Some(&peer("sinete-custody-other")), StatusCode::FORBIDDEN),
        (None, StatusCode::FORBIDDEN),
        // The console is served: login is not built here, so the answer is
        // "unavailable", never a refusal that a signed-out person would get.
        (Some(&console), StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let (status, _) = send(&app, APPROVAL, who, &JSON, &body).await;
        assert_eq!(status, expected);
    }
}

#[tokio::test]
async fn the_approval_endpoint_is_mounted_without_a_login_policy() {
    let mount = TestMount::new();
    let app = router(&mount, false);
    let console = peer("sinete-custody-console");
    let (status, body) = send(
        &app,
        APPROVAL,
        Some(&console),
        &JSON,
        &approval_body().to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, r#"{"error":"unavailable"}"#);
}

#[tokio::test]
async fn a_malformed_approval_request_is_a_400_and_names_nothing() {
    let mount = TestMount::new();
    let app = router(&mount, true);
    let console = peer("sinete-custody-console");
    let mut cases = vec!["not json".to_owned(), "{}".to_owned(), String::new()];
    for field in ["proof", "challenge"] {
        let mut value = approval_body();
        value[field] = json!("AAAA");
        cases.push(value.to_string());
    }
    let mut extra = approval_body();
    extra["extra"] = json!(1);
    cases.push(extra.to_string());
    let mut handle = approval_body();
    handle["assertion"]["user_handle"] = json!("***");
    cases.push(handle.to_string());
    for body in cases {
        let (status, text) = send(&app, APPROVAL, Some(&console), &JSON, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(text, r#"{"error":"invalid_request"}"#);
    }
    // Another content type is not JSON.
    let (status, _) = send(
        &app,
        APPROVAL,
        Some(&console),
        &[("content-type", "text/plain")],
        &approval_body().to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[test]
fn an_approval_request_needs_exact_sizes() {
    let valid = |value: Value| validate_approval(&value.to_string());
    assert!(valid(approval_body()));
    let mut absent = approval_body();
    absent["assertion"]["user_handle"] = Value::Null;
    assert!(valid(absent));
    for (path, bad) in [
        ("proof", random(31)),
        ("proof", random(33)),
        ("challenge", random(31)),
        ("challenge", random(33)),
        ("origin", String::new()),
        ("origin", "has space".to_owned()),
    ] {
        let mut value = approval_body();
        value[path] = json!(bad);
        assert!(!valid(value), "{path}");
    }
    for (field, bad) in [
        ("credential_id", String::new()),
        ("credential_id", random(1024)),
        ("signature", random(513)),
        ("authenticator_data", random(4097)),
        ("user_handle", random(65)),
        ("signature", format!("{}=", random(70))),
    ] {
        let mut value = approval_body();
        value["assertion"][field] = json!(bad);
        assert!(!valid(value), "{field}");
    }
}

#[tokio::test]
async fn the_passkey_routes_answer_only_the_gateway_peer_with_the_browser_guards() {
    let mount = TestMount::new();
    let app = router(&mount, true);
    let (gateway, console) = (
        peer("sinete-custody-gateway"),
        peer("sinete-custody-console"),
    );
    for uri in [START, FINISH] {
        let same = [("origin", ORIGIN), ("sec-fetch-site", "same-origin")];
        // The console peer and a peerless request are refused.
        for who in [Some(&console), None] {
            let (status, _) = send(&app, uri, who, &same, "{}").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
        }
        // The gateway needs the exact origin and a same-origin fetch.
        for headers in [
            vec![],
            vec![("origin", "https://other.example.test")],
            vec![("origin", ORIGIN), ("sec-fetch-site", "cross-site")],
            vec![("origin", ORIGIN), ("sec-fetch-site", "same-site")],
        ] {
            let (status, _) = send(&app, uri, Some(&gateway), &headers, "{}").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{uri} {headers:?}");
        }
        // With both, the handler runs: login is not built, so 503.
        let (status, _) = send(&app, uri, Some(&gateway), &same, "{}").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
    }
    // The response carries the hardening headers of the login routes.
    let response = app
        .clone()
        .oneshot({
            let mut request = Request::builder()
                .method("POST")
                .uri(START)
                .header("origin", ORIGIN)
                .body(Body::empty())
                .unwrap();
            request.extensions_mut().insert(Arc::clone(&gateway));
            request
        })
        .await
        .unwrap();
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        HeaderValue::from_static("no-store")
    );
    assert!(
        response
            .headers()
            .contains_key(header::CONTENT_SECURITY_POLICY)
    );
}

#[tokio::test]
async fn without_a_login_policy_the_passkey_routes_do_not_exist() {
    let mount = TestMount::new();
    let app = router(&mount, false);
    let gateway = peer("sinete-custody-gateway");
    let same = [("origin", ORIGIN), ("sec-fetch-site", "same-origin")];
    for uri in [START, FINISH] {
        let (status, _) = send(&app, uri, Some(&gateway), &same, "{}").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }
}

#[test]
fn the_approval_endpoint_gets_a_quarter_of_the_pool_and_at_least_one_connection() {
    for (pool, permits) in [(1, 1), (3, 1), (4, 1), (10, 2), (11, 2), (100, 25)] {
        assert_eq!(approval_permits(pool), permits, "{pool}");
    }
    // The browser routes keep their half: the two shares leave connections for
    // the console's session lookups.
    for pool in [4_u32, 10, 100] {
        let taken = browser_permits(pool) + approval_permits(pool);
        assert!(taken < usize::try_from(pool).unwrap(), "{pool}");
    }
}

#[tokio::test]
async fn an_approval_without_a_free_permit_answers_503_with_retry_after() {
    let mount = TestMount::new();
    let console = peer("sinete-custody-console");
    let body = approval_body().to_string();
    // No permit is free: the answer is immediate, before anything else.
    let busy = router_with_permits(&mount, true, 0);
    let mut request = Request::builder()
        .method("POST")
        .uri(APPROVAL)
        .header("content-type", "application/json")
        .body(Body::from(body.clone()))
        .unwrap();
    request.extensions_mut().insert(Arc::clone(&console));
    let response = busy.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.headers()[header::RETRY_AFTER],
        HeaderValue::from_static("1")
    );
    let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
    assert_eq!(&bytes[..], br#"{"error":"unavailable"}"#);

    // A malformed request is a 400 whatever the permits: it never needs one.
    let (status, _) = send(&busy, APPROVAL, Some(&console), &JSON, "{}").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // With a permit, the same request reaches the handler (login is not built).
    let free = router_with_permits(&mount, true, 1);
    let (status, _) = send(&free, APPROVAL, Some(&console), &JSON, &body).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let (status, text) = send(&free, APPROVAL, Some(&console), &JSON, &body).await;
    assert_eq!(
        (status, text.as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"unavailable"}"#
        )
    );
}
