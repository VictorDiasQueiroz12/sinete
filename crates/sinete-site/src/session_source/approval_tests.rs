//! The console's client of the Vault's internal approval endpoint
//! (`docs/protocol/internal-approval-v1.md`): what it sends, and how it reads
//! every answer. A stub Vault stands in for the real one; the Vault's own
//! behaviour is tested in `sinete-vault`.
#![allow(
    clippy::unwrap_used,
    reason = "test code; the assertions never print cookies, hashes or assertions"
)]

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::State,
    http::{StatusCode, header},
    response::IntoResponse,
    routing::post,
};
use reqwest::{Client, Url};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use super::*;
use crate::{
    auth::new_proof,
    custody_gateway::{APPROVAL_PATH, SESSION_PATH},
    webauthn::{Assertion, b64},
};

const ORIGIN: &str = "https://console.example.test";
const USER: &str = "user:approver";

struct Stub {
    status: StatusCode,
    body: String,
    delay: Duration,
    seen: Mutex<Vec<Value>>,
}

impl Stub {
    fn answering(status: StatusCode, body: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            status,
            body: body.into(),
            delay: Duration::ZERO,
            seen: Mutex::new(Vec::new()),
        })
    }
}

async fn approval_route(
    State(stub): State<Arc<Stub>>,
    Json(request): Json<Value>,
) -> impl IntoResponse {
    stub.seen.lock().unwrap().push(request);
    tokio::time::sleep(stub.delay).await;
    (
        stub.status,
        [(header::CONTENT_TYPE, "application/json")],
        stub.body.clone(),
    )
}

async fn serve(stub: &Arc<Stub>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .route(APPROVAL_PATH, post(approval_route))
        .with_state(Arc::clone(stub));
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    address
}

fn sessions_at(address: SocketAddr, timeout: Duration) -> VaultSessions {
    VaultSessions::new(
        Client::builder().no_proxy().build().unwrap(),
        Url::parse(&format!("http://{address}{SESSION_PATH}")).unwrap(),
        ORIGIN.to_owned(),
        timeout,
    )
}

fn assertion(handle: Option<Vec<u8>>) -> Assertion {
    let bytes = |len: usize| {
        let mut out = vec![0_u8; len];
        aws_lc_rs::rand::fill(&mut out).unwrap();
        out
    };
    Assertion {
        credential_id: bytes(32),
        authenticator_data: bytes(37),
        client_data_json: bytes(80),
        signature: bytes(70),
        user_handle: handle,
    }
}

fn accepted(assertion: &Assertion, user: &str, count: u32) -> String {
    json!({
        "credential_id": b64(&assertion.credential_id),
        "user_id": user,
        "sign_count": count,
        "a_field_added_later": true,
    })
    .to_string()
}

fn cookie_hash() -> (String, Vec<u8>) {
    let cookie = new_proof().unwrap().expose_secret().to_owned();
    let hash = crate::auth::proof_hash(&cookie).unwrap();
    (cookie, hash)
}

#[tokio::test]
async fn the_vault_is_sent_the_hash_origin_challenge_and_assertion_and_never_the_cookie() {
    let sent = assertion(Some(vec![5; 16]));
    let stub = Stub::answering(StatusCode::OK, accepted(&sent, USER, 7));
    let sessions = sessions_at(serve(&stub).await, Duration::from_secs(5));
    let (cookie, hash) = cookie_hash();
    let challenge = [9_u8; 32];
    let count = sessions
        .approve(&hash, &challenge, &sent, USER)
        .await
        .unwrap();
    assert_eq!(count, 7);

    let seen = stub.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let request = &seen[0];
    assert_eq!(request["proof"], URL_SAFE_NO_PAD.encode(&hash));
    assert_eq!(request["origin"], ORIGIN);
    assert_eq!(request["challenge"], b64(&challenge));
    assert_eq!(
        request["assertion"]["credential_id"],
        b64(&sent.credential_id)
    );
    assert_eq!(request["assertion"]["signature"], b64(&sent.signature));
    assert_eq!(request["assertion"]["user_handle"], b64(&[5; 16]));
    assert_eq!(request.as_object().unwrap().len(), 4);
    assert_eq!(request["assertion"].as_object().unwrap().len(), 5);
    assert!(!request.to_string().contains(&cookie));
}

#[tokio::test]
async fn an_assertion_without_a_user_handle_sends_null() {
    let sent = assertion(None);
    let stub = Stub::answering(StatusCode::OK, accepted(&sent, USER, 2));
    let sessions = sessions_at(serve(&stub).await, Duration::from_secs(5));
    sessions
        .approve(&[1; 32], &[2; 32], &sent, USER)
        .await
        .unwrap();
    assert_eq!(
        stub.seen.lock().unwrap()[0]["assertion"]["user_handle"],
        Value::Null
    );
}

#[tokio::test]
async fn the_refusal_the_failure_and_the_bug_are_told_apart() {
    let sent = assertion(None);
    for (status, expected) in [
        (StatusCode::FORBIDDEN, "forbidden"),
        (StatusCode::BAD_REQUEST, "data"),
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        // A Vault without this endpoint, or anything in between.
        (StatusCode::NOT_FOUND, "unavailable"),
        (StatusCode::BAD_GATEWAY, "unavailable"),
        (StatusCode::INTERNAL_SERVER_ERROR, "unavailable"),
    ] {
        let stub = Stub::answering(status, json!({ "error": "x" }).to_string());
        let sessions = sessions_at(serve(&stub).await, Duration::from_secs(5));
        let error = sessions
            .approve(&[1; 32], &[2; 32], &sent, USER)
            .await
            .unwrap_err();
        let name = match error {
            AuthError::Forbidden => "forbidden",
            AuthError::Data => "data",
            AuthError::Unavailable => "unavailable",
            _ => "other",
        };
        assert_eq!(name, expected, "{status}");
    }
}

#[tokio::test]
async fn a_slow_unreachable_or_unreadable_vault_is_unavailable() {
    let sent = assertion(None);
    let slow = Arc::new(Stub {
        delay: Duration::from_millis(700),
        ..Arc::into_inner(Stub::answering(StatusCode::OK, accepted(&sent, USER, 2))).unwrap()
    });
    let sessions = sessions_at(serve(&slow).await, Duration::from_millis(150));
    assert!(matches!(
        sessions.approve(&[1; 32], &[2; 32], &sent, USER).await,
        Err(AuthError::Unavailable)
    ));

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    assert!(matches!(
        sessions_at(address, Duration::from_secs(1))
            .approve(&[1; 32], &[2; 32], &sent, USER)
            .await,
        Err(AuthError::Unavailable)
    ));

    for body in ["not json", "{}", r#"{"credential_id":"x"}"#] {
        let stub = Stub::answering(StatusCode::OK, body);
        let sessions = sessions_at(serve(&stub).await, Duration::from_secs(5));
        assert!(matches!(
            sessions.approve(&[1; 32], &[2; 32], &sent, USER).await,
            Err(AuthError::Unavailable)
        ));
    }
}

#[tokio::test]
async fn an_acceptance_for_another_credential_or_user_is_not_recorded() {
    let sent = assertion(None);
    let other = assertion(None);
    for body in [
        accepted(&other, USER, 2),
        accepted(&sent, "user:somebody-else", 2),
    ] {
        let stub = Stub::answering(StatusCode::OK, body);
        let sessions = sessions_at(serve(&stub).await, Duration::from_secs(5));
        assert!(matches!(
            sessions.approve(&[1; 32], &[2; 32], &sent, USER).await,
            Err(AuthError::Forbidden)
        ));
    }
}

#[test]
fn the_approval_url_is_the_sibling_path_of_the_session_url() {
    let sessions = sessions_at(SocketAddr::from(([127, 0, 0, 1], 7445)), VAULT_TIMEOUT);
    assert_eq!(sessions.approval_url.path(), "/internal/login/v1/approval");
    assert_eq!(sessions.approval_url.port(), sessions.session_url.port());
}
