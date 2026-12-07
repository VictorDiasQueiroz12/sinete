//! The Vault's router has every route the gateway sends it.
//!
//! The requests are those of the generated case file, the same ones the
//! gateway's test replays against NGINX. They come from the gateway's peer and
//! pass the origin checks. A path the router has answers 405 to a method it does
//! not have, and one it lacks answers 404 to every method. A 404 of the method
//! itself proves nothing: discovery answers it without `[vault.agent]`. No
//! database is needed: login is configured but not built, and nothing here has a
//! session.
#![allow(clippy::unwrap_used, reason = "test code")]

use std::fs;
use std::path::Path;
use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use axum_server::tls::TlsInfo;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::{
    login_passkeys_tests::{ORIGIN, peer, router},
    tests::TestMount,
};

const CASES: &str = "../../deploy/custody-gateway/route-cases.json";

async fn status(app: &Router, peer: &Arc<TlsInfo>, method: &str, case: &Value) -> StatusCode {
    let mut request = Request::builder()
        .method(method)
        .uri(case["target"].as_str().unwrap());
    if let Some(media) = case["media"].as_str() {
        request = request.header(header::CONTENT_TYPE, media);
    }
    // A machine route refuses a browser's headers.
    if case["expect"] != "machine" {
        request = request.header(header::ORIGIN, ORIGIN);
    }
    let mut request = request.body(Body::empty()).unwrap();
    request.extensions_mut().insert(Arc::clone(peer));
    app.clone().oneshot(request).await.unwrap().status()
}

#[tokio::test]
async fn vault_serves_every_route_the_table_sends_it() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(CASES);
    let file: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let mount = TestMount::new();
    let app = router(&mount, true);
    let gateway = peer("sinete-custody-gateway");
    let mut seen = 0;
    for case in file["cases"].as_array().unwrap() {
        let class = case["expect"].as_str().unwrap_or_default();
        if file["classes"][class]["upstream"] != "vault" {
            continue;
        }
        let method = case["method"].as_str().unwrap();
        let name = &case["name"];
        let other = status(&app, &gateway, "PUT", case).await;
        assert_eq!(other, StatusCode::METHOD_NOT_ALLOWED, "PUT, {name}");
        let own = status(&app, &gateway, method, case).await;
        assert_ne!(own, StatusCode::METHOD_NOT_ALLOWED, "{name}");
        seen += 1;
    }
    assert!(seen >= 16, "only {seen} cases go to the Vault");
    let unknown = json!({ "target": "/unknown" });
    let answer = status(&app, &gateway, "PUT", &unknown).await;
    assert_eq!(answer, StatusCode::NOT_FOUND);
}
