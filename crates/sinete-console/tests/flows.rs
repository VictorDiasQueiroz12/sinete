//! Approvals over HTTP with a software ES256 authenticator, quorum with
//! a fake vault, and access to recorded content.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers fail the test on any error"
)]

mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use sinete_console::approvals::{ApprovalQueue, InMemoryApprovals, ProposalStatus};
use sinete_console::auth::webauthn::{Assertion, SoftAuthenticator, b64};
use sinete_console::auth::{
    InMemoryPasskeys, InMemoryUserDirectory, PasswordHasher, PasswordParams, StoredPasskey, UserId,
    UserRecord,
};
use sinete_console::changes;
use sinete_console::history::{
    ChainProof, EventDetail, HistoryAction, HistoryEntry, InMemoryHistory, Outcome, RecordedFile,
};
use sinete_console::session::{InMemorySessionStore, SESSION_COOKIE};
use sinete_console::vault::{Applied, RecordingVault, VaultError};
use sinete_console::{AppState, Config, Services, router};
use sinete_core::audit::EventKind;
use time::OffsetDateTime;
use tower::ServiceExt;

const ORIGIN: &str = "https://console.example";
const RP_ID: &str = "console.example";
const CEDAR: &str = "@id(\"r\")\npermit (principal, action == Action::\"tls_client_auth\", resource)\nwhen { context.auth.mfa };";

struct Person {
    id: UserId,
    key: SoftAuthenticator,
}

struct World {
    router: Router,
    sessions: Arc<InMemorySessionStore>,
    approvals: Arc<InMemoryApprovals>,
    passkeys: Arc<InMemoryPasskeys>,
    history: Arc<InMemoryHistory>,
    vault: Arc<RecordingVault>,
    people: Vec<Person>,
}

fn hasher() -> PasswordHasher {
    PasswordHasher::with_params(PasswordParams {
        m_cost: 64,
        t_cost: 1,
        p_cost: 1,
    })
    .unwrap()
}

fn world_with(vault: Result<Applied, VaultError>) -> World {
    let hasher = hasher();
    let users = InMemoryUserDirectory::new();
    let passkeys = Arc::new(InMemoryPasskeys::new());
    let approvals = Arc::new(InMemoryApprovals::default());
    let mut people = Vec::new();
    for (i, name) in ["ana", "bia", "caio", "davi"].iter().enumerate() {
        let id = UserId::new(format!("user:{name}"));
        let email = format!("{name}@example.com");
        let mut record =
            UserRecord::local(id.clone(), email.clone(), (*name).to_owned(), None).unwrap();
        // davi is not an administrator.
        record.admin = i < 3;
        let key = SoftAuthenticator::new(&record.webauthn_handle).unwrap();
        passkeys
            .insert(StoredPasskey {
                credential_id: key.credential_id.clone(),
                user: id.clone(),
                cose_key: key.cose_key(),
                public_key: key.public_key(),
                sign_count: 1,
                aaguid: [0; 16],
                label: "test".to_owned(),
                created_at: OffsetDateTime::now_utc(),
                last_used_at: None,
            })
            .unwrap();
        users.insert(record).unwrap();
        approvals.set_name(id.clone(), *name).unwrap();
        people.push(Person { id, key });
    }
    let history = Arc::new(InMemoryHistory::new());
    history
        .push_detail(EventDetail {
            entry: HistoryEntry {
                id: "ev-1".to_owned(),
                at: OffsetDateTime::now_utc(),
                actor: "ana".to_owned(),
                certificate: "ACME".to_owned(),
                action: HistoryAction::Proxy,
                detail: "upload".to_owned(),
                outcome: Outcome::Allowed,
            },
            summary: "DCTFWeb.xml".to_owned(),
            context: String::new(),
            rule: None,
            login: None,
            device: None,
            origin: None,
            file: Some(RecordedFile {
                size: 10,
                sha256: "00".repeat(32),
            }),
            chain: ChainProof {
                seq: 1,
                hash: String::new(),
                checkpoint: None,
            },
            session: None,
        })
        .unwrap();
    let memory_sessions = Arc::new(InMemorySessionStore::new());
    let vault = Arc::new(RecordingVault::new(vault));
    let services = Services {
        sessions: memory_sessions.clone(),
        users: Arc::new(users),
        passkeys: passkeys.clone(),
        approvals: approvals.clone(),
        history: history.clone(),
        vault: vault.clone(),
        password_hasher: hasher,
        ..Services::in_memory()
    };
    let config = Config {
        public_origin: ORIGIN.to_owned(),
        ..Config::default()
    };
    World {
        router: router(AppState::new(&config, services).unwrap()),
        sessions: memory_sessions,
        approvals,
        passkeys,
        history,
        vault,
        people,
    }
}

fn world() -> World {
    world_with(Ok(Applied {
        policy_version: 7,
        ledger_seq: 42,
    }))
}

async fn send(w: &World, req: Request<Body>) -> Response<Body> {
    w.router.clone().oneshot(req).await.unwrap()
}

async fn body(res: Response<Body>) -> String {
    String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

fn get(path: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::get(path);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, format!("{SESSION_COOKIE}={c}"));
    }
    b.body(Body::empty()).unwrap()
}

fn post(path: &str, cookie: &str, form: &str) -> Request<Body> {
    Request::post(path)
        .header(header::COOKIE, format!("{SESSION_COOKIE}={cookie}"))
        .header(header::ORIGIN, ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form.to_owned()))
        .unwrap()
}

fn attr(html: &str, marker: &str, attr: &str) -> String {
    let start = html
        .find(marker)
        .unwrap_or_else(|| panic!("{marker} not in page"));
    let rest = &html[start..];
    let needle = format!("{attr}=\"");
    let i = rest.find(&needle).unwrap() + needle.len();
    rest[i..i + rest[i..].find('"').unwrap()].to_owned()
}

fn csrf(html: &str) -> String {
    attr(html, "name=\"_csrf\"", "value")
}

fn enc(s: &str) -> String {
    sinete_console::http_client::url_escape(s)
}

fn assertion_form(csrf: &str, a: &Assertion) -> String {
    format!(
        "_csrf={csrf}&credential_id={}&authenticator_data={}&client_data_json={}&signature={}&user_handle={}",
        b64(&a.credential_id),
        b64(&a.authenticator_data),
        b64(&a.client_data_json),
        b64(&a.signature),
        a.user_handle.as_deref().map(b64).unwrap_or_default()
    )
}

/// Password, then the TOTP code: (cookie, csrf).
async fn sign_in(w: &World, who: usize) -> (String, String) {
    common::signed_in(w.sessions.as_ref(), w.people[who].id.clone()).await
}

#[tokio::test]
async fn passkey_registration_is_available_to_an_sso_user() {
    let w = world();
    let (cookie, _) = sign_in(&w, 2).await;
    // Register a second passkey on /account.
    let html = body(send(&w, get("/account", Some(&cookie))).await).await;
    let marker = "action=\"/account/passkeys\"";
    let challenge = attr(&html, marker, "data-challenge");
    let handle = attr(&html, marker, "data-user-id");
    let new_key =
        SoftAuthenticator::new(&sinete_console::auth::webauthn::unb64(&handle).unwrap()).unwrap();
    let reg = new_key.register(RP_ID, ORIGIN, &challenge);
    let form = format!(
        "_csrf={}&client_data_json={}&attestation_object={}&label=Laptop",
        csrf(&html),
        b64(&reg.client_data_json),
        b64(&reg.attestation_object)
    );
    let res = send(&w, post("/account/passkeys", &cookie, &form)).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(
        w.passkeys
            .recorded()
            .unwrap()
            .contains(&EventKind::RuleChanged)
    );
    // The challenge was single use.
    let res = send(&w, post("/account/passkeys", &cookie, &form)).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

async fn approve(w: &mut World, who: usize, cookie: &str, id: &str) -> Response<Body> {
    let html = body(send(w, get("/approvals", Some(cookie))).await).await;
    let marker = format!("action=\"/approvals/{id}/approve\"");
    let challenge = attr(&html, &marker, "data-challenge");
    let a = w.people[who].key.assert(RP_ID, ORIGIN, &challenge).unwrap();
    send(
        w,
        post(
            &format!("/approvals/{id}/approve"),
            cookie,
            &assertion_form(&csrf(&html), &a),
        ),
    )
    .await
}

#[tokio::test]
async fn quorum_of_passkeys_applies_the_change_in_the_vault() {
    let mut w = world();
    let (ana, ana_csrf) = sign_in(&w, 0).await;
    let form = format!(
        "_csrf={ana_csrf}&rule_id=fiscal-x&cedar={}&note=Nova+regra",
        enc(CEDAR)
    );
    let res = send(&w, post("/rules/new", &ana, &form)).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER, "proposed");
    let pending = w.approvals.pending().await.unwrap();
    assert_eq!(pending.len(), 1);
    let p = pending[0].clone();
    assert_eq!(p.required, 2);

    // The proposer cannot approve; a non-admin cannot either.
    let html = body(send(&w, get("/approvals", Some(&ana))).await).await;
    assert!(!html.contains(&format!("/approvals/{}/approve", p.id)));
    let (davi, davi_csrf) = sign_in(&w, 3).await;
    let res = send(
        &w,
        post(
            &format!("/approvals/{}/approve", p.id),
            &davi,
            &format!("_csrf={davi_csrf}"),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // An assertion over another challenge is refused.
    let (bia, _) = sign_in(&w, 1).await;
    let html = body(send(&w, get("/approvals", Some(&bia))).await).await;
    let a = w.people[1]
        .key
        .assert(RP_ID, ORIGIN, &b64(&[0; 32]))
        .unwrap();
    let res = send(
        &w,
        post(
            &format!("/approvals/{}/approve", p.id),
            &bia,
            &assertion_form(&csrf(&html), &a),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    let res = approve(&mut w, 1, &bia, &p.id).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(w.vault.calls().is_empty(), "one approval is not a quorum");
    // The same person cannot approve twice.
    let html = body(send(&w, get("/approvals", Some(&bia))).await).await;
    assert!(!html.contains(&format!("action=\"/approvals/{}/approve\"", p.id)));

    let (caio, _) = sign_in(&w, 2).await;
    let res = approve(&mut w, 2, &caio, &p.id).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let calls = w.vault.calls();
    assert_eq!(calls.len(), 1, "applied once the quorum is met");
    let (change, approvals) = &calls[0];
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, change);
    assert_eq!(
        digest.as_ref(),
        &p.change_sha256[..],
        "approvers signed the change"
    );
    let decoded = changes::decode(change).unwrap();
    assert_eq!(decoded.kind, changes::RULE_SET);
    assert_eq!(decoded.get("cedar"), Some(CEDAR.as_bytes()));
    assert_eq!(approvals.len(), 2);
    let approvers: Vec<&str> = approvals.iter().map(|a| a.approver.as_str()).collect();
    assert_eq!(approvers, ["user:bia", "user:caio"]);
    assert_eq!(
        w.approvals.get(&p.id).await.unwrap().unwrap().status,
        ProposalStatus::Applied
    );
    let kinds = w.approvals.recorded().unwrap();
    assert_eq!(
        kinds
            .iter()
            .filter(|k| **k == EventKind::RuleChanged)
            .count(),
        4,
        "proposed, 2 approved, applied"
    );
}

#[tokio::test]
async fn vault_refusal_keeps_the_proposal_waiting() {
    let mut w = world_with(Err(VaultError::Unavailable("down".to_owned())));
    let (ana, ana_csrf) = sign_in(&w, 0).await;
    let form = format!("_csrf={ana_csrf}&rule_id=fiscal-y&cedar={}", enc(CEDAR));
    send(&w, post("/rules/new", &ana, &form)).await;
    let id = w.approvals.pending().await.unwrap()[0].id.clone();
    let (bia, _) = sign_in(&w, 1).await;
    approve(&mut w, 1, &bia, &id).await;
    let (caio, caio_csrf) = sign_in(&w, 2).await;
    let res = approve(&mut w, 2, &caio, &id).await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    let p = w.approvals.get(&id).await.unwrap().unwrap();
    assert_eq!(p.status, ProposalStatus::Quorum);
    assert!(p.last_error.is_some());
    let html = body(send(&w, get("/approvals", Some(&caio))).await).await;
    assert!(
        html.contains(&format!("action=\"/approvals/{id}/apply\"")),
        "retry offered"
    );
    let res = send(
        &w,
        post(
            &format!("/approvals/{id}/apply"),
            &caio,
            &format!("_csrf={caio_csrf}"),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(w.vault.calls().len(), 2);
}

#[tokio::test]
async fn content_needs_a_second_person_and_opening_is_recorded() {
    let mut w = world();
    let (davi, davi_csrf) = sign_in(&w, 3).await;
    let res = send(
        &w,
        post(
            "/history/ev-1/content",
            &davi,
            &format!("_csrf={davi_csrf}"),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::ACCEPTED, "requested");
    let res = send(
        &w,
        post(
            "/history/ev-1/content",
            &davi,
            &format!("_csrf={davi_csrf}"),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::ACCEPTED, "still waiting");
    let id = w.approvals.pending().await.unwrap()[0].id.clone();

    let (ana, _) = sign_in(&w, 0).await;
    let res = approve(&mut w, 0, &ana, &id).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(
        w.vault.calls().is_empty(),
        "access grants never go to the vault"
    );

    let res = send(
        &w,
        post(
            "/history/ev-1/content",
            &davi,
            &format!("_csrf={davi_csrf}"),
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(body(res).await.contains("DCTFWeb.xml"));
    assert!(
        w.approvals
            .recorded()
            .unwrap()
            .contains(&EventKind::ContentRead)
    );
    let _ = &w.history;
}
