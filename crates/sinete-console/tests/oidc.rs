//! OIDC SSO against an in-process fake provider (discovery, JWKS and token
//! endpoint behind the `HttpClient` trait), both the ID token checks and
//! the whole browser flow.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers fail the test on any error"
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeySize, PublicKeyComponents};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256, RsaKeyPair,
};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::{Value, json};
use sinete_console::auth::oidc::{OidcClient, OidcConfig, OidcError};
use sinete_console::auth::{InMemoryUserDirectory, UserId, UserRecord};
use sinete_console::http_client::{HttpClient, HttpError, HttpResponse};
use sinete_console::session::{
    InMemorySessionStore, OidcPending, PREAUTH_COOKIE, SESSION_COOKIE, Session, SessionKey,
    SessionStore,
};
use sinete_console::store::{BoxFuture, StoreError};
use sinete_console::{AppState, Config, Services, router};
use sinete_core::audit::AuditEvent;
use tower::ServiceExt;

const ISSUER: &str = "https://idp.example";
const CLIENT: &str = "sinete";
const ORIGIN: &str = "https://console.example";

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

struct Provider {
    ec: EcdsaKeyPair,
    rsa: RsaKeyPair,
    /// The ID token the token endpoint returns next.
    token: Mutex<Option<String>>,
    /// Form bodies posted to the token endpoint.
    posted: Mutex<Vec<Vec<(String, String)>>>,
}

impl Provider {
    fn new() -> Arc<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let ec =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let rsa = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        Arc::new(Self {
            ec,
            rsa,
            token: Mutex::new(None),
            posted: Mutex::new(Vec::new()),
        })
    }

    fn jwks(&self) -> Value {
        let point = self.ec.public_key().as_ref();
        let rsa = PublicKeyComponents::<Vec<u8>>::from(self.rsa.public_key());
        json!({ "keys": [
            { "kty": "EC", "kid": "ec1", "use": "sig", "alg": "ES256", "crv": "P-256",
              "x": b64(&point[1..33]), "y": b64(&point[33..]) },
            { "kty": "RSA", "kid": "rsa1", "use": "sig", "alg": "RS256",
              "n": b64(&rsa.n), "e": b64(&rsa.e) },
        ]})
    }

    fn sign(&self, header: &Value, claims: &Value) -> String {
        let msg = format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        );
        let rng = SystemRandom::new();
        let sig = match header["alg"].as_str() {
            Some("ES256") => self
                .ec
                .sign(&rng, msg.as_bytes())
                .unwrap()
                .as_ref()
                .to_vec(),
            Some("RS256") => {
                let mut sig = vec![0; self.rsa.public_modulus_len()];
                self.rsa
                    .sign(&RSA_PKCS1_SHA256, &rng, msg.as_bytes(), &mut sig)
                    .unwrap();
                sig
            }
            _ => b"forged".to_vec(),
        };
        format!("{msg}.{}", b64(&sig))
    }

    fn good_claims(nonce: &str) -> Value {
        json!({
            "iss": ISSUER, "aud": CLIENT, "sub": "abc-123", "nonce": nonce,
            "iat": now(), "exp": now() + 300, "email": "Maria@Example.com",
            "email_verified": true, "name": "Maria", "amr": ["pwd", "otp"],
            "groups": ["fiscal-team", "unmapped"],
        })
    }
}

fn json_response(v: &Value) -> HttpResponse {
    HttpResponse {
        status: 200,
        body: v.to_string().into_bytes(),
    }
}

struct Fake(Arc<Provider>);

impl HttpClient for Fake {
    fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<HttpResponse, HttpError>> {
        let res = match url {
            "https://idp.example/.well-known/openid-configuration" => json_response(&json!({
                "issuer": ISSUER,
                "authorization_endpoint": "https://idp.example/authorize",
                "token_endpoint": "https://idp.example/token",
                "jwks_uri": "https://idp.example/jwks",
            })),
            "https://idp.example/jwks" => json_response(&self.0.jwks()),
            _ => HttpResponse {
                status: 404,
                body: Vec::new(),
            },
        };
        Box::pin(async move { Ok(res) })
    }

    fn post_form<'a>(
        &'a self,
        url: &'a str,
        form: &'a [(&'a str, &'a str)],
        _basic: Option<(&'a str, &'a SecretString)>,
    ) -> BoxFuture<'a, Result<HttpResponse, HttpError>> {
        assert_eq!(url, "https://idp.example/token");
        self.0.posted.lock().unwrap().push(
            form.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        );
        let token = self.0.token.lock().unwrap().clone();
        Box::pin(async move {
            Ok(match token {
                Some(t) => json_response(&json!({ "id_token": t, "token_type": "Bearer" })),
                None => HttpResponse {
                    status: 400,
                    body: b"{\"error\":\"invalid_grant\"}".to_vec(),
                },
            })
        })
    }
}

fn config(jit: bool) -> OidcConfig {
    let mut c: OidcConfig =
        serde_json::from_value(json!({ "issuer": ISSUER, "client_id": CLIENT })).unwrap();
    c.jit_provisioning = jit;
    c.group_map = BTreeMap::from([("fiscal-team".to_owned(), "Fiscal".to_owned())]);
    c
}

fn client(provider: &Arc<Provider>, jit: bool) -> OidcClient {
    OidcClient::new(config(jit), ORIGIN, None, Arc::new(Fake(provider.clone()))).unwrap()
}

const NONCE: [u8; 32] = [9; 32];

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one case per ID token check")]
async fn id_token_checks() {
    let p = Provider::new();
    let c = client(&p, false);
    let nonce = b64(&NONCE);
    let es = json!({ "alg": "ES256", "kid": "ec1" });
    let rs = json!({ "alg": "RS256", "kid": "rsa1" });

    // Good tokens, both algorithms; groups mapped, MFA from two families.
    for header in [&es, &rs] {
        let claims = c
            .validate(
                &p.sign(header, &Provider::good_claims(&nonce)),
                &NONCE,
                now(),
            )
            .await
            .unwrap();
        assert_eq!(claims.subject, "abc-123");
        assert_eq!(claims.email.as_deref(), Some("maria@example.com"));
        assert_eq!(claims.groups, ["Fiscal"]);
        assert!(claims.mfa);
    }

    let with = |k: &str, v: Value| {
        let mut claims = Provider::good_claims(&nonce);
        claims[k] = v;
        claims
    };
    let refused = |r: Result<_, OidcError>| r.err().map(|e| e.to_string()).unwrap_or_default();

    // Bad nonce, audience, issuer, expired, issued in the future.
    let r = c
        .validate(
            &p.sign(&es, &with("nonce", json!(b64(&[1; 32])))),
            &NONCE,
            now(),
        )
        .await;
    assert!(refused(r).contains("nonce"));
    let r = c
        .validate(&p.sign(&es, &with("aud", json!("other"))), &NONCE, now())
        .await;
    assert!(refused(r).contains("aud"));
    let r = c
        .validate(
            &p.sign(&es, &with("aud", json!([CLIENT, "other"]))),
            &NONCE,
            now(),
        )
        .await;
    assert!(refused(r).contains("azp"), "several audiences need azp");
    let r = c
        .validate(
            &p.sign(&es, &with("iss", json!("https://evil.example"))),
            &NONCE,
            now(),
        )
        .await;
    assert!(refused(r).contains("iss"));
    let r = c
        .validate(
            &p.sign(&es, &with("exp", json!(now() - 3600))),
            &NONCE,
            now(),
        )
        .await;
    assert!(refused(r).contains("exp"));
    let r = c
        .validate(
            &p.sign(&es, &with("iat", json!(now() + 3600))),
            &NONCE,
            now(),
        )
        .await;
    assert!(refused(r).contains("iat"));

    // Wrong algorithms: none, HMAC, an algorithm swapped onto another key.
    let good = Provider::good_claims(&nonce);
    for header in [
        json!({ "alg": "none" }),
        json!({ "alg": "HS256", "kid": "rsa1" }),
        json!({ "alg": "PS256", "kid": "rsa1" }),
    ] {
        let r = c.validate(&p.sign(&header, &good), &NONCE, now()).await;
        assert!(matches!(r, Err(OidcError::Algorithm)), "{header}");
    }
    let r = c
        .validate(
            &p.sign(&json!({ "alg": "ES256", "kid": "rsa1" }), &good),
            &NONCE,
            now(),
        )
        .await;
    assert!(
        matches!(r, Err(OidcError::Algorithm)),
        "kid of another key type"
    );
    let r = c
        .validate(
            &p.sign(
                &json!({ "alg": "ES256", "kid": "ec1", "crit": ["x"] }),
                &good,
            ),
            &NONCE,
            now(),
        )
        .await;
    assert!(matches!(r, Err(OidcError::Algorithm)), "crit is refused");

    // Tampered payload.
    let token = p.sign(&es, &good);
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    parts[1] = b64(with("sub", json!("someone-else")).to_string().as_bytes());
    let r = c.validate(&parts.join("."), &NONCE, now()).await;
    assert!(matches!(r, Err(OidcError::Signature)));

    // Single factor: no MFA.
    let claims = c
        .validate(&p.sign(&es, &with("amr", json!(["pwd"]))), &NONCE, now())
        .await
        .unwrap();
    assert!(!claims.mfa);
}

#[tokio::test]
async fn authorization_request_uses_pkce_s256() {
    let p = Provider::new();
    let c = client(&p, false);
    let req = c.begin().await.unwrap();
    assert!(
        req.url
            .starts_with("https://idp.example/authorize?response_type=code&")
    );
    assert!(req.url.contains("code_challenge_method=S256"));
    assert!(req.url.contains(&format!("state={}", b64(&req.state))));
    assert!(req.url.contains(&format!("nonce={}", b64(&req.nonce))));
    assert!(
        req.url
            .contains("redirect_uri=https%3A%2F%2Fconsole.example%2Flogin%2Foidc%2Fcallback")
    );
    assert!(!req.url.contains("code_verifier"));
}

// ----- the browser flow ---------------------------------------------------------------

struct Flow {
    router: axum::Router,
    provider: Arc<Provider>,
    users: Arc<InMemoryUserDirectory>,
}

fn flow(jit: bool) -> Flow {
    flow_with(jit, Arc::new(InMemorySessionStore::new()))
}

fn flow_with(jit: bool, sessions: Arc<dyn SessionStore>) -> Flow {
    let provider = Provider::new();
    let users = Arc::new(InMemoryUserDirectory::new());
    let services = Services {
        sessions,
        users: users.clone(),
        oidc: Some(Arc::new(client(&provider, jit))),
        ..Services::in_memory()
    };
    let config = Config {
        public_origin: ORIGIN.to_owned(),
        ..Config::default()
    };
    Flow {
        router: router(AppState::new(&config, services).unwrap()),
        provider,
        users,
    }
}

fn cookie_value(res: &axum::http::Response<Body>, name: &str) -> Option<String> {
    res.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .find_map(|v| {
            let v = v.to_str().ok()?;
            let rest = v.strip_prefix(&format!("{name}="))?;
            let value = rest.split(';').next()?;
            (!value.is_empty()).then(|| value.to_owned())
        })
}

fn query_param(url: &str, name: &str) -> String {
    let q = url.split_once('?').unwrap().1;
    q.split('&')
        .find_map(|kv| kv.strip_prefix(&format!("{name}=")))
        .unwrap()
        .to_owned()
}

/// Runs the redirect and the callback with the token `make` builds from the
/// nonce. Returns the callback response.
async fn sso(f: &Flow, make: impl Fn(&str) -> Value) -> axum::http::Response<Body> {
    let res = f
        .router
        .clone()
        .oneshot(Request::get("/login/oidc").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let location = res.headers()[header::LOCATION].to_str().unwrap().to_owned();
    let preauth = cookie_value(&res, PREAUTH_COOKIE).expect("pre-auth cookie");
    let set = res.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(set.contains("SameSite=Lax") && set.contains("HttpOnly") && set.contains("Secure"));
    let state = query_param(&location, "state");
    let nonce = query_param(&location, "nonce");
    *f.provider.token.lock().unwrap() = Some(
        f.provider
            .sign(&json!({ "alg": "ES256", "kid": "ec1" }), &make(&nonce)),
    );
    let uri = format!("/login/oidc/callback?code=the-code&state={state}");
    f.router
        .clone()
        .oneshot(
            Request::get(uri)
                .header(header::COOKIE, format!("{PREAUTH_COOKIE}={preauth}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn get(f: &Flow, path: &str, session: &str) -> axum::http::Response<Body> {
    f.router
        .clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, format!("{SESSION_COOKIE}={session}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn sso_with_mfa_signs_in_and_provisions_just_in_time() {
    let f = flow(true);
    let res = sso(&f, Provider::good_claims).await;
    assert_eq!(res.status(), StatusCode::OK);
    let session = cookie_value(&res, SESSION_COOKIE).expect("session");
    assert_eq!(session.len(), 64, "256-bit random id");
    let session_cookie = res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .find_map(|value| {
            value
                .to_str()
                .ok()
                .filter(|cookie| cookie.starts_with(SESSION_COOKIE))
        })
        .unwrap();
    let attrs: Vec<_> = session_cookie.split(';').skip(1).map(str::trim).collect();
    for required in ["Path=/", "Secure", "HttpOnly", "SameSite=Strict"] {
        assert!(
            attrs.contains(&required),
            "missing cookie attribute {required}"
        );
    }
    assert!(
        !attrs
            .iter()
            .any(|a| a.to_ascii_lowercase().starts_with("domain"))
    );
    let html =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains("http-equiv=\"refresh\" content=\"0;url=/\""));
    assert_eq!(get(&f, "/", &session).await.status(), StatusCode::OK);

    let user = f.users.find_by_sso_now("abc-123");
    assert_eq!(user.email, "maria@example.com");
    assert_eq!(user.groups, ["Fiscal"]);
    assert!(!user.admin, "SSO groups never grant admin");
    assert!(user.password.is_none());

    // PKCE verifier and code were sent.
    let posted = f.provider.posted.lock().unwrap().clone();
    let form: BTreeMap<_, _> = posted[0].iter().cloned().collect();
    assert_eq!(form["code"], "the-code");
    assert_eq!(form["grant_type"], "authorization_code");
    assert!(form["code_verifier"].len() >= 43);
}

#[tokio::test]
async fn sso_without_provider_mfa_is_refused() {
    let f = flow(true);
    let res = sso(&f, |nonce| {
        let mut c = Provider::good_claims(nonce);
        c["amr"] = json!(["pwd"]);
        c
    })
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert!(cookie_value(&res, SESSION_COOKIE).is_none());
}

#[tokio::test]
async fn sso_refuses_bad_tokens_state_and_unknown_people() {
    // Bad nonce.
    let f = flow(true);
    let res = sso(&f, |_| Provider::good_claims(&b64(&[1; 32]))).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert!(cookie_value(&res, SESSION_COOKIE).is_none());

    // Unknown person without JIT.
    let f = flow(false);
    let res = sso(&f, Provider::good_claims).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // A known person is found by (iss, sub), never by e-mail.
    let f = flow(false);
    let local = UserRecord::local(
        UserId::new("user:maria"),
        "maria@example.com",
        "Maria",
        None,
    )
    .unwrap();
    f.users.insert(local).unwrap();
    let res = sso(&f, Provider::good_claims).await;
    assert_eq!(
        res.status(),
        StatusCode::UNAUTHORIZED,
        "no linking by e-mail"
    );
    f.users
        .link_sso(ISSUER, "abc-123", UserId::new("user:maria"))
        .unwrap();
    let res = sso(&f, Provider::good_claims).await;
    assert_eq!(res.status(), StatusCode::OK);

    // Callback without the pre-auth cookie, or with a wrong state.
    let res = f
        .router
        .clone()
        .oneshot(
            Request::get("/login/oidc/callback?code=x&state=y")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = f
        .router
        .clone()
        .oneshot(Request::get("/login/oidc").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let preauth = cookie_value(&res, PREAUTH_COOKIE).unwrap();
    let callback = |state: String| {
        Request::get(format!("/login/oidc/callback?code=x&state={state}"))
            .header(header::COOKIE, format!("{PREAUTH_COOKIE}={preauth}"))
            .body(Body::empty())
            .unwrap()
    };
    let res = f
        .router
        .clone()
        .oneshot(callback(b64(&[0; 32])))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "wrong state");
    // The state was consumed by that attempt: the cookie is now useless.
    let res = f
        .router
        .clone()
        .oneshot(callback(b64(&[0; 32])))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "one use");
}

trait FindNow {
    fn find_by_sso_now(&self, subject: &str) -> UserRecord;
}

impl FindNow for InMemoryUserDirectory {
    fn find_by_sso_now(&self, subject: &str) -> UserRecord {
        use sinete_console::auth::UserDirectory;
        futures_block(self.find_by_sso(ISSUER, subject))
            .unwrap()
            .unwrap()
    }
}

/// The in-memory directory resolves its futures immediately.
fn futures_block<T>(f: BoxFuture<'_, T>) -> T {
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut f = f;
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("in-memory future pending"),
    }
}

/// A session store whose atomic rotation (with its ledger record) fails.
struct BrokenLedger(InMemorySessionStore);

impl SessionStore for BrokenLedger {
    fn insert(&self, s: Session) -> BoxFuture<'_, Result<(), StoreError>> {
        self.0.insert(s)
    }
    fn get(&self, k: SessionKey) -> BoxFuture<'_, Result<Option<Session>, StoreError>> {
        self.0.get(k)
    }
    fn update(&self, s: Session) -> BoxFuture<'_, Result<(), StoreError>> {
        self.0.update(s)
    }
    fn remove(&self, k: SessionKey) -> BoxFuture<'_, Result<(), StoreError>> {
        self.0.remove(k)
    }
    fn rotate(
        &self,
        _: Option<SessionKey>,
        _: Session,
        _: Option<AuditEvent>,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async { Err(StoreError::new("ledger unavailable")) })
    }
    fn remove_for_user<'a>(&'a self, u: &'a UserId) -> BoxFuture<'a, Result<u64, StoreError>> {
        self.0.remove_for_user(u)
    }
    fn put_preauth(&self, k: [u8; 32], p: OidcPending) -> BoxFuture<'_, Result<(), StoreError>> {
        self.0.put_preauth(k, p)
    }
    fn take_preauth(
        &self,
        k: [u8; 32],
        a: std::time::Duration,
    ) -> BoxFuture<'_, Result<Option<OidcPending>, StoreError>> {
        self.0.take_preauth(k, a)
    }
}

#[tokio::test]
async fn sso_login_fails_closed_when_the_ledger_write_fails() {
    let f = flow_with(true, Arc::new(BrokenLedger(InMemorySessionStore::new())));
    let res = sso(&f, Provider::good_claims).await;
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(cookie_value(&res, SESSION_COOKIE).is_none());
}

#[tokio::test]
async fn sso_login_screen_offers_only_sso() {
    let f = flow(true);
    let res = f
        .router
        .oneshot(Request::get("/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains("href=\"/login/oidc\""));
    assert!(html.contains("Entrar com SSO"));
    assert!(html.contains("name=\"referrer\" content=\"no-referrer\""));
    assert!(!html.contains("type=\"password\""));
    assert!(!html.contains("data-passkey="));
}

#[tokio::test]
async fn sso_jit_requires_a_verified_email() {
    let f = flow(true);
    let res = sso(&f, |nonce| {
        let mut claims = Provider::good_claims(nonce);
        claims.as_object_mut().unwrap().remove("email_verified");
        claims
    })
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert!(cookie_value(&res, SESSION_COOKIE).is_none());
}
