//! Router-level tests of the Vault's login routes against a fixture identity
//! provider (plan 0003, slice L3).
//!
//! The fixture serves discovery, the key set, the authorization endpoint and
//! the token endpoint over TLS on loopback, and signs ID tokens with an RSA key
//! generated for each run. The "browser" is a cookie jar that applies the
//! `__Host-` prefix rules, `Max-Age` and `SameSite` (Lax cookies travel on a
//! top-level cross-site `GET`, Strict ones do not), and follows the provider's
//! redirect back to the Vault's router.
//!
//! What this proves: the Vault emits well-formed cookies and redirects, its
//! guards and its transactions hold, and its flow works end to end through its
//! own router. What it does not prove: that a real browser agrees with the jar,
//! that a real provider answers like the fixture (claims, `acr`, `auth_time`),
//! or anything about the gateway, which does not route here yet (slice L6).
//! Request headers are set by hand, so `Sec-Fetch-Site` and `Cookie` reaching
//! the Vault through the gateway is not shown.
#![allow(
    clippy::unwrap_used,
    clippy::manual_assert_eq,
    clippy::too_many_lines,
    reason = "test code; the assertions never print cookies, tokens or page bodies"
)]

use std::{
    collections::HashMap,
    fs,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use aws_lc_rs::{
    digest::{SHA256, digest},
    rand,
    rsa::{KeyPair as RsaPair, KeySize},
    signature::{KeyPair as _, RSA_PKCS1_SHA256},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
};
use axum_server::tls::TlsInfo;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rcgen::{BasicConstraints, Certificate, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::aws_lc_rs as rustls_aws,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use sinete_core::{
    audit::{DecodedEvent, EventKind, decode},
    id::ActorId,
};
use sinete_db::custody_sso;
use sinete_keys::a1::LocalA1Vault;
use sqlx::PgPool;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tower::ServiceExt as _;
use url::form_urlencoded::{Serializer, parse};
use uuid::Uuid;

use super::*;
use super::{
    login_http::{self, LoginSlot, Setup},
    store::tests::vault_pool,
    tests::TestMount,
};
use crate::login::{
    fetch::{FetchGuard, Lookup, LookupFuture},
    new_proof,
    oidc::{OidcFiles, Origin, configured},
    store,
};

const ORIGIN: &str = "https://console.example.test";
const ORGANIZATION: &str = "Fixture Org";
const HOST: &str = "idp.example.test";
const CLIENT_ID: &str = "sinete-fixture";
const KEY_ID: &str = "fixture-key";
const ADMIN_SUBJECT: &str = "admin-subject-1";

const LOGIN: &str = "/auth/oidc/login";
const REAUTH: &str = "/auth/oidc/reauth";
const LOGOUT: &str = "/auth/logout";
const SESSION: &str = "/internal/login/session";
const READY: &str = "/internal/login/ready";
const POLICY: &str = "/internal/login/policy";
const SESSION_COOKIE: &str = "__Host-sinete-session";
const OIDC_COOKIE: &str = "__Host-sinete-oidc";

mod bootstrap;

// ---------------------------------------------------------------------------
// The fixture identity provider.
// ---------------------------------------------------------------------------

type Handler = Arc<dyn Fn(&str, &str, &str, &[u8]) -> Vec<u8> + Send + Sync>;

/// Gives the closure the higher-ranked signature [`Handler`] needs.
fn handler(handle: impl Fn(&str, &str, &str, &[u8]) -> Vec<u8> + Send + Sync + 'static) -> Handler {
    Arc::new(handle)
}

fn reply(status: &str, headers: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn json_reply(body: &Value) -> Vec<u8> {
    reply(
        "200 OK",
        "Content-Type: application/json\r\n",
        &body.to_string(),
    )
}

/// Serves TLS on loopback with a certificate for [`HOST`] signed by a CA made
/// for the run. `make` receives the port and returns the request handler.
async fn serve(make: impl FnOnce(u16) -> Handler) -> (u16, Certificate) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![HOST.to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(rustls_aws::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handler = make(port);
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(socket).await else {
                    return;
                };
                let mut buffer = Vec::new();
                let head_end = loop {
                    if let Some(at) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                        break at + 4;
                    }
                    let mut chunk = [0_u8; 2048];
                    match stream.read(&mut chunk).await {
                        Ok(read) if read > 0 => buffer.extend_from_slice(&chunk[..read]),
                        _ => return,
                    }
                };
                let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
                let length = head
                    .lines()
                    .find_map(|line| {
                        line.split_once(':')
                            .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                while buffer.len() < head_end + length {
                    let mut chunk = [0_u8; 2048];
                    match stream.read(&mut chunk).await {
                        Ok(read) if read > 0 => buffer.extend_from_slice(&chunk[..read]),
                        _ => return,
                    }
                }
                let mut words = head.split_whitespace();
                let method = words.next().unwrap_or("");
                let target = words.next().unwrap_or("/");
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                let answer = handler(method, path, query, &buffer[head_end..head_end + length]);
                let _ = stream.write_all(&answer).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, ca)
}

/// Resolves every name to loopback, so the fixture's host name reaches it.
struct Loopback;

impl Lookup for Loopback {
    fn lookup(&self, _host: String) -> LookupFuture {
        Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) })
    }
}

fn guard() -> FetchGuard {
    FetchGuard::with_lookup(Arc::new(Loopback), true)
}

fn random_token() -> String {
    let mut bytes = [0_u8; 16];
    rand::fill(&mut bytes).unwrap();
    URL_SAFE_NO_PAD.encode(bytes)
}

fn now() -> u64 {
    u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap()
}

struct Grant {
    nonce: String,
    challenge: String,
    claims: Value,
}

struct IdpState {
    pair: RsaPair,
    claims: Value,
    codes: HashMap<String, Grant>,
}

fn sign(pair: &RsaPair, claims: &Value) -> String {
    let header = json!({"alg": "RS256", "kid": KEY_ID});
    let protected = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let message = format!("{protected}.{payload}");
    let mut signature = vec![0; 256];
    pair.sign(
        &RSA_PKCS1_SHA256,
        &rand::SystemRandom::new(),
        message.as_bytes(),
        &mut signature,
    )
    .unwrap();
    format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn authorize(state: &mut IdpState, issuer: &str, callback: &str, query: &str) -> Vec<u8> {
    let params: HashMap<String, String> = parse(query.as_bytes()).into_owned().collect();
    let get = |name: &str| params.get(name).map(String::as_str);
    let bad = || reply("400 Bad Request", "", "");
    if get("client_id") != Some(CLIENT_ID)
        || get("redirect_uri") != Some(callback)
        || get("response_type") != Some("code")
        || get("code_challenge_method") != Some("S256")
    {
        return bad();
    }
    let (Some(client_state), Some(nonce), Some(challenge)) =
        (get("state"), get("nonce"), get("code_challenge"))
    else {
        return bad();
    };
    let code = random_token();
    state.codes.insert(
        code.clone(),
        Grant {
            nonce: nonce.to_owned(),
            challenge: challenge.to_owned(),
            claims: state.claims.clone(),
        },
    );
    let query = Serializer::new(String::new())
        .append_pair("code", &code)
        .append_pair("state", client_state)
        .append_pair("iss", issuer)
        .finish();
    reply(
        "302 Found",
        &format!("Location: {callback}?{query}\r\n"),
        "",
    )
}

fn token(state: &mut IdpState, issuer: &str, callback: &str, body: &[u8]) -> Vec<u8> {
    let params: HashMap<String, String> = parse(body).into_owned().collect();
    let get = |name: &str| params.get(name).map(String::as_str);
    let invalid = || {
        reply(
            "400 Bad Request",
            "Content-Type: application/json\r\n",
            r#"{"error":"invalid_grant"}"#,
        )
    };
    if get("grant_type") != Some("authorization_code")
        || get("redirect_uri") != Some(callback)
        || get("client_id") != Some(CLIENT_ID)
    {
        return invalid();
    }
    let Some(grant) = get("code").and_then(|code| state.codes.remove(code)) else {
        return invalid();
    };
    let verifier = get("code_verifier").unwrap_or("");
    if URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()).as_ref()) != grant.challenge {
        return invalid();
    }
    let issued = now();
    let mut claims = json!({
        "iss": issuer, "aud": CLIENT_ID, "iat": issued, "exp": issued + 300,
        "nonce": grant.nonce, "acr": "urn:fixture:mfa", "auth_time": issued,
    });
    if let (Some(target), Some(extra)) = (claims.as_object_mut(), grant.claims.as_object()) {
        for (name, value) in extra {
            target.insert(name.clone(), value.clone());
        }
    }
    json_reply(&json!({
        "token_type": "Bearer",
        "id_token": sign(&state.pair, &claims),
    }))
}

struct Idp {
    port: u16,
    ca_pem: String,
    ca_der: CertificateDer<'static>,
    shared: Arc<Mutex<IdpState>>,
}

impl Idp {
    async fn start() -> Self {
        let pair = RsaPair::generate(KeySize::Rsa2048).unwrap();
        let shared = Arc::new(Mutex::new(IdpState {
            pair,
            claims: admin_claims(),
            codes: HashMap::new(),
        }));
        let callback = format!("{ORIGIN}/auth/oidc/callback");
        let state = Arc::clone(&shared);
        let (port, ca) = serve(move |port| {
            let issuer = format!("https://{HOST}:{port}");
            handler(move |method, path, query, body| {
                let mut state = state.lock().unwrap();
                match (method, path) {
                    ("GET", "/.well-known/openid-configuration") => json_reply(&json!({
                        "issuer": issuer,
                        "authorization_endpoint": format!("{issuer}/authorize"),
                        "token_endpoint": format!("{issuer}/token"),
                        "jwks_uri": format!("{issuer}/jwks"),
                        "authorization_response_iss_parameter_supported": true,
                        "id_token_signing_alg_values_supported": ["RS256"],
                        "code_challenge_methods_supported": ["S256"],
                    })),
                    ("GET", "/jwks") => {
                        let public = state.pair.public_key();
                        json_reply(&json!({"keys": [{
                            "kty": "RSA", "kid": KEY_ID, "alg": "RS256", "use": "sig",
                            "n": URL_SAFE_NO_PAD
                                .encode(public.modulus().big_endian_without_leading_zero()),
                            "e": URL_SAFE_NO_PAD
                                .encode(public.exponent().big_endian_without_leading_zero()),
                        }]}))
                    }
                    ("GET", "/authorize") => authorize(&mut state, &issuer, &callback, query),
                    ("POST", "/token") => token(&mut state, &issuer, &callback, body),
                    _ => reply("404 Not Found", "", ""),
                }
            })
        })
        .await;
        Self {
            port,
            ca_pem: ca.pem(),
            ca_der: ca.der().clone(),
            shared,
        }
    }

    fn issuer(&self) -> String {
        format!("https://{HOST}:{}", self.port)
    }

    fn policy(&self, privileged: &str) -> String {
        format!(
            r#"[oidc]
issuer = "{}"
client_id = "{CLIENT_ID}"
organization = "{ORGANIZATION}"
[admission]
claim = "roles"
any_of = ["sinete-access"]
[roles]
claim = "roles"
admin = ["sinete-admin"]
auditor = ["sinete-auditor"]
[assurance]
login = "provider_session"
privileged = "{privileged}"
accepted_acr = ["urn:fixture:mfa"]
max_age_seconds = 300
"#,
            self.issuer(),
        )
    }

    /// The claims the next authorizations carry.
    fn set_claims(&self, claims: Value) {
        self.shared.lock().unwrap().claims = claims;
    }

    /// What a browser does at the provider: follows the authorization request
    /// over TLS and returns the target (path and query) the provider redirects
    /// to on the Vault's origin, and the request it followed.
    async fn authorize(&self, location: &str) -> (String, String) {
        let target = location.strip_prefix(&self.issuer()).unwrap().to_owned();
        let provider = Arc::new(rustls_aws::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(self.ca_der.clone()).unwrap();
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let socket = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port))
            .await
            .unwrap();
        let mut stream = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(HOST).unwrap(), socket)
            .await
            .unwrap();
        stream
            .write_all(
                format!("GET {target} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut text = String::new();
        stream.read_to_string(&mut text).await.unwrap();
        assert!(
            text.starts_with("HTTP/1.1 302 "),
            "the provider did not redirect"
        );
        let redirect = text
            .lines()
            .find_map(|line| line.strip_prefix("Location: "))
            .unwrap();
        let back = redirect.strip_prefix(ORIGIN).unwrap().to_owned();
        (back, target)
    }
}

fn admin_claims() -> Value {
    json!({
        "sub": ADMIN_SUBJECT,
        "name": "Ana Admin",
        "roles": ["sinete-access", "sinete-admin"],
    })
}

// ---------------------------------------------------------------------------
// The browser: a cookie jar that follows the rules the Vault depends on.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Site {
    Strict,
    Lax,
}

#[derive(Default)]
struct Jar {
    cookies: Vec<(String, String, Site)>,
}

impl Jar {
    fn store(&mut self, headers: &HeaderMap) {
        for value in headers.get_all(header::SET_COOKIE) {
            let text = value.to_str().unwrap();
            let mut parts = text.split(';').map(str::trim);
            let (name, cookie_value) = parts.next().unwrap().split_once('=').unwrap();
            let attributes: Vec<String> = parts.map(str::to_ascii_lowercase).collect();
            let has = |attribute: &str| attributes.iter().any(|candidate| candidate == attribute);
            let domain = attributes
                .iter()
                .any(|attribute| attribute.starts_with("domain="));
            // The `__Host-` prefix: Secure, Path=/, no Domain. A browser drops
            // a cookie that breaks it.
            if name.starts_with("__Host-") && !(has("secure") && has("path=/") && !domain) {
                continue;
            }
            self.cookies.retain(|(stored, _, _)| stored != name);
            if has("max-age=0") {
                continue;
            }
            assert!(has("httponly"), "{name} is not HttpOnly");
            let site = if has("samesite=strict") {
                Site::Strict
            } else {
                assert!(has("samesite=lax"), "{name} has no SameSite");
                Site::Lax
            };
            self.cookies
                .push((name.to_owned(), cookie_value.to_owned(), site));
        }
    }

    /// The `Cookie` header for a request. A top-level cross-site navigation
    /// (the provider's redirect back) carries Lax cookies only.
    fn header(&self, cross_site_navigation: bool) -> String {
        self.cookies
            .iter()
            .filter(|(_, _, site)| !cross_site_navigation || *site == Site::Lax)
            .map(|(name, value, _)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn value(&self, name: &str) -> Option<String> {
        self.cookies
            .iter()
            .find(|(stored, _, _)| stored == name)
            .map(|(_, value, _)| value.clone())
    }

    fn site(&self, name: &str) -> Option<Site> {
        self.cookies
            .iter()
            .find(|(stored, _, _)| stored == name)
            .map(|(_, _, site)| *site)
    }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Reply {
    /// The page title, for assertion messages and checks that never print a
    /// whole body.
    fn title(&self) -> String {
        self.body
            .split_once("<h1>")
            .and_then(|(_, rest)| rest.split_once("</h1>"))
            .map(|(title, _)| title.to_owned())
            .unwrap_or_default()
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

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

fn call(
    method: &str,
    uri: &str,
    peer: Option<&Arc<TlsInfo>>,
    headers: &[(&str, &str)],
    body: &str,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut request = builder.body(Body::from(body.to_owned())).unwrap();
    if let Some(peer) = peer {
        request.extensions_mut().insert(Arc::clone(peer));
    }
    request
}

/// What `[vault.agent]` would give a replica, made for the run.
fn test_agent() -> super::state::AgentState {
    let (certificate, _, ca) = crate::login::device_ca::testing::fresh_ca();
    super::state::AgentState {
        ca,
        discovery: crate::login::discovery::Discovery::new(
            "console.example.test:8443",
            &certificate,
            &certificate,
            "https://portal.example.test/",
        ),
    }
}

/// The Vault as one replica serves it: the custody router in gateway mode.
struct Replica {
    app: Router,
    state: Arc<Custody>,
}

impl Replica {
    async fn send(&self, request: Request<Body>) -> Reply {
        self.send_with_limit(request, 1 << 20).await
    }

    async fn send_with_limit(&self, request: Request<Body>, limit: usize) -> Reply {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, limit).await.unwrap();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }
}

/// The registration a seeded session carries.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Registration {
    Current,
    Other,
    Missing,
}

/// A role a link last observed, or a session holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    Nobody,
    Admin,
    Auditor,
}

/// What a seeded session looks like. `expires` and `lease` are SQL intervals
/// from now; an empty `lease` means no privileged lease.
struct Seed {
    registration: Registration,
    expires: &'static str,
    disabled: bool,
    session_role: Held,
    link_role: Held,
    lease: &'static str,
}

impl Seed {
    fn new() -> Self {
        Self {
            registration: Registration::Current,
            expires: "8 hours",
            disabled: false,
            session_role: Held::Nobody,
            link_role: Held::Nobody,
            lease: "",
        }
    }
}

struct Seeded {
    cookie: String,
    id: Uuid,
}

struct Harness {
    pool: PgPool,
    vault: PgPool,
    idp: Idp,
    mount: TestMount,
    files: OidcFiles,
    kek_id: Uuid,
    kek_path: PathBuf,
    fingerprint: [u8; 32],
    gateway: Arc<TlsInfo>,
    console: Arc<TlsInfo>,
}

impl Harness {
    /// With `activate`, the policy the file describes is the active revision.
    async fn new(pool: PgPool, activate: bool) -> Self {
        Self::new_with(pool, activate, "provider_session").await
    }

    /// As [`new`](Self::new), with the policy's privileged assurance
    /// (`provider_session` or `verified_mfa`).
    async fn new_with(pool: PgPool, activate: bool, privileged: &str) -> Self {
        let mount = TestMount::new();
        let idp = Idp::start().await;
        let policy = mount.0.join("policy.toml");
        fs::write(&policy, idp.policy(privileged)).unwrap();
        let ca = mount.0.join("idp-ca.pem");
        fs::write(&ca, &idp.ca_pem).unwrap();
        let files = OidcFiles {
            policy,
            ca: Some(ca),
        };
        let kek_path = mount.0.join("kek");
        let mut kek = [0_u8; 32];
        rand::fill(&mut kek).unwrap();
        fs::write(&kek_path, kek).unwrap();
        let kek_id = Uuid::now_v7();
        let key = LocalA1Vault::from_mounted_kek(kek_id, &kek_path)
            .unwrap()
            .login_pending_key();
        let client = configured(&files, &Origin::parse(ORIGIN).unwrap(), key, &guard())
            .await
            .unwrap();
        let fingerprint: [u8; 32] = client.registration().try_into().unwrap();
        if activate {
            custody_sso::update_policy(
                &pool,
                &fingerprint,
                ORIGIN,
                ORGANIZATION,
                custody_sso::PolicyUpdate::Prepare(custody_sso::InitialAdmin {
                    issuer: client.issuer(),
                    subject: ADMIN_SUBJECT,
                }),
                &ActorId::new("operator:fixture"),
            )
            .await
            .unwrap();
        }
        Self {
            vault: vault_pool(&pool).await,
            pool,
            idp,
            mount,
            files,
            kek_id,
            kek_path,
            fingerprint,
            gateway: peer("sinete-custody-gateway"),
            console: peer("sinete-custody-console"),
        }
    }

    async fn activate(pool: &PgPool, fingerprint: &[u8; 32], expected: i64) {
        custody_sso::activate(
            pool,
            fingerprint,
            ORIGIN,
            ORGANIZATION,
            expected,
            &ActorId::new("operator:fixture"),
        )
        .await
        .unwrap();
    }

    fn custody(&self, login: Option<Arc<LoginSlot>>, permits: usize) -> Arc<Custody> {
        Arc::new(Custody {
            db: self.vault.clone(),
            vault: Arc::new(LocalA1Vault::from_mounted_kek(self.kek_id, &self.kek_path).unwrap()),
            origin: HeaderValue::from_static(ORIGIN),
            agent_mode: false,
            in_flight: Arc::new(Semaphore::new(2)),
            login,
            registration: Arc::default(),
            login_permits: Arc::new(Semaphore::new(permits)),
            approval_permits: Arc::new(Semaphore::new(5)),
            agent: Some(test_agent()),
        })
    }

    /// A replica with login configured. It builds the OIDC client the way the
    /// setup task does; if the policy is not the active revision the slot
    /// stays empty.
    async fn replica(&self) -> Replica {
        self.replica_with_permits(5).await
    }

    /// As [`replica`](Self::replica), with this many permits for the browser
    /// routes.
    async fn replica_with_permits(&self, permits: usize) -> Replica {
        let slot = Arc::new(LoginSlot::default());
        let state = self.custody(Some(Arc::clone(&slot)), permits);
        let setup = Setup {
            slot: Some(Arc::clone(&slot)),
            files: Some(self.files.clone()),
            origin: ORIGIN.to_owned(),
            pending_key: state.vault.login_pending_key(),
            fetch: guard(),
        };
        if let Ok(login) = login_http::build(&setup, &self.files, &self.vault).await {
            state
                .registration
                .set(login.client.registration().try_into().unwrap())
                .unwrap();
            assert!(slot.set(login).is_ok());
        }
        Replica {
            app: super::http::router(Arc::clone(&state)),
            state,
        }
    }

    /// A replica whose operator configured no policy file.
    fn replica_without_login(&self) -> Replica {
        let state = self.custody(None, 5);
        Replica {
            app: super::http::router(Arc::clone(&state)),
            state,
        }
    }

    async fn post(&self, app: &Replica, path: &str, jar: &Jar) -> Reply {
        let cookie = jar.header(false);
        let mut headers = vec![("origin", ORIGIN), ("sec-fetch-site", "same-origin")];
        if !cookie.is_empty() {
            headers.push(("cookie", cookie.as_str()));
        }
        app.send(call("POST", path, Some(&self.gateway), &headers, ""))
            .await
    }

    /// Starts a sign-in as a browser would and follows it to the provider.
    /// Returns the callback target and the authorization request.
    async fn begin(&self, app: &Replica, jar: &mut Jar, path: &str) -> (String, String) {
        let reply = self.post(app, path, jar).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.title());
        jar.store(&reply.headers);
        let marker = "class=\"primary-action\" href=\"";
        let start = reply.body.find(marker).unwrap() + marker.len();
        let end = reply.body[start..].find('"').unwrap();
        let location = reply.body[start..start + end].replace("&amp;", "&");
        self.idp.authorize(&location).await
    }

    /// The provider's redirect back: a top-level cross-site `GET`.
    async fn callback(&self, app: &Replica, jar: &mut Jar, target: &str) -> Reply {
        let cookie = jar.header(true);
        let reply = app
            .send(call(
                "GET",
                target,
                Some(&self.gateway),
                &[
                    ("cookie", cookie.as_str()),
                    ("sec-fetch-site", "cross-site"),
                ],
                "",
            ))
            .await;
        jar.store(&reply.headers);
        reply
    }

    /// A complete first sign-in of the administrator.
    async fn sign_in(&self, app: &Replica, jar: &mut Jar) -> Reply {
        let (target, _) = self.begin(app, jar, LOGIN).await;
        let reply = self.callback(app, jar, &target).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.title());
        reply
    }

    async fn lookup(&self, app: &Replica, cookie_value: &str, origin: &str) -> Reply {
        let proof = URL_SAFE_NO_PAD.encode(digest(&SHA256, cookie_value.as_bytes()).as_ref());
        let body = json!({"proof": proof, "origin": origin, "kind": "session"}).to_string();
        app.send(call(
            "POST",
            SESSION,
            Some(&self.console),
            &[("content-type", "application/json")],
            &body,
        ))
        .await
    }

    /// A request to the callback route from a browser that holds this binding
    /// cookie and brings a well-formed but unknown `state`.
    fn stray_callback(&self, binding: &str) -> Request<Body> {
        let cookie = format!("{OIDC_COOKIE}={binding}");
        let uri = format!("/auth/oidc/callback?state={}&code=x", "A".repeat(43));
        call(
            "GET",
            &uri,
            Some(&self.gateway),
            &[("cookie", cookie.as_str())],
            "",
        )
    }

    async fn registration(&self) -> Vec<u8> {
        sqlx::query_scalar("SELECT registration FROM custody.sso_policy WHERE singleton")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// A pairing and an agent session of the administrator, on `session`.
    async fn seed_device(&self, session: Uuid) {
        let registration = self.registration().await;
        let random = || digest(&SHA256, random_token().as_bytes()).as_ref().to_vec();
        sqlx::query(
            "INSERT INTO custody.agent_pairings
             (id, device_id, challenge, user_code_hash, expires_at, session_id, issuer, subject,
              registration)
             VALUES ($1, 'device-a', $2, $3, clock_timestamp() + interval '4 minutes', $4, $5, $6, $7)",
        )
        .bind(Uuid::now_v7())
        .bind(random())
        .bind(random())
        .bind(session)
        .bind(self.idp.issuer())
        .bind(ADMIN_SUBJECT)
        .bind(&registration)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.agent_sessions
             (proof_hash, device_id, session_id, issuer, subject, registration, expires_at)
             VALUES ($1, 'device-a', $2, $3, $4, $5, clock_timestamp() + interval '1 hour')",
        )
        .bind(random())
        .bind(session)
        .bind(self.idp.issuer())
        .bind(ADMIN_SUBJECT)
        .bind(&registration)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn seed_organization(&self) -> Uuid {
        let existing: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM custody.console_organizations WHERE origin = $1")
                .bind(ORIGIN)
                .fetch_optional(&self.pool)
                .await
                .unwrap();
        if let Some(id) = existing {
            return id;
        }
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO custody.console_organizations (id, name, origin) VALUES ($1, $2, $3)",
        )
        .bind(id)
        .bind(ORGANIZATION)
        .bind(ORIGIN)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query("UPDATE custody.console_installation SET organization_id = $1 WHERE singleton")
            .bind(id)
            .execute(&self.pool)
            .await
            .unwrap();
        id
    }

    /// Writes an account, its link and a session straight into the tables.
    async fn seed(&self, seed: &Seed) -> Seeded {
        let organization = self.seed_organization().await;
        let user = Uuid::now_v7();
        let subject = format!("seed-{}", user.simple());
        sqlx::query(
            "INSERT INTO custody.console_users
             (id, organization_id, username, display_name, is_admin, disabled_at)
             VALUES ($1, $2, $3, 'Seeded', FALSE, CASE WHEN $4 THEN clock_timestamp() END)",
        )
        .bind(user)
        .bind(organization)
        .bind(format!("oidc-{}", user.simple()))
        .bind(seed.disabled)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO custody.console_oidc_links
             (issuer, subject, user_id, last_oidc_issued_at, last_oidc_admin, last_oidc_auditor,
              last_oidc_admitted)
             VALUES ($1, $2, $3, 100, $4, $5, TRUE)",
        )
        .bind(self.idp.issuer())
        .bind(&subject)
        .bind(user)
        .bind(seed.link_role == Held::Admin)
        .bind(seed.link_role == Held::Auditor)
        .execute(&self.pool)
        .await
        .unwrap();
        let registration = match seed.registration {
            Registration::Current => Some(self.registration().await),
            Registration::Other => {
                // The trigger that fences stale writers would refuse the row.
                sqlx::query(
                    "ALTER TABLE custody.console_sessions DISABLE TRIGGER sso_policy_bind_session",
                )
                .execute(&self.pool)
                .await
                .unwrap();
                Some(digest(&SHA256, random_token().as_bytes()).as_ref().to_vec())
            }
            Registration::Missing => None,
        };
        let token = new_proof().unwrap();
        let cookie = token.expose_secret().to_owned();
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO custody.console_sessions
             (proof_hash, id, user_id, expires_at, oidc_registration, oidc_admin_issued_at,
              oidc_auditor_issued_at, oidc_privileged_until)
             VALUES ($1, $2, $3, clock_timestamp() + $4::text::interval, $5, $6, $7,
                     CASE WHEN $8::text = '' THEN NULL
                          ELSE clock_timestamp() + $8::text::interval END)",
        )
        .bind(digest(&SHA256, cookie.as_bytes()).as_ref())
        .bind(id)
        .bind(user)
        .bind(seed.expires)
        .bind(registration)
        .bind((seed.session_role == Held::Admin).then_some(100_i64))
        .bind((seed.session_role == Held::Auditor).then_some(100_i64))
        .bind(seed.lease)
        .execute(&self.pool)
        .await
        .unwrap();
        Seeded { cookie, id }
    }

    async fn count(&self, table: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn events(&self) -> Vec<DecodedEvent> {
        let payloads: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT payload FROM public.ledger_entries WHERE chain = 'main'")
                .fetch_all(&self.pool)
                .await
                .unwrap();
        payloads
            .iter()
            .map(|payload| decode(payload).unwrap())
            .collect()
    }

    async fn login_events(&self, method: &str) -> usize {
        self.events()
            .await
            .iter()
            .filter(|event| {
                event.kind == Some(EventKind::ConsoleLogin) && event.get("method") == Some(method)
            })
            .count()
    }

    async fn session_row(&self, cookie_value: &str) -> Option<store::Session> {
        let token = SecretString::from(cookie_value.to_owned());
        store::session(&self.vault, ORIGIN, &token, false)
            .await
            .unwrap()
    }
}

// ---------------------------------------------------------------------------
// Sign-in, callback, replay and browser binding.
// ---------------------------------------------------------------------------

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_full_authorization_code_login_creates_a_session_the_stored_hash_finds(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let mut jar = Jar::default();

    let (target, authorization) = harness.begin(&app, &mut jar, LOGIN).await;
    // The binding cookie is Lax so that the provider's redirect carries it.
    assert!(jar.value(OIDC_COOKIE).is_some());
    assert!(jar.site(OIDC_COOKIE) == Some(Site::Lax));
    assert!(target.starts_with("/auth/oidc/callback?code="));
    assert!(authorization.contains("code_challenge_method=S256"));
    // A sign-in that has nothing to confirm asks for no step-up.
    assert!(!authorization.contains("max_age"));

    let reply = harness.callback(&app, &mut jar, &target).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.title());
    assert_eq!(reply.title(), "Acesso confirmado");
    // The binding cookie is spent; the session cookie is Strict.
    assert!(jar.value(OIDC_COOKIE).is_none());
    assert!(jar.site(SESSION_COOKIE) == Some(Site::Strict));
    let cookie = jar.value(SESSION_COOKIE).unwrap();

    // The cookie's hash finds the session the login stored.
    let row = harness.session_row(&cookie).await.unwrap();
    assert_eq!(row.organization_name, ORGANIZATION);
    assert_eq!(row.display_name, "Ana Admin");
    assert!(row.oidc_admin_issued_at.is_some());

    // The console reads it through the internal endpoint.
    let lookup = harness.lookup(&app, &cookie, ORIGIN).await;
    assert_eq!(lookup.status, StatusCode::OK);
    let body = lookup.json();
    assert_eq!(body["status"], "active");
    assert_eq!(body["local"], false);
    assert_eq!(body["may_elevate"], false);
    assert_eq!(body["may_elevate_admin"], false);
    let session = &body["session"];
    assert_eq!(session["is_admin"], true);
    assert_eq!(session["is_auditor"], false);
    assert_eq!(session["display_name"], "Ana Admin");
    assert_eq!(session["organization_name"], ORGANIZATION);
    assert_eq!(session["issuer"], harness.idp.issuer());
    assert_eq!(session["id"], row.id.to_string());
    assert_eq!(session["expires_at"], row.expires_at);
    assert!(session["oidc_privileged_until"].is_i64());
    let registration: Vec<u8> =
        sqlx::query_scalar("SELECT registration FROM custody.sso_policy WHERE singleton")
            .fetch_one(&harness.pool)
            .await
            .unwrap();
    assert_eq!(
        session["oidc_registration"],
        URL_SAFE_NO_PAD.encode(registration)
    );
    let skew = body["server_now"].as_i64().unwrap() - i64::try_from(now()).unwrap();
    assert!(skew.abs() < 5);
    assert_eq!(
        lookup.headers[header::CACHE_CONTROL],
        "no-store",
        "the internal answer must not be cached"
    );

    // One ledger entry for the sign-in, in the transaction that made the session.
    assert_eq!(harness.login_events("oidc").await, 1);
    assert_eq!(harness.count("custody.console_sessions").await, 1);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_replayed_callback_finds_no_pending_login(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let mut jar = Jar::default();
    let (target, _) = harness.begin(&app, &mut jar, LOGIN).await;
    let cookie = jar.header(true);

    let first = harness.callback(&app, &mut jar, &target).await;
    assert_eq!(first.status, StatusCode::OK);

    // The same navigation again, with the binding cookie the first one used.
    let replay = app
        .send(call(
            "GET",
            &target,
            Some(&harness.gateway),
            &[("cookie", cookie.as_str())],
            "",
        ))
        .await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    assert_eq!(replay.title(), "Tentativa de login expirada");
    assert!(!replay.headers.contains_key("x-sinete-auth-result"));
    assert_eq!(harness.count("custody.console_sessions").await, 1);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_callback_from_another_browser_is_refused_and_leaves_the_login_alone(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let mut jar = Jar::default();
    let (target, _) = harness.begin(&app, &mut jar, LOGIN).await;

    // No binding cookie at all.
    let none = app
        .send(call("GET", &target, Some(&harness.gateway), &[], ""))
        .await;
    assert_eq!(none.status, StatusCode::UNAUTHORIZED);
    assert_eq!(none.title(), "Tentativa de login expirada");

    // The binding cookie of another browser.
    let other = new_proof().unwrap();
    let other = format!("{OIDC_COOKIE}={}", other.expose_secret());
    let wrong = app
        .send(call(
            "GET",
            &target,
            Some(&harness.gateway),
            &[("cookie", other.as_str())],
            "",
        ))
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.title(), "Tentativa de login expirada");
    assert_eq!(harness.count("custody.console_sessions").await, 0);
    assert_eq!(harness.count("custody.console_oidc_pending").await, 1);

    // The browser that began the login still completes it.
    let reply = harness.callback(&app, &mut jar, &target).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.title());
    assert_eq!(harness.count("custody.console_sessions").await, 1);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_pending_row_whose_flow_columns_were_rewritten_does_not_open(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let mut admin = Jar::default();
    harness.sign_in(&app, &mut admin).await;
    assert_eq!(harness.count("custody.console_sessions").await, 1);

    // Another browser begins a plain sign-in; its row is rewritten to look
    // like a confirmation of the administrator's session.
    let mut other = Jar::default();
    let (target, _) = harness.begin(&app, &mut other, LOGIN).await;
    let rewritten = sqlx::query(
        "UPDATE custody.console_oidc_pending
         SET reauth_session_id = (SELECT id FROM custody.console_sessions)",
    )
    .execute(&harness.pool)
    .await
    .unwrap();
    assert_eq!(rewritten.rows_affected(), 1);

    let reply = harness.callback(&app, &mut other, &target).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.title(), "Tentativa de login expirada");
    assert_eq!(harness.count("custody.console_sessions").await, 1);
    assert_eq!(harness.login_events("oidc").await, 1);
    assert_eq!(harness.login_events("oidc.reauth").await, 0);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_login_begun_on_one_replica_completes_on_another(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let first = harness.replica().await;
    let second = harness.replica().await;
    let mut jar = Jar::default();

    let (target, _) = harness.begin(&first, &mut jar, LOGIN).await;
    let reply = harness.callback(&second, &mut jar, &target).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.title());
    let cookie = jar.value(SESSION_COOKIE).unwrap();
    // Either replica serves the session it did not create.
    let body = harness.lookup(&first, &cookie, ORIGIN).await.json();
    assert_eq!(body["status"], "active");
}

// ---------------------------------------------------------------------------
// Admission and the ledger.
// ---------------------------------------------------------------------------

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_identity_without_admission_gets_no_session(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    harness
        .idp
        .set_claims(json!({"sub": "stranger", "roles": ["unrelated"]}));
    let app = harness.replica().await;
    let mut jar = Jar::default();
    let (target, _) = harness.begin(&app, &mut jar, LOGIN).await;
    let reply = harness.callback(&app, &mut jar, &target).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.title(), "Acesso ao Sinete recusado");
    // The callback spent the binding cookie even though the sign-in failed.
    assert!(jar.value(OIDC_COOKIE).is_none());
    assert!(jar.value(SESSION_COOKIE).is_none());
    assert_eq!(harness.count("custody.console_sessions").await, 0);
    assert_eq!(harness.count("custody.console_users").await, 0);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_failing_ledger_append_leaves_no_session_and_no_account(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    sqlx::query(
        "ALTER TABLE public.ledger_entries ADD CONSTRAINT fixture_reject_login
         CHECK (kind <> 'sinete.console.login')",
    )
    .execute(&harness.pool)
    .await
    .unwrap();
    let app = harness.replica().await;
    let mut jar = Jar::default();
    let (target, _) = harness.begin(&app, &mut jar, LOGIN).await;
    let reply = harness.callback(&app, &mut jar, &target).await;

    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(jar.value(SESSION_COOKIE).is_none());
    assert_eq!(harness.count("custody.console_sessions").await, 0);
    // The bootstrap of the account and the organization rolled back with it.
    assert_eq!(harness.count("custody.console_users").await, 0);
    assert_eq!(harness.count("custody.console_oidc_links").await, 0);
    assert_eq!(harness.count("custody.console_organizations").await, 0);
    assert_eq!(harness.login_events("oidc").await, 0);
}

// ---------------------------------------------------------------------------
// The guards of the browser routes.
// ---------------------------------------------------------------------------

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn browser_posts_need_the_exact_origin_and_a_same_origin_fetch_site(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let post = |path: &'static str, headers: Vec<(&'static str, &'static str)>| {
        let request = call("POST", path, Some(&harness.gateway), &headers, "");
        let app = &app;
        async move { app.send(request).await.status }
    };
    for (path, allowed) in [
        (LOGIN, StatusCode::OK),
        (LOGOUT, StatusCode::NO_CONTENT),
        // Past the guard a confirmation without a session is unauthorized.
        (REAUTH, StatusCode::UNAUTHORIZED),
    ] {
        for headers in [
            vec![],
            vec![("origin", "https://evil.example.test")],
            vec![("origin", "https://console.example.test/")],
            vec![("origin", ORIGIN), ("origin", ORIGIN)],
            vec![("origin", ORIGIN), ("sec-fetch-site", "cross-site")],
            vec![("origin", ORIGIN), ("sec-fetch-site", "same-site")],
            vec![("origin", ORIGIN), ("sec-fetch-site", "none")],
            vec![
                ("origin", ORIGIN),
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-site", "cross-site"),
            ],
        ] {
            assert_eq!(
                post(path, headers.clone()).await,
                StatusCode::FORBIDDEN,
                "{path} {headers:?}"
            );
        }
        // The browser says same-origin.
        assert_eq!(
            post(
                path,
                vec![("origin", ORIGIN), ("sec-fetch-site", "same-origin")]
            )
            .await,
            allowed,
            "{path}"
        );
        // A request without Sec-Fetch-Site is accepted, as the console accepts
        // it: non-browser clients do not send it. Behind a gateway that strips
        // the header the check is inert, so the gateway test of slice L6 must
        // see the header arrive; this test only fixes the Vault's behaviour.
        assert_eq!(
            post(path, vec![("origin", ORIGIN)]).await,
            allowed,
            "{path}"
        );
    }
    // A declared body over 32 KiB is refused before anything else.
    let large = post(LOGIN, vec![("origin", ORIGIN), ("content-length", "40000")]).await;
    assert_eq!(large, StatusCode::PAYLOAD_TOO_LARGE);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn every_browser_response_carries_the_console_headers(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let jar = Jar::default();
    let started = harness.post(&app, LOGIN, &jar).await;
    let refused = app
        .send(call("POST", LOGIN, Some(&harness.gateway), &[], ""))
        .await;
    for reply in [&started, &refused] {
        let headers = &reply.headers;
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        let policy = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(policy.contains("frame-ancestors 'none'"));
        assert!(policy.contains("form-action 'none'"));
        assert!(headers.contains_key(header::STRICT_TRANSPORT_SECURITY));
        assert!(headers.contains_key("permissions-policy"));
        assert_eq!(headers["cross-origin-resource-policy"], "same-origin");
    }

    // The peer check is outermost, and its refusals carry the headers too, as
    // do a refused method and an error page.
    let wrong_peer = app
        .send(call(
            "POST",
            LOGIN,
            Some(&harness.console),
            &[("origin", ORIGIN)],
            "",
        ))
        .await;
    let no_peer = app.send(call("POST", LOGIN, None, &[], "")).await;
    let method = app
        .send(call("GET", LOGIN, Some(&harness.gateway), &[], ""))
        .await;
    let page = app
        .send(call(
            "GET",
            "/auth/oidc/callback",
            Some(&harness.gateway),
            &[],
            "",
        ))
        .await;
    assert_eq!(wrong_peer.status, StatusCode::FORBIDDEN);
    assert_eq!(no_peer.status, StatusCode::FORBIDDEN);
    assert_eq!(method.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(page.status, StatusCode::UNAUTHORIZED);
    assert!(page.body.contains("<h1>"));
    for reply in [&wrong_peer, &no_peer, &method, &page] {
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(reply.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert!(reply.headers.contains_key(header::CONTENT_SECURITY_POLICY));
    }

    // The internal routes: the answer, a wrong peer and a wrong method.
    let ready = app
        .send(call("GET", READY, Some(&harness.console), &[], ""))
        .await;
    let other_peer = app
        .send(call("GET", READY, Some(&harness.gateway), &[], ""))
        .await;
    let session_method = app
        .send(call("GET", SESSION, Some(&harness.console), &[], ""))
        .await;
    assert_eq!(ready.status, StatusCode::OK);
    assert_eq!(other_peer.status, StatusCode::FORBIDDEN);
    assert_eq!(session_method.status, StatusCode::METHOD_NOT_ALLOWED);
    for reply in [&ready, &other_peer, &session_method] {
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(reply.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_burst_of_sign_in_starts_meets_the_budget(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let jar = Jar::default();
    for _ in 0..120 {
        assert_eq!(harness.post(&app, LOGIN, &jar).await.status, StatusCode::OK);
    }
    let limited = harness.post(&app, LOGIN, &jar).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.headers[header::RETRY_AFTER], "60");
    // Logout is not a sign-in start and keeps working.
    assert_eq!(
        harness.post(&app, LOGOUT, &jar).await.status,
        StatusCode::NO_CONTENT
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_signed_in_browser_cannot_start_another_sign_in(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let mut jar = Jar::default();
    harness.sign_in(&app, &mut jar).await;
    let reply = harness.post(&app, LOGIN, &jar).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    // And a confirmation needs a session.
    let anonymous = harness.post(&app, REAUTH, &Jar::default()).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------
// Confirmation and logout.
// ---------------------------------------------------------------------------

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_confirmation_replaces_the_session_and_moves_nothing_else(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let mut jar = Jar::default();
    harness.sign_in(&app, &mut jar).await;
    let before = jar.value(SESSION_COOKIE).unwrap();
    let previous = harness.session_row(&before).await.unwrap();
    let expires: i64 = previous.expires_at;
    harness.seed_device(previous.id).await;

    let (target, authorization) = harness.begin(&app, &mut jar, REAUTH).await;
    // The provider is asked to authenticate again and to prove it.
    assert!(authorization.contains("max_age=0"));
    assert!(authorization.contains("acr_values="));
    // The session cookie is Strict and absent from the cross-site redirect; the
    // binding cookie is enough, and the session is revalidated from the row.
    assert!(!jar.header(true).contains(SESSION_COOKIE));
    let reply = harness.callback(&app, &mut jar, &target).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.title());
    assert_eq!(reply.title(), "Identidade confirmada");

    let after = jar.value(SESSION_COOKIE).unwrap();
    assert!(after != before);
    assert!(harness.session_row(&before).await.is_none());
    let row = harness.session_row(&after).await.unwrap();
    // A confirmation never extends the session.
    assert_eq!(row.expires_at, expires);
    assert_eq!(harness.count("custody.console_sessions").await, 1);
    // The pairing and the agent session moved to the new session.
    for table in ["custody.agent_pairings", "custody.agent_sessions"] {
        let owners: Vec<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT session_id FROM {table}"
        )))
        .fetch_all(&harness.pool)
        .await
        .unwrap();
        assert_eq!(owners, vec![row.id], "{table}");
    }
    assert_eq!(harness.login_events("oidc.reauth").await, 1);
    let body = harness.lookup(&app, &after, ORIGIN).await.json();
    assert_eq!(body["session"]["is_admin"], true);
    assert_eq!(
        harness.lookup(&app, &before, ORIGIN).await.json()["status"],
        "none"
    );
}

/// The claims of the administrator once the provider has demoted them to
/// auditor, answering a confirmation with an authentication context that no
/// policy accepts.
fn demoted_claims_without_mfa() -> Value {
    json!({
        "sub": ADMIN_SUBJECT,
        "name": "Ana Admin",
        "roles": ["sinete-access", "sinete-auditor"],
        "acr": "urn:fixture:password",
    })
}

/// The cookies a reply sets, by name.
fn cookies_set(reply: &Reply) -> Vec<String> {
    reply
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| {
            let text = value.to_str().unwrap();
            text.split_once('=')
                .map_or(text, |(name, _)| name)
                .to_owned()
        })
        .collect()
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_confirmation_the_provider_answers_with_too_little_assurance_keeps_the_session(
    pool: PgPool,
) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let mut jar = Jar::default();
    harness.sign_in(&app, &mut jar).await;
    let cookie = jar.value(SESSION_COOKIE).unwrap();
    let before = harness.session_row(&cookie).await.unwrap();
    let events = harness.login_events("oidc.reauth").await;

    harness.idp.set_claims(demoted_claims_without_mfa());
    let (target, _) = harness.begin(&app, &mut jar, REAUTH).await;
    let reply = harness.callback(&app, &mut jar, &target).await;

    // The demotion page, not the plain "confirm your identity" refusal.
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.title(), "Seu papel mudou");
    assert!(!reply.headers.contains_key("x-sinete-auth-result"));
    // Only the binding cookie is touched: no session cookie is set.
    assert_eq!(cookies_set(&reply), vec![OIDC_COOKIE.to_owned()]);
    assert_eq!(jar.value(SESSION_COOKIE).as_deref(), Some(cookie.as_str()));

    // The session was neither rotated nor ended, and it still answers, now
    // without the administrator role.
    let after = harness.session_row(&cookie).await.unwrap();
    assert_eq!(after.id, before.id);
    assert_eq!(harness.count("custody.console_sessions").await, 1);
    assert_eq!(harness.login_events("oidc.reauth").await, events);
    let body = harness.lookup(&app, &cookie, ORIGIN).await.json();
    assert_eq!(body["status"], "active");
    assert_eq!(body["session"]["is_admin"], false);
    assert_eq!(body["session"]["is_auditor"], false);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_demotion_that_outlives_the_confirming_session_still_shows_the_demotion_page(
    pool: PgPool,
) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let mut jar = Jar::default();
    harness.sign_in(&app, &mut jar).await;
    let cookie = jar.value(SESSION_COOKIE).unwrap();

    // The provider proves MFA but now says "auditor". Recording that demotion
    // ends the person's sessions, as a concurrent callback replacing the
    // session would, so the rotation that follows finds none.
    sqlx::query(
        "CREATE FUNCTION public.fixture_end_sessions() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             DELETE FROM custody.console_sessions WHERE user_id = NEW.user_id;
             RETURN NEW;
         END $$",
    )
    .execute(&harness.pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER fixture_end_sessions AFTER UPDATE ON custody.console_oidc_links
         FOR EACH ROW EXECUTE FUNCTION public.fixture_end_sessions()",
    )
    .execute(&harness.pool)
    .await
    .unwrap();
    harness.idp.set_claims(json!({
        "sub": ADMIN_SUBJECT,
        "name": "Ana Admin",
        "roles": ["sinete-access", "sinete-auditor"],
    }));
    let (target, _) = harness.begin(&app, &mut jar, REAUTH).await;
    let reply = harness.callback(&app, &mut jar, &target).await;

    // The demotion page, not a 401 for a session that is gone.
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.title(), "Seu papel mudou");
    assert_eq!(cookies_set(&reply), vec![OIDC_COOKIE.to_owned()]);
    // The rotation rolled back: no new session, and the old one is gone.
    assert_eq!(harness.count("custody.console_sessions").await, 0);
    assert!(harness.session_row(&cookie).await.is_none());
    assert_eq!(harness.login_events("oidc.reauth").await, 0);
    // The demotion itself was recorded before the rotation was tried.
    let (admin, auditor): (bool, bool) =
        sqlx::query_as("SELECT last_oidc_admin, last_oidc_auditor FROM custody.console_oidc_links")
            .fetch_one(&harness.pool)
            .await
            .unwrap();
    assert_eq!((admin, auditor), (false, true));
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn logout_ends_the_session_clears_the_cookie_and_writes_the_ledger(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let mut jar = Jar::default();
    harness.sign_in(&app, &mut jar).await;
    let cookie = jar.value(SESSION_COOKIE).unwrap();

    let reply = harness.post(&app, LOGOUT, &jar).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    jar.store(&reply.headers);
    assert!(jar.value(SESSION_COOKIE).is_none());
    assert!(harness.session_row(&cookie).await.is_none());
    assert_eq!(
        harness.lookup(&app, &cookie, ORIGIN).await.json()["status"],
        "none"
    );
    let logouts = harness
        .events()
        .await
        .iter()
        .filter(|event| event.get("action") == Some("console.logout"))
        .count();
    assert_eq!(logouts, 1);

    // A second logout, and one with no cookie, change nothing and still answer.
    let stale = format!("{SESSION_COOKIE}={cookie}");
    let again = app
        .send(call(
            "POST",
            LOGOUT,
            Some(&harness.gateway),
            &[("origin", ORIGIN), ("cookie", stale.as_str())],
            "",
        ))
        .await;
    assert_eq!(again.status, StatusCode::NO_CONTENT);
    assert_eq!(
        harness.post(&app, LOGOUT, &Jar::default()).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness
            .events()
            .await
            .iter()
            .filter(|event| event.get("action") == Some("console.logout"))
            .count(),
        1
    );
}

// ---------------------------------------------------------------------------
// Origin binding of sessions (R4) and the internal contract.
// ---------------------------------------------------------------------------

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_session_presented_for_another_origin_is_refused(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let mut jar = Jar::default();
    harness.sign_in(&app, &mut jar).await;
    let cookie = jar.value(SESSION_COOKIE).unwrap();

    for origin in [
        "https://other.example.test",
        "https://console.example.test:8443",
        "http://console.example.test",
    ] {
        let reply = harness.lookup(&app, &cookie, origin).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.json(), json!({"status": "none"}), "{origin}");
    }
    let token = SecretString::from(cookie.clone());
    assert!(
        store::session(&harness.vault, "https://other.example.test", &token, false)
            .await
            .unwrap()
            .is_none()
    );
    // The answer for an unknown proof looks the same: no reason is given.
    let stranger = new_proof().unwrap();
    let unknown = harness.lookup(&app, stranger.expose_secret(), ORIGIN).await;
    assert_eq!(unknown.json(), json!({"status": "none"}));
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_session_endpoint_rejects_malformed_requests_with_the_contract_body(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let proof = URL_SAFE_NO_PAD.encode(digest(&SHA256, b"anything").as_ref());
    let good = json!({"proof": proof, "origin": ORIGIN, "kind": "admin"}).to_string();
    let send = |content_type: Option<&'static str>, body: String| {
        let mut headers = Vec::new();
        if let Some(content_type) = content_type {
            headers.push(("content-type", content_type));
        }
        let request = call("POST", SESSION, Some(&harness.console), &headers, &body);
        let app = &app;
        async move { app.send(request).await }
    };
    assert_eq!(
        send(Some("application/json"), good.clone()).await.json(),
        json!({"status": "none"})
    );
    for (content_type, body) in [
        (None, good.clone()),
        (Some("text/plain"), good.clone()),
        (Some("application/json"), "{".to_owned()),
        (Some("application/json"), good.replace("admin", "root")),
        (
            Some("application/json"),
            good.replace('}', r#","extra":1}"#),
        ),
        (Some("application/json"), good.replace(&proof, "AAAA")),
    ] {
        let reply = send(content_type, body).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert_eq!(reply.json(), json!({"error": "invalid_request"}));
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
    }
    // Only POST.
    let get = app
        .send(call("GET", SESSION, Some(&harness.console), &[], ""))
        .await;
    assert_eq!(get.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_internal_endpoints_answer_only_the_console_peer(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let proof = URL_SAFE_NO_PAD.encode(digest(&SHA256, b"anything").as_ref());
    let body = json!({"proof": proof, "origin": ORIGIN, "kind": "session"}).to_string();
    let other = peer("unrelated.example.test");
    let ambiguous = {
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec![
            "sinete-custody-console".to_owned(),
            "sinete-custody-gateway".to_owned(),
        ])
        .unwrap()
        .self_signed(&key)
        .unwrap();
        let mut info = TlsInfo::default();
        info.peer_certificates.push(certificate.der().to_vec());
        Arc::new(info)
    };
    let json_type = [("content-type", "application/json")];

    for (peer, status) in [
        (Some(&harness.console), StatusCode::OK),
        (Some(&harness.gateway), StatusCode::FORBIDDEN),
        (Some(&other), StatusCode::FORBIDDEN),
        (Some(&ambiguous), StatusCode::FORBIDDEN),
        (None, StatusCode::FORBIDDEN),
    ] {
        let session = app
            .send(call("POST", SESSION, peer, &json_type, &body))
            .await;
        assert_eq!(session.status, status);
        let ready = app.send(call("GET", READY, peer, &[], "")).await;
        assert_eq!(ready.status, status);
    }

    // And the browser routes answer only the gateway peer.
    let origin = [("origin", ORIGIN)];
    for (peer, status) in [
        (Some(&harness.gateway), StatusCode::OK),
        (Some(&harness.console), StatusCode::FORBIDDEN),
        (Some(&other), StatusCode::FORBIDDEN),
        (None, StatusCode::FORBIDDEN),
    ] {
        let reply = app.send(call("POST", LOGIN, peer, &origin, "")).await;
        assert_eq!(reply.status, status);
        let callback = app
            .send(call("GET", "/auth/oidc/callback?state=x", peer, &[], ""))
            .await;
        assert_eq!(
            callback.status == StatusCode::FORBIDDEN,
            status == StatusCode::FORBIDDEN
        );
    }
    // HEAD is refused on every route, as on the others.
    let head = app
        .send(call("HEAD", READY, Some(&harness.console), &[], ""))
        .await;
    assert_eq!(head.status, StatusCode::METHOD_NOT_ALLOWED);
}

// ---------------------------------------------------------------------------
// When login is absent, inactive or stale.
// ---------------------------------------------------------------------------

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_policy_endpoint_answers_only_the_console_peer(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let other = peer("unrelated.example.test");
    for (peer, status) in [
        (Some(&harness.console), StatusCode::OK),
        (Some(&harness.gateway), StatusCode::FORBIDDEN),
        (Some(&other), StatusCode::FORBIDDEN),
        (None, StatusCode::FORBIDDEN),
    ] {
        let reply = app.send(call("GET", POLICY, peer, &[], "")).await;
        assert_eq!(reply.status, status);
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
    }
    // Only GET: the contract has no other method, and HEAD is refused.
    for method in ["POST", "PUT", "HEAD"] {
        let reply = app
            .send(call(method, POLICY, Some(&harness.console), &[], ""))
            .await;
        assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
    }
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_policy_endpoint_answers_the_facts_of_the_active_policy(pool: PgPool) {
    let harness = Harness::new_with(pool, true, "verified_mfa").await;
    let app = harness.replica().await;
    let reply = app
        .send(call("GET", POLICY, Some(&harness.console), &[], ""))
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers[header::CONTENT_TYPE], "application/json");
    let revision = custody_sso::active_revision(&harness.pool).await.unwrap();
    assert!(revision > 0);
    assert_eq!(
        reply.json(),
        json!({
            "revision": revision,
            "issuer": harness.idp.issuer(),
            "client_id": CLIENT_ID,
            "organization": ORGANIZATION,
            "admission_claim": "roles",
            "admission_values": ["sinete-access"],
            "role_claim": "roles",
            "admin_roles": ["sinete-admin"],
            "auditor_roles": ["sinete-auditor"],
            "login_requires_mfa": false,
            "privileged_requires_mfa": true,
            "accepted_acr": ["urn:fixture:mfa"],
            "max_age_seconds": 300,
        })
    );
    // Nothing of a secret or of the registration travels in it.
    let text = reply.body.to_lowercase();
    for word in ["secret", "registration", "fingerprint", "key"] {
        assert!(!text.contains(word), "{word}");
    }
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_policy_endpoint_is_unavailable_when_login_is_not_ready(pool: PgPool) {
    let unavailable = json!({"error": "unavailable"});
    let get = |harness: &Harness, app: Replica| {
        let console = Arc::clone(&harness.console);
        async move { app.send(call("GET", POLICY, Some(&console), &[], "")).await }
    };

    // The operator configured no policy file.
    let harness = Harness::new(pool.clone(), true).await;
    let reply = get(&harness, harness.replica_without_login()).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.json(), unavailable);

    // The policy file is not the active revision, so the slot stays empty.
    let inactive = Harness::new(pool.clone(), false).await;
    let reply = get(&inactive, inactive.replica().await).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.json(), unavailable);

    // A built process whose revision the operator has since replaced.
    let app = harness.replica().await;
    let before = app
        .send(call("GET", POLICY, Some(&harness.console), &[], ""))
        .await;
    assert_eq!(before.status, StatusCode::OK);
    Harness::activate(&harness.pool, &harness.fingerprint, 1).await;
    let stale = app
        .send(call("GET", POLICY, Some(&harness.console), &[], ""))
        .await;
    assert_eq!(stale.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(stale.json(), unavailable);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn ready_follows_the_policy_file_and_the_active_revision(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let ready = app
        .send(call("GET", READY, Some(&harness.console), &[], ""))
        .await;
    assert_eq!(ready.status, StatusCode::OK);
    assert_eq!(ready.json(), json!({"ready": true}));
    assert_eq!(ready.headers[header::CACHE_CONTROL], "no-store");

    // The operator activates another revision: this process is stale.
    Harness::activate(&harness.pool, &harness.fingerprint, 1).await;
    let stale = app
        .send(call("GET", READY, Some(&harness.console), &[], ""))
        .await;
    assert_eq!(stale.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(stale.json(), json!({"ready": false}));
    // Its pending state and sessions are gone with the revision, and its own
    // lookups say unavailable, never "signed out".
    let lookup = harness.lookup(&app, "0".repeat(64).as_str(), ORIGIN).await;
    assert_eq!(lookup.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(lookup.json(), json!({"error": "unavailable"}));
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_policy_file_that_is_not_the_active_revision_mounts_login_but_serves_nothing(
    pool: PgPool,
) {
    let harness = Harness::new(pool, false).await;
    let app = harness.replica().await;
    let ready = app
        .send(call("GET", READY, Some(&harness.console), &[], ""))
        .await;
    assert_eq!(ready.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(ready.json(), json!({"ready": false}));
    let lookup = harness.lookup(&app, "0".repeat(64).as_str(), ORIGIN).await;
    assert_eq!(lookup.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(lookup.json(), json!({"error": "unavailable"}));
    let login = harness.post(&app, LOGIN, &Jar::default()).await;
    assert_eq!(login.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(harness.count("custody.console_oidc_pending").await, 0);
    // The callback and the confirmation are refused the same way.
    let token = new_proof().unwrap();
    let callback = app
        .send(harness.stray_callback(token.expose_secret()))
        .await;
    assert_eq!(callback.status, StatusCode::SERVICE_UNAVAILABLE);
    let session = format!("{SESSION_COOKIE}={}", token.expose_secret());
    let reauth = app
        .send(call(
            "POST",
            REAUTH,
            Some(&harness.gateway),
            &[("origin", ORIGIN), ("cookie", session.as_str())],
            "",
        ))
        .await;
    assert_eq!(reauth.status, StatusCode::SERVICE_UNAVAILABLE);
    // Logout does not need the client: it answers and clears the cookie.
    let logout = harness.post(&app, LOGOUT, &Jar::default()).await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    assert!(
        logout.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn without_a_policy_file_the_login_routes_do_not_exist(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica_without_login();
    let ready = app
        .send(call("GET", READY, Some(&harness.console), &[], ""))
        .await;
    assert_eq!(ready.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(ready.json(), json!({"ready": false}));
    let lookup = harness.lookup(&app, "0".repeat(64).as_str(), ORIGIN).await;
    assert_eq!(lookup.status, StatusCode::SERVICE_UNAVAILABLE);
    for (method, path) in [
        ("POST", LOGIN),
        ("GET", "/auth/oidc/callback?state=x"),
        ("POST", REAUTH),
        ("POST", LOGOUT),
    ] {
        let reply = app
            .send(call(
                method,
                path,
                Some(&harness.gateway),
                &[("origin", ORIGIN)],
                "",
            ))
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    // The routes that were there before are untouched.
    let live = app
        .send(call("GET", "/livez", Some(&harness.gateway), &[], ""))
        .await;
    assert_eq!(live.status, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// Logout without a client, a stale registration, budgets and permits.
// ---------------------------------------------------------------------------

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn logout_ends_the_session_when_the_client_was_never_built(pool: PgPool) {
    // The policy file is not the active revision, so the slot stays empty.
    let harness = Harness::new(pool, false).await;
    let app = harness.replica().await;
    let seeded = harness
        .seed(&Seed {
            registration: Registration::Missing,
            ..Seed::new()
        })
        .await;
    let cookie = format!("{SESSION_COOKIE}={}", seeded.cookie);
    let logout = app
        .send(call(
            "POST",
            LOGOUT,
            Some(&harness.gateway),
            &[("origin", ORIGIN), ("cookie", cookie.as_str())],
            "",
        ))
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let mut jar = Jar::default();
    jar.cookies.push((
        SESSION_COOKIE.to_owned(),
        seeded.cookie.clone(),
        Site::Strict,
    ));
    jar.store(&logout.headers);
    assert!(jar.value(SESSION_COOKIE).is_none(), "the cookie is cleared");
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM custody.console_sessions WHERE id = $1")
            .bind(seeded.id)
            .fetch_one(&harness.pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);
    // The ledger entry was written in the same transaction.
    let logouts = harness
        .events()
        .await
        .iter()
        .filter(|event| event.get("action") == Some("console.logout"))
        .count();
    assert_eq!(logouts, 1);
    // Login is still unavailable on this Vault.
    assert_eq!(
        harness.post(&app, LOGIN, &Jar::default()).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn after_a_reactivation_a_built_client_refuses_every_browser_route(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    Harness::activate(&harness.pool, &harness.fingerprint, 1).await;

    // An inactive registration is "unavailable", not "unauthorized".
    let login = harness.post(&app, LOGIN, &Jar::default()).await;
    assert_eq!(login.status, StatusCode::SERVICE_UNAVAILABLE);
    let token = new_proof().unwrap();
    let session = format!("{SESSION_COOKIE}={}", token.expose_secret());
    let reauth = app
        .send(call(
            "POST",
            REAUTH,
            Some(&harness.gateway),
            &[("origin", ORIGIN), ("cookie", session.as_str())],
            "",
        ))
        .await;
    assert_eq!(reauth.status, StatusCode::SERVICE_UNAVAILABLE);
    let callback = app
        .send(harness.stray_callback(token.expose_secret()))
        .await;
    assert_eq!(callback.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(harness.count("custody.console_oidc_pending").await, 0);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn callbacks_and_sign_in_starts_have_separate_budgets(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let binding = new_proof().unwrap();
    let binding = binding.expose_secret();

    // A flood of callbacks spends the callback budget and nothing else.
    let callbacks = harness.replica().await;
    for _ in 0..120 {
        let reply = callbacks.send(harness.stray_callback(binding)).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
    let limited = callbacks.send(harness.stray_callback(binding)).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.headers[header::RETRY_AFTER], "60");
    assert_eq!(
        harness
            .post(&callbacks, LOGIN, &Jar::default())
            .await
            .status,
        StatusCode::OK
    );

    // And a flood of sign-in starts leaves the callbacks alone.
    let starts = harness.replica().await;
    for _ in 0..120 {
        let reply = harness.post(&starts, LOGIN, &Jar::default()).await;
        assert_eq!(reply.status, StatusCode::OK);
    }
    assert_eq!(
        harness.post(&starts, LOGIN, &Jar::default()).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    let reply = starts.send(harness.stray_callback(binding)).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn browser_routes_without_a_free_permit_answer_503_and_spare_the_session_endpoint(
    pool: PgPool,
) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica_with_permits(1).await;
    let held = Arc::clone(&app.state.login_permits)
        .try_acquire_owned()
        .unwrap();
    let binding = new_proof().unwrap();
    let jar = Jar::default();
    for reply in [
        harness.post(&app, LOGIN, &jar).await,
        harness.post(&app, REAUTH, &jar).await,
        harness.post(&app, LOGOUT, &jar).await,
        app.send(harness.stray_callback(binding.expose_secret()))
            .await,
    ] {
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reply.headers[header::RETRY_AFTER], "1");
    }
    assert_eq!(harness.count("custody.console_oidc_pending").await, 0);
    // The console's lookups do not wait for those permits.
    let lookup = harness.lookup(&app, binding.expose_secret(), ORIGIN).await;
    assert_eq!(lookup.json(), json!({"status": "none"}));

    drop(held);
    assert_eq!(harness.post(&app, LOGIN, &jar).await.status, StatusCode::OK);
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn a_confirmation_row_pointed_at_another_session_does_not_open(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let mut first = Jar::default();
    let mut second = Jar::default();
    harness.sign_in(&app, &mut first).await;
    harness.sign_in(&app, &mut second).await;
    let other = harness
        .session_row(&second.value(SESSION_COOKIE).unwrap())
        .await
        .unwrap();

    // The first browser begins a confirmation of its own session; the row is
    // then pointed at the second browser's live session of the same account.
    let (target, _) = harness.begin(&app, &mut first, REAUTH).await;
    let rewritten = sqlx::query("UPDATE custody.console_oidc_pending SET reauth_session_id = $1")
        .bind(other.id)
        .execute(&harness.pool)
        .await
        .unwrap();
    assert_eq!(rewritten.rows_affected(), 1);
    let reply = harness.callback(&app, &mut first, &target).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.title(), "Tentativa de login expirada");
    assert_eq!(harness.count("custody.console_sessions").await, 2);
    assert_eq!(harness.login_events("oidc.reauth").await, 0);
}

async fn readyz(harness: &Harness, replica: &Replica) -> StatusCode {
    let request = call("GET", "/readyz", Some(&harness.gateway), &[], "");
    replica.send(request).await.status
}

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn readyz_does_not_depend_on_the_login_slot(pool: PgPool) {
    let harness = Harness::new(pool, false).await;
    let unbuilt = harness.replica().await;
    let absent = harness.replica_without_login();
    // Whatever the database says about certificate operations, an inactive
    // login changes nothing about it.
    assert_eq!(
        readyz(&harness, &unbuilt).await,
        readyz(&harness, &absent).await
    );
}

// ---------------------------------------------------------------------------
// The session endpoint derives its answer from the rows.
// ---------------------------------------------------------------------------

#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn the_session_endpoint_derives_each_case_from_the_rows(pool: PgPool) {
    // Privileged access needs MFA here, so eligibility can be true.
    let harness = Harness::new_with(pool, true, "verified_mfa").await;
    let app = harness.replica().await;
    let none = json!({"status": "none"});
    let lookup = |seeded: Seeded| {
        let harness = &harness;
        let app = &app;
        async move {
            let reply = harness.lookup(app, &seeded.cookie, ORIGIN).await;
            assert_eq!(reply.status, StatusCode::OK);
            reply.json()
        }
    };

    // Each of these is "no session", and the answer does not say why.
    for seed in [
        Seed {
            expires: "-1 minute",
            ..Seed::new()
        },
        Seed {
            disabled: true,
            ..Seed::new()
        },
        Seed {
            registration: Registration::Other,
            ..Seed::new()
        },
        Seed {
            registration: Registration::Missing,
            ..Seed::new()
        },
    ] {
        assert_eq!(lookup(harness.seed(&seed).await).await, none);
    }

    // An administrator within a current lease.
    let admin = lookup(
        harness
            .seed(&Seed {
                session_role: Held::Admin,
                link_role: Held::Admin,
                lease: "5 minutes",
                ..Seed::new()
            })
            .await,
    )
    .await;
    assert_eq!(admin["status"], "active");
    assert_eq!(admin["session"]["is_admin"], true);
    assert_eq!(admin["session"]["is_auditor"], false);
    assert!(admin["session"]["oidc_privileged_until"].is_i64());
    assert_eq!(admin["local"], false);

    // The same session once its lease has ended: no role, no deadline.
    let lapsed = lookup(
        harness
            .seed(&Seed {
                session_role: Held::Admin,
                link_role: Held::Admin,
                lease: "-1 minute",
                ..Seed::new()
            })
            .await,
    )
    .await;
    assert_eq!(lapsed["session"]["is_admin"], false);
    assert_eq!(lapsed["session"]["is_auditor"], false);
    assert!(lapsed["session"]["oidc_privileged_until"].is_null());

    // An auditor within a current lease.
    let auditor = lookup(
        harness
            .seed(&Seed {
                session_role: Held::Auditor,
                link_role: Held::Auditor,
                lease: "5 minutes",
                ..Seed::new()
            })
            .await,
    )
    .await;
    assert_eq!(auditor["session"]["is_auditor"], true);
    assert_eq!(auditor["session"]["is_admin"], false);

    // Without a lease, what the account may be raised to depends on what its
    // link last observed.
    for (link_role, elevate, elevate_admin) in [
        (Held::Admin, true, true),
        (Held::Auditor, true, false),
        (Held::Nobody, false, false),
    ] {
        let body = lookup(
            harness
                .seed(&Seed {
                    link_role,
                    ..Seed::new()
                })
                .await,
        )
        .await;
        assert_eq!(body["session"]["is_admin"], false);
        assert_eq!(body["may_elevate"], elevate);
        assert_eq!(body["may_elevate_admin"], elevate_admin);
    }
}

/// The console's `the_sso_only_table_has_the_expected_outcomes` row
/// "administrator whose link moved on": the session's lease is at one
/// issuance and the link last observed a later one, so the session stays
/// active but holds no role and no deadline.
#[sqlx::test(migrator = "sinete_db::MIGRATOR")]
async fn an_administrator_whose_link_moved_on_stays_signed_in_without_a_role(pool: PgPool) {
    let harness = Harness::new(pool, true).await;
    let app = harness.replica().await;
    let seeded = harness
        .seed(&Seed {
            session_role: Held::Admin,
            link_role: Held::Admin,
            lease: "5 minutes",
            ..Seed::new()
        })
        .await;
    let before = harness.lookup(&app, &seeded.cookie, ORIGIN).await.json();
    assert_eq!(before["session"]["is_admin"], true);

    // The link observes a later issuance than the session's lease holds.
    sqlx::query(
        "UPDATE custody.console_oidc_links AS l SET last_oidc_issued_at = 101
         FROM custody.console_sessions AS s WHERE s.id = $1 AND l.user_id = s.user_id",
    )
    .bind(seeded.id)
    .execute(&harness.pool)
    .await
    .unwrap();
    let after = harness.lookup(&app, &seeded.cookie, ORIGIN).await.json();
    assert_eq!(after["status"], "active");
    assert_eq!(after["session"]["is_admin"], false);
    assert_eq!(after["session"]["is_auditor"], false);
    assert!(after["session"]["oidc_privileged_until"].is_null());
}

mod admin_tests;
mod native;
mod pairing;
mod passkey_tests;
