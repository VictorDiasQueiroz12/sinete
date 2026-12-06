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
    net::{IpAddr, Ipv4Addr},
    sync::Mutex,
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
    http::{HeaderMap, Request, StatusCode, header},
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
use sqlx::PgPool;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tower::ServiceExt as _;
use url::form_urlencoded::{Serializer, parse};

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
const SESSION: &str = "/internal/login/v1/session";
const READY: &str = "/internal/login/v1/ready";
const SESSION_COOKIE: &str = "__Host-sinete-session";
const OIDC_COOKIE: &str = "__Host-sinete-oidc";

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

    fn policy(&self) -> String {
        format!(
            r#"version = 1
[oidc]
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
privileged = "provider_session"
accepted_acr = ["urn:fixture:mfa"]
max_age_seconds = 300
"#,
            self.issuer()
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

/// The Vault as one replica serves it: the custody router in gateway mode.
struct Replica {
    app: Router,
}

impl Replica {
    async fn send(&self, request: Request<Body>) -> Reply {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, 1 << 20).await.unwrap();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }
}

struct Harness {
    pool: PgPool,
    vault: PgPool,
    idp: Idp,
    _mount: TestMount,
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
        let mount = TestMount::new();
        let idp = Idp::start().await;
        let policy = mount.0.join("policy.toml");
        fs::write(&policy, idp.policy()).unwrap();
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
        let client = configured(&files, &Origin::parse(ORIGIN).unwrap(), true, key, &guard())
            .await
            .unwrap()
            .unwrap();
        let fingerprint: [u8; 32] = client.registration().try_into().unwrap();
        if activate {
            Self::activate(&pool, &fingerprint, 0).await;
        }
        Self {
            vault: vault_pool(&pool).await,
            pool,
            idp,
            _mount: mount,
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

    fn custody(&self, login: Option<Arc<LoginSlot>>) -> Arc<Custody> {
        Arc::new(Custody {
            db: self.vault.clone(),
            vault: Arc::new(LocalA1Vault::from_mounted_kek(self.kek_id, &self.kek_path).unwrap()),
            console_origin: HeaderValue::from_static(ORIGIN),
            vault_origin: HeaderValue::from_static(ORIGIN),
            gateway_mode: true,
            agent_mode: false,
            in_flight: Arc::new(Semaphore::new(2)),
            login,
        })
    }

    /// A replica with login configured. It builds the OIDC client the way the
    /// setup task does; if the policy is not the active revision the slot
    /// stays empty.
    async fn replica(&self) -> Replica {
        let slot = Arc::new(LoginSlot::default());
        let state = self.custody(Some(Arc::clone(&slot)));
        let setup = Setup {
            slot: Some(Arc::clone(&slot)),
            files: Some(self.files.clone()),
            origin: ORIGIN.to_owned(),
            pending_key: state.vault.login_pending_key(),
            fetch: guard(),
        };
        if let Ok(login) = login_http::build(&setup, &self.files, &self.vault).await {
            assert!(slot.set(login).is_ok());
        }
        Replica {
            app: super::http::router(state),
        }
    }

    /// A replica whose operator configured no policy file.
    fn replica_without_login(&self) -> Replica {
        Replica {
            app: super::http::router(self.custody(None)),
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
    for (path, allowed) in [(LOGIN, StatusCode::OK), (LOGOUT, StatusCode::NO_CONTENT)] {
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
    let expires: i64 = harness.session_row(&before).await.unwrap().expires_at;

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
    assert_eq!(harness.login_events("oidc.reauth").await, 1);
    let body = harness.lookup(&app, &after, ORIGIN).await.json();
    assert_eq!(body["session"]["is_admin"], true);
    assert_eq!(
        harness.lookup(&app, &before, ORIGIN).await.json()["status"],
        "none"
    );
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
