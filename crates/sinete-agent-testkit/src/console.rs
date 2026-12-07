//! A Sinete on loopback that answers what the agent asks of it: the
//! discovery document, the two pairing endpoints (key-based, with the
//! certificate returned at redeem) and the portal list.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{self, SHA256};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::pki::{DEVICE_ID, DeviceIssuer, PORTAL_HOST, Pki};
use crate::random;
use crate::tokens::Tokens;

/// Pairing code the Console issues (valid for the agent's code check).
pub const USER_CODE: &str = "ABCDE-FGH23";

/// How the Console behaves.
pub struct ConsoleSpec {
    /// Prefix of the tokens it issues (the agent's own constant).
    pub token_prefix: String,
    /// Lifetime it reports for a token, in whole seconds.
    pub ttl: Duration,
    /// Whether the Edge learns the tokens it issues. When false they are
    /// wrong tokens as far as the Edge can tell.
    pub register_tokens: bool,
    /// The Edge's `host:port`, which the discovery document names.
    pub edge_address: String,
    /// The PEM the discovery document names as the Edge's CA.
    pub edge_ca_pem: String,
    /// The PEM the discovery document names as the portal CA.
    pub portal_ca_pem: String,
    /// Signs the device certificate returned at redeem.
    pub issuer: DeviceIssuer,
}

/// What `GET /.well-known/sinete` does.
#[derive(Debug, Clone)]
pub enum Discovery {
    /// Serves the proper document.
    Normal,
    /// Serves this JSON as the document.
    Document(serde_json::Value),
    /// Answers 302 to this location.
    Redirect(String),
    /// Answers this status with an empty JSON object.
    Status(u16),
}

/// One portal in the list `POST /agent/portals` returns.
#[derive(Debug, Clone)]
pub struct PortalEntry {
    /// The application's id.
    pub id: String,
    /// The name shown to the person.
    pub name: String,
    /// The portal's address.
    pub url: String,
    /// The `host:443` authorities the browser may tunnel to for this portal.
    pub authorities: Vec<String>,
}

impl PortalEntry {
    /// The fake portal's entry, under `id` and `name`.
    pub fn fake(id: &str, name: &str) -> Self {
        Self {
            id: id.to_owned(),
            name: name.to_owned(),
            url: format!("https://{PORTAL_HOST}/"),
            authorities: vec![format!("{PORTAL_HOST}:443")],
        }
    }
}

struct Pair {
    challenge: String,
    public_key: Vec<u8>,
    token: Option<String>,
}

struct State {
    starts: Vec<serde_json::Value>,
    verifiers: Vec<String>,
    pairs: HashMap<String, Pair>,
    certificates: Vec<String>,
    discovery: Discovery,
    released: bool,
    portals: Vec<PortalEntry>,
    portals_refused: bool,
}

struct Shared {
    origin: String,
    spec: ConsoleSpec,
    tokens: Tokens,
    discovery_requests: AtomicUsize,
    portals_requests: AtomicUsize,
    state: Mutex<State>,
}

/// The running Console. Stops when dropped.
pub struct Console {
    origin: String,
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Drop for Console {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Console {
    /// Starts the Console on a free loopback port.
    pub async fn start(pki: &Pki, tokens: &Tokens, spec: ConsoleSpec) -> Self {
        let acceptor = TlsAcceptor::from(Arc::new(pki.server_config(pki.server(), &[])));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let shared = Arc::new(Shared {
            origin: origin.clone(),
            spec,
            tokens: tokens.clone(),
            discovery_requests: AtomicUsize::new(0),
            portals_requests: AtomicUsize::new(0),
            state: Mutex::new(State {
                starts: Vec::new(),
                verifiers: Vec::new(),
                pairs: HashMap::new(),
                certificates: Vec::new(),
                discovery: Discovery::Normal,
                released: true,
                portals: vec![PortalEntry::fake("portal-1", "Portal")],
                portals_refused: false,
            }),
        });
        let served = Arc::clone(&shared);
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let shared = Arc::clone(&served);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let service =
                        service::service_fn(move |request| answer(request, Arc::clone(&shared)));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        Self {
            origin,
            shared,
            task,
        }
    }

    /// The Console's origin, `https://127.0.0.1:<port>`.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// What a person types: `127.0.0.1:<port>`.
    pub fn address(&self) -> &str {
        self.origin.strip_prefix("https://").unwrap()
    }

    /// The proper discovery document.
    pub fn document(&self) -> serde_json::Value {
        document(&self.shared)
    }

    /// Changes what the discovery path does.
    pub fn set_discovery(&self, discovery: Discovery) {
        self.shared.lock().discovery = discovery;
    }

    /// How many discovery requests arrived.
    pub fn discovery_requests(&self) -> usize {
        self.shared.discovery_requests.load(Ordering::SeqCst)
    }

    /// Whether an administrator has released the device (the portal list
    /// says so). Released by default.
    pub fn set_released(&self, released: bool) {
        self.shared.lock().released = released;
    }

    /// The portals the list returns for a released device. One by default.
    pub fn set_portals(&self, portals: Vec<PortalEntry>) {
        self.shared.lock().portals = portals;
    }

    /// Makes the portal list answer 403, as for a session it does not know.
    pub fn set_portals_refused(&self, refused: bool) {
        self.shared.lock().portals_refused = refused;
    }

    /// How many portal list requests arrived.
    pub fn portals_requests(&self) -> usize {
        self.shared.portals_requests.load(Ordering::SeqCst)
    }

    /// The device certificates (PEM) issued at redeem.
    pub fn certificates(&self) -> Vec<String> {
        self.shared.lock().certificates.clone()
    }

    /// The bodies of the `/agent/pair/start` requests received.
    pub fn starts(&self) -> Vec<serde_json::Value> {
        self.shared.lock().starts.clone()
    }

    /// The PKCE verifiers the agent presented, for "never leaked" checks.
    pub fn verifiers(&self) -> Vec<String> {
        self.shared.lock().verifiers.clone()
    }
}

impl Shared {
    fn pem_of_server_ca(&self) -> &str {
        &self.spec.edge_ca_pem
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "poisoned-mutex read kept as is; the behaviour change is a separate pull request"
    )]
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn reply(status: StatusCode, body: &serde_json::Value) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body.to_string())));
    *response.status_mut() = status;
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    response
}

fn document(shared: &Shared) -> serde_json::Value {
    serde_json::json!({
        "edge_address": shared.spec.edge_address,
        "edge_ca": shared.pem_of_server_ca(),
        "portal_ca": shared.spec.portal_ca_pem,
        "portal_url": format!("https://{PORTAL_HOST}/"),
        "pairing_start": "/agent/pair/start",
        "pairing_token": "/agent/pair/token",
    })
}

fn discovery(shared: &Shared) -> Response<Full<Bytes>> {
    shared.discovery_requests.fetch_add(1, Ordering::SeqCst);
    let mode = shared.lock().discovery.clone();
    match mode {
        Discovery::Normal => reply(StatusCode::OK, &document(shared)),
        Discovery::Document(value) => reply(StatusCode::OK, &value),
        Discovery::Status(status) => reply(
            StatusCode::from_u16(status).unwrap(),
            &serde_json::json!({}),
        ),
        Discovery::Redirect(location) => {
            let mut response = reply(StatusCode::FOUND, &serde_json::json!({}));
            response.headers_mut().insert(
                hyper::header::LOCATION,
                hyper::header::HeaderValue::from_str(&location).unwrap(),
            );
            response
        }
    }
}

fn portals(shared: &Shared, body: &serde_json::Value) -> Response<Full<Bytes>> {
    shared.portals_requests.fetch_add(1, Ordering::SeqCst);
    let token = body["token"].as_str().unwrap_or_default();
    if shared.lock().portals_refused
        || body["device_id"] != DEVICE_ID
        || !shared.tokens.issued().iter().any(|t| t == token)
    {
        return reply(StatusCode::FORBIDDEN, &serde_json::json!({}));
    }
    let state = shared.lock();
    let portals = if state.released {
        state
            .portals
            .iter()
            .map(|portal| {
                serde_json::json!({
                    "id": portal.id,
                    "name": portal.name,
                    "url": portal.url,
                    "authorities": portal.authorities,
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    reply(
        StatusCode::OK,
        &serde_json::json!({"released": state.released, "portals": portals}),
    )
}

async fn answer(
    request: Request<Incoming>,
    shared: Arc<Shared>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = request.uri().path().to_owned();
    let get = request.method() == hyper::Method::GET;
    let body = request.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    Ok(match (get, path.as_str()) {
        (true, "/.well-known/sinete") => discovery(&shared),
        (false, "/agent/pair/start") => start(&shared, body),
        (false, "/agent/pair/token") => redeem(&shared, &body),
        (false, "/agent/portals") => portals(&shared, &body),
        _ => reply(StatusCode::NOT_FOUND, &serde_json::json!({})),
    })
}

fn start(shared: &Shared, body: serde_json::Value) -> Response<Full<Bytes>> {
    let id = random::hex(16);
    let pair_id = format!(
        "{}-{}-7{}-8{}-{}",
        &id[..8],
        &id[8..12],
        &id[13..16],
        &id[17..20],
        &id[20..32]
    );
    let challenge = body["challenge"].as_str().unwrap_or_default().to_owned();
    let Ok(public_key) = STANDARD.decode(body["public_key"].as_str().unwrap_or_default()) else {
        return reply(StatusCode::BAD_REQUEST, &serde_json::json!({}));
    };
    let mut state = shared.lock();
    state.starts.push(body);
    state.pairs.insert(
        pair_id.clone(),
        Pair {
            challenge,
            public_key,
            token: None,
        },
    );
    reply(
        StatusCode::OK,
        &serde_json::json!({
            "pair_id": pair_id,
            "user_code": USER_CODE,
            "verification_uri": format!("{}/devices", shared.origin),
        }),
    )
}

/// Approves at the first poll, if the verifier matches the challenge sent
/// at the start, and returns the token with a device certificate for the
/// public key sent at the start.
fn redeem(shared: &Shared, body: &serde_json::Value) -> Response<Full<Bytes>> {
    let pair_id = body["pair_id"].as_str().unwrap_or_default();
    let verifier = body["verifier"].as_str().unwrap_or_default();
    let mut state = shared.lock();
    state.verifiers.push(verifier.to_owned());
    let Some(pair) = state.pairs.get_mut(pair_id) else {
        return reply(StatusCode::NOT_FOUND, &serde_json::json!({}));
    };
    if URL_SAFE_NO_PAD.encode(digest::digest(&SHA256, verifier.as_bytes())) != pair.challenge {
        return reply(StatusCode::BAD_REQUEST, &serde_json::json!({}));
    }
    let token = pair
        .token
        .get_or_insert_with(|| {
            shared
                .tokens
                .issue(&shared.spec.token_prefix, shared.spec.register_tokens)
        })
        .clone();
    let certificate = shared.spec.issuer.issue(&pair.public_key);
    state.certificates.push(certificate.clone());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    reply(
        StatusCode::OK,
        &serde_json::json!({
            "token": token,
            "expires_at": now + shared.spec.ttl.as_secs(),
            "device_certificate": certificate,
        }),
    )
}
