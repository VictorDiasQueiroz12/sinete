//! A Sinete Console on loopback that answers the two pairing endpoints.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{self, SHA256};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::pki::Pki;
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
}

struct Pair {
    challenge: String,
    token: Option<String>,
}

#[derive(Default)]
struct State {
    starts: Vec<serde_json::Value>,
    verifiers: Vec<String>,
    pairs: HashMap<String, Pair>,
}

struct Shared {
    origin: String,
    spec: ConsoleSpec,
    tokens: Tokens,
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
            state: Mutex::new(State::default()),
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
    response
}

async fn answer(
    request: Request<Incoming>,
    shared: Arc<Shared>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = request.uri().path().to_owned();
    let body = request.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    Ok(match path.as_str() {
        "/agent/pair/start" => start(&shared, body),
        "/agent/pair/token" => redeem(&shared, &body),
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
    let mut state = shared.lock();
    state.starts.push(body);
    state.pairs.insert(
        pair_id.clone(),
        Pair {
            challenge,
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
/// at the start.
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
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    reply(
        StatusCode::OK,
        &serde_json::json!({
            "token": token,
            "expires_at": now + shared.spec.ttl.as_secs(),
        }),
    )
}
