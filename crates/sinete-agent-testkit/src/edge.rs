//! A fake Edge that does what the real one does at the door.
//!
//! It requires a client certificate chained to the test device CA, with a
//! `urn:sinete:device:<id>` URI SAN; requires the agent's ALPN; parses
//! `CONNECT host:port` with `Proxy-Authorization: Bearer <token>`; accepts
//! only a token the fake Console issued and that has not expired; and then
//! answers 200 and hands the tunnel to the fake portal. It answers the way
//! the real Edge does when the token is missing (407), unknown or expired
//! (403 with `x-sinete-auth-result: session-invalid`), or the destination
//! is not the portal (403). A test can also script refusals the agent maps
//! ([`Refusal`]).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rustls::crypto;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use x509_cert::Certificate;
use x509_cert::der::Decode;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

use crate::pki::{PORTAL_HOST, Pki};
use crate::portal::FakePortal;
use crate::tokens::Tokens;

/// Longest the Edge waits for a client to send its request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_HEAD: usize = 8192;

/// A refusal of a `CONNECT` the Edge can be told to give, in the shapes
/// the agent maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A plain refusal with this status and no marker.
    Status(u16),
    /// 403 with `x-sinete-auth-result: assurance-required`.
    AssuranceRequired,
    /// 403 with `x-sinete-auth-result: session-invalid`.
    SessionInvalid,
    /// 403 with `x-sinete-auth-result: device-not-released`.
    DeviceNotReleased,
}

/// What became of one `CONNECT` that reached the Edge's request parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Answered 200 and tunnelled to the portal.
    Tunnelled,
    /// Refused as scripted.
    Scripted(Refusal),
    /// No bearer token: 407.
    NoToken,
    /// A token the Console never issued, or that expired: session-invalid.
    BadToken,
    /// The certificate has no valid device id SAN: 403.
    NoDeviceId,
    /// The destination is not the portal: 403.
    WrongTarget,
    /// Not a `CONNECT`, or unreadable: 400.
    Malformed,
}

/// One `CONNECT` the Edge saw. Never holds the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// The device id from the client certificate's SAN, if it had one.
    pub device_id: Option<String>,
    /// The `CONNECT` destination, `host:port`.
    pub target: String,
    /// What the Edge did.
    pub outcome: Outcome,
}

struct State {
    acceptor: TlsAcceptor,
    tokens: Tokens,
    portal: FakePortal,
    script: Mutex<VecDeque<Refusal>>,
    seen: Mutex<Vec<Seen>>,
    handshakes: AtomicUsize,
    failed_handshakes: AtomicUsize,
}

/// The running Edge. Stops when dropped.
pub struct Edge {
    address: String,
    state: Arc<State>,
    task: JoinHandle<()>,
}

impl Drop for Edge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Edge {
    /// Starts the Edge on a free loopback port, offering only `alpn` (or no
    /// protocol if it is empty).
    pub async fn start(pki: &Pki, tokens: &Tokens, portal: &FakePortal, alpn: &[u8]) -> Self {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(pki.device_ca_pem().as_bytes()).unwrap())
            .unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(
                    vec![pki.server().cert_der.clone()],
                    pki.server().key_der.clone_key(),
                )
                .unwrap();
        // An empty `alpn` makes an Edge that negotiates no protocol at all.
        config.alpn_protocols = if alpn.is_empty() {
            Vec::new()
        } else {
            vec![alpn.to_vec()]
        };
        let state = Arc::new(State {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            tokens: tokens.clone(),
            portal: portal.clone(),
            script: Mutex::new(VecDeque::new()),
            seen: Mutex::new(Vec::new()),
            handshakes: AtomicUsize::new(0),
            failed_handshakes: AtomicUsize::new(0),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let served = Arc::clone(&state);
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(connection(tcp, Arc::clone(&served)));
            }
        });
        Self {
            address,
            state,
            task,
        }
    }

    /// The Edge's `host:port` for the agent's `edge_address`.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Makes the next `CONNECT`s that pass every check get these refusals,
    /// one each in order; after that the Edge tunnels again.
    pub fn script(&self, refusals: impl IntoIterator<Item = Refusal>) {
        self.state.script().extend(refusals);
    }

    /// The `CONNECT`s seen so far.
    pub fn seen(&self) -> Vec<Seen> {
        self.state.seen().clone()
    }

    /// How many TLS handshakes completed, which needs a client certificate
    /// that verified and the Edge's ALPN.
    pub fn handshakes(&self) -> usize {
        self.state.handshakes.load(Ordering::SeqCst)
    }

    /// How many TLS handshakes the Edge refused (no client certificate,
    /// one from another CA, no common ALPN).
    pub fn failed_handshakes(&self) -> usize {
        self.state.failed_handshakes.load(Ordering::SeqCst)
    }
}

impl State {
    #[expect(
        clippy::disallowed_methods,
        reason = "poisoned-mutex read kept as is; the behaviour change is a separate pull request"
    )]
    fn script(&self) -> MutexGuard<'_, VecDeque<Refusal>> {
        self.script.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "poisoned-mutex read kept as is; the behaviour change is a separate pull request"
    )]
    fn seen(&self) -> MutexGuard<'_, Vec<Seen>> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

async fn connection(tcp: TcpStream, state: Arc<State>) {
    let Ok(mut tls) = state.acceptor.accept(tcp).await else {
        state.failed_handshakes.fetch_add(1, Ordering::SeqCst);
        return;
    };
    state.handshakes.fetch_add(1, Ordering::SeqCst);
    let device_id = device_id(&tls);
    let Ok(Ok(head)) = time::timeout(HEAD_TIMEOUT, read_head(&mut tls)).await else {
        return;
    };
    let (target, bearer) = parse(&head);
    let record = |outcome: Outcome| {
        state.seen().push(Seen {
            device_id: device_id.clone(),
            target: target.clone().unwrap_or_default(),
            outcome,
        });
    };
    let Some(target) = target.clone() else {
        record(Outcome::Malformed);
        refuse(&mut tls, "400 Bad Request", None).await;
        return;
    };
    if device_id.is_none() {
        record(Outcome::NoDeviceId);
        refuse(&mut tls, "403 Forbidden", None).await;
        return;
    }
    let Some(token) = bearer else {
        record(Outcome::NoToken);
        refuse(&mut tls, "407 Proxy Authentication Required", None).await;
        return;
    };
    if !state.tokens.is_valid(&token) {
        record(Outcome::BadToken);
        refuse(&mut tls, "403 Forbidden", Some("session-invalid")).await;
        return;
    }
    if target != format!("{PORTAL_HOST}:443") {
        record(Outcome::WrongTarget);
        refuse(&mut tls, "403 Forbidden", None).await;
        return;
    }
    let scripted = state.script().pop_front();
    if let Some(refusal) = scripted {
        record(Outcome::Scripted(refusal));
        match refusal {
            Refusal::Status(status) => {
                refuse(&mut tls, &format!("{status} Refused"), None).await;
            }
            Refusal::AssuranceRequired => {
                refuse(&mut tls, "403 Forbidden", Some("assurance-required")).await;
            }
            Refusal::SessionInvalid => {
                refuse(&mut tls, "403 Forbidden", Some("session-invalid")).await;
            }
            Refusal::DeviceNotReleased => {
                refuse(&mut tls, "403 Forbidden", Some("device-not-released")).await;
            }
        }
        return;
    }
    record(Outcome::Tunnelled);
    if tls
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
        || tls.flush().await.is_err()
    {
        return;
    }
    state.portal.serve(tls).await;
}

/// The device id in the verified client certificate's SAN.
fn device_id(tls: &TlsStream<TcpStream>) -> Option<String> {
    let leaf = tls.get_ref().1.peer_certificates()?.first()?;
    let certificate = Certificate::from_der(leaf.as_ref()).ok()?;
    let (_, names) = certificate
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .ok()??;
    names.0.iter().find_map(|name| match name {
        GeneralName::UniformResourceIdentifier(uri) => uri
            .as_str()
            .strip_prefix("urn:sinete:device:")
            .map(ToOwned::to_owned),
        _ => None,
    })
}

async fn read_head(stream: &mut (impl AsyncReadExt + Unpin)) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEAD {
            return Err(std::io::Error::other("request head too long"));
        }
        head.push(stream.read_u8().await?);
    }
    Ok(head)
}

/// The `CONNECT` destination and the bearer token of a request head.
fn parse(head: &[u8]) -> (Option<String>, Option<String>) {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let target = match (first.next(), first.next()) {
        (Some("CONNECT"), Some(target)) => Some(target.to_owned()),
        _ => None,
    };
    let bearer = lines.find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("proxy-authorization")
            .then(|| value.trim().strip_prefix("Bearer ").map(ToOwned::to_owned))
            .flatten()
    });
    (target, bearer)
}

async fn refuse(stream: &mut (impl AsyncWriteExt + Unpin), status: &str, marker: Option<&str>) {
    let marker = marker.map_or_else(String::new, |value| {
        format!("X-Sinete-Auth-Result: {value}\r\n")
    });
    let response = format!("HTTP/1.1 {status}\r\n{marker}Content-Length: 0\r\n\r\n");
    // The agent may already have dropped a refused tunnel.
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}
