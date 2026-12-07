//! A fake portal: terminates TLS for the portal host with a certificate
//! from the portal CA and answers HTTP/1.1 with a small page.

use std::convert::Infallible;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsAcceptor;

use crate::pki::Pki;
use crate::random;

/// What the portal saw in one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalRequest {
    /// The method.
    pub method: String,
    /// The path and query.
    pub path: String,
    /// The `Host` header.
    pub host: String,
}

struct State {
    acceptor: TlsAcceptor,
    body: String,
    status: AtomicU16,
    connections: AtomicUsize,
    requests: Mutex<Vec<PortalRequest>>,
}

/// The fake portal. Clones share one portal.
#[derive(Clone)]
pub struct FakePortal {
    state: Arc<State>,
}

impl FakePortal {
    /// A portal whose page is a random string, so that a test proves it
    /// read this page and not a canned one.
    pub fn new(pki: &Pki) -> Self {
        let body = random::hex(12);
        Self {
            state: Arc::new(State {
                acceptor: TlsAcceptor::from(Arc::new(pki.portal_server_config())),
                body: format!("portal page {body}"),
                status: AtomicU16::new(200),
                connections: AtomicUsize::new(0),
                requests: Mutex::new(Vec::new()),
            }),
        }
    }

    /// The body of the page.
    pub fn body(&self) -> &str {
        &self.state.body
    }

    /// Makes the portal answer with `status` from now on.
    pub fn set_status(&self, status: u16) {
        self.state.status.store(status, Ordering::SeqCst);
    }

    /// How many connections reached the portal, handshake or not. A
    /// refused tunnel leaves this at zero.
    pub fn connections(&self) -> usize {
        self.state.connections.load(Ordering::SeqCst)
    }

    /// The requests it answered.
    pub fn requests(&self) -> Vec<PortalRequest> {
        self.lock().clone()
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "poisoned-mutex read kept as is; the behaviour change is a separate pull request"
    )]
    fn lock(&self) -> MutexGuard<'_, Vec<PortalRequest>> {
        self.state
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Serves one connection arriving through a tunnel: the TLS handshake
    /// for the portal host, then HTTP requests until the peer closes.
    pub async fn serve(&self, stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) {
        self.state.connections.fetch_add(1, Ordering::SeqCst);
        let Ok(tls) = self.state.acceptor.accept(stream).await else {
            return;
        };
        let portal = self.clone();
        let service = service::service_fn(move |request| {
            let portal = portal.clone();
            async move { Ok::<_, Infallible>(portal.answer(&request)) }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(tls), service)
            .await;
    }

    fn answer(&self, request: &Request<Incoming>) -> Response<Full<Bytes>> {
        let host = request
            .headers()
            .get(hyper::header::HOST)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        self.lock().push(PortalRequest {
            method: request.method().to_string(),
            path: request
                .uri()
                .path_and_query()
                .map(ToString::to_string)
                .unwrap_or_default(),
            host,
        });
        let mut response = Response::new(Full::new(Bytes::from(self.state.body.clone())));
        *response.status_mut() =
            StatusCode::from_u16(self.state.status.load(Ordering::SeqCst)).unwrap();
        response
    }
}
