//! The TLS proxy (proxy mode, ADR 0001).
//!
//! Flow for one browser tunnel:
//!
//! 1. The browser (through the local agent) sends `CONNECT host:port`. Only
//!    configured application hosts are accepted ([`AppRegistry`]); anything
//!    else gets `403` with the [`block`] page.
//! 2. The edge answers `200` and terminates the browser's TLS with a leaf
//!    for `host` minted by the company CA ([`LeafCache`]).
//! 3. For each HTTP request inside the tunnel the edge checks `Host`,
//!    buffers the body (up to a limit), and **awaits the recorder** before
//!    anything goes upstream. A recorder error means `503` and nothing is
//!    forwarded.
//! 4. On the first request the edge connects to the real portal, verifying
//!    its certificate, and, if the portal requests a client certificate,
//!    has the vault sign the handshake ([`crate::signer`]).
//!    If the vault refuses by policy, the browser gets `403` with the
//!    [`block`] page, which says why and that nothing was signed or sent.
//! 5. The response is recorded (credentials hashed) and returned.
//!
//! The edge speaks HTTP/1.1 on both sides for now.

pub mod block;
pub mod upstream;

use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONNECTION, HOST, UPGRADE};
use http::{HeaderMap, HeaderName, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use crate::apps::{AppError, AppRegistry, Application};
use crate::ca::{CaError, DevCa, LeafCache, LeafIssuer};
use crate::config::{ProxyConfig, UpstreamRoots};
use crate::recorder::{
    RequestRecord, RequestRecorder, ResponseRecord, SessionId, record_headers, sha256_hex,
};
use crate::signer::{
    DEFAULT_SIGN_TIMEOUT, RemoteClientCert, RemoteSigner, SignError, SigningContext,
};
use block::{BlockPage, BlockReason};
pub use upstream::{
    DEFAULT_CONNECT_TIMEOUT, RustlsConnector, UpstreamConnector, UpstreamError, UpstreamIo,
};

/// Body type of every response the proxy produces.
pub type ProxyBody = BoxBody<Bytes, hyper::Error>;

/// Time a client has to send the request headers.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Hop-by-hop headers, never forwarded (RFC 9110, section 7.6.1).
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Errors building the proxy.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// The application list is invalid.
    #[error("applications: {0}")]
    Apps(#[from] AppError),
    /// The company CA could not be loaded.
    #[error("company CA: {0}")]
    Ca(#[from] CaError),
    /// The upstream root store could not be loaded.
    #[error("upstream roots: {0}")]
    Roots(String),
    /// The TLS stack rejected the configuration.
    #[error("TLS: {0}")]
    Tls(#[from] rustls::Error),
}

/// Builds a [`Proxy`].
pub struct ProxyBuilder {
    apps: AppRegistry,
    issuer: Arc<dyn LeafIssuer>,
    signer: Arc<dyn RemoteSigner>,
    recorder: Arc<dyn RequestRecorder>,
    roots: Option<Arc<RootCertStore>>,
    leaf_validity: Duration,
    max_request_body: usize,
    sign_timeout: Duration,
    connect_timeout: Duration,
    legacy: Option<Arc<dyn UpstreamConnector>>,
}

impl fmt::Debug for ProxyBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyBuilder")
            .field("apps", &self.apps.len())
            .finish_non_exhaustive()
    }
}

impl ProxyBuilder {
    /// Upstream trust anchors. Default: the compiled-in Mozilla roots.
    #[must_use]
    pub fn upstream_roots(mut self, roots: Arc<RootCertStore>) -> Self {
        self.roots = Some(roots);
        self
    }

    /// Lifetime of minted leaf certificates. Default: one day.
    #[must_use]
    pub fn leaf_validity(mut self, validity: Duration) -> Self {
        self.leaf_validity = validity;
        self
    }

    /// Largest request body buffered before forwarding. Default: 16 MiB.
    #[must_use]
    pub fn max_request_body(mut self, bytes: usize) -> Self {
        self.max_request_body = bytes;
        self
    }

    /// Time the vault has for each signing call.
    #[must_use]
    pub fn sign_timeout(mut self, timeout: Duration) -> Self {
        self.sign_timeout = timeout;
        self
    }

    /// Time to connect and handshake with a portal.
    #[must_use]
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Connector for applications with `legacy_tls = true` (TLS 1.2
    /// renegotiation). See [`upstream`] for the plan.
    #[must_use]
    pub fn legacy_connector(mut self, connector: Arc<dyn UpstreamConnector>) -> Self {
        self.legacy = Some(connector);
        self
    }

    /// Builds the proxy.
    #[must_use]
    pub fn build(self) -> Proxy {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let roots = self.roots.unwrap_or_else(|| Arc::new(webpki_root_store()));
        let connector = Arc::new(RustlsConnector::new(
            Arc::clone(&provider),
            roots,
            self.connect_timeout,
        ));
        Proxy {
            state: Arc::new(State {
                apps: self.apps,
                leaves: LeafCache::new(self.issuer, self.leaf_validity),
                signer: self.signer,
                recorder: self.recorder,
                provider,
                connector,
                legacy: self.legacy,
                max_request_body: self.max_request_body,
                sign_timeout: self.sign_timeout,
            }),
        }
    }
}

/// The Mozilla root program, as compiled into `webpki-roots`.
#[must_use]
pub fn webpki_root_store() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// Loads every certificate of a PEM file into a root store.
///
/// # Errors
///
/// Fails if the file cannot be read, holds an invalid certificate, or holds
/// none.
pub fn pem_root_store(path: &Path) -> Result<RootCertStore, ProxyError> {
    let mut roots = RootCertStore::empty();
    let certs =
        CertificateDer::pem_file_iter(path).map_err(|e| ProxyError::Roots(e.to_string()))?;
    for cert in certs {
        let cert = cert.map_err(|e| ProxyError::Roots(e.to_string()))?;
        roots.add(cert)?;
    }
    if roots.is_empty() {
        return Err(ProxyError::Roots("no certificate in file".into()));
    }
    Ok(roots)
}

struct State {
    apps: AppRegistry,
    leaves: LeafCache,
    signer: Arc<dyn RemoteSigner>,
    recorder: Arc<dyn RequestRecorder>,
    provider: Arc<CryptoProvider>,
    connector: Arc<dyn UpstreamConnector>,
    legacy: Option<Arc<dyn UpstreamConnector>>,
    max_request_body: usize,
    sign_timeout: Duration,
}

/// The TLS proxy. Cheap to clone.
#[derive(Clone)]
pub struct Proxy {
    state: Arc<State>,
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proxy")
            .field("apps", &self.state.apps.len())
            .finish_non_exhaustive()
    }
}

impl Proxy {
    /// Starts building a proxy from its parts.
    #[must_use]
    pub fn builder(
        apps: AppRegistry,
        issuer: Arc<dyn LeafIssuer>,
        signer: Arc<dyn RemoteSigner>,
        recorder: Arc<dyn RequestRecorder>,
    ) -> ProxyBuilder {
        ProxyBuilder {
            apps,
            issuer,
            signer,
            recorder,
            roots: None,
            leaf_validity: Duration::from_secs(crate::config::DEFAULT_LEAF_VALIDITY_SECS),
            max_request_body: crate::config::DEFAULT_MAX_REQUEST_BODY,
            sign_timeout: DEFAULT_SIGN_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            legacy: None,
        }
    }

    /// Starts building a proxy from configuration, with the in-memory
    /// [`DevCa`] loaded from the configured files.
    ///
    /// # Errors
    ///
    /// Fails if the applications, the CA or the roots are invalid.
    pub fn from_config(
        config: &ProxyConfig,
        signer: Arc<dyn RemoteSigner>,
        recorder: Arc<dyn RequestRecorder>,
    ) -> Result<ProxyBuilder, ProxyError> {
        let apps = AppRegistry::new(config.apps.iter().cloned())?;
        let ca = DevCa::from_files(&config.ca.cert, &config.ca.key)?;
        let roots = match &config.upstream_roots {
            UpstreamRoots::Webpki => webpki_root_store(),
            UpstreamRoots::Pem { path } => pem_root_store(path)?,
        };
        Ok(Self::builder(apps, Arc::new(ca), signer, recorder)
            .upstream_roots(Arc::new(roots))
            .leaf_validity(Duration::from_secs(config.ca.leaf_validity_secs))
            .max_request_body(config.max_request_body))
    }

    /// Accepts connections on `listener` until `shutdown` resolves. Open
    /// tunnels keep running until their clients close them.
    ///
    /// # Errors
    ///
    /// Currently never fails; accept errors are logged and retried.
    pub async fn serve(
        self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()>,
    ) -> std::io::Result<()> {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => return Ok(()),
                accepted = listener.accept() => match accepted {
                    Ok((tcp, _)) => {
                        let state = Arc::clone(&self.state);
                        tokio::spawn(serve_client(state, tcp));
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "proxy accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                },
            }
        }
    }
}

/// Serves the plain HTTP/1.1 connection from the browser, which may only
/// carry `CONNECT`.
async fn serve_client(state: Arc<State>, tcp: TcpStream) {
    let service = service_fn(move |req| {
        let state = Arc::clone(&state);
        async move { Ok::<_, Infallible>(handle_connect(state, req)) }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
    if let Err(e) = builder
        .serve_connection(TokioIo::new(tcp), service)
        .with_upgrades()
        .await
    {
        tracing::debug!(error = %e, "proxy client connection ended");
    }
}

fn status(code: StatusCode) -> Response<ProxyBody> {
    let mut res = Response::new(Empty::new().map_err(|never| match never {}).boxed());
    *res.status_mut() = code;
    res
}

/// Reference shown on a block page for a refused `CONNECT` (no session yet).
fn connect_reference() -> String {
    format!("ref {}", uuid::Uuid::now_v7())
}

fn handle_connect(state: Arc<State>, req: Request<Incoming>) -> Response<ProxyBody> {
    if req.method() != Method::CONNECT {
        return status(StatusCode::METHOD_NOT_ALLOWED);
    }
    let Some(authority) = req.uri().authority().cloned() else {
        return status(StatusCode::BAD_REQUEST);
    };
    let Some(port) = authority.port_u16() else {
        return status(StatusCode::BAD_REQUEST);
    };
    let app = match state.apps.resolve(authority.host(), port) {
        Ok(app) => app,
        Err(e) => {
            let reason = if matches!(e, AppError::PortNotAllowed) {
                BlockReason::PortNotAllowed
            } else {
                BlockReason::UnknownHost
            };
            let reference = connect_reference();
            // The host is not logged: it is browsing data, not telemetry.
            tracing::info!(reason = %e, %reference, "CONNECT refused");
            return BlockPage {
                reason,
                site: authority.to_string(),
                certificate: None,
                reference,
            }
            .response(StatusCode::FORBIDDEN);
        }
    };
    if app.legacy_tls && state.legacy.is_none() {
        let reference = connect_reference();
        tracing::warn!(
            app = %app.id,
            %reference,
            "CONNECT refused: legacy TLS connector not installed"
        );
        return BlockPage {
            reason: BlockReason::LegacyNotSupported,
            site: app.host.clone(),
            certificate: Some(app.certificate.as_str().to_owned()),
            reference,
        }
        .response(StatusCode::NOT_IMPLEMENTED);
    }
    let leaf = match state.leaves.get(&app.host) {
        Ok(leaf) => leaf,
        Err(e) => {
            tracing::error!(app = %app.id, error = %e, "cannot mint leaf certificate");
            return status(StatusCode::BAD_GATEWAY);
        }
    };
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                if let Err(e) = tunnel(state, app.clone(), leaf, upgraded).await {
                    tracing::debug!(app = %app.id, error = %e, "tunnel ended");
                }
            }
            Err(e) => tracing::debug!(error = %e, "CONNECT upgrade failed"),
        }
    });
    status(StatusCode::OK)
}

/// Serves the one leaf certificate of a tunnel, and refuses a client hello
/// whose SNI names another host.
struct TunnelCert {
    host: String,
    key: Arc<CertifiedKey>,
}

impl fmt::Debug for TunnelCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelCert")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

impl ResolvesServerCert for TunnelCert {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match client_hello.server_name() {
            Some(name) if !name.trim_end_matches('.').eq_ignore_ascii_case(&self.host) => None,
            _ => Some(Arc::clone(&self.key)),
        }
    }
}

/// One browser tunnel to one application.
struct Session {
    id: SessionId,
    app: Arc<Application>,
    next_sequence: AtomicU64,
    upstream: tokio::sync::Mutex<Option<SendRequest<Full<Bytes>>>>,
}

#[derive(Debug, thiserror::Error)]
enum TunnelError {
    #[error("TLS configuration: {0}")]
    Config(#[from] rustls::Error),
    #[error("browser TLS handshake: {0}")]
    Handshake(std::io::Error),
    #[error("HTTP: {0}")]
    Http(#[from] hyper::Error),
}

async fn tunnel(
    state: Arc<State>,
    app: Arc<Application>,
    leaf: Arc<CertifiedKey>,
    upgraded: hyper::upgrade::Upgraded,
) -> Result<(), TunnelError> {
    let mut config = ServerConfig::builder_with_provider(Arc::clone(&state.provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(TunnelCert {
            host: app.host.clone(),
            key: leaf,
        }));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = TlsAcceptor::from(Arc::new(config))
        .accept(TokioIo::new(upgraded))
        .await
        .map_err(TunnelError::Handshake)?;

    let session = Arc::new(Session {
        id: SessionId::new(),
        app,
        next_sequence: AtomicU64::new(0),
        upstream: tokio::sync::Mutex::new(None),
    });
    let service = service_fn(move |req| {
        let state = Arc::clone(&state);
        let session = Arc::clone(&session);
        async move { Ok::<_, Infallible>(handle_request(&state, &session, req).await) }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
    builder.serve_connection(TokioIo::new(tls), service).await?;
    Ok(())
}

/// True if the request's `Host` names the tunnel's application.
fn host_matches(headers: &HeaderMap, app: &Application) -> bool {
    let Some(host) = headers.get(HOST).and_then(|h| h.to_str().ok()) else {
        return false;
    };
    let Ok(authority) = host.parse::<http::uri::Authority>() else {
        return false;
    };
    authority
        .host()
        .trim_end_matches('.')
        .eq_ignore_ascii_case(&app.host)
        && authority.port_u16().is_none_or(|p| p == app.port)
}

/// Removes hop-by-hop headers, including those named in `Connection`.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(*name);
    }
}

async fn handle_request(
    state: &State,
    session: &Session,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    let app = &session.app;
    if !host_matches(req.headers(), app) {
        return status(StatusCode::MISDIRECTED_REQUEST);
    }
    if req.headers().contains_key(UPGRADE) {
        // WebSocket and h2c upgrades are not proxied (yet).
        return status(StatusCode::NOT_IMPLEMENTED);
    }
    let (mut parts, body) = req.into_parts();
    let body = match Limited::new(body, state.max_request_body).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) if e.downcast_ref::<LengthLimitError>().is_some() => {
            return status(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Err(_) => return status(StatusCode::BAD_REQUEST),
    };
    let target = parts
        .uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    let Ok(uri) = target.parse::<Uri>() else {
        return status(StatusCode::BAD_REQUEST);
    };

    let sequence = session.next_sequence.fetch_add(1, Ordering::Relaxed);
    let record = RequestRecord {
        session: session.id,
        sequence,
        app: app.id.clone(),
        host: app.host.clone(),
        method: parts.method.as_str().to_owned(),
        target,
        headers: record_headers(&parts.headers),
        body_sha256: sha256_hex(&body),
        body_len: body.len() as u64,
    };
    // Fail closed: nothing goes upstream unless the record is durable.
    if let Err(e) = state.recorder.record_request(&record).await {
        tracing::warn!(app = %app.id, error = %e, "request not recorded; not forwarded");
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }

    strip_hop_by_hop(&mut parts.headers);
    let mut upstream_req = Request::new(Full::new(body));
    *upstream_req.method_mut() = parts.method;
    *upstream_req.uri_mut() = uri;
    *upstream_req.version_mut() = Version::HTTP_11;
    *upstream_req.headers_mut() = parts.headers;

    let response = match send_upstream(state, session, upstream_req).await {
        Ok(response) => response,
        Err(UpstreamError::Sign(SignError::Denied(denial))) => {
            let reference = denial
                .event
                .clone()
                .unwrap_or_else(|| format!("sessão {} · seq {sequence}", session.id.as_uuid()));
            tracing::info!(app = %app.id, %reference, "request refused by policy");
            return BlockPage {
                reason: BlockReason::Denied(denial),
                site: app.host.clone(),
                certificate: Some(app.certificate.as_str().to_owned()),
                reference,
            }
            .response(StatusCode::FORBIDDEN);
        }
        Err(UpstreamError::LegacyTlsUnsupported) => {
            return BlockPage {
                reason: BlockReason::LegacyNotSupported,
                site: app.host.clone(),
                certificate: Some(app.certificate.as_str().to_owned()),
                reference: format!("sessão {} · seq {sequence}", session.id.as_uuid()),
            }
            .response(StatusCode::NOT_IMPLEMENTED);
        }
        Err(e) => {
            tracing::warn!(app = %app.id, error = %e, "upstream request failed");
            return status(StatusCode::BAD_GATEWAY);
        }
    };
    let (mut parts, body) = response.into_parts();
    let record = ResponseRecord {
        session: session.id,
        sequence,
        app: app.id.clone(),
        status: parts.status.as_u16(),
        headers: record_headers(&parts.headers),
    };
    if let Err(e) = state.recorder.record_response(&record).await {
        tracing::warn!(app = %app.id, error = %e, "response not recorded; not returned");
        return status(StatusCode::BAD_GATEWAY);
    }
    strip_hop_by_hop(&mut parts.headers);
    Response::from_parts(parts, body.boxed())
}

/// Sends on the session's upstream connection, opening it first if needed.
async fn send_upstream(
    state: &State,
    session: &Session,
    req: Request<Full<Bytes>>,
) -> Result<Response<Incoming>, UpstreamError> {
    let mut guard = session.upstream.lock().await;
    let reusable = match guard.as_mut() {
        Some(sender) => sender.ready().await.is_ok(),
        None => false,
    };
    if !reusable {
        *guard = None;
        *guard = Some(connect_upstream(state, session).await?);
    }
    let Some(sender) = guard.as_mut() else {
        return Err(UpstreamError::Timeout);
    };
    Ok(sender.send_request(req).await?)
}

async fn connect_upstream(
    state: &State,
    session: &Session,
) -> Result<SendRequest<Full<Bytes>>, UpstreamError> {
    let app = &session.app;
    let connector = if app.legacy_tls {
        state
            .legacy
            .as_ref()
            .ok_or(UpstreamError::LegacyTlsUnsupported)?
    } else {
        &state.connector
    };
    let context = SigningContext {
        app: app.id.clone(),
        host: app.host.clone(),
        session: session.id,
    };
    let client_auth = RemoteClientCert::fetch(
        Arc::clone(&state.signer),
        app.certificate.clone(),
        context,
        state.sign_timeout,
    )
    .await?;
    let io = connector.connect(app, Arc::new(client_auth)).await?;
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::debug!(error = %e, "upstream connection ended");
        }
    });
    Ok(sender)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn app() -> Application {
        Application {
            id: crate::apps::AppId::new("br/test"),
            host: "portal.example".into(),
            port: 443,
            connect_to: None,
            certificate: crate::signer::CertificateId::new("c"),
            legacy_tls: false,
        }
    }

    #[test]
    fn host_header_must_name_the_app() {
        let app = app();
        let mut h = HeaderMap::new();
        assert!(!host_matches(&h, &app));
        for (value, ok) in [
            ("portal.example", true),
            ("Portal.Example:443", true),
            ("portal.example:8443", false),
            ("other.example", false),
            ("portal.example.evil", false),
        ] {
            h.insert(HOST, HeaderValue::from_static(value));
            assert_eq!(host_matches(&h, &app), ok, "{value}");
        }
    }

    #[test]
    fn strips_hop_by_hop_headers() {
        let mut h = HeaderMap::new();
        h.insert(CONNECTION, HeaderValue::from_static("keep-alive, x-secret"));
        h.insert("x-secret", HeaderValue::from_static("1"));
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert("proxy-authorization", HeaderValue::from_static("Basic x"));
        h.insert("accept", HeaderValue::from_static("*/*"));
        strip_hop_by_hop(&mut h);
        assert_eq!(h.len(), 1);
        assert!(h.contains_key("accept"));
    }

    #[test]
    fn webpki_roots_are_not_empty() {
        assert!(!webpki_root_store().is_empty());
    }
}
