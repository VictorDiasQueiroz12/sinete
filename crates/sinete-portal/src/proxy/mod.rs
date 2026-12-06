//! The TLS proxy (proxy mode, ADR 0001).
//!
//! Flow for one browser tunnel:
//!
//! 1. The PC agent connects to the proxy listener over TLS with its device
//!    certificate ([`ClientAuth`]); the device id comes from the
//!    certificate. Without a valid device certificate every `CONNECT` gets
//!    `403` with the [`block`] page.
//! 2. The browser (through the agent) sends `CONNECT host:port` with
//!    `Proxy-Authorization: Bearer <session token>`. No token: `407`; a
//!    token the [`SessionVerifier`] refuses: `403`; verifier down: `503`.
//!    Only configured application hosts are accepted ([`AppRegistry`]),
//!    plus observed domains in observation mode ([`sinete_packs::apps`]); anything
//!    else gets `403` with the block page.
//! 3. The edge answers `200`, terminates the browser's TLS with a leaf for
//!    `host` minted by the company CA ([`LeafCache`]), and opens the
//!    session's recording ([`RequestRecorder::open_session`]); if that
//!    fails, every request in the tunnel gets `503`.
//! 4. For each HTTP request the edge checks `Host`, resolves the client
//!    certificate (the vault's `ListAllowedCertificates`; with several, the
//!    [`chooser`] page), buffers the body (up to a limit), and **awaits the
//!    recorder** before anything goes upstream. A recorder error means
//!    `503` and nothing is forwarded.
//! 5. On the first forwarded request the edge connects to the real portal,
//!    verifying its certificate, and, if the portal requests a client
//!    certificate, has the vault sign the handshake ([`crate::signer`]).
//!    If the vault refuses, the browser gets the block page with the
//!    vault's reason, which says that nothing was signed or sent.
//! 6. The response head is recorded (credentials hashed) and returned; the
//!    body streams through a bounded [`tee`] that records a copy.
//!
//! The edge speaks HTTP/1.1 on both sides for now.

pub mod block;
pub mod chooser;
pub mod tee;
pub mod upstream;

use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    CACHE_CONTROL, CONNECTION, HOST, LOCATION, ORIGIN, PROXY_AUTHENTICATE, UPGRADE,
};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::client::ResolvesClientCert;
use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use secrecy::ExposeSecret;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use crate::ca::{CaError, DevCa, LeafCache, LeafIssuer};
use crate::config::{ClientAuthConfig, ProxyConfig, UpstreamRoots};
use crate::identity::{
    ClientAuth, ClientAuthError, DeviceIdentity, SessionError, SessionQuery, SessionVerifier,
    bearer_token, device_from_certificate,
};
use crate::recorder::{
    RequestRecord, RequestRecorder, ResponseRecord, SessionId, SessionInfo, SessionRecorder,
    SessionSummary, record_headers, sha256_hex,
};
use crate::signer::{
    AllowedCertificate, DEFAULT_SIGN_TIMEOUT, NoClientCert, RemoteClientCert, RemoteSigner,
    SignError, SigningContext,
};
use block::{BlockPage, BlockReason};
use chooser::{CHOOSE_PATH, ChoiceKey, ChoiceStore, ChooserPage, MAX_FORM, RESERVED_PREFIX};
use sinete_packs::apps::{AppError, AppRegistry, Application, CertificateId};
use sinete_packs::packs::{ApplicationPack, PackError, registry_from_parts};
use tee::TeeBody;
pub use upstream::{
    DEFAULT_CONNECT_TIMEOUT, RustlsConnector, UpstreamConnector, UpstreamError, UpstreamIo,
};

/// Body type of every response the proxy produces.
pub type ProxyBody = BoxBody<Bytes, hyper::Error>;

/// Time a client has to finish the TLS handshake and send request headers.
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

/// Builds the registry from `[[edge.proxy.apps]]` plus every enabled pack
/// application.
fn registry_from_config(config: &ProxyConfig) -> Result<AppRegistry, PackError> {
    registry_from_parts(&config.apps, &config.packs)
}

/// Errors building the proxy.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// The application list is invalid.
    #[error("applications: {0}")]
    Apps(#[from] AppError),
    /// A pack could not be loaded or applied.
    #[error("packs: {0}")]
    Packs(#[from] PackError),
    /// The company CA could not be loaded.
    #[error("company CA: {0}")]
    Ca(#[from] CaError),
    /// The upstream root store could not be loaded.
    #[error("upstream roots: {0}")]
    Roots(String),
    /// The listener's client authentication could not be built.
    #[error("client_auth: {0}")]
    ClientAuth(#[from] ClientAuthError),
    /// The TLS stack rejected the configuration.
    #[error("TLS: {0}")]
    Tls(#[from] rustls::Error),
}

/// Everything the proxy needs from the rest of the system.
#[derive(Clone)]
pub struct ProxyDeps {
    /// The vault.
    pub signer: Arc<dyn RemoteSigner>,
    /// Checks session tokens on `CONNECT`.
    pub sessions: Arc<dyn SessionVerifier>,
    /// Records sessions and requests.
    pub recorder: Arc<dyn RequestRecorder>,
}

impl fmt::Debug for ProxyDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyDeps")
    }
}

/// Builds a [`Proxy`].
pub struct ProxyBuilder {
    apps: AppRegistry,
    issuer: Arc<dyn LeafIssuer>,
    deps: ProxyDeps,
    client_auth: ClientAuth,
    roots: Option<Arc<RootCertStore>>,
    leaf_validity: Duration,
    max_request_body: usize,
    max_recorded_response_body: usize,
    sign_timeout: Duration,
    connect_timeout: Duration,
    legacy: Option<Arc<dyn UpstreamConnector>>,
    connect_overrides: HashMap<String, String>,
}

impl fmt::Debug for ProxyBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyBuilder")
            .field("apps", &self.apps.len())
            .field("client_auth", &self.client_auth)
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

    /// Largest part of a response body that is recorded. Default: 8 MiB.
    #[must_use]
    pub fn max_recorded_response_body(mut self, bytes: usize) -> Self {
        self.max_recorded_response_body = bytes;
        self
    }

    /// Time the vault has for each certificate lookup and signing call.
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

    /// Dials `addr` for `host` when the host has no `connect_to` of its own
    /// (unlisted hosts in observation mode). For tests and split-horizon
    /// DNS; the portal certificate is still verified against `host`.
    #[must_use]
    pub fn connect_override(mut self, host: impl Into<String>, addr: impl Into<String>) -> Self {
        self.connect_overrides
            .insert(host.into().to_ascii_lowercase(), addr.into());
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
                deps: self.deps,
                client_auth: self.client_auth,
                choices: ChoiceStore::new(),
                provider,
                connector,
                legacy: self.legacy,
                max_request_body: self.max_request_body,
                max_recorded_response_body: self.max_recorded_response_body,
                sign_timeout: self.sign_timeout,
                connect_overrides: self.connect_overrides,
            }),
            application_pack: None,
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
    deps: ProxyDeps,
    client_auth: ClientAuth,
    choices: ChoiceStore,
    provider: Arc<CryptoProvider>,
    connector: Arc<dyn UpstreamConnector>,
    legacy: Option<Arc<dyn UpstreamConnector>>,
    max_request_body: usize,
    max_recorded_response_body: usize,
    sign_timeout: Duration,
    connect_overrides: HashMap<String, String>,
}

/// The TLS proxy. Cheap to clone.
#[derive(Clone)]
pub struct Proxy {
    state: Arc<State>,
    application_pack: Option<Arc<ApplicationPack>>,
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proxy")
            .field("apps", &self.state.apps.len())
            .finish_non_exhaustive()
    }
}

impl Proxy {
    /// Restricts configured portals to the pack's exact active or confirmed
    /// application, host and port. Unlisted observation routes are excluded.
    #[must_use]
    pub fn with_application_pack(mut self, pack: ApplicationPack) -> Self {
        self.application_pack = Some(Arc::new(pack));
        self
    }

    fn route(&self, host: &str, port: u16) -> Result<Arc<Application>, AppError> {
        let app = self.state.apps.route(host, port)?;
        if self
            .application_pack
            .as_ref()
            .is_some_and(|pack| !pack.allows(&app))
        {
            return Err(AppError::UnknownHost);
        }
        Ok(app)
    }

    /// Starts building a proxy from its parts.
    #[must_use]
    pub fn builder(
        apps: AppRegistry,
        issuer: Arc<dyn LeafIssuer>,
        deps: ProxyDeps,
        client_auth: ClientAuth,
    ) -> ProxyBuilder {
        ProxyBuilder {
            apps,
            issuer,
            deps,
            client_auth,
            roots: None,
            leaf_validity: Duration::from_secs(crate::config::DEFAULT_LEAF_VALIDITY_SECS),
            max_request_body: crate::config::DEFAULT_MAX_REQUEST_BODY,
            max_recorded_response_body: crate::config::DEFAULT_MAX_RECORDED_RESPONSE_BODY,
            sign_timeout: DEFAULT_SIGN_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            legacy: None,
            connect_overrides: HashMap::new(),
        }
    }

    /// Starts building a proxy from configuration: applications and packs,
    /// the in-memory [`DevCa`] loaded from the configured files, the
    /// upstream roots and the listener's client authentication.
    ///
    /// # Errors
    ///
    /// Fails if any of them is invalid, including `insecure_dev` on a
    /// non-loopback listener.
    pub fn from_config(config: &ProxyConfig, deps: ProxyDeps) -> Result<ProxyBuilder, ProxyError> {
        let apps = registry_from_config(config)?;
        let ca = DevCa::from_files(&config.ca.cert, &config.ca.key)?;
        let roots = match &config.upstream_roots {
            UpstreamRoots::Webpki => webpki_root_store(),
            UpstreamRoots::Pem { path } => pem_root_store(path)?,
        };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_auth = match &config.client_auth {
            ClientAuthConfig::Mtls {
                device_ca,
                device_crls,
                server_cert,
                server_key,
                attested_policy_oid,
            } => ClientAuth::mtls_from_files(
                provider,
                device_ca,
                device_crls,
                server_cert,
                server_key,
                attested_policy_oid.as_deref(),
            )?,
            ClientAuthConfig::InsecureDev { device_id } => {
                tracing::warn!("proxy client_auth = insecure_dev: development only");
                ClientAuth::insecure_dev(device_id, config.listen.ip().is_loopback())?
            }
        };
        Ok(Self::builder(apps, Arc::new(ca), deps, client_auth)
            .upstream_roots(Arc::new(roots))
            .leaf_validity(Duration::from_secs(config.ca.leaf_validity_secs))
            .max_request_body(config.max_request_body)
            .max_recorded_response_body(config.max_recorded_response_body))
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
                    Ok((tcp, peer)) => {
                        tokio::spawn(accept_client(self.clone(), tcp, peer));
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

/// One connection from a PC agent.
struct Client {
    /// The device, if its certificate identified one.
    device: Option<DeviceIdentity>,
    peer: SocketAddr,
}

async fn accept_client(proxy: Proxy, tcp: TcpStream, peer: SocketAddr) {
    match &proxy.state.client_auth {
        ClientAuth::InsecureDev { device } => {
            let client = Client {
                device: Some(device.clone()),
                peer,
            };
            serve_client(proxy, tcp, client).await;
        }
        ClientAuth::Mtls {
            config,
            attested_policy,
        } => {
            let accept = TlsAcceptor::from(Arc::clone(config)).accept(tcp);
            let tls = match tokio::time::timeout(HEADER_READ_TIMEOUT, accept).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(e)) => {
                    tracing::info!(error = %e, "agent TLS handshake failed");
                    return;
                }
                Err(_) => {
                    tracing::info!("agent TLS handshake timed out");
                    return;
                }
            };
            let device = match tls.get_ref().1.peer_certificates().and_then(|c| c.first()) {
                Some(cert) => {
                    match device_from_certificate(cert.as_ref(), attested_policy.as_ref()) {
                        Ok(device) => Some(device),
                        Err(e) => {
                            tracing::info!(error = %e, "device certificate refused");
                            None
                        }
                    }
                }
                None => None,
            };
            serve_client(proxy, tls, Client { device, peer }).await;
        }
    }
}

/// Serves the HTTP/1.1 connection from the agent, which may only carry
/// `CONNECT`.
async fn serve_client<I>(proxy: Proxy, io: I, client: Client)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let client = Arc::new(client);
    let service = service_fn(move |req| {
        let proxy = proxy.clone();
        let client = Arc::clone(&client);
        async move { Ok::<_, Infallible>(handle_connect(proxy, client, req).await) }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
    if let Err(e) = builder
        .serve_connection(TokioIo::new(io), service)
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

fn refuse(reason: BlockReason, site: String, code: StatusCode) -> Response<ProxyBody> {
    let reference = connect_reference();
    // The host is not logged: it is browsing data, not telemetry.
    tracing::info!(reason = ?std::mem::discriminant(&reason), %reference, %code, "CONNECT refused");
    BlockPage {
        reason,
        site,
        certificate: None,
        reference,
    }
    .response(code)
}

/// A refused `CONNECT` marked for the agent with one `x-sinete-auth-result`
/// value. Only the edge's own `CONNECT` answer carries it: inside a tunnel
/// the portal's headers pass through, so the agent cannot trust them there.
fn refuse_marked(reason: BlockReason, site: String, result: &'static str) -> Response<ProxyBody> {
    let mut response = refuse(reason, site, StatusCode::FORBIDDEN);
    response
        .headers_mut()
        .insert(crate::grpc::AUTH_RESULT, HeaderValue::from_static(result));
    response
}

fn refuse_for_assurance(site: String) -> Response<ProxyBody> {
    refuse_marked(
        BlockReason::AssuranceRequired,
        site,
        crate::grpc::ASSURANCE_REQUIRED,
    )
}

/// The device session is no longer accepted (unknown, expired, revoked, or
/// its user disabled): the marker says only that, never which.
fn refuse_invalid_session(site: String) -> Response<ProxyBody> {
    refuse_marked(
        BlockReason::SessionInvalid,
        site,
        crate::grpc::SESSION_INVALID,
    )
}

#[allow(clippy::too_many_lines)]
async fn handle_connect(
    proxy: Proxy,
    client: Arc<Client>,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    if req.method() != Method::CONNECT {
        return status(StatusCode::METHOD_NOT_ALLOWED);
    }
    let Some(authority) = req.uri().authority().cloned() else {
        return status(StatusCode::BAD_REQUEST);
    };
    let Some(port) = authority.port_u16() else {
        return status(StatusCode::BAD_REQUEST);
    };
    let site = authority.to_string();
    let Some(device) = client.device.clone() else {
        return refuse(BlockReason::DeviceMissing, site, StatusCode::FORBIDDEN);
    };
    let Some(token) = bearer_token(req.headers()) else {
        let mut res = refuse(
            BlockReason::SessionMissing,
            site,
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
        );
        res.headers_mut().insert(
            PROXY_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"sinete\""),
        );
        return res;
    };
    let app = match proxy.route(authority.host(), port) {
        Ok(app) => app,
        Err(e) => {
            let reason = if matches!(e, AppError::PortNotAllowed) {
                BlockReason::PortNotAllowed
            } else {
                BlockReason::UnknownHost
            };
            return refuse(reason, site, StatusCode::FORBIDDEN);
        }
    };
    let state = proxy.state;
    if app.legacy_tls && state.legacy.is_none() {
        tracing::warn!(app = %app.id, "CONNECT refused: legacy TLS connector not installed");
        return refuse(
            BlockReason::LegacyNotSupported,
            app.host.clone(),
            StatusCode::NOT_IMPLEMENTED,
        );
    }
    let app = match (&app.connect_to, state.connect_overrides.get(&app.host)) {
        (None, Some(addr)) => Arc::new(Application {
            connect_to: Some(addr.clone()),
            ..(*app).clone()
        }),
        _ => app,
    };

    let session = SessionId::new();
    let trace_id = session.as_uuid().simple().to_string();
    let source_ip = Some(client.peer.ip());
    let query = SessionQuery {
        device: &device,
        app: &app.id,
        host: &app.host,
        source_ip,
        trace_id: &trace_id,
    };
    let verified = match state.deps.sessions.verify(&token, query).await {
        Ok(v) => v,
        Err(SessionError::Invalid) => return refuse_invalid_session(site),
        // Same page as before, but unmarked: the session itself may be fine.
        Err(SessionError::Refused) => {
            return refuse(BlockReason::SessionInvalid, site, StatusCode::FORBIDDEN);
        }
        Err(SessionError::AssuranceRequired) => return refuse_for_assurance(site),
        Err(SessionError::Unavailable(e)) => {
            tracing::warn!(error = %e, "session verifier unavailable");
            return refuse(
                BlockReason::VaultUnavailable,
                site,
                StatusCode::SERVICE_UNAVAILABLE,
            );
        }
    };
    let leaf = match state.leaves.get(&app.host) {
        Ok(leaf) => leaf,
        Err(e) => {
            tracing::error!(app = %app.id, error = %e, "cannot mint leaf certificate");
            return status(StatusCode::BAD_GATEWAY);
        }
    };
    let tunnel = Tunnel {
        context: SigningContext {
            app: app.id.clone(),
            host: app.host.clone(),
            session,
            token,
            device,
            source_ip,
            trace_id,
        },
        app,
        actor: verified.actor,
        next_sequence: AtomicU64::new(0),
        upstream: tokio::sync::Mutex::new(None),
        certificate: tokio::sync::Mutex::new(None),
        allowed: tokio::sync::Mutex::new(verified.allowed),
        recording: None,
    };
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                let app = tunnel.app.id.clone();
                if let Err(e) = run_tunnel(state, tunnel, leaf, upgraded).await {
                    tracing::debug!(%app, error = %e, "tunnel ended");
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

/// One browser tunnel to one application host.
struct Tunnel {
    context: SigningContext,
    app: Arc<Application>,
    actor: String,
    next_sequence: AtomicU64,
    upstream: tokio::sync::Mutex<Option<SendRequest<Full<Bytes>>>>,
    /// The resolved client certificate, once known.
    certificate: tokio::sync::Mutex<Option<ClientCertificate>>,
    /// The vault's list, once fetched.
    allowed: tokio::sync::Mutex<Option<Vec<AllowedCertificate>>>,
    /// The session's recording; `None` if it could not be opened.
    recording: Option<Arc<dyn SessionRecorder>>,
}

/// How a tunnel authenticates to the portal.
#[derive(Clone, Debug)]
enum ClientCertificate {
    /// Without a client certificate (by design, not by failure).
    Without,
    /// With this vault certificate.
    With(CertificateId),
}

impl ClientCertificate {
    fn id(&self) -> Option<CertificateId> {
        match self {
            Self::Without => None,
            Self::With(id) => Some(id.clone()),
        }
    }
}

impl From<Option<CertificateId>> for ClientCertificate {
    fn from(id: Option<CertificateId>) -> Self {
        id.map_or(Self::Without, Self::With)
    }
}

impl Tunnel {
    fn choice_key(&self) -> ChoiceKey {
        ChoiceKey {
            device: self.context.device.id.clone(),
            token_sha256: sha256_hex(self.context.token.expose_secret().as_bytes()),
            app: self.app.id.clone(),
        }
    }

    fn reference(&self, sequence: u64) -> String {
        format!("sessão {} · seq {sequence}", self.context.session.as_uuid())
    }

    fn block(&self, reason: BlockReason, sequence: u64, code: StatusCode) -> Response<ProxyBody> {
        self.block_for(reason, sequence, code, None)
    }

    fn block_for(
        &self,
        reason: BlockReason,
        sequence: u64,
        code: StatusCode,
        used: Option<&CertificateId>,
    ) -> Response<ProxyBody> {
        let certificate = match &reason {
            BlockReason::Denied(_) | BlockReason::LegacyNotSupported => used
                .or(self.app.certificate.as_ref())
                .map(|c| c.as_str().to_owned()),
            _ => None,
        };
        let reference = match &reason {
            BlockReason::Denied(d) => d.event.clone().unwrap_or_else(|| self.reference(sequence)),
            _ => self.reference(sequence),
        };
        BlockPage {
            reason,
            site: self.app.host.clone(),
            certificate,
            reference,
        }
        .response(code)
    }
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

async fn run_tunnel(
    state: Arc<State>,
    mut tunnel: Tunnel,
    leaf: Arc<CertifiedKey>,
    upgraded: hyper::upgrade::Upgraded,
) -> Result<(), TunnelError> {
    let mut config = ServerConfig::builder_with_provider(Arc::clone(&state.provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(TunnelCert {
            host: tunnel.app.host.clone(),
            key: leaf,
        }));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = tokio::time::timeout(
        HEADER_READ_TIMEOUT,
        TlsAcceptor::from(Arc::new(config)).accept(TokioIo::new(upgraded)),
    )
    .await
    .map_err(|_| TunnelError::Handshake(std::io::ErrorKind::TimedOut.into()))?
    .map_err(TunnelError::Handshake)?;

    let info = SessionInfo {
        session: tunnel.context.session,
        app: tunnel.app.id.clone(),
        host: tunnel.app.host.clone(),
        listed: tunnel.app.listed,
        observation: tunnel.app.observation,
        actor: tunnel.actor.clone(),
        device: tunnel.context.device.clone(),
        source_ip: tunnel.context.source_ip,
        trace_id: tunnel.context.trace_id.clone(),
    };
    tunnel.recording = match state.deps.recorder.open_session(&info).await {
        Ok(recording) => Some(recording),
        Err(e) => {
            tracing::warn!(app = %tunnel.app.id, error = %e, "session not recorded; tunnel refused");
            None
        }
    };

    let tunnel = Arc::new(tunnel);
    let service = {
        let tunnel = Arc::clone(&tunnel);
        service_fn(move |req| {
            let state = Arc::clone(&state);
            let tunnel = Arc::clone(&tunnel);
            async move { Ok::<_, Infallible>(handle_request(&state, &tunnel, req).await) }
        })
    };
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
    let served = builder.serve_connection(TokioIo::new(tls), service).await;
    if let Some(recording) = &tunnel.recording {
        let summary = SessionSummary {
            requests: tunnel.next_sequence.load(Ordering::Relaxed),
        };
        if let Err(e) = recording.close(summary).await {
            tracing::warn!(app = %tunnel.app.id, error = %e, "session close not recorded");
        }
    }
    served?;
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

/// The client certificate for a request.
enum Resolution {
    /// Forward, authenticating with this certificate (or none).
    Use(Option<CertificateId>),
    /// Several certificates and no choice yet: show the chooser.
    Choose(Vec<AllowedCertificate>),
    /// Refuse with this page.
    Block(BlockReason, StatusCode),
}

fn vault_block(error: SignError) -> (BlockReason, StatusCode) {
    match error {
        SignError::Denied(denial) => (BlockReason::Denied(denial), StatusCode::FORBIDDEN),
        SignError::SessionRejected => (BlockReason::SessionInvalid, StatusCode::FORBIDDEN),
        SignError::AssuranceRequired => (BlockReason::AssuranceRequired, StatusCode::FORBIDDEN),
        SignError::UnknownCertificate => (BlockReason::NoCertificate, StatusCode::FORBIDDEN),
        e => {
            tracing::warn!(error = %e, "vault unavailable");
            (
                BlockReason::VaultUnavailable,
                StatusCode::SERVICE_UNAVAILABLE,
            )
        }
    }
}

/// The vault's list for this tunnel, filtered by the application's pin.
async fn allowed(state: &State, tunnel: &Tunnel) -> Result<Vec<AllowedCertificate>, SignError> {
    let mut cached = tunnel.allowed.lock().await;
    let list = if let Some(list) = cached.as_ref() {
        list.clone()
    } else {
        let list = tokio::time::timeout(
            state.sign_timeout,
            state.deps.signer.allowed_certificates(&tunnel.context),
        )
        .await
        .map_err(|_| SignError::Timeout)??;
        *cached = Some(list.clone());
        list
    };
    Ok(match &tunnel.app.certificate {
        Some(pin) => list.into_iter().filter(|c| &c.id == pin).collect(),
        None => list,
    })
}

async fn resolve_certificate(state: &State, tunnel: &Tunnel) -> Resolution {
    if !tunnel.app.listed {
        // Observation of an unlisted host: the vault is never asked.
        return Resolution::Use(None);
    }
    let mut resolved = tunnel.certificate.lock().await;
    if let Some(certificate) = resolved.as_ref() {
        return Resolution::Use(certificate.id());
    }
    let list = match allowed(state, tunnel).await {
        Ok(list) => list,
        Err(e) => {
            let (reason, code) = vault_block(e);
            return Resolution::Block(reason, code);
        }
    };
    let choice = match list.as_slice() {
        [] if tunnel.app.observation => None,
        [] => {
            return Resolution::Block(BlockReason::NoCertificate, StatusCode::FORBIDDEN);
        }
        [only] => Some(only.id.clone()),
        _ => match state.choices.chosen(&tunnel.choice_key()) {
            Some(chosen) if list.iter().any(|c| c.id == chosen) => Some(chosen),
            _ => return Resolution::Choose(list),
        },
    };
    *resolved = Some(ClientCertificate::from(choice.clone()));
    Resolution::Use(choice)
}

/// Requests under [`RESERVED_PREFIX`]: only the chooser's post.
async fn handle_reserved(
    state: &State,
    tunnel: &Tunnel,
    req: Request<Incoming>,
    sequence: u64,
) -> Response<ProxyBody> {
    if req.uri().path() != CHOOSE_PATH || req.method() != Method::POST {
        return status(StatusCode::NOT_FOUND);
    }
    let expected_origin = if tunnel.app.port == 443 {
        format!("https://{}", tunnel.app.host)
    } else {
        format!("https://{}:{}", tunnel.app.host, tunnel.app.port)
    };
    if let Some(origin) = req.headers().get(ORIGIN)
        && origin.as_bytes() != expected_origin.as_bytes()
    {
        return tunnel.block(BlockReason::InvalidChoice, sequence, StatusCode::FORBIDDEN);
    }
    let body = match Limited::new(req.into_body(), MAX_FORM).collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => return status(StatusCode::PAYLOAD_TOO_LARGE),
    };
    let form = chooser::parse_form(&body);
    let (Some(token), Some(certificate)) = (form.get("token"), form.get("certificate")) else {
        return tunnel.block(BlockReason::InvalidChoice, sequence, StatusCode::FORBIDDEN);
    };
    let list = match allowed(state, tunnel).await {
        Ok(list) => list,
        Err(e) => {
            let (reason, code) = vault_block(e);
            return tunnel.block(reason, sequence, code);
        }
    };
    let certificate = CertificateId::new(certificate.as_str());
    if !list.iter().any(|c| c.id == certificate) {
        return tunnel.block(BlockReason::InvalidChoice, sequence, StatusCode::FORBIDDEN);
    }
    let Some(return_to) = state
        .choices
        .choose(&tunnel.choice_key(), token, certificate.clone())
    else {
        return tunnel.block(BlockReason::InvalidChoice, sequence, StatusCode::FORBIDDEN);
    };
    let mut resolved = tunnel.certificate.lock().await;
    if resolved.is_none() {
        *resolved = Some(ClientCertificate::With(certificate));
    }
    let mut res = status(StatusCode::SEE_OTHER);
    if let Ok(location) = HeaderValue::from_str(&return_to) {
        res.headers_mut().insert(LOCATION, location);
    }
    res.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

#[allow(clippy::too_many_lines)]
async fn handle_request(
    state: &State,
    tunnel: &Tunnel,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    let sequence = tunnel.next_sequence.fetch_add(1, Ordering::Relaxed);
    let app = &tunnel.app;
    if !host_matches(req.headers(), app) {
        return status(StatusCode::MISDIRECTED_REQUEST);
    }
    if req.headers().contains_key(UPGRADE) {
        // WebSocket and h2c upgrades are not proxied (yet).
        return status(StatusCode::NOT_IMPLEMENTED);
    }
    let Some(recording) = tunnel.recording.as_ref() else {
        // Fail closed: the session could not be recorded.
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let target = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    if target.starts_with(RESERVED_PREFIX) {
        return handle_reserved(state, tunnel, req, sequence).await;
    }

    let certificate = match resolve_certificate(state, tunnel).await {
        Resolution::Use(certificate) => certificate,
        Resolution::Block(reason, code) => return tunnel.block(reason, sequence, code),
        Resolution::Choose(list) => {
            let return_to = if req.method() == Method::GET {
                target.as_str()
            } else {
                "/"
            };
            let Some(token) = state.choices.pending(&tunnel.choice_key(), return_to) else {
                return status(StatusCode::SERVICE_UNAVAILABLE);
            };
            return ChooserPage {
                site: &app.host,
                certificates: &list,
                token: &token,
            }
            .response();
        }
    };

    let (mut parts, body) = req.into_parts();
    let body = match Limited::new(body, state.max_request_body).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) if e.downcast_ref::<LengthLimitError>().is_some() => {
            return status(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Err(_) => return status(StatusCode::BAD_REQUEST),
    };
    let Ok(uri) = target.parse::<Uri>() else {
        return status(StatusCode::BAD_REQUEST);
    };

    let record = RequestRecord {
        session: tunnel.context.session,
        sequence,
        app: app.id.clone(),
        host: app.host.clone(),
        method: parts.method.as_str().to_owned(),
        target,
        headers: record_headers(&parts.headers),
        body_sha256: sha256_hex(&body),
        body_len: body.len() as u64,
        body: body.clone(),
        certificate: certificate.clone(),
    };
    // Fail closed: nothing goes upstream unless the record is durable.
    if let Err(e) = recording.record_request(&record).await {
        tracing::warn!(app = %app.id, error = %e, "request not recorded; not forwarded");
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }
    drop(record);

    strip_hop_by_hop(&mut parts.headers);
    let mut upstream_req = Request::new(Full::new(body));
    *upstream_req.method_mut() = parts.method;
    *upstream_req.uri_mut() = uri;
    *upstream_req.version_mut() = Version::HTTP_11;
    *upstream_req.headers_mut() = parts.headers;

    let response = match send_upstream(state, tunnel, upstream_req, certificate.as_ref()).await {
        Ok(response) => response,
        Err(UpstreamError::Sign(e)) => {
            let (reason, code) = vault_block(e);
            tracing::info!(app = %app.id, %code, "request refused by the vault");
            return tunnel.block_for(reason, sequence, code, certificate.as_ref());
        }
        Err(UpstreamError::LegacyTlsUnsupported) => {
            return tunnel.block(
                BlockReason::LegacyNotSupported,
                sequence,
                StatusCode::NOT_IMPLEMENTED,
            );
        }
        Err(e) => {
            tracing::warn!(app = %app.id, error = %e, "upstream request failed");
            return status(StatusCode::BAD_GATEWAY);
        }
    };
    let (mut parts, body) = response.into_parts();
    let record = ResponseRecord {
        session: tunnel.context.session,
        sequence,
        app: app.id.clone(),
        status: parts.status.as_u16(),
        headers: record_headers(&parts.headers),
    };
    if let Err(e) = recording.record_response(&record).await {
        tracing::warn!(app = %app.id, error = %e, "response not recorded; not returned");
        return status(StatusCode::BAD_GATEWAY);
    }
    strip_hop_by_hop(&mut parts.headers);
    let body = TeeBody::new(
        body,
        state.max_recorded_response_body,
        Arc::clone(recording),
        record,
    );
    Response::from_parts(parts, body.boxed())
}

/// Sends on the tunnel's upstream connection, opening it first if needed.
async fn send_upstream(
    state: &State,
    tunnel: &Tunnel,
    req: Request<Full<Bytes>>,
    certificate: Option<&CertificateId>,
) -> Result<Response<Incoming>, UpstreamError> {
    let mut guard = tunnel.upstream.lock().await;
    let reusable = match guard.as_mut() {
        Some(sender) => sender.ready().await.is_ok(),
        None => false,
    };
    if !reusable {
        *guard = None;
        *guard = Some(connect_upstream(state, tunnel, certificate).await?);
    }
    let Some(sender) = guard.as_mut() else {
        return Err(UpstreamError::Timeout);
    };
    Ok(sender.send_request(req).await?)
}

async fn connect_upstream(
    state: &State,
    tunnel: &Tunnel,
    certificate: Option<&CertificateId>,
) -> Result<SendRequest<Full<Bytes>>, UpstreamError> {
    let app = &tunnel.app;
    let connector = if app.legacy_tls {
        state
            .legacy
            .as_ref()
            .ok_or(UpstreamError::LegacyTlsUnsupported)?
    } else {
        &state.connector
    };
    let remote = match certificate {
        Some(id) => Some(Arc::new(
            RemoteClientCert::fetch(
                Arc::clone(&state.deps.signer),
                id.clone(),
                tunnel.context.clone(),
                state.sign_timeout,
            )
            .await?,
        )),
        None => None,
    };
    let resolver: Arc<dyn ResolvesClientCert> = match &remote {
        Some(remote) => Arc::clone(remote) as Arc<dyn ResolvesClientCert>,
        None => Arc::new(NoClientCert),
    };
    let io = match connector.connect(app, resolver).await {
        Ok(io) => io,
        Err(e) => {
            // rustls only says "handshake failed": prefer the vault's answer.
            if let Some(failure) = remote.as_ref().and_then(|r| r.take_failure()) {
                return Err(UpstreamError::Sign(failure));
            }
            return Err(e);
        }
    };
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

    #[test]
    fn only_the_marked_connect_refusals_set_the_marker() {
        for (marked, value) in [
            (
                refuse_for_assurance("portal.example".into()),
                crate::grpc::ASSURANCE_REQUIRED,
            ),
            (
                refuse_invalid_session("portal.example".into()),
                crate::grpc::SESSION_INVALID,
            ),
        ] {
            assert_eq!(marked.status(), StatusCode::FORBIDDEN);
            let values: Vec<_> = marked
                .headers()
                .get_all(crate::grpc::AUTH_RESULT)
                .iter()
                .collect();
            assert_eq!(values, [value]);
        }
        for reason in [
            BlockReason::SessionInvalid,
            BlockReason::NoCertificate,
            BlockReason::AssuranceRequired,
        ] {
            let ordinary = refuse(reason, "portal.example".into(), StatusCode::FORBIDDEN);
            assert!(!ordinary.headers().contains_key(crate::grpc::AUTH_RESULT));
        }
    }

    fn app() -> Application {
        Application {
            id: sinete_packs::apps::AppId::new("br/test"),
            host: "portal.example".into(),
            port: 443,
            connect_to: None,
            certificate: None,
            legacy_tls: false,
            observation: false,
            listed: true,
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
