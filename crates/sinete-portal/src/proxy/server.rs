use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hyper::service;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::crypto::CryptoProvider;
use sinete_packs::apps::{AppError, AppRegistry, Application};
use sinete_packs::packs::{self, ApplicationPack, PackError};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use super::builder::ProxyBuilder;
use super::chooser::ChoiceStore;
use super::connect;
use super::deps::ProxyDeps;
use super::error::ProxyError;
use super::roots;
use super::upstream::{DEFAULT_CONNECT_TIMEOUT, UpstreamConnector};
use crate::ca::{DevCa, LeafCache, LeafIssuer};
use crate::config::{ClientAuthConfig, ProxyConfig, UpstreamRoots};
use crate::identity::{self, ClientAuth, DeviceIdentity};
use crate::signer::DEFAULT_SIGN_TIMEOUT;
/// Time a client has to finish the TLS handshake and send request headers.
pub(super) const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Builds the registry from `[[edge.proxy.apps]]` plus every enabled pack
/// application.
fn registry_from_config(config: &ProxyConfig) -> Result<AppRegistry, PackError> {
    packs::registry_from_parts(&config.apps, &config.packs)
}
pub(super) struct State {
    pub(super) apps: AppRegistry,
    pub(super) leaves: LeafCache,
    pub(super) deps: ProxyDeps,
    pub(super) client_auth: ClientAuth,
    pub(super) choices: ChoiceStore,
    pub(super) provider: Arc<CryptoProvider>,
    pub(super) connector: Arc<dyn UpstreamConnector>,
    pub(super) max_request_body: usize,
    pub(super) max_recorded_response_body: usize,
    pub(super) sign_timeout: Duration,
    pub(super) connect_overrides: HashMap<String, String>,
}

/// The TLS proxy. Cheap to clone.
#[derive(Clone)]
pub struct Proxy {
    pub(super) state: Arc<State>,
    pub(super) application_pack: Option<Arc<ApplicationPack>>,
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

    pub(super) fn route(&self, host: &str, port: u16) -> Result<Arc<Application>, AppError> {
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
            intermediates: Vec::new(),
            leaf_validity: Duration::from_secs(crate::config::DEFAULT_LEAF_VALIDITY_SECS),
            max_request_body: crate::config::DEFAULT_MAX_REQUEST_BODY,
            max_recorded_response_body: crate::config::DEFAULT_MAX_RECORDED_RESPONSE_BODY,
            sign_timeout: DEFAULT_SIGN_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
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
            UpstreamRoots::Webpki => roots::webpki_root_store(),
            UpstreamRoots::Pem { path } => roots::pem_root_store(path)?,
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
        let intermediates = packs::upstream_intermediates(&config.packs)?;
        Ok(Self::builder(apps, Arc::new(ca), deps, client_auth)
            .upstream_roots(Arc::new(roots))
            .upstream_intermediates(intermediates)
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
pub(super) struct Client {
    /// The device, if its certificate identified one.
    pub(super) device: Option<DeviceIdentity>,
    pub(super) peer: SocketAddr,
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
                    match identity::device_from_certificate(cert.as_ref(), attested_policy.as_ref())
                    {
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
    let service = service::service_fn(move |req| {
        let proxy = proxy.clone();
        let client = Arc::clone(&client);
        async move { Ok::<_, Infallible>(connect::handle_connect(proxy, client, req).await) }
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
