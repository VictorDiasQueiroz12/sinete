//! Connections from the edge to the real portals.
//!
//! [`UpstreamConnector`] is the extension point for how the edge reaches a
//! portal. [`RustlsConnector`] covers TLS 1.2 and 1.3 portals that request a
//! client certificate in the initial handshake.
//!
//! # Legacy portals (TLS 1.2 renegotiation)
//!
//! Some portals only ask for the client certificate after the first request,
//! through a TLS 1.2 renegotiation. rustls does not renegotiate, so those
//! applications are marked `legacy_tls = true` and need a second connector,
//! installed with [`super::ProxyBuilder::legacy_connector`]. The plan
//! (ADR 0001) is a BoringSSL-based connector that takes the same
//! [`ResolvesClientCert`] and signs the renegotiation handshake through it.
//! Until one is installed, the proxy refuses `CONNECT` to legacy
//! applications rather than downgrading anything.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::{ResolvesClientCert, Resumption};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::signer::{BoxFuture, SignError};
use sinete_packs::apps::Application;

/// Default time to open the TCP connection and finish the TLS handshake.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// A byte stream to a portal, already authenticated.
pub trait UpstreamIo: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> UpstreamIo for T {}

/// Why the edge could not reach a portal.
#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    /// TCP connection failed.
    #[error("connect failed: {0}")]
    Connect(std::io::Error),
    /// TLS handshake failed (including an untrusted portal certificate or a
    /// refused signature).
    #[error("TLS handshake failed: {0}")]
    Tls(std::io::Error),
    /// Connect plus handshake took too long.
    #[error("timed out")]
    Timeout,
    /// The application host is not a valid server name.
    #[error("invalid server name")]
    InvalidName,
    /// The TLS configuration could not be built.
    #[error("TLS configuration: {0}")]
    Config(#[from] rustls::Error),
    /// The vault refused or could not describe the certificate.
    #[error("client certificate: {0}")]
    Sign(#[from] SignError),
    /// The application needs TLS renegotiation and no legacy connector is
    /// installed.
    #[error("legacy TLS (renegotiation) is not supported yet")]
    LegacyTlsUnsupported,
    /// HTTP/1.1 over the connection failed.
    #[error("HTTP: {0}")]
    Http(#[from] hyper::Error),
}

/// Opens authenticated connections to portals.
pub trait UpstreamConnector: Send + Sync + 'static {
    /// Connects to `app`, verifying the portal certificate against the
    /// connector's roots and authenticating with `client_auth` when the
    /// portal asks for a certificate.
    fn connect<'a>(
        &'a self,
        app: &'a Application,
        client_auth: Arc<dyn ResolvesClientCert>,
    ) -> BoxFuture<'a, Result<Box<dyn UpstreamIo>, UpstreamError>>;
}

/// The default connector: rustls (aws-lc-rs), TLS 1.2 and 1.3, no session
/// resumption (so every connection is signed and recorded by the vault).
pub struct RustlsConnector {
    provider: Arc<CryptoProvider>,
    roots: Arc<RootCertStore>,
    timeout: Duration,
}

impl fmt::Debug for RustlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RustlsConnector")
            .field("roots", &self.roots.len())
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl RustlsConnector {
    /// A connector trusting `roots`.
    #[must_use]
    pub fn new(
        provider: Arc<CryptoProvider>,
        roots: Arc<RootCertStore>,
        timeout: Duration,
    ) -> Self {
        Self {
            provider,
            roots,
            timeout,
        }
    }

    fn client_config(
        &self,
        client_auth: Arc<dyn ResolvesClientCert>,
    ) -> Result<ClientConfig, UpstreamError> {
        let mut config = ClientConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(Arc::clone(&self.roots))
            .with_client_cert_resolver(client_auth);
        config.resumption = Resumption::disabled();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }
}

impl UpstreamConnector for RustlsConnector {
    fn connect<'a>(
        &'a self,
        app: &'a Application,
        client_auth: Arc<dyn ResolvesClientCert>,
    ) -> BoxFuture<'a, Result<Box<dyn UpstreamIo>, UpstreamError>> {
        Box::pin(async move {
            let config = self.client_config(client_auth)?;
            let name =
                ServerName::try_from(app.host.clone()).map_err(|_| UpstreamError::InvalidName)?;
            let addr = app
                .connect_to
                .clone()
                .unwrap_or_else(|| format!("{}:{}", app.host, app.port));
            let connect = async {
                let tcp = TcpStream::connect(addr)
                    .await
                    .map_err(UpstreamError::Connect)?;
                tcp.set_nodelay(true).map_err(UpstreamError::Connect)?;
                TlsConnector::from(Arc::new(config))
                    .connect(name, tcp)
                    .await
                    .map_err(UpstreamError::Tls)
            };
            let tls = tokio::time::timeout(self.timeout, connect)
                .await
                .map_err(|_| UpstreamError::Timeout)??;
            Ok(Box::new(tls) as Box<dyn UpstreamIo>)
        })
    }
}
