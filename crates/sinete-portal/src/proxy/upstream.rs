//! Connections from the edge to the real portals.
//!
//! [`UpstreamConnector`] is the extension point for how the edge reaches a
//! portal. [`RustlsConnector`] covers TLS 1.2 and 1.3 portals that request a
//! client certificate in the initial handshake. Portals that only ask for the
//! certificate after the first request, through a TLS 1.2 renegotiation, are
//! not supported: rustls does not renegotiate, and there is no connector or
//! configuration switch for them.

use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, Resumption, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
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
    /// HTTP/1.1 over the connection failed.
    #[error("HTTP: {0}")]
    Http(#[from] hyper::Error),
}

/// What a [`UpstreamConnector::probe`] found out about a portal.
pub enum Probe {
    /// The portal did not ask for a client certificate. The handshake is
    /// complete and the connection is ready for requests.
    Open(Box<dyn UpstreamIo>),
    /// The portal sent a `CertificateRequest`. The handshake was abandoned
    /// before the client answered, so the portal never saw a completed
    /// connection from the probe.
    AsksForCertificate,
}

impl fmt::Debug for Probe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open(_) => f.write_str("Probe::Open"),
            Self::AsksForCertificate => f.write_str("Probe::AsksForCertificate"),
        }
    }
}

/// Opens authenticated connections to portals.
pub trait UpstreamConnector: Send + Sync + 'static {
    /// Opens a connection that sends no client certificate, unless the portal
    /// asks for one in the handshake: then it stops before answering and
    /// reports [`Probe::AsksForCertificate`]. Connectors that cannot tell
    /// answer `AsksForCertificate`, which keeps the certificate path.
    fn probe<'a>(&'a self, app: &'a Application) -> BoxFuture<'a, Result<Probe, UpstreamError>> {
        let _ = app;
        Box::pin(async { Ok(Probe::AsksForCertificate) })
    }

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
    intermediates: Vec<CertificateDer<'static>>,
    timeout: Duration,
}

impl fmt::Debug for RustlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RustlsConnector")
            .field("roots", &self.roots.len())
            .field("intermediates", &self.intermediates.len())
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
            intermediates: Vec::new(),
            timeout,
        }
    }

    /// Intermediate CA certificates added to the ones a portal sends when
    /// building its chain. They are not trust anchors: the chain must still
    /// end at one of the roots.
    #[must_use]
    pub fn with_intermediates(mut self, intermediates: Vec<CertificateDer<'static>>) -> Self {
        self.intermediates = intermediates;
        self
    }

    fn client_config(
        &self,
        client_auth: Arc<dyn ResolvesClientCert>,
    ) -> Result<ClientConfig, UpstreamError> {
        let builder = ClientConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()?;
        let mut config = if self.intermediates.is_empty() {
            builder
                .with_root_certificates(Arc::clone(&self.roots))
                .with_client_cert_resolver(client_auth)
        } else {
            let inner = WebPkiServerVerifier::builder_with_provider(
                Arc::clone(&self.roots),
                Arc::clone(&self.provider),
            )
            .build()
            .map_err(|e| rustls::Error::General(e.to_string()))?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(CompletingVerifier {
                    inner,
                    extra: self.intermediates.clone(),
                }))
                .with_client_cert_resolver(client_auth)
        };
        config.resumption = Resumption::disabled();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }
}

/// Verifies the portal's chain like the default verifier, after adding the
/// pack's intermediates to the certificates the portal sent. Everything else
/// (anchors, name, validity, signatures) is the default verifier's.
#[derive(Debug)]
struct CompletingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    extra: Vec<CertificateDer<'static>>,
}

impl ServerCertVerifier for CompletingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut all: Vec<CertificateDer<'_>> = intermediates.to_vec();
        all.extend(self.extra.iter().cloned());
        self.inner
            .verify_server_cert(end_entity, &all, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Notes that the portal asked for a client certificate and never answers.
#[derive(Debug, Default)]
struct AskDetector {
    asked: Arc<AtomicBool>,
}

impl ResolvesClientCert for AskDetector {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.asked.store(true, Ordering::SeqCst);
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

/// A TCP stream whose writes fail once the portal has asked for a
/// certificate, so that the client's answer never reaches the wire.
struct AbortWhenAsked {
    inner: TcpStream,
    asked: Arc<AtomicBool>,
}

impl AbortWhenAsked {
    fn aborted() -> std::io::Error {
        std::io::Error::other("portal asked for a client certificate")
    }
}

impl AsyncRead for AbortWhenAsked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for AbortWhenAsked {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.asked.load(Ordering::SeqCst) {
            return Poll::Ready(Err(Self::aborted()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.asked.load(Ordering::SeqCst) {
            return Poll::Ready(Err(Self::aborted()));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl UpstreamConnector for RustlsConnector {
    fn probe<'a>(&'a self, app: &'a Application) -> BoxFuture<'a, Result<Probe, UpstreamError>> {
        Box::pin(async move {
            let detector = AskDetector::default();
            let asked = Arc::clone(&detector.asked);
            let config = self.client_config(Arc::new(detector))?;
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
                let io = AbortWhenAsked {
                    inner: tcp,
                    asked: Arc::clone(&asked),
                };
                match TlsConnector::from(Arc::new(config)).connect(name, io).await {
                    Ok(tls) => Ok(Probe::Open(Box::new(tls) as Box<dyn UpstreamIo>)),
                    Err(_) if asked.load(Ordering::SeqCst) => Ok(Probe::AsksForCertificate),
                    Err(e) => Err(UpstreamError::Tls(e)),
                }
            };
            tokio::time::timeout(self.timeout, connect)
                .await
                .map_err(|_| UpstreamError::Timeout)?
        })
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use rustls::ServerConfig;
    use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    const HOST: &str = "chain.test";

    fn provider() -> Arc<CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    fn ca(
        name: &str,
        parent: Option<&Issuer<'static, KeyPair>>,
    ) -> (CertificateDer<'static>, Issuer<'static, KeyPair>) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        let cert = match parent {
            Some(parent) => params.signed_by(&key, parent).unwrap(),
            None => params.self_signed(&key).unwrap(),
        };
        (cert.der().clone(), Issuer::new(params, key))
    }

    /// A portal that sends only its leaf: root -> intermediate -> leaf. Returns
    /// its address, the root and the intermediate.
    async fn portal(
        tls12_only: bool,
    ) -> (
        std::net::SocketAddr,
        CertificateDer<'static>,
        CertificateDer<'static>,
    ) {
        let (root, root_issuer) = ca("Chain Root", None);
        let (intermediate, intermediate_issuer) = ca("Chain Intermediate", Some(&root_issuer));
        let leaf_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![HOST.to_owned()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, HOST);
        let leaf = params.signed_by(&leaf_key, &intermediate_issuer).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
            &[&rustls::version::TLS12]
        } else {
            rustls::DEFAULT_VERSIONS
        };
        let config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone()], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(tcp).await;
                });
            }
        });
        (addr, root, intermediate)
    }

    fn app(addr: std::net::SocketAddr) -> Application {
        Application {
            id: sinete_packs::apps::AppId::new("br/test"),
            host: HOST.to_owned(),
            port: 443,
            connect_to: Some(addr.to_string()),
            certificate: None,
            observation: false,
            listed: true,
            renegotiates: false,
            passthrough_for: None,
        }
    }

    fn connector(root: &CertificateDer<'static>) -> RustlsConnector {
        let mut roots = RootCertStore::empty();
        roots.add(root.clone()).unwrap();
        RustlsConnector::new(provider(), Arc::new(roots), Duration::from_secs(5))
    }

    #[tokio::test]
    async fn a_missing_intermediate_is_completed_from_the_pack() {
        for tls12_only in [false, true] {
            let (addr, root, intermediate) = portal(tls12_only).await;
            let app = app(addr);

            // Without the intermediate the chain does not build.
            let without = connector(&root);
            assert!(matches!(
                without.probe(&app).await,
                Err(UpstreamError::Tls(_))
            ));

            // With it, the same portal verifies, and the portal asked for nothing.
            let with = connector(&root).with_intermediates(vec![intermediate.clone()]);
            assert!(matches!(with.probe(&app).await, Ok(Probe::Open(_))));

            // The intermediate is not an anchor: another root still fails.
            let (other_root, _) = ca("Other Root", None);
            let wrong = connector(&other_root).with_intermediates(vec![intermediate]);
            assert!(matches!(
                wrong.probe(&app).await,
                Err(UpstreamError::Tls(_))
            ));
        }
    }
}
