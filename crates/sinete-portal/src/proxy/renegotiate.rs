//! The connector for portals that ask for the client certificate in a TLS
//! 1.2 renegotiation (the São Paulo city NFS-e portal, IIS with a
//! per-path `SslNegotiateCert`).
//!
//! rustls never renegotiates, so these applications (marked
//! `renegotiates = true` in the pack) go through AWS-LC's libssl, wrapped by
//! `sinete-reneg-ffi`. The rules are the rustls connector's, plus the
//! renegotiation:
//!
//! - TLS 1.2 only, no session tickets, no resumption, ALPN `http/1.1`, SNI
//!   set. A server that offers only TLS 1.3 is refused.
//! - The portal's certificate is verified by the same rustls verifier and
//!   the same roots as [`RustlsConnector`](super::upstream::RustlsConnector),
//!   in the first handshake. libssl then requires the same certificate in
//!   the renegotiation.
//! - One renegotiation per connection, only when the server sends a
//!   `HelloRequest`. A second one ends the connection.
//! - The client certificate is asked of the [`ResolvesClientCert`] only when
//!   the server sends a `CertificateRequest`, and the vault signs only when
//!   the server needs the `CertificateVerify`, the same contract as the
//!   rustls connector. A portal that never asks gets no certificate and no
//!   signature. The signing call is the vault's gRPC call, made on a
//!   blocking-pool thread and awaited through libssl's
//!   `ssl_private_key_retry`; it is bounded by the signing timeout of
//!   [`RemoteClientCert`](crate::signer::RemoteClientCert).
//! - A signature in flight is not cancelled when the connection drops (the
//!   blocking-pool call is already running and the Vault may already have
//!   used the certificate and recorded it); the abandoned result is logged.
//! - The private key is never in this process: libssl gets the public
//!   chain and a callback.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use rustls::RootCertStore;
use rustls::SignatureScheme;
use rustls::client::ResolvesClientCert;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sinete_reneg_ffi::{ClientCertificate, Config, Handshake, SignFuture, SignRefused, TlsStream};
use tokio::net::TcpStream;

use super::upstream::{Probe, UpstreamConnector, UpstreamError, UpstreamIo};
use crate::signer::{BoxFuture, SCHEME_PREFERENCE};
use sinete_packs::apps::Application;

/// How long a request to a renegotiating portal may wait for the response
/// head, renegotiation included (the handshake itself has its own limit).
pub const RESPONSE_HEADER_TIMEOUT: Duration = Duration::from_secs(60);

/// What the connector needs, built once.
struct Setup {
    config: Config,
    verifier: Arc<WebPkiServerVerifier>,
}

/// Reaches portals that renegotiate for the client certificate.
pub struct RenegotiatingConnector {
    setup: Result<Setup, String>,
    timeout: Duration,
}

impl fmt::Debug for RenegotiatingConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RenegotiatingConnector")
            .field("ready", &self.setup.is_ok())
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl RenegotiatingConnector {
    /// A connector trusting `roots` (the same roots the rustls connector
    /// has). If libssl cannot be set up, every connection fails with the
    /// reason instead of the proxy failing to start.
    #[must_use]
    pub fn new(
        provider: Arc<CryptoProvider>,
        roots: Arc<RootCertStore>,
        timeout: Duration,
    ) -> Self {
        let setup = WebPkiServerVerifier::builder_with_provider(roots, provider)
            .build()
            .map_err(|e| format!("server certificate verifier: {e}"))
            .and_then(|verifier| {
                Config::new(timeout)
                    .map(|config| Setup { config, verifier })
                    .map_err(|e| format!("TLS 1.2 client: {e}"))
            });
        Self { setup, timeout }
    }
}

/// The decisions of one connection, handed to libssl.
struct PortalHandshake {
    verifier: Arc<WebPkiServerVerifier>,
    name: ServerName<'static>,
    client_auth: Arc<dyn ResolvesClientCert>,
    /// The certificate presented, once the server asked for one.
    key: Option<Arc<CertifiedKey>>,
}

impl Handshake for PortalHandshake {
    fn verify_server(&mut self, chain: &[&[u8]]) -> bool {
        let Some((leaf, rest)) = chain.split_first() else {
            return false;
        };
        let leaf = CertificateDer::from(*leaf);
        let intermediates: Vec<CertificateDer<'_>> =
            rest.iter().map(|der| CertificateDer::from(*der)).collect();
        self.verifier
            .verify_server_cert(&leaf, &intermediates, &self.name, &[], UnixTime::now())
            .is_ok()
    }

    fn client_certificate(&mut self) -> Option<ClientCertificate> {
        let key = self.client_auth.resolve(&[], SCHEME_PREFERENCE)?;
        let schemes: Vec<u16> = SCHEME_PREFERENCE
            .iter()
            .filter(|scheme| key.key.choose_scheme(&[**scheme]).is_some())
            .map(|scheme| u16::from(*scheme))
            .collect();
        let chain = key.cert.iter().map(|der| der.as_ref().to_vec()).collect();
        self.key = Some(key);
        Some(ClientCertificate { chain, schemes })
    }

    fn abandoned(&mut self) {
        // The blocking-pool call cannot be cancelled: the Vault may still
        // answer, and it records the use itself when it signs.
        tracing::warn!(
            host = %self.name.to_str(),
            "connection dropped while a signature was in flight; the result is discarded"
        );
    }

    fn sign(&mut self, scheme: u16, message: &[u8]) -> SignFuture {
        let signer = self
            .key
            .as_ref()
            .and_then(|key| key.key.choose_scheme(&[SignatureScheme::from(scheme)]));
        let Some(signer) = signer else {
            return Box::pin(std::future::ready(Err(SignRefused)));
        };
        let message = message.to_vec();
        // The signer is synchronous (it blocks on the vault's answer within
        // its own timeout), so it runs on the blocking pool.
        let signing = tokio::task::spawn_blocking(move || signer.sign(&message));
        Box::pin(async move {
            match signing.await {
                Ok(Ok(signature)) => Ok(signature),
                _ => Err(SignRefused),
            }
        })
    }
}

impl UpstreamConnector for RenegotiatingConnector {
    fn connect<'a>(
        &'a self,
        app: &'a Application,
        client_auth: Arc<dyn ResolvesClientCert>,
    ) -> BoxFuture<'a, Result<Box<dyn UpstreamIo>, UpstreamError>> {
        Box::pin(async move {
            let setup = self
                .setup
                .as_ref()
                .map_err(|reason| UpstreamError::Tls(std::io::Error::other(reason.clone())))?;
            let name =
                ServerName::try_from(app.host.clone()).map_err(|_| UpstreamError::InvalidName)?;
            let sni = matches!(name, ServerName::DnsName(_)).then(|| app.host.clone());
            let addr = app
                .connect_to
                .clone()
                .unwrap_or_else(|| format!("{}:{}", app.host, app.port));
            let handshake = Box::new(PortalHandshake {
                verifier: Arc::clone(&setup.verifier),
                name,
                client_auth,
                key: None,
            });
            let connect = async {
                let tcp = TcpStream::connect(addr)
                    .await
                    .map_err(UpstreamError::Connect)?;
                tcp.set_nodelay(true).map_err(UpstreamError::Connect)?;
                TlsStream::connect(&setup.config, sni.as_deref(), tcp, handshake)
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

/// Picks the connector by application: the renegotiating one for
/// applications the pack marks `renegotiates`, rustls for all others.
pub struct RoutingConnector {
    rustls: Arc<dyn UpstreamConnector>,
    renegotiating: Arc<dyn UpstreamConnector>,
}

impl fmt::Debug for RoutingConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoutingConnector").finish_non_exhaustive()
    }
}

impl RoutingConnector {
    /// Routes to `renegotiating` for applications that renegotiate, and to
    /// `rustls` for the rest.
    #[must_use]
    pub fn new(
        rustls: Arc<dyn UpstreamConnector>,
        renegotiating: Arc<dyn UpstreamConnector>,
    ) -> Self {
        Self {
            rustls,
            renegotiating,
        }
    }
}

impl UpstreamConnector for RoutingConnector {
    /// A portal that renegotiates sends no `CertificateRequest` in its first
    /// handshake, so a probe over rustls would find it "open" and the edge
    /// would serve it without a certificate: such applications always take
    /// the certificate path, and the renegotiating connector signs only when
    /// the portal asks.
    fn probe<'a>(&'a self, app: &'a Application) -> BoxFuture<'a, Result<Probe, UpstreamError>> {
        if app.renegotiates {
            Box::pin(async { Ok(Probe::AsksForCertificate) })
        } else {
            self.rustls.probe(app)
        }
    }

    fn connect<'a>(
        &'a self,
        app: &'a Application,
        client_auth: Arc<dyn ResolvesClientCert>,
    ) -> BoxFuture<'a, Result<Box<dyn UpstreamIo>, UpstreamError>> {
        if app.renegotiates {
            self.renegotiating.connect(app, client_auth)
        } else {
            self.rustls.connect(app, client_auth)
        }
    }
}
