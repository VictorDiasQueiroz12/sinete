//! Calling the vault over mTLS: for the edge, the console and the `sinete`
//! CLI (operator commands).
//!
//! [`connect`] opens one HTTP/2 connection over TLS 1.3, presenting the
//! caller's leaf and accepting only the vault's identity
//! ([`sinete_core::pki::client_config`]). The returned [`MtlsChannel`] is a
//! tower service the generated tonic clients run on:
//!
//! ```no_run
//! # async fn f(addr: std::net::SocketAddr, tls: std::sync::Arc<rustls::ClientConfig>)
//! # -> Result<(), Box<dyn std::error::Error>> {
//! let channel = sinete_vault::client::connect(addr, tls).await?;
//! let mut admin = sinete_vault::client::admin_client(channel);
//! let status = admin
//!     .seal_status(sinete_proto::sinete::SealStatusRequest {})
//!     .await?;
//! # Ok(()) }
//! ```
//!
//! Long-running processes use [`connect_endpoint`] to reopen a closed
//! connection and resolve the endpoint again before a later RPC.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::ClientConfig;
use sinete_core::pki::{self, Identity, PkiError};
use sinete_proto::sinete::vault_admin_client::VaultAdminClient;
use sinete_proto::sinete::vault_client::VaultClient;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

const OPEN_TIMEOUT: Duration = Duration::from_secs(10);

/// Why opening a connection or making a request failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// TCP or TLS failed (including a vault certificate that does not
    /// verify).
    #[error("cannot connect to the vault: {0}")]
    Io(#[from] std::io::Error),
    /// The HTTP/2 handshake failed.
    #[error("HTTP/2 handshake failed: {0}")]
    Http(#[from] hyper::Error),
    /// Bad server name (a bug).
    #[error(transparent)]
    Pki(#[from] PkiError),
    /// Resolving the vault or opening a connection took too long.
    #[error("timed out opening the vault connection")]
    Timeout,
    /// The outgoing request did not have a valid HTTP/2 path.
    #[error("invalid vault request URI")]
    Uri,
    /// HTTP/2 could not complete the request.
    #[error("vault HTTP/2 request failed: {0}")]
    Request(#[source] hyper::Error),
}

type Sender = SendRequest<tonic::body::Body>;

/// One HTTP/2 connection to the vault. Cheap to clone; requests are
/// multiplexed.
#[derive(Clone, Debug)]
pub struct MtlsChannel {
    sender: Sender,
}

/// Connects to the vault at `addr` with `tls` (from
/// [`pki::client_config`] with [`Identity::Vault`]).
///
/// # Errors
///
/// See [`ClientError`].
pub async fn connect(addr: SocketAddr, tls: Arc<ClientConfig>) -> Result<MtlsChannel, ClientError> {
    let sender = handshake(TcpStream::connect(addr).await?, tls).await?;
    Ok(MtlsChannel { sender })
}

async fn handshake(tcp: TcpStream, tls: Arc<ClientConfig>) -> Result<Sender, ClientError> {
    tcp.set_nodelay(true)?;
    let stream = TlsConnector::from(tls)
        .connect(pki::server_name(Identity::Vault)?, tcp)
        .await?;
    let (sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .keep_alive_interval(Duration::from_secs(20))
        .keep_alive_timeout(Duration::from_secs(5))
        .keep_alive_while_idle(true)
        .handshake(TokioIo::new(stream))
        .await?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::debug!(error = %e, "vault connection closed");
        }
    });
    Ok(sender)
}

/// A shared mTLS HTTP/2 connection for long-running clients. When it closes,
/// later requests resolve the endpoint again and open a new connection.
/// Requests submitted to HTTP/2 are never replayed.
#[derive(Clone)]
pub struct ReconnectableChannel {
    endpoint: Arc<Endpoint>,
}

impl std::fmt::Debug for ReconnectableChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReconnectableChannel")
            .finish_non_exhaustive()
    }
}

struct Endpoint {
    host: String,
    port: u16,
    tls: Arc<ClientConfig>,
    sender: Mutex<Option<Sender>>,
}

/// Opens a reconnectable channel to `host:port`. The configured host is
/// used to route the connection. TLS still verifies the internal vault
/// identity using `tls` from [`pki::client_config`].
///
/// # Errors
///
/// Returns [`ClientError`] if the initial connection cannot be opened.
pub async fn connect_endpoint(
    host: &str,
    port: u16,
    tls: Arc<ClientConfig>,
) -> Result<ReconnectableChannel, ClientError> {
    let endpoint = Arc::new(Endpoint {
        host: host.to_owned(),
        port,
        tls,
        sender: Mutex::new(None),
    });
    endpoint.sender().await?;
    Ok(ReconnectableChannel { endpoint })
}

impl Endpoint {
    async fn sender(&self) -> Result<Sender, ClientError> {
        // An outage also bounds time waiting for another caller's connection
        // attempt. Only one caller opens a new connection at a time.
        tokio::time::timeout(OPEN_TIMEOUT, async {
            let mut cached = self.sender.lock().await;
            if let Some(sender) = cached.as_ref().filter(|sender| !sender.is_closed()) {
                return Ok(sender.clone());
            }
            let tcp = TcpStream::connect((self.host.as_str(), self.port)).await?;
            let sender = handshake(tcp, Arc::clone(&self.tls)).await?;
            *cached = Some(sender.clone());
            Ok(sender)
        })
        .await
        .map_err(|_| ClientError::Timeout)?
    }
}

fn origin() -> http::Uri {
    http::Uri::from_static("https://vault.sinete.internal")
}

/// A `Vault` client on `channel`.
#[must_use]
pub fn vault_client(channel: MtlsChannel) -> VaultClient<MtlsChannel> {
    VaultClient::with_origin(channel, origin())
}

/// A `VaultAdmin` client on `channel` (operator identity required).
#[must_use]
pub fn admin_client(channel: MtlsChannel) -> VaultAdminClient<MtlsChannel> {
    VaultAdminClient::with_origin(channel, origin())
}

type ResponseFuture<E> = Pin<Box<dyn Future<Output = Result<http::Response<Incoming>, E>> + Send>>;

impl tower::Service<http::Request<tonic::body::Body>> for MtlsChannel {
    type Response = http::Response<Incoming>;
    type Error = hyper::Error;
    type Future = ResponseFuture<Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.sender.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
        let fut = self.sender.send_request(req);
        Box::pin(fut)
    }
}

impl tower::Service<http::Request<tonic::body::Body>> for ReconnectableChannel {
    type Response = http::Response<Incoming>;
    type Error = ClientError;
    type Future = ResponseFuture<Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, mut req: http::Request<tonic::body::Body>) -> Self::Future {
        let endpoint = Arc::clone(&self.endpoint);
        Box::pin(async move {
            // Tonic clients constructed without an origin send a bare path.
            // HTTP/2 needs the scheme and authority for the mTLS endpoint.
            let mut uri = origin().into_parts();
            uri.path_and_query = req.uri().path_and_query().cloned();
            *req.uri_mut() = http::Uri::from_parts(uri).map_err(|_| ClientError::Uri)?;

            let mut sender = endpoint.sender().await?;
            sender.send_request(req).await.map_err(ClientError::Request)
        })
    }
}
