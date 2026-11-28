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
//!     .seal_status(sinete_proto::v1::SealStatusRequest {})
//!     .await?;
//! # Ok(()) }
//! ```

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::ClientConfig;
use sinete_core::pki::{self, Identity};
use sinete_proto::v1::vault_admin_client::VaultAdminClient;
use sinete_proto::v1::vault_client::VaultClient;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Why the connection failed.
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
    Pki(#[from] pki::PkiError),
}

/// One HTTP/2 connection to the vault. Cheap to clone; requests are
/// multiplexed.
#[derive(Clone, Debug)]
pub struct MtlsChannel {
    sender: SendRequest<tonic::body::Body>,
}

/// Connects to the vault at `addr` with `tls` (from
/// [`pki::client_config`] with [`Identity::Vault`]).
///
/// # Errors
///
/// See [`ClientError`].
pub async fn connect(addr: SocketAddr, tls: Arc<ClientConfig>) -> Result<MtlsChannel, ClientError> {
    let tcp = TcpStream::connect(addr).await?;
    tcp.set_nodelay(true)?;
    let stream = TlsConnector::from(tls)
        .connect(pki::server_name(Identity::Vault)?, tcp)
        .await?;
    let (sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .handshake(TokioIo::new(stream))
        .await?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::debug!(error = %e, "vault connection closed");
        }
    });
    Ok(MtlsChannel { sender })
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

type ResponseFuture =
    Pin<Box<dyn Future<Output = Result<http::Response<Incoming>, hyper::Error>> + Send>>;

impl tower::Service<http::Request<tonic::body::Body>> for MtlsChannel {
    type Response = http::Response<Incoming>;
    type Error = hyper::Error;
    type Future = ResponseFuture;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.sender.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
        let fut = self.sender.send_request(req);
        Box::pin(fut)
    }
}
