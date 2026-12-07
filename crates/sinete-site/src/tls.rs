use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use std::{fs, io};

use axum::Router;
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::Deserialize;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

/// Files supplied by the administrator for the console's HTTPS listener.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM certificate chain with the server certificate first.
    pub cert_path: PathBuf,
    /// PEM private key matching the server certificate.
    pub key_path: PathBuf,
}

impl TlsConfig {
    fn load(self) -> io::Result<RustlsConfig> {
        let certs = fs::read(self.cert_path).map_err(|error| {
            io::Error::new(error.kind(), "unable to read console TLS certificate")
        })?;
        let certs = CertificateDer::pem_slice_iter(&certs)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid console TLS certificate PEM",
                )
            })?;
        let builder = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| io::Error::other("unable to configure console TLS protocols"))?
            .with_no_client_auth();

        let key_pem = Zeroizing::new(fs::read(self.key_path).map_err(|error| {
            io::Error::new(error.kind(), "unable to read console TLS private key")
        })?);
        let key = PrivateKeyDer::from_pem_slice(&key_pem).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid console TLS private key PEM",
            )
        })?;
        let mut config = builder.with_single_cert(certs, key).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid console TLS certificate or key",
            )
        })?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(RustlsConfig::from_config(Arc::new(config)))
    }
}

pub(super) async fn serve(
    address: SocketAddr,
    identity: TlsConfig,
    app: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let config = tokio::task::spawn_blocking(move || identity.load())
        .await
        .map_err(|_| io::Error::other("unable to load console TLS identity"))??;
    let listener = TcpListener::bind(address).await?;
    let listen = listener.local_addr()?;
    let handle = Handle::new();
    let server = axum_server::tls_rustls::from_tcp_rustls(listener.into_std()?, config)?
        .handle(handle.clone());
    tracing::info!(process = "console", %listen, "listening with TLS");
    let serving = server.serve(app.into_make_service());
    tokio::pin!(serving);
    let result = tokio::select! {
        result = &mut serving => result,
        () = shutdown => {
            handle.graceful_shutdown(Some(Duration::from_secs(5)));
            serving.await
        }
    };
    result.map_err(|error| io::Error::new(error.kind(), "console HTTPS listener failed"))
}
